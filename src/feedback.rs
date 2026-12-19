use std::{
    collections::VecDeque,
    sync::OnceLock,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use {parking_lot::RwLock, rand::RngCore, serde::Serialize};

#[derive(Debug, Clone, Serialize)]
pub struct DialFeedbackEvent {
    pub sequence: u64,
    pub proxy: String,
    pub phase: String,
    pub success: bool,
    pub timestamp: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub group: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub network: String,
    #[serde(rename = "durationMs")]
    pub duration_ms: i64,
    #[serde(rename = "errorClass")]
    pub error_class: String,
}
#[derive(Debug, Clone, Serialize)]
pub struct DialFeedbackSnapshot {
    pub instance: String,
    pub sequence: u64,
    pub events: Vec<DialFeedbackEvent>,
}

type Rings = (
    VecDeque<DialFeedbackEvent>,
    VecDeque<DialFeedbackEvent>,
    u64,
);
pub struct DialFeedbackStore {
    instance: String,
    cap: usize,
    inner: RwLock<Rings>,
}

#[allow(clippy::too_many_arguments)]
impl DialFeedbackStore {
    pub fn new(capacity: usize) -> Self {
        let (cap, mut id) = (capacity.max(1), [0u8; 16]);
        rand::thread_rng().fill_bytes(&mut id);
        let r = (
            VecDeque::with_capacity(cap),
            VecDeque::with_capacity(cap),
            0,
        );
        Self {
            instance: hex::encode(id),
            cap,
            inner: RwLock::new(r),
        }
    }
    pub fn global() -> &'static Self {
        static S: OnceLock<DialFeedbackStore> = OnceLock::new();
        S.get_or_init(|| Self::new(256))
    }
    pub fn add_legacy_signal(
        &self,
        g: &str,
        o: &str,
        n: &str,
        s: &str,
        ok: bool,
        d: Duration,
        e: &str,
    ) {
        self.add_internal(g, o, n, s, ok, d, d, e, true);
    }
    pub fn add_legacy_signal_durations(
        &self,
        g: &str,
        o: &str,
        n: &str,
        s: &str,
        ok: bool,
        det: Duration,
        leg: Duration,
        e: &str,
    ) {
        self.add_internal(g, o, n, s, ok, det, leg, e, true);
    }
    pub fn add_supplemental_signal(
        &self,
        g: &str,
        o: &str,
        n: &str,
        s: &str,
        ok: bool,
        d: Duration,
        e: &str,
    ) {
        self.add_internal(g, o, n, s, ok, d, d, e, false);
    }
    fn add_internal(
        &self,
        group: &str,
        out: &str,
        net: &str,
        sig: &str,
        ok: bool,
        det_d: Duration,
        leg_d: Duration,
        err_cls: &str,
        legacy: bool,
    ) {
        if out.is_empty() {
            return;
        }
        let phase = if matches!(sig, "tcp" | "udp" | "handshake" | "first-byte") {
            sig
        } else if net.eq_ignore_ascii_case("udp") {
            "udp"
        } else {
            "tcp"
        };
        let ec = if ok {
            ""
        } else if matches!(
            err_cls,
            "auth" | "canceled" | "network" | "soft-fail" | "target" | "timeout"
        ) {
            err_cls
        } else {
            "unknown"
        };
        let ms = |d: Duration| {
            if d.is_zero() {
                0
            } else {
                (((d.as_micros() + 500) / 1000) as i64).max(1)
            }
        };
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        let mut st = self.inner.write();
        st.2 += 1;
        let ev = DialFeedbackEvent {
            sequence: st.2,
            group: group.into(),
            proxy: out.into(),
            network: net.into(),
            phase: phase.into(),
            success: ok,
            duration_ms: ms(det_d),
            timestamp: ts,
            error_class: ec.into(),
        };
        let push = |r: &mut VecDeque<_>, x| {
            if r.len() == self.cap {
                r.pop_front();
            }
            r.push_back(x);
        };
        if legacy {
            let mut l = ev.clone();
            l.duration_ms = ms(leg_d);
            push(&mut st.1, l);
        }
        push(&mut st.0, ev);
    }
    pub fn snapshot_since(&self, since: u64, detailed: bool) -> DialFeedbackSnapshot {
        let st = self.inner.read();
        let ring = if detailed { &st.0 } else { &st.1 };
        let events = if since >= st.2 {
            vec![]
        } else {
            ring.iter()
                .filter(|e| e.sequence > since)
                .cloned()
                .collect()
        };
        DialFeedbackSnapshot {
            instance: self.instance.clone(),
            sequence: st.2,
            events,
        }
    }
}
pub fn classify_error(err: &anyhow::Error) -> &'static str {
    let m = err.to_string().to_ascii_lowercase();
    if m.contains("timeout") || m.contains("timed out") || m.contains("deadline") {
        "timeout"
    } else if m.contains("cancel") {
        "canceled"
    } else if m.contains("auth rejected")
        || m.contains("unauthorized")
        || m.contains("status '401'")
        || m.contains("status '403'")
    {
        "auth"
    } else if m.contains("target") && (m.contains("refused") || m.contains("unreachable")) {
        "target"
    } else {
        "network"
    }
}
pub fn classify_io_error(err: &std::io::Error) -> &'static str {
    use std::io::ErrorKind as K;
    match err.kind() {
        K::TimedOut => "timeout",
        K::Interrupted | K::ConnectionAborted => "canceled",
        K::PermissionDenied => "auth",
        _ => "network",
    }
}
