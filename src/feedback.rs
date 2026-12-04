use parking_lot::RwLock;
use rand::RngCore;
use serde::Serialize;
use std::collections::VecDeque;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_CAPACITY: usize = 256;

#[derive(Debug, Clone, Serialize)]
pub struct DialFeedbackEvent {
    pub sequence: u64,
    #[serde(skip_serializing_if = "String::is_empty")] pub group: String,
    pub proxy: String,
    #[serde(skip_serializing_if = "String::is_empty")] pub network: String,
    pub phase: String, pub success: bool,
    #[serde(rename = "durationMs")] pub duration_ms: i64,
    pub timestamp: i64,
    #[serde(rename = "errorClass")] pub error_class: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DialFeedbackSnapshot {
    pub instance: String, pub sequence: u64, pub events: Vec<DialFeedbackEvent>,
}

struct StoreInner {
    detailed: VecDeque<DialFeedbackEvent>, legacy: VecDeque<DialFeedbackEvent>,
    sequence: u64, capacity: usize,
}
pub struct DialFeedbackStore { instance: String, inner: RwLock<StoreInner> }

fn push_ring<T>(ring: &mut VecDeque<T>, cap: usize, item: T) {
    if ring.len() == cap { ring.pop_front(); }
    ring.push_back(item);
}

impl DialFeedbackStore {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        let mut id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut id);
        Self {
            instance: hex::encode(id),
            inner: RwLock::new(StoreInner {
                detailed: VecDeque::with_capacity(cap), legacy: VecDeque::with_capacity(cap),
                sequence: 0, capacity: cap,
            }),
        }
    }
    pub fn global() -> &'static Self {
        static STORE: OnceLock<DialFeedbackStore> = OnceLock::new();
        STORE.get_or_init(|| Self::new(DEFAULT_CAPACITY))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_legacy_signal(
        &self, g: &str, out: &str, net: &str, sig: &str, ok: bool, dur: Duration, err: &str,
    ) { self.add_internal(g, out, net, sig, ok, dur, dur, err, true); }
    #[allow(clippy::too_many_arguments)]
    pub fn add_legacy_signal_durations(
        &self, g: &str, out: &str, net: &str, sig: &str, ok: bool, det: Duration, leg: Duration, err: &str,
    ) { self.add_internal(g, out, net, sig, ok, det, leg, err, true); }
    #[allow(clippy::too_many_arguments)]
    pub fn add_supplemental_signal(
        &self, g: &str, out: &str, net: &str, sig: &str, ok: bool, dur: Duration, err: &str,
    ) { self.add_internal(g, out, net, sig, ok, dur, dur, err, false); }

    #[allow(clippy::too_many_arguments)]
    fn add_internal(
        &self, group: &str, outbound: &str, network: &str, signal: &str, success: bool,
        detailed_dur: Duration, legacy_dur: Duration, error_class: &str, legacy: bool,
    ) {
        if outbound.is_empty() { return; }
        let phase = match signal {
            "tcp" | "udp" | "handshake" | "first-byte" => signal,
            _ if network.eq_ignore_ascii_case("udp") => "udp",
            _ => "tcp",
        };
        let err_cls = match (success, error_class) {
            (true, _) => "",
            (false, c @ ("canceled" | "network" | "soft-fail" | "timeout")) => c,
            _ => "unknown",
        };
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as i64;
        let mut st = self.inner.write();
        st.sequence += 1;
        let cap = st.capacity;
        let ev = DialFeedbackEvent {
            sequence: st.sequence, group: group.into(), proxy: outbound.into(), network: network.into(),
            phase: phase.into(), success, duration_ms: duration_millis(detailed_dur),
            timestamp: ts, error_class: err_cls.into(),
        };
        if legacy {
            let mut leg = ev.clone();
            leg.duration_ms = duration_millis(legacy_dur);
            push_ring(&mut st.detailed, cap, ev);
            push_ring(&mut st.legacy, cap, leg);
        } else { push_ring(&mut st.detailed, cap, ev); }
    }

    pub fn snapshot_since(&self, since: u64, detailed: bool) -> DialFeedbackSnapshot {
        let st = self.inner.read();
        let events = if since >= st.sequence { Vec::new() } else {
            let ring = if detailed { &st.detailed } else { &st.legacy };
            ring.iter().filter(|e| e.sequence > since).cloned().collect()
        };
        DialFeedbackSnapshot { instance: self.instance.clone(), sequence: st.sequence, events }
    }
}

fn duration_millis(d: Duration) -> i64 {
    if d.is_zero() { 0 } else { (((d.as_micros() + 500) / 1000) as i64).max(1) }
}

pub fn classify_error(err: &anyhow::Error) -> &'static str {
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("timeout") || msg.contains("timed out") || msg.contains("deadline") { "timeout" }
    else if msg.contains("cancel") { "canceled" } else { "network" }
}

pub fn classify_io_error(err: &std::io::Error) -> &'static str {
    match err.kind() {
        std::io::ErrorKind::TimedOut => "timeout",
        std::io::ErrorKind::Interrupted => "canceled",
        _ => "network",
    }
}
