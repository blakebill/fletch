use parking_lot::RwLock;
use rand::RngCore;
use serde::Serialize;
use std::collections::VecDeque;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_CAPACITY: usize = 256;

/// Privacy-preserving Fletch Smart dial feedback event (never includes destination host/IP/port or raw error text).
#[derive(Debug, Clone, Serialize)]
pub struct DialFeedbackEvent {
    pub sequence: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub group: String,
    pub proxy: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub network: String,
    pub phase: String,
    pub success: bool,
    #[serde(rename = "durationMs")]
    pub duration_ms: i64,
    pub timestamp: i64,
    #[serde(rename = "errorClass")]
    pub error_class: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DialFeedbackSnapshot {
    pub instance: String,
    pub sequence: u64,
    pub events: Vec<DialFeedbackEvent>,
}

struct StoreInner {
    detailed: VecDeque<DialFeedbackEvent>,
    legacy: VecDeque<DialFeedbackEvent>,
    sequence: u64,
    capacity: usize,
}

pub struct DialFeedbackStore {
    instance: String,
    inner: RwLock<StoreInner>,
}

impl DialFeedbackStore {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        let mut id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut id);
        Self {
            instance: hex::encode(id),
            inner: RwLock::new(StoreInner {
                detailed: VecDeque::with_capacity(cap),
                legacy: VecDeque::with_capacity(cap),
                sequence: 0,
                capacity: cap,
            }),
        }
    }

    pub fn global() -> &'static Self {
        static STORE: OnceLock<DialFeedbackStore> = OnceLock::new();
        STORE.get_or_init(|| DialFeedbackStore::new(DEFAULT_CAPACITY))
    }

    pub fn add_legacy_signal(
        &self,
        group: &str,
        outbound: &str,
        network: &str,
        signal: &str,
        success: bool,
        duration: Duration,
        error_class: &str,
    ) {
        self.add_internal(
            group,
            outbound,
            network,
            signal,
            success,
            duration,
            duration,
            error_class,
            true,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_legacy_signal_durations(
        &self,
        group: &str,
        outbound: &str,
        network: &str,
        signal: &str,
        success: bool,
        detailed_duration: Duration,
        legacy_duration: Duration,
        error_class: &str,
    ) {
        self.add_internal(
            group,
            outbound,
            network,
            signal,
            success,
            detailed_duration,
            legacy_duration,
            error_class,
            true,
        );
    }

    pub fn add_supplemental_signal(
        &self,
        group: &str,
        outbound: &str,
        network: &str,
        signal: &str,
        success: bool,
        duration: Duration,
        error_class: &str,
    ) {
        self.add_internal(
            group,
            outbound,
            network,
            signal,
            success,
            duration,
            duration,
            error_class,
            false,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn add_internal(
        &self,
        group: &str,
        outbound: &str,
        network: &str,
        signal: &str,
        success: bool,
        detailed_duration: Duration,
        legacy_duration: Duration,
        error_class: &str,
        legacy: bool,
    ) {
        if outbound.is_empty() {
            return;
        }
        let norm_sig = normalize_signal(signal, network).to_string();
        let norm_err = normalize_error_class(success, error_class).to_string();
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;

        let mut st = self.inner.write();
        st.sequence += 1;
        let seq = st.sequence;

        let detailed_ev = DialFeedbackEvent {
            sequence: seq,
            group: group.to_string(),
            proxy: outbound.to_string(),
            network: network.to_string(),
            phase: norm_sig,
            success,
            duration_ms: duration_millis(detailed_duration),
            timestamp: ts,
            error_class: norm_err,
        };
        if st.detailed.len() == st.capacity {
            st.detailed.pop_front();
        }
        st.detailed.push_back(detailed_ev.clone());

        if legacy {
            let mut leg_ev = detailed_ev;
            leg_ev.duration_ms = duration_millis(legacy_duration);
            if st.legacy.len() == st.capacity {
                st.legacy.pop_front();
            }
            st.legacy.push_back(leg_ev);
        }
    }

    pub fn snapshot_since(&self, since: u64, detailed: bool) -> DialFeedbackSnapshot {
        let st = self.inner.read();
        if since >= st.sequence {
            return DialFeedbackSnapshot {
                instance: self.instance.clone(),
                sequence: st.sequence,
                events: Vec::new(),
            };
        }
        let ring = if detailed { &st.detailed } else { &st.legacy };
        let events = ring
            .iter()
            .filter(|e| e.sequence > since)
            .cloned()
            .collect();
        DialFeedbackSnapshot {
            instance: self.instance.clone(),
            sequence: st.sequence,
            events,
        }
    }
}

fn duration_millis(d: Duration) -> i64 {
    if d.is_zero() {
        return 0;
    }
    let ms = ((d.as_micros() + 500) / 1000) as i64;
    ms.max(1)
}

fn normalize_signal<'a>(signal: &'a str, network: &str) -> &'a str {
    match signal {
        "tcp" | "udp" | "handshake" | "first-byte" => signal,
        _ => {
            if network.eq_ignore_ascii_case("udp") {
                "udp"
            } else {
                "tcp"
            }
        }
    }
}

fn normalize_error_class(success: bool, error_class: &str) -> &'static str {
    if success {
        return "";
    }
    match error_class {
        "canceled" => "canceled",
        "network" => "network",
        "soft-fail" => "soft-fail",
        "timeout" => "timeout",
        _ => "unknown",
    }
}

pub fn classify_error(err: &anyhow::Error) -> &'static str {
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("timeout") || msg.contains("timed out") || msg.contains("deadline") {
        "timeout"
    } else if msg.contains("cancel") {
        "canceled"
    } else {
        "network"
    }
}

pub fn classify_io_error(err: &std::io::Error) -> &'static str {
    match err.kind() {
        std::io::ErrorKind::TimedOut => "timeout",
        std::io::ErrorKind::Interrupted => "canceled",
        _ => "network",
    }
}
