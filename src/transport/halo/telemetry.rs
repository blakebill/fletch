use super::auth::{HaloServerAuth, REPLAY_SHARDS, REPLAY_SHARD_CAP};
use parking_lot::Mutex;
use serde_json::{json, Value as JsonValue};
use std::sync::{
    atomic::{AtomicU64, Ordering::*},
    Arc, OnceLock, Weak,
};
pub const CARRIER_QUIC: usize = 0;
pub const CARRIER_H2: usize = 1;
pub const CARRIER_TCP: usize = 2;
pub const CARRIER_NAMES: [&str; 3] = ["quic", "h2", "tcp_splice"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HaloFailKind {
    Timeout,
    UdpUnreachable,
    Auth,
    Target,
    SlowRace,
    MidStream,
    Degraded,
}

const HIST_BOUNDS_US: [u64; 16] = [
    500,
    1_000,
    2_000,
    4_000,
    8_000,
    16_000,
    32_000,
    64_000,
    128_000,
    256_000,
    512_000,
    1_024_000,
    2_048_000,
    4_096_000,
    8_192_000,
    u64::MAX,
];

#[derive(Default)]
pub struct LatencyHist {
    buckets: [AtomicU64; 16],
    count: AtomicU64,
    sum_us: AtomicU64,
    max_us: AtomicU64,
}

impl LatencyHist {
    #[inline]
    pub fn record_us(&self, us: u64) {
        let idx = if us <= 500 {
            0
        } else {
            (64 - ((us - 1) / 500).leading_zeros() as usize).min(15)
        };
        self.buckets[idx].fetch_add(1, Relaxed);
        self.count.fetch_add(1, Relaxed);
        self.sum_us.fetch_add(us, Relaxed);
        let mut cur = self.max_us.load(Relaxed);
        while us > cur {
            match self.max_us.compare_exchange_weak(cur, us, Relaxed, Relaxed) {
                Ok(_) => break,
                Err(v) => cur = v,
            }
        }
    }

    pub fn snapshot_json(&self) -> JsonValue {
        let mut counts = [0u64; 16];
        let mut total = 0u64;
        for (i, b) in self.buckets.iter().enumerate() {
            let c = b.load(Relaxed);
            counts[i] = c;
            total += c;
        }
        let max_us = self.max_us.load(Relaxed);
        let sum_us = self.sum_us.load(Relaxed);
        let q_ms = |q: f64| -> f64 {
            if total == 0 {
                return 0.0;
            }
            let target = ((total as f64) * q).ceil().max(1.0) as u64;
            let mut acc = 0u64;
            for (i, &c) in counts.iter().enumerate() {
                acc += c;
                if acc >= target {
                    let ub = HIST_BOUNDS_US[i].min(max_us.max(1));
                    return (ub as f64) / 1000.0;
                }
            }
            (max_us as f64) / 1000.0
        };
        let avg_ms = if total == 0 {
            0.0
        } else {
            (sum_us as f64 / total as f64) / 1000.0
        };
        json!({
            "samples": total,
            "avgMs": (avg_ms * 100.0).round() / 100.0,
            "p50Ms": (q_ms(0.50) * 100.0).round() / 100.0,
            "p95Ms": (q_ms(0.95) * 100.0).round() / 100.0,
            "p99Ms": (q_ms(0.99) * 100.0).round() / 100.0,
            "p999Ms": (q_ms(0.999) * 100.0).round() / 100.0,
            "maxMs": ((max_us as f64 / 1000.0) * 100.0).round() / 100.0,
        })
    }
}

#[derive(Default)]
pub struct CarrierMetrics {
    pub dials: AtomicU64,
    pub successes: AtomicU64,
    pub pool_hits: AtomicU64,
    pub active_conns: AtomicU64,
    pub active_streams: AtomicU64,
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
    pub fail_timeout: AtomicU64,
    pub fail_udp_unreachable: AtomicU64,
    pub fail_auth: AtomicU64,
    pub fail_target: AtomicU64,
    pub fail_slow_race: AtomicU64,
    pub fail_mid_stream: AtomicU64,
    pub fail_degraded: AtomicU64,
    pub latency: LatencyHist,
}

impl CarrierMetrics {
    pub fn record_fail(&self, kind: HaloFailKind) {
        match kind {
            HaloFailKind::Timeout => &self.fail_timeout,
            HaloFailKind::UdpUnreachable => &self.fail_udp_unreachable,
            HaloFailKind::Auth => &self.fail_auth,
            HaloFailKind::Target => &self.fail_target,
            HaloFailKind::SlowRace => &self.fail_slow_race,
            HaloFailKind::MidStream => &self.fail_mid_stream,
            HaloFailKind::Degraded => &self.fail_degraded,
        }
        .fetch_add(1, Relaxed);
    }

    fn snapshot_json(&self, name: &str, active_streams_override: Option<u64>) -> JsonValue {
        let dials = self.dials.load(Relaxed);
        let hits = self.pool_hits.load(Relaxed);
        let hit_rate = if dials == 0 {
            0.0
        } else {
            ((hits as f64 / dials as f64) * 1000.0).round() / 1000.0
        };
        let active_streams = active_streams_override
            .unwrap_or(0)
            .saturating_add(self.active_streams.load(Relaxed));
        json!({
            "carrier": name,
            "dials": dials,
            "successes": self.successes.load(Relaxed),
            "poolHits": hits,
            "poolHitRate": hit_rate,
            "activeConns": self.active_conns.load(Relaxed),
            "activeStreams": active_streams,
            "bytesTx": self.bytes_tx.load(Relaxed),
            "bytesRx": self.bytes_rx.load(Relaxed),
            "failures": {
                "timeout": self.fail_timeout.load(Relaxed),
                "udpUnreachable": self.fail_udp_unreachable.load(Relaxed),
                "auth": self.fail_auth.load(Relaxed),
                "target": self.fail_target.load(Relaxed),
                "slowRace": self.fail_slow_race.load(Relaxed),
                "midStream": self.fail_mid_stream.load(Relaxed),
                "degraded": self.fail_degraded.load(Relaxed),
            },
            "latency": self.latency.snapshot_json(),
        })
    }
}

pub trait HaloPoolInspect: Send + Sync {
    fn pool_snapshot(&self) -> JsonValue;
    fn active_streams(&self) -> (usize, usize) {
        (0, 0)
    }
}

#[derive(Default)]
pub struct HaloTelemetry {
    pub carriers: [CarrierMetrics; 3],
    pub framed_streams: AtomicU64,
    pub passthrough_switches: AtomicU64,
    pub raw_splice_switches: AtomicU64,
    pub fast_streams: AtomicU64,
    pub illegal_frame_rejects: AtomicU64,
    pub bytes_framed: AtomicU64,
    pub bytes_passthrough: AtomicU64,
    pub bytes_raw_splice: AtomicU64,
    pub bytes_fast_stream: AtomicU64,
    pub wire_overhead_bytes: AtomicU64,
    pub udp_sessions_opened: AtomicU64,
    pub udp_sessions_active: AtomicU64,
    pub udp_dgrams_tx: AtomicU64,
    pub udp_dgrams_rx: AtomicU64,
    pub udp_pids_seen: AtomicU64,
    pub udp_frags_reassembled: AtomicU64,
    pub udp_frag_timeouts: AtomicU64,
    pub udp_dgrams_delivered: AtomicU64,
    pub udp_queue_drops: AtomicU64,
    pub udp_oversize_drops: AtomicU64,
    pub udp_queued_bytes: AtomicU64,
    pub hs_overload_rejects: AtomicU64,
    pub decoy_responses: AtomicU64,
    pub auth_ok_ekm: AtomicU64,
    pub auth_ok_cdn: AtomicU64,
    pub auth_fail_malformed: AtomicU64,
    pub auth_fail_mac: AtomicU64,
    pub auth_fail_skew: AtomicU64,
    pub auth_fail_replay: AtomicU64,
    pub auth_fail_cap: AtomicU64,
    pub auth_active_tasks: AtomicU64,
    pub zero_rtt_accepted: AtomicU64,
    pub auth_hist: LatencyHist,
    auths: Mutex<Vec<Weak<HaloServerAuth>>>,
    pools: Mutex<Vec<Weak<dyn HaloPoolInspect>>>,
}

fn push_weak<T: ?Sized>(slot: &Mutex<Vec<Weak<T>>>, item: Weak<T>) {
    let mut g = slot.lock();
    g.retain(|w| w.strong_count() > 0);
    if g.len() < 64 {
        g.push(item);
    }
}

impl HaloTelemetry {
    pub fn global() -> &'static Self {
        static INST: OnceLock<HaloTelemetry> = OnceLock::new();
        INST.get_or_init(Self::default)
    }

    pub fn register_auth(&self, auth: Weak<HaloServerAuth>) {
        push_weak(&self.auths, auth);
    }

    pub fn register_pool(&self, pool: Weak<dyn HaloPoolInspect>) {
        push_weak(&self.pools, pool);
    }

    fn replay_summary(&self) -> (usize, usize, usize) {
        let live: Vec<Arc<HaloServerAuth>> = {
            let g = self.auths.lock();
            g.iter().filter_map(|w| w.upgrade()).collect()
        };
        let (mut total, mut max_shard, mut listeners) = (0usize, 0usize, 0usize);
        for a in live {
            listeners += 1;
            let (t, m) = a.replay_occupancy();
            total += t;
            max_shard = max_shard.max(m);
        }
        (listeners, total, max_shard)
    }

    pub fn stats_json(&self) -> JsonValue {
        let b_fr = self.bytes_framed.load(Relaxed);
        let b_pt = self.bytes_passthrough.load(Relaxed);
        let b_rs = self.bytes_raw_splice.load(Relaxed);
        let b_fs = self.bytes_fast_stream.load(Relaxed);
        let payload = b_fr + b_pt + b_rs + b_fs;
        let overhead = self.wire_overhead_bytes.load(Relaxed);
        let wire_ratio = if payload == 0 {
            1.0
        } else {
            (((payload + overhead) as f64 / payload as f64) * 10_000.0).round() / 10_000.0
        };
        json!({
            "protocol": "halo-v1",
            "streams": {
                "framed": self.framed_streams.load(Relaxed),
                "passthroughSwitches": self.passthrough_switches.load(Relaxed),
                "rawSpliceSwitches": self.raw_splice_switches.load(Relaxed),
                "fastStreams": self.fast_streams.load(Relaxed),
                "illegalFrameRejects": self.illegal_frame_rejects.load(Relaxed),
            },
            "bytes": {
                "framed": b_fr,
                "passthrough": b_pt,
                "rawSplice": b_rs,
                "fastStream": b_fs,
                "wireOverhead": overhead,
                "wireToPayloadRatio": wire_ratio,
            },
            "auth": {
                "okEkm": self.auth_ok_ekm.load(Relaxed),
                "okCdn": self.auth_ok_cdn.load(Relaxed),
                "failMalformed": self.auth_fail_malformed.load(Relaxed),
                "failMac": self.auth_fail_mac.load(Relaxed),
                "failSkew": self.auth_fail_skew.load(Relaxed),
                "failReplay": self.auth_fail_replay.load(Relaxed),
                "failCapacity": self.auth_fail_cap.load(Relaxed),
                "activeTasks": self.auth_active_tasks.load(Relaxed),
                "decoyResponses": self.decoy_responses.load(Relaxed),
                "hsOverloadRejects": self.hs_overload_rejects.load(Relaxed),
            },
        })
    }

    fn pool_active_streams(&self) -> (u64, u64) {
        let live: Vec<Arc<dyn HaloPoolInspect>> = {
            let g = self.pools.lock();
            g.iter().filter_map(|w| w.upgrade()).collect()
        };
        let (mut q, mut h) = (0u64, 0u64);
        for p in live {
            let (qa, ha) = p.active_streams();
            q = q.saturating_add(qa as u64);
            h = h.saturating_add(ha as u64);
        }
        (q, h)
    }

    pub fn carriers_json(&self) -> JsonValue {
        let (qa, ha) = self.pool_active_streams();
        let ov = [Some(qa), Some(ha), None];
        let list: Vec<JsonValue> = CARRIER_NAMES
            .iter()
            .enumerate()
            .map(|(i, n)| self.carriers[i].snapshot_json(n, ov[i]))
            .collect();
        let total_dials: u64 = self.carriers.iter().map(|c| c.dials.load(Relaxed)).sum();
        json!({
            "totalDials": total_dials,
            "carriers": list,
        })
    }

    pub fn pools_json(&self) -> JsonValue {
        let live: Vec<Arc<dyn HaloPoolInspect>> = {
            let g = self.pools.lock();
            g.iter().filter_map(|w| w.upgrade()).collect()
        };
        let snaps: Vec<JsonValue> = live.into_iter().map(|p| p.pool_snapshot()).collect();
        json!({
            "count": snaps.len(),
            "pools": snaps,
        })
    }

    pub fn sessions_json(&self) -> JsonValue {
        let (listeners, replay_entries, max_shard) = self.replay_summary();
        json!({
            "udp": {
                "opened": self.udp_sessions_opened.load(Relaxed),
                "active": self.udp_sessions_active.load(Relaxed),
                "dgramsTx": self.udp_dgrams_tx.load(Relaxed),
                "dgramsRx": self.udp_dgrams_rx.load(Relaxed),
                "pidsSeen": self.udp_pids_seen.load(Relaxed),
                "fragsReassembled": self.udp_frags_reassembled.load(Relaxed),
                "fragTimeouts": self.udp_frag_timeouts.load(Relaxed),
                "dgramsDelivered": self.udp_dgrams_delivered.load(Relaxed),
                "queueDrops": self.udp_queue_drops.load(Relaxed),
                "oversizeDrops": self.udp_oversize_drops.load(Relaxed),
                "queuedBytes": self.udp_queued_bytes.load(Relaxed),
            },
            "replay": {
                "listeners": listeners,
                "shards": REPLAY_SHARDS,
                "shardCap": REPLAY_SHARD_CAP,
                "totalEntries": replay_entries,
                "maxShardEntries": max_shard,
            },
        })
    }

    pub fn performance_json(&self) -> JsonValue {
        json!({
            "quicDial": self.carriers[CARRIER_QUIC].latency.snapshot_json(),
            "h2Dial": self.carriers[CARRIER_H2].latency.snapshot_json(),
            "tcpSpliceDial": self.carriers[CARRIER_TCP].latency.snapshot_json(),
            "serverAuth": self.auth_hist.snapshot_json(),
            "quicZeroRttAccepted": self.zero_rtt_accepted.load(Relaxed),
        })
    }

    pub fn health_json(&self, config_gen: u64, egress_gen: u64, tun_active: bool) -> JsonValue {
        let (_, _, max_shard) = self.replay_summary();
        let replay_cap_rejects = self.auth_fail_cap.load(Relaxed);
        let hs_rejects = self.hs_overload_rejects.load(Relaxed);
        let status =
            if max_shard >= (REPLAY_SHARD_CAP * 9) / 10 || replay_cap_rejects > 0 || hs_rejects > 0
            {
                "degraded"
            } else {
                "ok"
            };
        let (qa, ha) = self.pool_active_streams();
        json!({
            "status": status,
            "configGeneration": config_gen,
            "egressGeneration": egress_gen,
            "tunActive": tun_active,
            "activeQuicStreams": qa.saturating_add(self.carriers[CARRIER_QUIC].active_streams.load(Relaxed)),
            "activeH2Streams": ha.saturating_add(self.carriers[CARRIER_H2].active_streams.load(Relaxed)),
            "activeUdpSessions": self.udp_sessions_active.load(Relaxed),
            "udpQueueDrops": self.udp_queue_drops.load(Relaxed),
            "replayMaxShardEntries": max_shard,
            "replayShardCap": REPLAY_SHARD_CAP,
            "hsOverloadRejects": hs_rejects,
        })
    }
}
