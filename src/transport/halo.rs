use super::{
    arr, be16, clean_path, copy_buf, eof_err, format_uri_host,
    h2::{decode_h3_headers, encode_h3_headers_frame, read_quic_varint_slice},
    http_status, inv_err, io_err, poll_drain_tx, put_or_spill, rand_bytes, unix_secs,
    vision::{detect_tls13_server_hello, is_tls_client_hello, xorshift64, RustlsRecordStream},
    ReadFlushTimer,
};
use crate::{
    common::{decode_base64_flex, stream::BoxedStream, IdentityBuildHasher, TargetAddr},
    proxy::outbound::quic_chunks,
};
use anyhow::{bail, Result};
use base64::{engine::general_purpose as b64, Engine};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use parking_lot::Mutex;
use serde_json::{json, Value as JsonValue};
use std::{
    collections::HashSet,
    io::{ErrorKind as K, Result as IoRes},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin as Pn,
    sync::{
        atomic::{AtomicU64, AtomicU8, Ordering::*},
        Arc, OnceLock, Weak,
    },
    task::{
        ready, Context as Ctx,
        Poll::{self, Ready},
    },
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio_util::io::poll_read_buf;

type P<T> = Poll<IoRes<T>>;

pub const EKM_LABEL: &[u8] = b"EXPORTER-halo-v1";
pub const EKM_CTX: &[u8] = b"halo-v1";
pub const AUTH_MODE_EKM: u8 = 0x01;
pub const AUTH_MODE_CDN: u8 = 0x02;
pub const AUTH_MODE_0RTT: u8 = 0x03;
pub const MAX_AUTH_SKEW_SECS: u64 = 120;

pub const FRAME_HDR_LEN: usize = 8;
pub const MAX_FRAME_PAYLOAD: usize = 16_384;
pub const MAX_STREAM_UDP_PAYLOAD: usize = MAX_FRAME_PAYLOAD - 280;

pub const FLAG_PADDED: u8 = 0x01;
pub const FLAG_FIN: u8 = 0x02;
pub const FLAG_SPLICE_CAP: u8 = 0x04;
pub const FLAG_UDP_COMPACT: u8 = 0x08;

pub const FRAME_OPEN_TCP: u8 = 0x01;
pub const FRAME_DATA: u8 = 0x02;
pub const FRAME_FIN: u8 = 0x03;
pub const FRAME_SWITCH_DIRECT: u8 = 0x05;
pub const FRAME_OPEN_UDP: u8 = 0x06;
pub const FRAME_UDP_DGRAM: u8 = 0x07;
pub const FRAME_SWITCH_PASSTHROUGH: u8 = 0x08;

pub const FAST_STREAM_MAGIC: u8 = 0xfe;

pub const HALO_ECHO_TARGET: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 0);
pub const HALO_BENCH_TCP_TARGET: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 1);
pub const PEER_CAP_LEGACY: u8 = 1;
pub const PEER_CAP_V20: u8 = 2;
pub const PEER_CAP_V21: u8 = 3;

pub(crate) fn peer_cap_from_http1_hdrs(raw: &[u8]) -> u8 {
    let (mut has_ar, mut has_nosniff) = (false, false);
    for line in raw.split(|&b| b == b'\n') {
        let t = line.strip_suffix(b"\r").unwrap_or(line);
        if t.len() >= 14 && t[..14].eq_ignore_ascii_case(b"accept-ranges:") {
            has_ar = true;
        } else if t.len() >= 23 && t[..23].eq_ignore_ascii_case(b"x-content-type-options:") {
            has_nosniff = true;
        }
    }
    if has_ar && has_nosniff {
        PEER_CAP_V21
    } else if has_ar {
        PEER_CAP_V20
    } else {
        PEER_CAP_LEGACY
    }
}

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

pub const HINT_ENCRYPTED: u8 = 0x01;
pub const HINT_LOW_LATENCY: u8 = 0x02;

pub const DGRAM_COMPACT: u8 = 0x00;
pub const DGRAM_WITH_ADDR: u8 = 0x01;

const DECOY_INDEX_HTML: &[u8] = concat!(
    "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">",
    "<title>Welcome</title></head><body><h1>Welcome</h1>",
    "<p>Edge content service is operational.</p></body></html>"
)
.as_bytes();
const DECOY_404_HTML: &[u8] = concat!(
    "<!DOCTYPE html><html><head><title>404 Not Found</title></head>",
    "<body><center><h1>404 Not Found</h1></center>",
    "<hr><center>nginx</center></body></html>"
)
.as_bytes();

pub fn derive_master_key(secret: &str) -> [u8; 32] {
    let trimmed = secret.trim();
    let decoded = decode_base64_flex(trimmed).ok().filter(|v| v.len() == 32);
    let ikm: &[u8] = decoded.as_deref().unwrap_or(trimmed.as_bytes());
    blake3::derive_key("halo-v1 master key 2026", ikm)
}

pub fn derive_0rtt_bind_key(sni_or_authority: &str) -> [u8; 32] {
    let host = crate::transport::tls::normalize_tls_sni(sni_or_authority).to_ascii_lowercase();
    blake3::derive_key("halo-v1 0rtt sni bind 2026", host.as_bytes())
}

#[derive(Debug, Clone)]
pub struct HaloProfile {
    pub default_path: Arc<str>,
    pub buckets: [u16; 4],
    pub morph_budget: usize,
    pub rot_max_age: Duration,
    pub rot_max_bytes: u64,
}

impl HaloProfile {
    pub fn from_master_key(master_key: &[u8; 32]) -> Self {
        const PREFIXES: [&str; 8] = [
            "/api/v1/sync",
            "/api/v2/events",
            "/cdn-cgi/rum",
            "/_next/data/chunk",
            "/v1/telemetry",
            "/assets/bundle",
            "/rpc/v1/stream",
            "/media/segment",
        ];
        let seed = *blake3::keyed_hash(master_key, b"halo-v1 polymorphic profile").as_bytes();
        let default_path: Arc<str> = format!(
            "{}/{}",
            PREFIXES[(seed[0] as usize) & 7],
            hex::encode(&seed[1..5])
        )
        .into();
        let b0 = 160 + (u16::from_le_bytes([seed[8], seed[9]]) % 96);
        let b1 = 528 + (u16::from_le_bytes([seed[10], seed[11]]) % 224);
        let b2 = 1280 + (u16::from_le_bytes([seed[12], seed[13]]) % 512);
        let b3 = 3584 + (u16::from_le_bytes([seed[14], seed[15]]) % 1280);
        Self {
            default_path,
            buckets: [b0, b1, b2, b3],
            morph_budget: (12 + ((seed[16] as usize) % 9)) * 1024,
            rot_max_age: Duration::from_secs(600 + (seed[17] as u64) * 4),
            rot_max_bytes: (512 + (seed[18] as u64) * 2) * 1024 * 1024,
        }
    }

    #[inline]
    pub fn bucket_pad_len(&self, raw_len: usize, prng: &mut u64) -> usize {
        let base = raw_len.saturating_add(2);
        let max_pad = MAX_FRAME_PAYLOAD.saturating_sub(base);
        if max_pad == 0 {
            return 0;
        }
        for &b in &self.buckets[..3] {
            if (b as usize) >= base {
                return ((b as usize) - base).min(max_pad);
            }
        }
        ((xorshift64(prng) as usize) & 31).min(max_pad)
    }
}

#[inline]
fn build_auth_msg(mode: u8, bind_ekm: &[u8; 32], ts_be: &[u8; 8], nonce: &[u8; 8]) -> [u8; 61] {
    let mut msg = [0u8; 61];
    msg[..12].copy_from_slice(b"halo-v1-auth");
    msg[12] = mode;
    msg[13..45].copy_from_slice(bind_ekm);
    msg[45..53].copy_from_slice(ts_be);
    msg[53..61].copy_from_slice(nonce);
    msg
}

#[inline]
fn pack_auth_token_raw(
    mode: u8,
    master_key: &[u8; 32],
    bind_key: &[u8; 32],
    ts_secs: u64,
    nonce: [u8; 8],
) -> [u8; 49] {
    let ts_be = ts_secs.to_be_bytes();
    let msg = build_auth_msg(mode, bind_key, &ts_be, &nonce);
    let mac = blake3::keyed_hash(master_key, &msg);
    let mut raw = [0u8; 49];
    raw[0] = mode;
    raw[1..9].copy_from_slice(&ts_be);
    raw[9..17].copy_from_slice(&nonce);
    raw[17..49].copy_from_slice(mac.as_bytes());
    raw
}

#[inline]
fn encode_auth_token_raw(
    master_key: &[u8; 32],
    conn_ekm: &[u8; 32],
    cdn_mode: bool,
    ts_secs: u64,
    nonce: [u8; 8],
) -> [u8; 49] {
    let (mode, bind_ekm) = if cdn_mode {
        (AUTH_MODE_CDN, &[0u8; 32])
    } else {
        (AUTH_MODE_EKM, conn_ekm)
    };
    pack_auth_token_raw(mode, master_key, bind_ekm, ts_secs, nonce)
}

pub fn encode_auth_token_at(
    master_key: &[u8; 32],
    conn_ekm: &[u8; 32],
    cdn_mode: bool,
    ts_secs: u64,
    nonce: [u8; 8],
) -> String {
    b64::URL_SAFE_NO_PAD.encode(encode_auth_token_raw(
        master_key, conn_ekm, cdn_mode, ts_secs, nonce,
    ))
}

pub fn encode_0rtt_auth_token_at(
    master_key: &[u8; 32],
    sni_bind: &[u8; 32],
    ts_secs: u64,
    nonce: [u8; 8],
) -> String {
    b64::URL_SAFE_NO_PAD.encode(pack_auth_token_raw(
        AUTH_MODE_0RTT,
        master_key,
        sni_bind,
        ts_secs,
        nonce,
    ))
}

pub fn encode_0rtt_auth_token(master_key: &[u8; 32], sni_bind: &[u8; 32]) -> String {
    let mut nonce = [0u8; 8];
    rand_bytes(&mut nonce);
    encode_0rtt_auth_token_at(master_key, sni_bind, unix_secs(), nonce)
}

pub(crate) fn encode_bearer_token_stack(
    master_key: &[u8; 32],
    conn_ekm: &[u8; 32],
    cdn_mode: bool,
) -> [u8; 73] {
    let mut nonce = [0u8; 8];
    rand_bytes(&mut nonce);
    let raw = encode_auth_token_raw(master_key, conn_ekm, cdn_mode, unix_secs(), nonce);
    let mut out = [0u8; 73];
    out[..7].copy_from_slice(b"Bearer ");
    let n = b64::URL_SAFE_NO_PAD
        .encode_slice(raw, &mut out[7..])
        .expect("49B base64url == 66B");
    debug_assert_eq!(n, 66);
    out
}

pub fn encode_auth_token(master_key: &[u8; 32], conn_ekm: &[u8; 32], cdn_mode: bool) -> String {
    let mut nonce = [0u8; 8];
    rand_bytes(&mut nonce);
    encode_auth_token_at(master_key, conn_ekm, cdn_mode, unix_secs(), nonce)
}

pub fn extract_bearer_or_cookie_token<'a>(
    auth_hdr: Option<&'a str>,
    cookie_hdr: Option<&'a str>,
) -> Option<&'a str> {
    if let Some(a) = auth_hdr.map(str::trim) {
        if a.len() > 7 && a[..7].eq_ignore_ascii_case("bearer ") {
            let t = a[7..].trim();
            if !t.is_empty() {
                return Some(t);
            }
        }
    }
    cookie_hdr.and_then(|c| {
        c.split(';')
            .filter_map(|p| p.trim().strip_prefix("__Host-s="))
            .map(str::trim)
            .find(|t| !t.is_empty())
    })
}

pub fn extract_h2_token(headers: &http::HeaderMap) -> Option<&str> {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(tok) = extract_bearer_or_cookie_token(Some(auth), None) {
            return Some(tok);
        }
    }
    for val in headers.get_all("cookie") {
        if let Ok(s) = val.to_str() {
            if let Some(tok) = extract_bearer_or_cookie_token(None, Some(s)) {
                return Some(tok);
            }
        }
    }
    None
}

pub const REPLAY_SHARDS: usize = 16;
pub const REPLAY_BUCKET_SECS: u64 = MAX_AUTH_SKEW_SECS * 2 + 16;
pub const REPLAY_SHARD_CAP: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplayCheck {
    Fresh,
    Duplicate,
    CapacityFull,
}

struct ReplayShard {
    epoch: u64,
    curr: HashSet<u128, IdentityBuildHasher>,
    prev: HashSet<u128, IdentityBuildHasher>,
}

impl ReplayShard {
    fn new(epoch: u64) -> Self {
        Self {
            epoch,
            curr: HashSet::with_capacity_and_hasher(256, IdentityBuildHasher),
            prev: HashSet::with_hasher(IdentityBuildHasher),
        }
    }

    fn check_and_insert(&mut self, now_secs: u64, tag: u128) -> ReplayCheck {
        let now_epoch = now_secs / REPLAY_BUCKET_SECS;
        if now_epoch > self.epoch {
            if now_epoch == self.epoch + 1 {
                self.prev.clear();
                std::mem::swap(&mut self.prev, &mut self.curr);
            } else {
                self.prev.clear();
                self.curr.clear();
            }
            self.epoch = now_epoch;
        }
        if self.curr.contains(&tag) || self.prev.contains(&tag) {
            return ReplayCheck::Duplicate;
        }
        if self.curr.len() >= REPLAY_SHARD_CAP {
            return ReplayCheck::CapacityFull;
        }
        self.curr.insert(tag);
        ReplayCheck::Fresh
    }
}

enum AuthBindPolicy<'a> {
    Http {
        conn_ekm: &'a [u8; 32],
        allow_cdn: bool,
    },
    Quic {
        conn_ekm: Option<&'a [u8; 32]>,
        sni_bind: &'a [u8; 32],
    },
}

pub struct HaloServerAuth {
    users: Vec<(String, [u8; 32], HaloProfile)>,
    allow_cdn: bool,
    replay: [Mutex<ReplayShard>; REPLAY_SHARDS],
}

impl HaloServerAuth {
    pub fn new(raw_users: Vec<(String, String)>, allow_cdn: bool) -> Result<Self> {
        if raw_users.is_empty() {
            bail!("HALO server requires at least one user password");
        }
        let users = raw_users
            .into_iter()
            .map(|(name, pw)| {
                let k = derive_master_key(&pw);
                let p = HaloProfile::from_master_key(&k);
                (name, k, p)
            })
            .collect();
        let init_epoch = unix_secs() / REPLAY_BUCKET_SECS;
        let replay = std::array::from_fn(|_| Mutex::new(ReplayShard::new(init_epoch)));
        Ok(Self {
            users,
            allow_cdn,
            replay,
        })
    }

    pub fn replay_occupancy(&self) -> (usize, usize) {
        let (mut total, mut max_shard) = (0usize, 0usize);
        for shard in &self.replay {
            let g = shard.lock();
            let n = g.curr.len() + g.prev.len();
            total += n;
            max_shard = max_shard.max(g.curr.len());
        }
        (total, max_shard)
    }

    pub fn verify_with_mode(
        &self,
        token: &str,
        conn_ekm: &[u8; 32],
    ) -> Option<(String, HaloProfile, u8)> {
        self.verify_at(token, conn_ekm, unix_secs())
    }

    pub fn verify_at(
        &self,
        token: &str,
        conn_ekm: &[u8; 32],
        now: u64,
    ) -> Option<(String, HaloProfile, u8)> {
        self.verify_timed(
            token,
            AuthBindPolicy::Http {
                conn_ekm,
                allow_cdn: self.allow_cdn,
            },
            now,
        )
    }

    pub fn verify_quic_token(
        &self,
        token: &str,
        conn_ekm: Option<&[u8; 32]>,
        sni_bind: &[u8; 32],
    ) -> Option<(String, HaloProfile, u8)> {
        self.verify_quic_token_at(token, conn_ekm, sni_bind, unix_secs())
    }

    pub fn verify_quic_token_at(
        &self,
        token: &str,
        conn_ekm: Option<&[u8; 32]>,
        sni_bind: &[u8; 32],
        now: u64,
    ) -> Option<(String, HaloProfile, u8)> {
        self.verify_timed(token, AuthBindPolicy::Quic { conn_ekm, sni_bind }, now)
    }

    fn verify_timed(
        &self,
        token: &str,
        policy: AuthBindPolicy<'_>,
        now: u64,
    ) -> Option<(String, HaloProfile, u8)> {
        let t0 = Instant::now();
        let tel = HaloTelemetry::global();
        tel.auth_active_tasks.fetch_add(1, Relaxed);
        let res = self.verify_inner(token, policy, now, tel);
        tel.auth_active_tasks.fetch_sub(1, Relaxed);
        tel.auth_hist.record_us(t0.elapsed().as_micros() as u64);
        res
    }

    fn verify_inner(
        &self,
        token: &str,
        policy: AuthBindPolicy<'_>,
        now: u64,
        tel: &HaloTelemetry,
    ) -> Option<(String, HaloProfile, u8)> {
        let trimmed = token.trim().trim_end_matches('=');
        if trimmed.len() != 66 {
            tel.auth_fail_malformed.fetch_add(1, Relaxed);
            return None;
        }
        let mut raw = [0u8; 52];
        let Ok(n) = b64::URL_SAFE_NO_PAD.decode_slice(trimmed, &mut raw) else {
            tel.auth_fail_malformed.fetch_add(1, Relaxed);
            return None;
        };
        if n != 49 {
            tel.auth_fail_malformed.fetch_add(1, Relaxed);
            return None;
        }
        let mode = raw[0];
        let bind_key: &[u8; 32] = match (policy, mode) {
            (AuthBindPolicy::Http { conn_ekm, .. }, AUTH_MODE_EKM) => conn_ekm,
            (
                AuthBindPolicy::Http {
                    allow_cdn: true, ..
                },
                AUTH_MODE_CDN,
            ) => &[0u8; 32],
            (
                AuthBindPolicy::Quic {
                    conn_ekm: Some(ekm),
                    ..
                },
                AUTH_MODE_EKM,
            ) => ekm,
            (AuthBindPolicy::Quic { sni_bind, .. }, AUTH_MODE_0RTT) => sni_bind,
            _ => {
                tel.auth_fail_malformed.fetch_add(1, Relaxed);
                return None;
            }
        };
        let ts_be: [u8; 8] = arr(&raw[1..9]);
        let nonce: [u8; 8] = arr(&raw[9..17]);
        let got_mac = blake3::Hash::from_bytes(arr(&raw[17..49]));
        let msg = build_auth_msg(mode, bind_key, &ts_be, &nonce);
        let mut matched_idx: Option<usize> = None;
        for (idx, (_, key, _)) in self.users.iter().enumerate() {
            if blake3::keyed_hash(key, &msg) == got_mac {
                matched_idx = Some(idx);
            }
        }
        let Some(idx) = matched_idx else {
            tel.auth_fail_mac.fetch_add(1, Relaxed);
            return None;
        };
        if now.abs_diff(u64::from_be_bytes(ts_be)) > MAX_AUTH_SKEW_SECS {
            tel.auth_fail_skew.fetch_add(1, Relaxed);
            return None;
        }
        let tag = u128::from_ne_bytes(arr(&got_mac.as_bytes()[..16]));
        match self.replay[(tag as usize) & (REPLAY_SHARDS - 1)]
            .lock()
            .check_and_insert(now, tag)
        {
            ReplayCheck::Fresh => {}
            ReplayCheck::Duplicate => {
                tel.auth_fail_replay.fetch_add(1, Relaxed);
                return None;
            }
            ReplayCheck::CapacityFull => {
                tel.auth_fail_cap.fetch_add(1, Relaxed);
                return None;
            }
        }
        match mode {
            AUTH_MODE_EKM => {
                tel.auth_ok_ekm.fetch_add(1, Relaxed);
            }
            AUTH_MODE_CDN => {
                tel.auth_ok_cdn.fetch_add(1, Relaxed);
            }
            _ => {}
        }
        let (name, _, prof) = &self.users[idx];
        Some((name.clone(), prof.clone(), mode))
    }
}

#[inline]
pub fn sanitize_hdr_val(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
        .collect()
}

pub fn decoy_status_and_body(method: &str, path: &str) -> (u16, &'static str, &'static [u8]) {
    if matches!(method, "GET" | "HEAD") && (path == "/" || path == "/index.html") {
        (200, "200 OK", DECOY_INDEX_HTML)
    } else {
        (404, "404 Not Found", DECOY_404_HTML)
    }
}

pub fn build_http1_upgrade_request(host: &str, path: &str, token: &str) -> BytesMut {
    let p = sanitize_hdr_val(&clean_path(path));
    let h = sanitize_hdr_val(&format_uri_host(host));
    let t = sanitize_hdr_val(token);
    let s = format!(
        "GET {p} HTTP/1.1\r\nHost: {h}\r\nUser-Agent: Mozilla/5.0\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nAuthorization: Bearer {t}\r\n\r\n"
    );
    BytesMut::from(s.as_bytes())
}

pub fn parse_http1_request_meta(raw: &[u8]) -> (String, String, Option<String>, Option<String>) {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let mut parts = lines.next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("GET").to_ascii_uppercase();
    let path = parts
        .next()
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/")
        .to_string();
    let (mut auth, mut cookie): (Option<String>, Option<String>) = (None, None);
    for line in lines.take_while(|l| !l.is_empty()) {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            if kt.eq_ignore_ascii_case("authorization") {
                auth = Some(v.trim().to_string());
            } else if kt.eq_ignore_ascii_case("cookie") {
                let piece = v.trim();
                if !piece.is_empty() {
                    if let Some(ref mut cur) = cookie {
                        cur.push_str("; ");
                        cur.push_str(piece);
                    } else {
                        cookie = Some(piece.to_string());
                    }
                }
            }
        }
    }
    (method, path, auth, cookie)
}

pub fn build_http1_decoy_response(method: &str, path: &str, alt_svc_port: Option<u16>) -> Vec<u8> {
    let (_, status, body) = decoy_status_and_body(method, path);
    let mut hdr = format!(
        "HTTP/1.1 {status}\r\nServer: nginx\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: public, max-age=300\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(p) = alt_svc_port {
        hdr.push_str(&format!("Alt-Svc: h3=\":{p}\"; ma=86400\r\n"));
    }
    hdr.push_str("\r\n");
    let mut out = hdr.into_bytes();
    if method != "HEAD" {
        out.extend_from_slice(body);
    }
    out
}

pub fn encode_h3_halo_headers(host: &str, path: &str, token: &str) -> BytesMut {
    let bearer = format!("Bearer {}", sanitize_hdr_val(token));
    let p = sanitize_hdr_val(&clean_path(path));
    let h = sanitize_hdr_val(&format_uri_host(host));
    let hdrs = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", &h),
        (":path", &p),
        ("content-type", "application/octet-stream"),
        ("user-agent", "Mozilla/5.0"),
        ("authorization", &bearer),
    ];
    encode_h3_headers_frame(&[0, 0], &hdrs)
}

#[inline]
pub fn write_frame_header(
    out: &mut BytesMut,
    flags: u8,
    frame_type: u8,
    payload_len: u16,
    stream_id: u32,
) {
    out.put_u8(flags);
    out.put_u8(frame_type);
    out.put_u16(payload_len);
    out.put_u32(stream_id);
}

pub fn encode_plain_frame(
    out: &mut BytesMut,
    flags: u8,
    frame_type: u8,
    stream_id: u32,
    payload: &[u8],
) {
    debug_assert!(payload.len() <= MAX_FRAME_PAYLOAD);
    out.reserve(FRAME_HDR_LEN + payload.len());
    write_frame_header(out, flags, frame_type, payload.len() as u16, stream_id);
    out.put_slice(payload);
}

pub fn encode_padded_frame(
    out: &mut BytesMut,
    flags: u8,
    frame_type: u8,
    stream_id: u32,
    payload: &[u8],
    pad_len: usize,
) {
    let total = 2 + payload.len() + pad_len;
    debug_assert!(total <= MAX_FRAME_PAYLOAD);
    out.reserve(FRAME_HDR_LEN + total);
    write_frame_header(
        out,
        flags | FLAG_PADDED,
        frame_type,
        total as u16,
        stream_id,
    );
    out.put_u16(pad_len as u16);
    out.put_slice(payload);
    if pad_len > 0 {
        out.put_bytes(0, pad_len);
    }
}

#[inline]
pub fn unpad_payload(flags: u8, payload: &[u8]) -> IoRes<&[u8]> {
    if (flags & FLAG_PADDED) == 0 {
        return Ok(payload);
    }
    if payload.len() < 2 {
        return Err(inv_err("truncated HALO padded frame"));
    }
    let pad_len = be16(payload) as usize;
    if 2 + pad_len > payload.len() {
        return Err(inv_err("invalid HALO pad length"));
    }
    Ok(&payload[2..payload.len() - pad_len])
}

pub(crate) fn write_socks5_stack(a: &TargetAddr, buf: &mut [u8]) -> Result<usize> {
    match a {
        TargetAddr::Ip(std::net::SocketAddr::V4(v4)) => {
            buf[0] = 1;
            buf[1..5].copy_from_slice(&v4.ip().octets());
            buf[5..7].copy_from_slice(&v4.port().to_be_bytes());
            Ok(7)
        }
        TargetAddr::Ip(std::net::SocketAddr::V6(v6)) => {
            buf[0] = 4;
            buf[1..17].copy_from_slice(&v6.ip().octets());
            buf[17..19].copy_from_slice(&v6.port().to_be_bytes());
            Ok(19)
        }
        TargetAddr::Domain(h, p) => {
            let hb = h.as_bytes();
            if hb.len() > 255 {
                bail!("domain > 255B");
            }
            buf[0] = 3;
            buf[1] = hb.len() as u8;
            buf[2..2 + hb.len()].copy_from_slice(hb);
            buf[2 + hb.len()..4 + hb.len()].copy_from_slice(&p.to_be_bytes());
            Ok(4 + hb.len())
        }
    }
}

pub(crate) fn for_each_halo_quic_dgram(
    data: &[u8],
    assoc_id: u16,
    pid: u16,
    addr: Option<&TargetAddr>,
    max_dgram: usize,
    mut emit: impl FnMut(Bytes) -> Result<()>,
) -> Result<()> {
    let mut addr_buf = [0u8; 262];
    let alen = match addr {
        Some(a) => write_socks5_stack(a, &mut addr_buf)?,
        None => 0,
    };
    let ov = 7 + alen;
    let max_p = max_dgram.max(256).saturating_sub(ov).max(64);
    let flags = if alen > 0 {
        DGRAM_WITH_ADDR
    } else {
        DGRAM_COMPACT
    };
    let build = |i: u8, fc: u8, ch: &[u8]| {
        let mut pkt = BytesMut::with_capacity(ov + ch.len());
        pkt.put_u8(flags);
        pkt.put_u16(assoc_id);
        pkt.put_u16(pid);
        pkt.put_u8(i);
        pkt.put_u8(fc);
        if alen > 0 {
            pkt.put_slice(&addr_buf[..alen]);
        }
        pkt.put_slice(ch);
        pkt.freeze()
    };
    if data.len() <= max_p {
        return emit(build(0, 1, data));
    }
    let chunks = quic_chunks(data, max_p, "HALO")?;
    let fc = chunks.len() as u8;
    for (i, ch) in chunks.into_iter().enumerate() {
        emit(build(i as u8, fc, ch))?;
    }
    Ok(())
}

pub fn encode_halo_quic_dgrams(
    data: &[u8],
    assoc_id: u16,
    pid: u16,
    addr: Option<&TargetAddr>,
    max_dgram: usize,
) -> Result<Vec<Bytes>> {
    let mut out = Vec::with_capacity(1);
    for_each_halo_quic_dgram(data, assoc_id, pid, addr, max_dgram, |pkt| {
        out.push(pkt);
        Ok(())
    })?;
    Ok(out)
}

pub type DecodedQuicDgram<'a> = (u16, u16, usize, u8, Option<TargetAddr>, &'a [u8]);

pub fn decode_halo_quic_dgram(raw: &[u8]) -> Option<DecodedQuicDgram<'_>> {
    if raw.len() < 7 {
        return None;
    }
    let (flags, aid, pid, fid, fc) = (
        raw[0],
        be16(&raw[1..3]),
        be16(&raw[3..5]),
        raw[5] as usize,
        raw[6],
    );
    match flags {
        DGRAM_WITH_ADDR => {
            let (addr, alen) = TargetAddr::parse_socks5_slice(&raw[7..]).ok()?;
            Some((aid, pid, fid, fc, Some(addr), &raw[7 + alen..]))
        }
        DGRAM_COMPACT => Some((aid, pid, fid, fc, None, &raw[7..])),
        _ => None,
    }
}

pub fn encode_halo_stream_udp(
    out: &mut BytesMut,
    assoc_id: u16,
    addr: Option<&TargetAddr>,
    data: &[u8],
) -> Result<()> {
    if data.len() > MAX_STREAM_UDP_PAYLOAD {
        bail!("HALO stream UDP > {MAX_STREAM_UDP_PAYLOAD}B");
    }
    if let Some(a) = addr {
        let mut abuf = [0u8; 262];
        let alen = write_socks5_stack(a, &mut abuf)?;
        let plen = alen + data.len();
        debug_assert!(plen <= MAX_FRAME_PAYLOAD);
        out.reserve(FRAME_HDR_LEN + plen);
        write_frame_header(out, 0, FRAME_UDP_DGRAM, plen as u16, assoc_id as u32);
        out.put_slice(&abuf[..alen]);
        out.put_slice(data);
    } else {
        encode_plain_frame(
            out,
            FLAG_UDP_COMPACT,
            FRAME_UDP_DGRAM,
            assoc_id as u32,
            data,
        );
    }
    Ok(())
}

pub(crate) enum StreamUdpFrame {
    Fin {
        total: usize,
    },
    Other {
        total: usize,
    },
    Dgram {
        aid: u16,
        addr: Option<TargetAddr>,
        payload_range: (usize, usize),
        total: usize,
    },
}

pub(crate) fn parse_halo_stream_udp_frame(buf: &[u8]) -> IoRes<Option<StreamUdpFrame>> {
    let Some((flags, ftype, sid, total)) = peek_frame_header(buf)? else {
        return Ok(None);
    };
    if ftype == FRAME_FIN {
        return Ok(Some(StreamUdpFrame::Fin { total }));
    }
    if ftype == FRAME_UDP_DGRAM {
        let raw_body = &buf[FRAME_HDR_LEN..total];
        if let Ok(unpadded) = unpad_payload(flags, raw_body) {
            let base = FRAME_HDR_LEN + usize::from((flags & FLAG_PADDED) != 0) * 2;
            let parsed = if (flags & FLAG_UDP_COMPACT) == 0 {
                TargetAddr::parse_socks5_slice(unpadded)
                    .ok()
                    .map(|(a, alen)| (Some(a), (base + alen, base + unpadded.len())))
            } else {
                Some((None, (base, base + unpadded.len())))
            };
            if let Some((addr, payload_range)) = parsed {
                return Ok(Some(StreamUdpFrame::Dgram {
                    aid: sid as u16,
                    addr,
                    payload_range,
                    total,
                }));
            }
        }
    }
    Ok(Some(StreamUdpFrame::Other { total }))
}

pub fn decode_halo_stream_udp(flags: u8, body: &[u8]) -> Option<(Option<TargetAddr>, &[u8])> {
    let body = unpad_payload(flags, body).ok()?;
    if (flags & FLAG_UDP_COMPACT) == 0 {
        let (addr, alen) = TargetAddr::parse_socks5_slice(body).ok()?;
        Some((Some(addr), &body[alen..]))
    } else {
        Some((None, body))
    }
}

#[inline]
pub fn peek_frame_header(buf: &[u8]) -> IoRes<Option<(u8, u8, u32, usize)>> {
    if buf.len() < FRAME_HDR_LEN {
        return Ok(None);
    }
    let plen = be16(&buf[2..4]) as usize;
    if plen > MAX_FRAME_PAYLOAD {
        return Err(inv_err(format!("HALO frame > 16KiB ({plen})")));
    }
    let total = FRAME_HDR_LEN + plen;
    if buf.len() < total {
        return Ok(None);
    }
    Ok(Some((
        buf[0],
        buf[1],
        u32::from_be_bytes(arr(&buf[4..8])),
        total,
    )))
}

pub(crate) async fn read_initial_frame_buf<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
) -> Result<(u8, u8, u32, BytesMut)> {
    loop {
        if let Some((flags, ftype, sid, total)) = peek_frame_header(buf)? {
            let mut frame = buf.split_to(total);
            frame.advance(FRAME_HDR_LEN);
            if (flags & FLAG_PADDED) != 0 {
                if frame.len() < 2 {
                    return Err(inv_err("truncated HALO padded frame").into());
                }
                let pad_len = be16(&frame) as usize;
                if 2 + pad_len > frame.len() {
                    return Err(inv_err("invalid HALO pad length").into());
                }
                frame.advance(2);
                frame.truncate(frame.len() - pad_len);
            }
            return Ok((flags, ftype, sid, frame));
        }
        buf.reserve(4096);
        if stream.read_buf(buf).await? == 0 {
            bail!("EOF before initial HALO frame");
        }
    }
}

pub async fn read_initial_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
) -> Result<(u8, u8, u32, Vec<u8>)> {
    let (flags, ftype, sid, frame) = read_initial_frame_buf(stream, buf).await?;
    Ok((flags, ftype, sid, frame.to_vec()))
}

#[allow(clippy::large_enum_variant)]
pub enum HaloOuter {
    Boxed(BoxedStream),
    Splice(RustlsRecordStream<BoxedStream>),
}

macro_rules! fwd_halo_outer {
    ($s:expr, $m:ident $(,$a:expr)*) => {
        match $s {
            Self::Boxed(x) => Pn::new(x).$m($($a),*),
            Self::Splice(x) => Pn::new(x).$m($($a),*),
        }
    };
}

impl HaloOuter {
    #[inline]
    pub fn is_splice(&self) -> bool {
        matches!(self, Self::Splice(_))
    }

    #[inline]
    pub fn switch_rx_to_raw(&mut self) {
        if let Self::Splice(s) = self {
            s.switch_rx_to_raw();
        }
    }

    #[inline]
    pub fn switch_tx_to_raw(&mut self) {
        if let Self::Splice(s) = self {
            s.switch_tx_to_raw();
        }
    }

    #[inline]
    pub fn set_batch_records(&mut self, enable: bool) {
        if let Self::Splice(s) = self {
            s.set_batch_records(enable);
        }
    }
}

impl AsyncRead for HaloOuter {
    fn poll_read(self: Pn<&mut Self>, cx: &mut Ctx<'_>, buf: &mut ReadBuf<'_>) -> P<()> {
        fwd_halo_outer!(self.get_mut(), poll_read, cx, buf)
    }
}

impl AsyncWrite for HaloOuter {
    fn poll_write(self: Pn<&mut Self>, cx: &mut Ctx<'_>, buf: &[u8]) -> P<usize> {
        fwd_halo_outer!(self.get_mut(), poll_write, cx, buf)
    }

    fn poll_flush(self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        fwd_halo_outer!(self.get_mut(), poll_flush, cx)
    }

    fn poll_shutdown(self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        fwd_halo_outer!(self.get_mut(), poll_shutdown, cx)
    }
}

#[cfg_attr(not(feature = "server"), allow(dead_code))]
pub(crate) struct FastStreamAccount<S>(pub(crate) S);

impl<S: AsyncRead + Unpin> AsyncRead for FastStreamAccount<S> {
    fn poll_read(self: Pn<&mut Self>, cx: &mut Ctx<'_>, buf: &mut ReadBuf<'_>) -> P<()> {
        let before = buf.filled().len();
        let res = Pn::new(&mut self.get_mut().0).poll_read(cx, buf);
        if matches!(res, Ready(Ok(()))) {
            let n = buf.filled().len() - before;
            if n > 0 {
                HaloTelemetry::global()
                    .bytes_fast_stream
                    .fetch_add(n as u64, Relaxed);
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FastStreamAccount<S> {
    fn poll_write(self: Pn<&mut Self>, cx: &mut Ctx<'_>, buf: &[u8]) -> P<usize> {
        let res = Pn::new(&mut self.get_mut().0).poll_write(cx, buf);
        if let Ready(Ok(n)) = res {
            if n > 0 {
                HaloTelemetry::global()
                    .bytes_fast_stream
                    .fetch_add(n as u64, Relaxed);
            }
        }
        res
    }

    fn poll_flush(self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        Pn::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        Pn::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RespStripMode {
    None,
    Http1Upgrade,
    H3Headers(u8),
}

const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Default)]
struct TlsRecordTracker {
    th: [u8; 5],
    thl: u8,
    rem: usize,
    is_app: bool,
    desync: bool,
}

impl TlsRecordTracker {
    #[inline]
    fn is_at_boundary(&self) -> bool {
        self.desync || (self.rem == 0 && self.thl == 0)
    }

    fn step_record(&mut self, buf: &[u8], pos: &mut usize) -> Option<bool> {
        let n = buf.len();
        if self.desync || *pos >= n {
            return None;
        }
        if self.rem == 0 {
            let hl = self.thl as usize;
            let cp = (5 - hl).min(n - *pos);
            self.th[hl..hl + cp].copy_from_slice(&buf[*pos..*pos + cp]);
            self.thl += cp as u8;
            *pos += cp;
            if self.thl < 5 {
                return None;
            }
            self.thl = 0;
            let rl = be16(&self.th[3..]) as usize;
            if !matches!(self.th[0], 0x14..=0x17) || self.th[1] != 0x03 || rl > 16_640 {
                self.desync = true;
                return None;
            }
            self.is_app = self.th[0] == 0x17 && self.th[2] == 0x03;
            self.rem = rl;
        }
        let avail = n - *pos;
        if avail < self.rem {
            self.rem -= avail;
            *pos = n;
            return None;
        }
        *pos += self.rem;
        self.rem = 0;
        Some(std::mem::replace(&mut self.is_app, false))
    }

    fn feed_all(&mut self, buf: &[u8]) {
        let mut pos = 0;
        while self.step_record(buf, &mut pos).is_some() {}
    }

    fn scan_client_app_end(&mut self, buf: &[u8]) -> Option<usize> {
        let (mut pos, n) = (0, buf.len());
        while let Some(was_app) = self.step_record(buf, &mut pos) {
            if was_app {
                while pos + 5 <= n && buf[pos..pos + 3] == [0x17, 0x03, 0x03] {
                    let rl = be16(&buf[pos + 3..]) as usize;
                    if rl > 16_640 || pos + 5 + rl > n {
                        break;
                    }
                    pos += 5 + rl;
                }
                return Some(pos);
            }
        }
        None
    }

    fn advance_to_boundary(&mut self, buf: &[u8]) -> Option<usize> {
        if self.is_at_boundary() {
            return Some(0);
        }
        let mut pos = 0;
        (self.step_record(buf, &mut pos).is_some() || self.desync).then_some(pos)
    }
}

#[derive(Default)]
struct InnerTlsScanner {
    saw_ch: bool,
    is_tls13: bool,
    not_tls13: bool,
    ch_buf: [u8; 6],
    ch_len: usize,
    sh_buf: Vec<u8>,
    sh_chunks: u8,
    tx_rec: TlsRecordTracker,
}

impl InnerTlsScanner {
    fn new() -> Self {
        Self {
            sh_chunks: 12,
            ..Default::default()
        }
    }

    fn on_client_tx_chunk(&mut self, data: &[u8]) {
        if self.not_tls13 || data.is_empty() {
            return;
        }
        if !self.saw_ch {
            if self.ch_len == 0 && data[0] != 0x16 {
                self.not_tls13 = true;
                return;
            }
            if self.ch_len < 6 {
                let take = data.len().min(6 - self.ch_len);
                self.ch_buf[self.ch_len..self.ch_len + take].copy_from_slice(&data[..take]);
                self.ch_len += take;
            }
            if self.ch_len >= 6 {
                if is_tls_client_hello(&self.ch_buf[..self.ch_len]) {
                    self.saw_ch = true;
                } else {
                    self.not_tls13 = true;
                    return;
                }
            }
        }
        self.tx_rec.feed_all(data);
        if self.tx_rec.desync {
            self.not_tls13 = true;
        }
    }

    fn on_client_rx(&mut self, data: &[u8]) {
        if !self.saw_ch || self.is_tls13 || self.not_tls13 || self.sh_chunks == 0 || data.is_empty()
        {
            return;
        }
        if self.sh_buf.is_empty() && data[0] != 0x16 && data[0] != 0x14 {
            self.not_tls13 = true;
            self.sh_chunks = 0;
            return;
        }
        self.sh_chunks = self.sh_chunks.saturating_sub(1);
        if self.sh_buf.len() < 8192 {
            let take = data.len().min(8192 - self.sh_buf.len());
            self.sh_buf.extend_from_slice(&data[..take]);
        }
        loop {
            if self.sh_buf.len() < 5 {
                break;
            }
            let rtype = self.sh_buf[0];
            let rl = be16(&self.sh_buf[3..5]) as usize;
            if rtype == 0x14 {
                if self.sh_buf.len() < 5 + rl {
                    break;
                }
                self.sh_buf.drain(..5 + rl);
                continue;
            }
            if rtype != 0x16 || self.sh_buf[1] != 0x03 {
                self.not_tls13 = true;
                self.sh_buf = Vec::new();
                break;
            }
            if self.sh_buf.len() >= 43
                && self.sh_buf[5] == 0x02
                && self.sh_buf[11..43] == HRR_RANDOM
            {
                if self.sh_buf.len() < 5 + rl {
                    break;
                }
                self.sh_buf.drain(..5 + rl);
                continue;
            }
            match detect_tls13_server_hello(&self.sh_buf) {
                Some(true) => {
                    self.is_tls13 = true;
                    self.sh_buf = Vec::new();
                    break;
                }
                Some(false) => {
                    self.not_tls13 = true;
                    self.sh_buf = Vec::new();
                    break;
                }
                None => {
                    if self.sh_chunks == 0 {
                        self.not_tls13 = true;
                        self.sh_buf = Vec::new();
                    }
                    break;
                }
            }
        }
    }

    fn scan_client_tx_splice(&mut self, buf: &[u8]) -> Option<usize> {
        if !self.is_tls13 || self.not_tls13 {
            return None;
        }
        let end = self.tx_rec.scan_client_app_end(buf);
        if self.tx_rec.desync {
            self.not_tls13 = true;
        }
        end
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamMode {
    Framed,
    Passthrough,
    RawSplice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingSwitch {
    Passthrough,
    RawSplice,
}

const MAX_MORPH_FRAMES: u8 = 4;
const HALO_RX_RESERVE: usize = 64 * 1024;
const HALO_TX_BATCH: usize = 128 * 1024;

pub struct HaloStream {
    outer: HaloOuter,
    is_client: bool,
    stream_id: u32,
    profile: HaloProfile,
    prng: u64,
    pre_wire_hdr: BytesMut,
    pending_open: Option<(u8, u8, TargetAddr)>,
    read_timer: ReadFlushTimer,
    need_flush: bool,
    resp_strip: RespStripMode,
    peer_cap: Option<Arc<AtomicU8>>,
    auth_reject_on_h3: Option<(Arc<AtomicU64>, u64)>,
    tx_buf: BytesMut,
    rx_buf: BytesMut,
    plain_out: BytesMut,
    tx_morph_rem: usize,
    tx_morph_frames: u8,
    splice_capable: bool,
    server_saw_client_byte: bool,
    tls_scan: InnerTlsScanner,
    srv_tx_rec: TlsRecordTracker,
    tx_switch_pending: Option<PendingSwitch>,
    server_arm_tx_splice: bool,
    tx_mode: StreamMode,
    rx_mode: StreamMode,
    rx_eof: bool,
    tx_fin_sent: bool,
}

impl HaloStream {
    #[allow(clippy::too_many_arguments)]
    fn new_inner(
        outer: HaloOuter,
        is_client: bool,
        stream_id: u32,
        profile: HaloProfile,
        pre_wire_hdr: BytesMut,
        pending_open: Option<(u8, u8, TargetAddr)>,
        resp_strip: RespStripMode,
        rx_buf: BytesMut,
        plain_out: BytesMut,
        splice_capable: bool,
    ) -> Self {
        let tx_morph_rem = profile.morph_budget;
        let mut tls_scan = InnerTlsScanner::new();
        let server_saw_client_byte = !is_client && !plain_out.is_empty();
        if server_saw_client_byte && plain_out[0] != 0x16 {
            tls_scan.not_tls13 = true;
        }
        HaloTelemetry::global().framed_streams.fetch_add(1, Relaxed);
        Self {
            splice_capable: splice_capable && outer.is_splice(),
            outer,
            is_client,
            stream_id,
            profile,
            prng: rand::random::<u64>() | 1,
            pre_wire_hdr,
            pending_open,
            read_timer: ReadFlushTimer::new(),
            need_flush: false,
            resp_strip,
            peer_cap: None,
            auth_reject_on_h3: None,
            tx_buf: BytesMut::with_capacity(4096),
            rx_buf,
            plain_out,
            tx_morph_rem,
            tx_morph_frames: MAX_MORPH_FRAMES,
            server_saw_client_byte,
            tls_scan,
            srv_tx_rec: TlsRecordTracker::default(),
            tx_switch_pending: None,
            server_arm_tx_splice: false,
            tx_mode: StreamMode::Framed,
            rx_mode: StreamMode::Framed,
            rx_eof: false,
            tx_fin_sent: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_client(
        outer: HaloOuter,
        stream_id: u32,
        profile: HaloProfile,
        pre_wire_hdr: BytesMut,
        resp_strip: RespStripMode,
        hint_flags: u8,
        target: TargetAddr,
        splice_capable: bool,
    ) -> Self {
        let open_flags = if splice_capable && outer.is_splice() {
            FLAG_SPLICE_CAP
        } else {
            0
        };
        Self::new_inner(
            outer,
            true,
            stream_id,
            profile,
            pre_wire_hdr,
            Some((open_flags, hint_flags, target)),
            resp_strip,
            BytesMut::with_capacity(4096),
            BytesMut::new(),
            splice_capable,
        )
    }

    pub fn with_peer_cap_probe(mut self, slot: Arc<AtomicU8>) -> Self {
        self.peer_cap = Some(slot);
        self
    }

    pub(crate) fn with_h3_auth_reject(
        mut self,
        rejected_gen: Arc<AtomicU64>,
        egress_gen: u64,
    ) -> Self {
        self.auth_reject_on_h3 = Some((rejected_gen, egress_gen));
        self
    }

    pub(crate) fn new_server_buf(
        outer: HaloOuter,
        stream_id: u32,
        profile: HaloProfile,
        initial_rx_raw: BytesMut,
        plain_out: BytesMut,
        splice_negotiated: bool,
    ) -> Self {
        Self::new_inner(
            outer,
            false,
            stream_id,
            profile,
            BytesMut::new(),
            None,
            RespStripMode::None,
            initial_rx_raw,
            plain_out,
            splice_negotiated,
        )
    }

    pub fn new_server(
        outer: HaloOuter,
        stream_id: u32,
        profile: HaloProfile,
        initial_rx_raw: BytesMut,
        initial_plain: Vec<u8>,
        splice_negotiated: bool,
    ) -> Self {
        let plain_out = if initial_plain.is_empty() {
            BytesMut::new()
        } else {
            BytesMut::from(&initial_plain[..])
        };
        Self::new_server_buf(
            outer,
            stream_id,
            profile,
            initial_rx_raw,
            plain_out,
            splice_negotiated,
        )
    }

    fn emit_morphed_parts(&mut self, flags: u8, ftype: u8, head: &[u8], tail: &[u8]) {
        let tel = HaloTelemetry::global();
        let body_len = head.len() + tail.len();
        if self.tx_morph_frames > 0 && self.tx_morph_rem > 0 && body_len + 2 <= MAX_FRAME_PAYLOAD {
            let pad = self.profile.bucket_pad_len(body_len, &mut self.prng);
            let total = 2 + body_len + pad;
            self.tx_buf.reserve(FRAME_HDR_LEN + total);
            write_frame_header(
                &mut self.tx_buf,
                flags | FLAG_PADDED,
                ftype,
                total as u16,
                self.stream_id,
            );
            self.tx_buf.put_u16(pad as u16);
            self.tx_buf.put_slice(head);
            self.tx_buf.put_slice(tail);
            if pad > 0 {
                self.tx_buf.put_bytes(0, pad);
            }
            tel.wire_overhead_bytes
                .fetch_add((FRAME_HDR_LEN + 2 + pad) as u64, Relaxed);
            self.tx_morph_frames = self.tx_morph_frames.saturating_sub(1);
            self.tx_morph_rem = self.tx_morph_rem.saturating_sub(total);
            if self.tx_morph_frames == 0 {
                self.tx_morph_rem = 0;
            }
        } else {
            self.tx_buf.reserve(FRAME_HDR_LEN + body_len);
            write_frame_header(
                &mut self.tx_buf,
                flags,
                ftype,
                body_len as u16,
                self.stream_id,
            );
            self.tx_buf.put_slice(head);
            self.tx_buf.put_slice(tail);
            tel.wire_overhead_bytes
                .fetch_add(FRAME_HDR_LEN as u64, Relaxed);
        }
        tel.bytes_framed.fetch_add(body_len as u64, Relaxed);
    }

    fn emit_data_slice(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.tx_morph_frames > 0 && self.tx_morph_rem > 0 && data.len() + 2 <= MAX_FRAME_PAYLOAD
        {
            self.emit_morphed_parts(0, FRAME_DATA, data, &[]);
        } else {
            let chunks = data.len().div_ceil(MAX_FRAME_PAYLOAD);
            self.tx_buf.reserve(data.len() + chunks * FRAME_HDR_LEN);
            for ch in data.chunks(MAX_FRAME_PAYLOAD) {
                encode_plain_frame(&mut self.tx_buf, 0, FRAME_DATA, self.stream_id, ch);
            }
            let tel = HaloTelemetry::global();
            tel.bytes_framed.fetch_add(data.len() as u64, Relaxed);
            tel.wire_overhead_bytes
                .fetch_add((chunks * FRAME_HDR_LEN) as u64, Relaxed);
            if self.tx_morph_frames > 0 {
                self.tx_morph_frames = 0;
                self.tx_morph_rem = 0;
            }
        }
    }

    fn emit_open_frame(&mut self, initial_data: &[u8]) -> IoRes<()> {
        if !self.pre_wire_hdr.is_empty() {
            self.tx_buf.extend_from_slice(&self.pre_wire_hdr.split());
        }
        let Some((open_flags, hint_flags, target)) = self.pending_open.take() else {
            return Ok(());
        };
        let mut head = [0u8; 263];
        head[0] = hint_flags;
        let alen = write_socks5_stack(&target, &mut head[1..]).map_err(inv_err)?;
        self.emit_morphed_parts(open_flags, FRAME_OPEN_TCP, &head[..1 + alen], initial_data);
        Ok(())
    }

    #[inline]
    fn maybe_enable_batch_records(&mut self) {
        if !self.splice_capable
            && self.tx_mode == StreamMode::Passthrough
            && self.rx_mode == StreamMode::Passthrough
        {
            self.outer.set_batch_records(true);
        }
    }

    #[inline]
    fn queue_switch(&mut self, ftype: u8, sw: PendingSwitch) {
        encode_plain_frame(&mut self.tx_buf, 0, ftype, self.stream_id, &[]);
        HaloTelemetry::global()
            .wire_overhead_bytes
            .fetch_add(FRAME_HDR_LEN as u64, Relaxed);
        self.tx_switch_pending = Some(sw);
    }

    #[inline]
    fn maybe_queue_passthrough(&mut self) {
        if self.tx_mode == StreamMode::Framed
            && self.tx_switch_pending.is_none()
            && self.tx_morph_rem == 0
            && (!self.splice_capable || self.tls_scan.not_tls13)
        {
            self.queue_switch(FRAME_SWITCH_PASSTHROUGH, PendingSwitch::Passthrough);
        }
    }

    #[inline]
    fn poll_unframed_rx(&mut self, cx: &mut Ctx<'_>, dst: &mut ReadBuf<'_>) -> P<()> {
        if copy_buf(&mut self.rx_buf, dst) {
            if self.rx_buf.is_empty() {
                self.rx_buf = BytesMut::new();
            }
            Ready(Ok(()))
        } else {
            Pn::new(&mut self.outer).poll_read(cx, dst)
        }
    }

    #[inline]
    fn reject_illegal(msg: impl Into<String>) -> std::io::Error {
        HaloTelemetry::global()
            .illegal_frame_rejects
            .fetch_add(1, Relaxed);
        inv_err(msg.into())
    }

    #[inline]
    fn record_unframed_bytes(mode: StreamMode, n: u64) {
        if n > 0 {
            let tel = HaloTelemetry::global();
            if mode == StreamMode::RawSplice {
                tel.bytes_raw_splice.fetch_add(n, Relaxed);
            } else {
                tel.bytes_passthrough.fetch_add(n, Relaxed);
            }
        }
    }

    #[inline]
    fn poll_write_unframed(&mut self, cx: &mut Ctx<'_>, buf: &[u8]) -> P<usize> {
        let res = Pn::new(&mut self.outer).poll_write(cx, buf);
        if let Ready(Ok(n)) = res {
            Self::record_unframed_bytes(self.tx_mode, n as u64);
        }
        res
    }

    fn emit_and_drain(
        &mut self,
        cx: &mut Ctx<'_>,
        data: &[u8],
        switch: Option<(u8, PendingSwitch)>,
        maybe_pt: bool,
    ) -> P<usize> {
        self.emit_data_slice(data);
        if let Some((ft, sw)) = switch {
            self.queue_switch(ft, sw);
        } else if maybe_pt {
            self.maybe_queue_passthrough();
        }
        let _ = self.drain_tx(cx)?;
        Ready(Ok(data.len()))
    }

    fn drain_tx(&mut self, cx: &mut Ctx<'_>) -> P<()> {
        ready!(poll_drain_tx(&mut self.outer, &mut self.tx_buf, cx))?;
        if let Some(kind) = self.tx_switch_pending {
            match kind {
                PendingSwitch::RawSplice => {
                    ready!(Pn::new(&mut self.outer).poll_flush(cx))?;
                    self.outer.switch_tx_to_raw();
                    self.tx_mode = StreamMode::RawSplice;
                    self.tx_switch_pending = None;
                    self.tx_buf = BytesMut::new();
                    self.tls_scan.sh_buf = Vec::new();
                    HaloTelemetry::global()
                        .raw_splice_switches
                        .fetch_add(1, Relaxed);
                    crate::klog_debug!("[HALO] sid={} TX -> RawSplice", self.stream_id);
                }
                PendingSwitch::Passthrough => {
                    self.tx_mode = StreamMode::Passthrough;
                    self.tx_switch_pending = None;
                    self.tx_buf = BytesMut::new();
                    self.tls_scan.sh_buf = Vec::new();
                    HaloTelemetry::global()
                        .passthrough_switches
                        .fetch_add(1, Relaxed);
                    crate::klog_debug!("[HALO] sid={} TX -> Passthrough", self.stream_id);
                    self.maybe_enable_batch_records();
                }
            }
        }
        Ready(Ok(()))
    }

    fn try_strip_response(&mut self) -> IoRes<bool> {
        match self.resp_strip {
            RespStripMode::None => Ok(true),
            RespStripMode::Http1Upgrade => {
                if let Some(pos) = self.rx_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr = self.rx_buf.split_to(pos + 4);
                    let (code, status_line) = http_status(&hdr);
                    if code != Some(101) {
                        return Err(io_err(
                            K::ConnectionRefused,
                            format!("HALO upgrade rejected: {status_line}"),
                        ));
                    }
                    if let Some(slot) = self.peer_cap.take() {
                        slot.store(peer_cap_from_http1_hdrs(&hdr), Release);
                    }
                    self.resp_strip = RespStripMode::None;
                    Ok(true)
                } else if self.rx_buf.len() >= 8192 {
                    Err(inv_err("HALO HTTP/1.1 response header > 8192B"))
                } else {
                    Ok(false)
                }
            }
            RespStripMode::H3Headers(mut skipped) => loop {
                let Some((ft, tl)) = read_quic_varint_slice(&self.rx_buf) else {
                    if self.rx_buf.len() >= 16 {
                        return Err(inv_err("HALO H3 malformed frame type varint"));
                    }
                    self.resp_strip = RespStripMode::H3Headers(skipped);
                    return Ok(false);
                };
                let Some((fl, ll)) = read_quic_varint_slice(&self.rx_buf[tl..]) else {
                    if self.rx_buf.len() >= tl + 16 {
                        return Err(inv_err("HALO H3 malformed frame len varint"));
                    }
                    self.resp_strip = RespStripMode::H3Headers(skipped);
                    return Ok(false);
                };
                if fl > 16_384 {
                    return Err(inv_err("HALO H3 response frame > 16KiB"));
                }
                let hdr_off = tl + ll;
                let total = hdr_off + fl as usize;
                if self.rx_buf.len() < total {
                    self.resp_strip = RespStripMode::H3Headers(skipped);
                    return Ok(false);
                }
                let frame = self.rx_buf.split_to(total);
                if ft != 1 {
                    skipped = skipped.saturating_add(1);
                    if skipped >= 8 {
                        return Err(inv_err("HALO H3 missing HEADERS"));
                    }
                    continue;
                }
                let hdrs = decode_h3_headers(&frame[hdr_off..]);
                let st = hdrs.get(":status").map(String::as_str).unwrap_or("");
                if st != "200" {
                    if let Some((rej_gen, eg)) = self.auth_reject_on_h3.take() {
                        if rej_gen.swap(eg, AcqRel) != eg {
                            HaloTelemetry::global().carriers[CARRIER_QUIC]
                                .record_fail(HaloFailKind::Auth);
                        }
                    }
                    return Err(io_err(
                        K::PermissionDenied,
                        format!("HALO QUIC auth rejected (status '{st}')"),
                    ));
                }
                if let Some(slot) = self.peer_cap.take() {
                    let v = if hdrs.contains_key("accept-ranges") {
                        if hdrs.contains_key("x-content-type-options") {
                            PEER_CAP_V21
                        } else {
                            PEER_CAP_V20
                        }
                    } else {
                        PEER_CAP_LEGACY
                    };
                    slot.store(v, Release);
                }
                self.resp_strip = RespStripMode::None;
                return Ok(true);
            },
        }
    }

    fn process_rx_frames(&mut self, dst: &mut ReadBuf<'_>) -> IoRes<bool> {
        let (mut switched, mut bytes_acc, mut ov_acc) = (false, 0u64, 0u64);
        while let Some((flags, ftype, _, total)) = peek_frame_header(&self.rx_buf)? {
            let plen = total - FRAME_HDR_LEN;
            match ftype {
                FRAME_DATA => {
                    let data = unpad_payload(flags, &self.rx_buf[FRAME_HDR_LEN..total])?;
                    if self.splice_capable && !data.is_empty() {
                        if self.is_client {
                            self.tls_scan.on_client_rx(data);
                        } else if !self.server_saw_client_byte {
                            self.server_saw_client_byte = true;
                            if data[0] != 0x16 {
                                self.tls_scan.not_tls13 = true;
                            }
                        }
                    }
                    if !data.is_empty() {
                        put_or_spill(data, &mut self.plain_out, dst);
                    }
                    bytes_acc += data.len() as u64;
                    ov_acc += total.saturating_sub(data.len()) as u64;
                    self.rx_buf.advance(total);
                    if (flags & FLAG_FIN) != 0 {
                        self.rx_eof = true;
                        break;
                    }
                    if dst.remaining() == 0 {
                        break;
                    }
                }
                FRAME_FIN => {
                    let body = unpad_payload(flags, &self.rx_buf[FRAME_HDR_LEN..total])?;
                    if !body.is_empty() {
                        return Err(Self::reject_illegal("HALO FIN payload != 0"));
                    }
                    self.rx_buf.advance(total);
                    self.rx_eof = true;
                    break;
                }
                FRAME_SWITCH_DIRECT => {
                    if plen != 0
                        || (flags & FLAG_PADDED) != 0
                        || !self.splice_capable
                        || self.rx_mode != StreamMode::Framed
                    {
                        return Err(Self::reject_illegal("HALO unexpected SWITCH_DIRECT"));
                    }
                    self.rx_buf.advance(total);
                    self.outer.switch_rx_to_raw();
                    self.rx_mode = StreamMode::RawSplice;
                    HaloTelemetry::global()
                        .raw_splice_switches
                        .fetch_add(1, Relaxed);
                    crate::klog_debug!("[HALO] sid={} RX -> RawSplice", self.stream_id);
                    if !self.is_client
                        && self.tx_mode == StreamMode::Framed
                        && self.tx_switch_pending.is_none()
                    {
                        self.server_arm_tx_splice = true;
                    }
                    switched = true;
                    break;
                }
                FRAME_SWITCH_PASSTHROUGH => {
                    if plen != 0 || (flags & FLAG_PADDED) != 0 || self.rx_mode != StreamMode::Framed
                    {
                        return Err(Self::reject_illegal("HALO illegal SWITCH_PASSTHROUGH"));
                    }
                    self.rx_buf.advance(total);
                    self.rx_mode = StreamMode::Passthrough;
                    self.tls_scan.not_tls13 = true;
                    HaloTelemetry::global()
                        .passthrough_switches
                        .fetch_add(1, Relaxed);
                    crate::klog_debug!("[HALO] sid={} RX -> Passthrough", self.stream_id);
                    self.maybe_enable_batch_records();
                    if self.plain_out.is_empty() && !self.rx_buf.is_empty() && dst.remaining() > 0 {
                        copy_buf(&mut self.rx_buf, dst);
                    }
                    switched = true;
                    break;
                }
                other => {
                    return Err(Self::reject_illegal(format!(
                        "HALO unexpected frame 0x{other:02x}"
                    )));
                }
            }
        }
        if bytes_acc > 0 || ov_acc > 0 {
            let tel = HaloTelemetry::global();
            if bytes_acc > 0 {
                tel.bytes_framed.fetch_add(bytes_acc, Relaxed);
            }
            if ov_acc > 0 {
                tel.wire_overhead_bytes.fetch_add(ov_acc, Relaxed);
            }
        }
        if self.rx_buf.is_empty()
            && (self.rx_mode != StreamMode::Framed || self.rx_buf.capacity() > 128 * 1024)
        {
            self.rx_buf = BytesMut::new();
        }
        Ok(switched)
    }
}

impl AsyncRead for HaloStream {
    fn poll_read(self: Pn<&mut Self>, cx: &mut Ctx<'_>, dst: &mut ReadBuf<'_>) -> P<()> {
        let t = self.get_mut();
        if t.rx_mode != StreamMode::Framed
            && t.plain_out.is_empty()
            && t.rx_buf.is_empty()
            && t.tx_buf.is_empty()
            && t.tx_switch_pending.is_none()
            && !t.need_flush
        {
            let before = dst.filled().len();
            let res = Pn::new(&mut t.outer).poll_read(cx, dst);
            if matches!(res, Ready(Ok(()))) {
                Self::record_unframed_bytes(t.rx_mode, (dst.filled().len() - before) as u64);
            }
            return res;
        }
        if dst.remaining() == 0 {
            return Ready(Ok(()));
        }
        if t.pending_open.is_some() && t.read_timer.poll_ready(cx) {
            t.read_timer.disarm();
            t.emit_open_frame(&[])?;
            t.need_flush = true;
        }
        if t.need_flush
            && t.drain_tx(cx)?.is_ready()
            && Pn::new(&mut t.outer).poll_flush(cx)?.is_ready()
        {
            t.need_flush = false;
        }
        if copy_buf(&mut t.plain_out, dst) {
            if t.plain_out.is_empty()
                && (t.rx_mode != StreamMode::Framed || t.plain_out.capacity() > 16 * 1024)
            {
                t.plain_out = BytesMut::new();
            }
            return Ready(Ok(()));
        }
        if t.rx_mode != StreamMode::Framed {
            return t.poll_unframed_rx(cx, dst);
        }
        if t.rx_eof {
            return Ready(Ok(()));
        }
        let init = dst.filled().len();
        loop {
            if !t.rx_buf.is_empty() && t.try_strip_response()? {
                let switched = t.process_rx_frames(dst)?;
                if dst.filled().len() > init || t.rx_eof {
                    return Ready(Ok(()));
                }
                if switched {
                    return t.poll_unframed_rx(cx, dst);
                }
            }
            if t.rx_buf.is_empty() {
                t.rx_buf.clear();
            }
            let want = dst.remaining().clamp(HALO_RX_RESERVE, 128 * 1024);
            if t.rx_buf.capacity() - t.rx_buf.len() < 16 * 1024 {
                t.rx_buf.reserve(want);
            }
            if ready!(poll_read_buf(Pn::new(&mut t.outer), cx, &mut t.rx_buf))? == 0 {
                if t.resp_strip != RespStripMode::None {
                    return Ready(Err(eof_err("EOF before HALO response header")));
                }
                if !t.rx_buf.is_empty() {
                    return Ready(Err(eof_err("truncated HALO frame")));
                }
                t.rx_eof = true;
                return Ready(Ok(()));
            }
        }
    }
}

impl AsyncWrite for HaloStream {
    fn poll_write(self: Pn<&mut Self>, cx: &mut Ctx<'_>, buf: &[u8]) -> P<usize> {
        let t = self.get_mut();
        if t.tx_mode != StreamMode::Framed {
            return t.poll_write_unframed(cx, buf);
        }
        t.read_timer.disarm();
        t.need_flush = false;
        ready!(t.drain_tx(cx))?;
        if t.tx_mode != StreamMode::Framed {
            return t.poll_write_unframed(cx, buf);
        }
        if buf.is_empty() {
            return Ready(Ok(0));
        }
        if t.server_arm_tx_splice {
            let max_w = buf.len().min(HALO_TX_BATCH);
            if let Some(end) = t.srv_tx_rec.advance_to_boundary(&buf[..max_w]) {
                t.server_arm_tx_splice = false;
                if end == 0 {
                    t.queue_switch(FRAME_SWITCH_DIRECT, PendingSwitch::RawSplice);
                    ready!(t.drain_tx(cx))?;
                    return t.poll_write_unframed(cx, buf);
                }
                return t.emit_and_drain(
                    cx,
                    &buf[..end],
                    Some((FRAME_SWITCH_DIRECT, PendingSwitch::RawSplice)),
                    false,
                );
            }
            return t.emit_and_drain(cx, &buf[..max_w], None, false);
        }
        if t.pending_open.is_some() {
            let n = buf.len().min((MAX_FRAME_PAYLOAD - 320).min(8192));
            if t.is_client && t.splice_capable {
                t.tls_scan.on_client_tx_chunk(&buf[..n]);
            }
            t.emit_open_frame(&buf[..n])?;
            let _ = t.drain_tx(cx)?;
            return Ready(Ok(n));
        }
        if t.is_client && t.splice_capable && t.tls_scan.is_tls13 && !t.tls_scan.not_tls13 {
            let max_w = buf.len().min(HALO_TX_BATCH);
            if let Some(dend) = t.tls_scan.scan_client_tx_splice(&buf[..max_w]) {
                return t.emit_and_drain(
                    cx,
                    &buf[..dend],
                    Some((FRAME_SWITCH_DIRECT, PendingSwitch::RawSplice)),
                    false,
                );
            }
            return t.emit_and_drain(cx, &buf[..max_w], None, true);
        }
        let max_chunk = if t.tx_morph_frames > 0 && t.tx_morph_rem > 0 {
            MAX_FRAME_PAYLOAD - 66
        } else {
            HALO_TX_BATCH
        };
        let n = buf.len().min(max_chunk);
        let slice = &buf[..n];
        if t.splice_capable && !t.tls_scan.not_tls13 {
            if t.is_client {
                t.tls_scan.on_client_tx_chunk(slice);
            } else {
                t.srv_tx_rec.feed_all(slice);
                if t.srv_tx_rec.desync {
                    t.tls_scan.not_tls13 = true;
                }
            }
        }
        t.emit_and_drain(cx, slice, None, true)
    }

    fn poll_flush(self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        let t = self.get_mut();
        t.read_timer.disarm();
        t.need_flush = false;
        if t.pending_open.is_some() {
            t.emit_open_frame(&[])?;
        }
        ready!(t.drain_tx(cx))?;
        Pn::new(&mut t.outer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        let t = self.as_mut().get_mut();
        if t.tx_mode == StreamMode::Framed && !t.tx_fin_sent {
            if t.pending_open.is_some() {
                t.emit_open_frame(&[])?;
            }
            if t.tx_switch_pending.is_none() {
                encode_plain_frame(&mut t.tx_buf, FLAG_FIN, FRAME_FIN, t.stream_id, &[]);
            }
            t.tx_fin_sent = true;
        }
        ready!(self.as_mut().poll_flush(cx))?;
        Pn::new(&mut self.get_mut().outer).poll_shutdown(cx)
    }
}
