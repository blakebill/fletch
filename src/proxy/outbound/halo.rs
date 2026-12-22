use super::{
    apply_quic_congestion, build_quic_client_config, dial_quic_connection_0rtt,
    halo_quic_transport, hysteria2::SalamanderUdpSocket, mono_ms, new_quic_client_udp,
    open_h3_ctrl_uni, parse_salamander_pw, prelude::*, FragAssembler, PriorityQuicBiStream,
    QuicConn, QuicStreamHealthSink, PRIORITY_LOW_LAT,
};
use crate::transport::{
    clean_path, format_uri_host,
    h2::{h2_client_handshake, read_h3_headers_map, H2Stream},
    halo::{
        build_http1_upgrade_request, decode_halo_quic_dgram, derive_0rtt_bind_key,
        derive_master_key, encode_0rtt_auth_token, encode_auth_token, encode_bearer_token_stack,
        encode_h3_halo_headers, encode_halo_stream_udp, encode_plain_frame,
        for_each_halo_quic_dgram, parse_halo_stream_udp_frame, peer_cap_from_http1_hdrs,
        CarrierMetrics, HaloFailKind, HaloOuter, HaloPoolInspect, HaloProfile, HaloStream,
        HaloTelemetry, RespStripMode, StreamUdpFrame, CARRIER_H2, CARRIER_QUIC, CARRIER_TCP,
        EKM_CTX, EKM_LABEL, FAST_STREAM_MAGIC, FLAG_FIN, FRAME_FIN, FRAME_OPEN_TCP, FRAME_OPEN_UDP,
        HALO_ECHO_TARGET, HINT_ENCRYPTED, HINT_LOW_LATENCY,
    },
    http_status,
    tls::{connect_tls, TlsOptions},
    vision::RustlsRecordStream,
};
use dashmap::DashMap;
use futures_util::{future::join_all, FutureExt};
use http::{HeaderValue, Method, Request, Uri};
use parking_lot::{Mutex as SyncMutex, RwLock as SyncRwLock};
use rand::Rng;
use serde_json::{json, Value as JsonValue};
use std::{
    cmp::Reverse,
    collections::{hash_map::DefaultHasher, HashMap, VecDeque},
    future::Future,
    hash::{Hash, Hasher},
    sync::{
        atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering::*},
        Weak,
    },
    time::Instant,
};
use tokio::sync::{mpsc, Mutex, Notify};
use tokio_util::sync::CancellationToken;

const H2_POOL_WIDTH: usize = 4;
const QUIC_POOL_WIDTH: usize = 4;
const QUIC_UDP_STREAM_SHARDS: usize = 4;
const QUIC_COOLDOWN_MS: u64 = 30_000;
const QUIC_DEMOTE_MAX_MS: u64 = 300_000;
const AUTO_QUIC_HEADSTART_MS: u64 = 90;
const POOL_IDLE_TIMEOUT_MS: u64 = 180_000;
const POOL_REAP_TICK_MS: u64 = 15_000;
const MAX_CLIENT_UDP_QUEUED_BYTES: usize = 4 << 20;

#[inline]
fn is_delay_probe(meta: &Metadata) -> bool {
    meta.inbound_type == "DelayProbe"
}
const UDP_FALLBACK_STREAM_AID: u16 = 1;
const UDP_PID_REORDER_MARGIN: u32 = 4;
const UDP_PID_EVAL_STEP: u32 = 16;
const UDP_FALLBACK_REPROBE_MS: u64 = 15_000;
const UDP_REPROBE_MAX_BACKOFF_MS: u64 = 60_000;
const UDP_REPROBE_MAX_PKTS: u8 = 24;
const UDP_REPROBE_WINDOW_MS: u64 = 2_000;
const UDP_HANDOFF_DRAIN_MS: u64 = 5_000;
const UDP_TARGET_ADDR_REFRESH_MS: u64 = 15_000;
const UDP_TRANSITION_LOG_CAP: usize = 32;
const QUIC_STATS_SAMPLE_MS: u64 = 250;
const QUIC_STRIKE_DECAY_MS: u64 = 10_000;
const TCP_STANDBY_MAX: usize = 6;
const TCP_STANDBY_LOW_WATERMARK: usize = 4;
const TCP_STANDBY_TTL_MS: u64 = 8_000;

static NEXT_HALO_QUIC_CONN_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_HALO_UDP_RELAY_ID: AtomicU64 = AtomicU64::new(1);

macro_rules! str_enum {
    ($name:ident { $($v:ident => $s:expr),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum $name {
            $($v),+
        }
        impl $name {
            fn as_str(self) -> &'static str {
                match self {
                    $(Self::$v => $s),+
                }
            }
        }
    };
}

str_enum!(HaloCarrier { Auto => "auto", Quic => "quic", H2 => "h2", TcpSplice => "tcp" });
str_enum!(HaloFlow { Auto => "auto", Splice => "halo-splice", Cdn => "halo-cdn" });
str_enum!(UdpRelayMode { Auto => "auto", Quic => "quic", Stream => "stream" });
str_enum!(TrafficClass { Auto => "auto", Interactive => "interactive", Standard => "standard", Bulk => "bulk" });
str_enum!(AutoPolicy { Dynamic => "dynamic", Fixed => "fixed" });

#[inline]
fn norm_opt(v: Option<&str>) -> Option<String> {
    v.map(|s| s.trim().to_ascii_lowercase())
}

#[inline]
fn record_carrier_ok(cm: &CarrierMetrics, ewma: Option<&AtomicU64>, pool_hit: bool, t0: Instant) {
    let us = t0.elapsed().as_micros() as u64;
    cm.successes.fetch_add(1, Relaxed);
    cm.latency.record_us(us);
    if !pool_hit {
        if let Some(slot) = ewma {
            update_ewma_ms(slot, (us / 1000).max(1));
        }
    }
}

fn classify_halo_err(e: &anyhow::Error) -> HaloFailKind {
    let m = e.to_string().to_ascii_lowercase();
    if m.contains("auth rejected")
        || m.contains("unauthorized")
        || m.contains("upgrade rejected")
        || m.contains("status '401'")
        || m.contains("status '403'")
        || m.contains("status '404'")
    {
        HaloFailKind::Auth
    } else if m.contains("timeout") || m.contains("timed out") {
        HaloFailKind::Timeout
    } else if m.contains("target") {
        HaloFailKind::Target
    } else if m.contains("reset") || m.contains("closed") || m.contains("broken pipe") {
        HaloFailKind::MidStream
    } else {
        HaloFailKind::UdpUnreachable
    }
}

#[inline]
fn update_ewma_ms(slot: &AtomicU64, sample_ms: u64) {
    let s = sample_ms.max(1);
    let old = slot.load(Relaxed);
    let next = if old == 0 { s } else { (old * 7 + s * 3) / 10 };
    slot.store(next.max(1), Relaxed);
}

struct OwnedDialSlotGuard(Arc<AtomicUsize>);

impl Drop for OwnedDialSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, AcqRel);
    }
}

struct OwnedFlagGuard(Arc<AtomicBool>);

impl Drop for OwnedFlagGuard {
    fn drop(&mut self) {
        self.0.store(false, Release);
    }
}

struct UdpSessionActiveGuard;

impl UdpSessionActiveGuard {
    #[inline]
    fn open() -> Self {
        let tel = HaloTelemetry::global();
        tel.udp_sessions_opened.fetch_add(1, Relaxed);
        tel.udp_sessions_active.fetch_add(1, Relaxed);
        Self
    }
}

impl Drop for UdpSessionActiveGuard {
    fn drop(&mut self) {
        HaloTelemetry::global()
            .udp_sessions_active
            .fetch_sub(1, Relaxed);
    }
}

fn wrap_fast_tcp_stream(raw: BoxS, hints: u8, target: &TargetAddr) -> Result<BoxS> {
    HaloTelemetry::global().fast_streams.fetch_add(1, Relaxed);
    let mut hdr = BytesMut::with_capacity(32);
    hdr.put_u8(FAST_STREAM_MAGIC);
    hdr.put_u8(FRAME_OPEN_TCP);
    hdr.put_u8(hints);
    target.write_socks5(&mut hdr)?;
    Ok(Box::new(LazyHeaderStream::new(
        raw,
        hdr,
        RespHeaderMode::None,
    )))
}

struct ActiveSlotGuard {
    active: Option<Arc<AtomicUsize>>,
}

impl ActiveSlotGuard {
    #[inline]
    fn claim(active: Arc<AtomicUsize>) -> Self {
        active.fetch_add(1, AcqRel);
        Self {
            active: Some(active),
        }
    }

    #[inline]
    fn disarm(mut self) -> Arc<AtomicUsize> {
        self.active
            .take()
            .expect("ActiveSlotGuard already disarmed")
    }
}

impl Drop for ActiveSlotGuard {
    fn drop(&mut self) {
        if let Some(a) = self.active.take() {
            a.fetch_sub(1, AcqRel);
        }
    }
}

fn try_claim_slot(
    dialing: &Arc<AtomicUsize>,
    live_len: usize,
    width: usize,
) -> Option<OwnedDialSlotGuard> {
    let mut cur = dialing.load(Acquire);
    loop {
        if live_len + cur >= width {
            return None;
        }
        match dialing.compare_exchange_weak(cur, cur + 1, AcqRel, Acquire) {
            Ok(_) => return Some(OwnedDialSlotGuard(dialing.clone())),
            Err(v) => cur = v,
        }
    }
}

struct H2ConnEntry {
    sender: h2::client::SendRequest<Bytes>,
    ekm: [u8; 32],
    created: Instant,
    last_used_ms: AtomicU64,
    bytes: Arc<AtomicU64>,
    active: Arc<AtomicUsize>,
    bulk_streams: Arc<AtomicUsize>,
    egress_gen: u64,
    dead: Arc<AtomicBool>,
}

impl Drop for H2ConnEntry {
    fn drop(&mut self) {
        HaloTelemetry::global().carriers[CARRIER_H2]
            .active_conns
            .fetch_sub(1, Relaxed);
    }
}

impl H2ConnEntry {
    #[inline]
    fn is_eligible_at(
        &self,
        profile: &HaloProfile,
        now_ms: u64,
        now: Instant,
        eg: u64,
        idle_timeout_ms: u64,
    ) -> bool {
        let act = self.active.load(Relaxed);
        let idle_ok =
            act > 0 || now_ms.saturating_sub(self.last_used_ms.load(Relaxed)) <= idle_timeout_ms;
        !self.dead.load(Acquire)
            && idle_ok
            && self.egress_gen == eg
            && now.saturating_duration_since(self.created) < profile.rot_max_age
            && self.bytes.load(Relaxed) < profile.rot_max_bytes
            && act < 64
    }
}

struct HaloH2Pool {
    entries: SyncMutex<Vec<Arc<H2ConnEntry>>>,
    fast_lane: SyncMutex<Option<Arc<H2ConnEntry>>>,
    idle_timeout_ms: u64,
    dialing: Arc<AtomicUsize>,
    prewarming: Arc<AtomicBool>,
    init_lock: Mutex<()>,
    fast_lock: Mutex<()>,
}

impl HaloH2Pool {
    fn new(idle_timeout_ms: u64) -> Self {
        Self {
            entries: SyncMutex::new(Vec::with_capacity(H2_POOL_WIDTH)),
            fast_lane: SyncMutex::new(None),
            idle_timeout_ms,
            dialing: Arc::new(AtomicUsize::new(0)),
            prewarming: Arc::new(AtomicBool::new(false)),
            init_lock: Mutex::new(()),
            fast_lock: Mutex::new(()),
        }
    }

    fn has_any(&self) -> bool {
        !self.entries.lock().is_empty() || self.fast_lane.lock().is_some()
    }

    fn prune_idle(&self, profile: &HaloProfile) -> usize {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let mut expired = Vec::new();
        let rem_entries = {
            let mut guard = self.entries.lock();
            let mut i = 0;
            while i < guard.len() {
                if guard[i].is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms) {
                    i += 1;
                } else {
                    expired.push(guard.swap_remove(i));
                }
            }
            guard.len()
        };
        let rem_fast = {
            let mut f = self.fast_lane.lock();
            if f.as_ref()
                .is_some_and(|e| !e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms))
            {
                if let Some(e) = f.take() {
                    expired.push(e);
                }
                0
            } else {
                usize::from(f.is_some())
            }
        };
        for e in &expired {
            e.dead.store(true, Release);
        }
        drop(expired);
        rem_entries + rem_fast
    }

    fn has_live(&self, profile: &HaloProfile) -> bool {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let mut guard = self.entries.lock();
        guard.retain(|e| e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms));
        if !guard.is_empty() {
            return true;
        }
        drop(guard);
        let mut f = self.fast_lane.lock();
        if f.as_ref()
            .is_some_and(|e| !e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms))
        {
            *f = None;
        }
        f.is_some()
    }

    fn pick_fast_lane(&self, profile: &HaloProfile) -> Option<(Arc<H2ConnEntry>, ActiveSlotGuard)> {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let poisoned = {
            let mut f = self.fast_lane.lock();
            if let Some(e) = f.as_ref() {
                if e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms) {
                    if e.bulk_streams.load(Acquire) == 0 {
                        e.last_used_ms.store(now_ms, Relaxed);
                        let slot = ActiveSlotGuard::claim(e.active.clone());
                        return Some((e.clone(), slot));
                    }
                    f.take()
                } else {
                    *f = None;
                    None
                }
            } else {
                None
            }
        };
        if let Some(e) = poisoned {
            let mut guard = self.entries.lock();
            guard.retain(|x| x.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms));
            if guard.len() < H2_POOL_WIDTH {
                guard.push(e);
            }
        }
        None
    }

    fn has_clean_fast_lane(&self, profile: &HaloProfile) -> bool {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let mut f = self.fast_lane.lock();
        if let Some(e) = f.as_ref() {
            if e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms) {
                return e.bulk_streams.load(Acquire) == 0;
            }
            *f = None;
        }
        false
    }

    fn pick_best(
        &self,
        profile: &HaloProfile,
    ) -> Option<(Arc<H2ConnEntry>, ActiveSlotGuard, usize, usize, usize)> {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let mut guard = self.entries.lock();
        guard.retain(|e| e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms));
        let len = guard.len();
        if len == 0 {
            return None;
        }
        let best = guard
            .iter()
            .min_by_key(|e| {
                (
                    e.bulk_streams.load(Relaxed),
                    e.active.load(Relaxed),
                    Reverse(e.last_used_ms.load(Relaxed)),
                )
            })
            .cloned()?;
        let min_bulk = best.bulk_streams.load(Relaxed);
        let min_active = best.active.load(Relaxed);
        best.last_used_ms.store(now_ms, Relaxed);
        let slot = ActiveSlotGuard::claim(best.active.clone());
        Some((best, slot, len, min_bulk, min_active))
    }

    fn general_len(&self, profile: &HaloProfile) -> usize {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let mut guard = self.entries.lock();
        guard.retain(|e| e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms));
        guard.len()
    }

    fn stats(&self, profile: &HaloProfile) -> (usize, bool, usize, usize) {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let (g_len, mut active, mut bulk) = {
            let guard = self.entries.lock();
            let mut len = 0usize;
            let mut act = 0usize;
            let mut blk = 0usize;
            for e in guard
                .iter()
                .filter(|e| e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms))
            {
                len += 1;
                act += e.active.load(Relaxed);
                blk += e.bulk_streams.load(Relaxed);
            }
            (len, act, blk)
        };
        let has_fast = {
            let f = self.fast_lane.lock();
            if let Some(e) = f
                .as_ref()
                .filter(|e| e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms))
            {
                active += e.active.load(Relaxed);
                bulk += e.bulk_streams.load(Relaxed);
                true
            } else {
                false
            }
        };
        (g_len + usize::from(has_fast), has_fast, active, bulk)
    }

    fn try_claim_scale_slot(&self, live_len: usize) -> Option<OwnedDialSlotGuard> {
        try_claim_slot(&self.dialing, live_len, H2_POOL_WIDTH)
    }

    fn push_entry(&self, entry: Arc<H2ConnEntry>, profile: &HaloProfile) {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let mut guard = self.entries.lock();
        guard.retain(|e| e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms));
        if guard.len() >= H2_POOL_WIDTH {
            if let Some((idx, _)) = guard.iter().enumerate().min_by_key(|(_, e)| {
                (
                    e.active.load(Relaxed) > 0,
                    e.last_used_ms.load(Relaxed),
                    u64::MAX - e.bytes.load(Relaxed),
                )
            }) {
                guard.remove(idx);
            }
        }
        guard.push(entry);
    }

    fn set_fast_lane(&self, entry: Arc<H2ConnEntry>) {
        let prev = self.fast_lane.lock().replace(entry);
        drop(prev);
    }

    fn drain_all(&self) {
        let entries = std::mem::take(&mut *self.entries.lock());
        for e in &entries {
            e.dead.store(true, Release);
        }
        drop(entries);
        let fast = self.fast_lane.lock().take();
        if let Some(e) = fast {
            e.dead.store(true, Release);
        }
    }

    fn evict(&self, entry: &Arc<H2ConnEntry>) {
        entry.dead.store(true, Release);
        self.entries.lock().retain(|e| !Arc::ptr_eq(e, entry));
        let mut f = self.fast_lane.lock();
        if f.as_ref().is_some_and(|e| Arc::ptr_eq(e, entry)) {
            *f = None;
        }
    }
}

struct TcpStandbyEntry {
    tls: RustlsRecordStream<BoxS>,
    ekm: [u8; 32],
    created_ms: u64,
    egress_gen: u64,
}

struct HaloTcpStandbyPool {
    entries: SyncMutex<VecDeque<TcpStandbyEntry>>,
    replenishing: Arc<AtomicBool>,
}

impl HaloTcpStandbyPool {
    fn new() -> Self {
        Self {
            entries: SyncMutex::new(VecDeque::with_capacity(TCP_STANDBY_MAX)),
            replenishing: Arc::new(AtomicBool::new(false)),
        }
    }

    fn take(&self) -> Option<(RustlsRecordStream<BoxS>, [u8; 32])> {
        let (now_ms, eg) = (mono_ms(), crate::dns::current_egress_generation());
        let mut g = self.entries.lock();
        while let Some(e) = g.pop_front() {
            if e.egress_gen == eg && now_ms.saturating_sub(e.created_ms) <= TCP_STANDBY_TTL_MS {
                return Some((e.tls, e.ekm));
            }
        }
        None
    }

    fn push(&self, entry: TcpStandbyEntry) {
        let (now_ms, eg) = (mono_ms(), crate::dns::current_egress_generation());
        let mut g = self.entries.lock();
        g.retain(|e| {
            e.egress_gen == eg && now_ms.saturating_sub(e.created_ms) <= TCP_STANDBY_TTL_MS
        });
        if g.len() < TCP_STANDBY_MAX {
            g.push_back(entry);
        }
    }

    fn len_live(&self) -> usize {
        let (now_ms, eg) = (mono_ms(), crate::dns::current_egress_generation());
        self.entries
            .lock()
            .iter()
            .filter(|e| {
                e.egress_gen == eg && now_ms.saturating_sub(e.created_ms) <= TCP_STANDBY_TTL_MS
            })
            .count()
    }

    fn has_any(&self) -> bool {
        !self.entries.lock().is_empty()
    }

    fn prune_idle(&self) -> usize {
        let (now_ms, eg) = (mono_ms(), crate::dns::current_egress_generation());
        let mut expired = Vec::new();
        let rem = {
            let mut g = self.entries.lock();
            let mut i = 0;
            while i < g.len() {
                if g[i].egress_gen == eg
                    && now_ms.saturating_sub(g[i].created_ms) <= TCP_STANDBY_TTL_MS
                {
                    i += 1;
                } else if let Some(e) = g.remove(i) {
                    expired.push(e);
                }
            }
            g.len()
        };
        drop(expired);
        rem
    }

    fn clear(&self) {
        let entries = std::mem::take(&mut *self.entries.lock());
        drop(entries);
    }
}

struct QuicStatsCursor {
    sampled_ms: u64,
    loss_base_sent: u64,
    loss_base_lost: u64,
    black_holes: u64,
    rx_base_ms: u64,
    rx_base_dgrams: u64,
    rx_base_acks: u64,
    tx_base_ms: u64,
    tx_base_bytes: u64,
    loss_base_rx_dgrams: u64,
}

impl QuicStatsCursor {
    fn new(now_ms: u64) -> Self {
        Self {
            sampled_ms: now_ms,
            loss_base_sent: 0,
            loss_base_lost: 0,
            black_holes: 0,
            rx_base_ms: now_ms,
            rx_base_dgrams: 0,
            rx_base_acks: 0,
            tx_base_ms: now_ms,
            tx_base_bytes: 0,
            loss_base_rx_dgrams: 0,
        }
    }
}

struct RecentPidSet {
    ring: [u16; 64],
    valid: u64,
    idx: usize,
}

impl RecentPidSet {
    fn new() -> Self {
        Self {
            ring: [0; 64],
            valid: 0,
            idx: 0,
        }
    }

    fn insert(&mut self, pid: u16) -> bool {
        for i in 0..64 {
            if (self.valid & (1u64 << i)) != 0 && self.ring[i] == pid {
                return false;
            }
        }
        self.ring[self.idx] = pid;
        self.valid |= 1u64 << self.idx;
        self.idx = (self.idx + 1) & 63;
        true
    }
}

struct DeliveredQuicUdp {
    aid: u16,
    addr: Option<TargetAddr>,
    payload: Bytes,
}

struct UdpPidLossTracker {
    inited: bool,
    max_pid: u16,
    bitmap: u64,
    span: u32,
    since_eval: u32,
    bad_windows: u8,
}

impl UdpPidLossTracker {
    fn new() -> Self {
        Self {
            inited: false,
            max_pid: 0,
            bitmap: 0,
            span: 0,
            since_eval: 0,
            bad_windows: 0,
        }
    }

    fn record(&mut self, pid: u16) -> Option<(u32, u32, u8)> {
        if !self.inited {
            self.inited = true;
            self.max_pid = pid;
            self.bitmap = 1;
            self.span = 1;
            self.since_eval = 0;
            self.bad_windows = 0;
            return None;
        }
        let diff = pid.wrapping_sub(self.max_pid) as i16;
        if diff == 0 {
            return None;
        }
        if diff > 0 {
            let shift = diff as u32;
            if shift >= 64 {
                self.max_pid = pid;
                self.bitmap = 1;
                self.span = 1;
                self.since_eval = 0;
                return None;
            }
            self.bitmap = (self.bitmap << shift) | 1;
            self.max_pid = pid;
            self.span = (self.span + shift).min(64);
            self.since_eval = self.since_eval.saturating_add(shift);
        } else {
            let back = (-diff) as u32;
            if back >= 64 {
                return None;
            }
            let bit = 1u64 << back;
            if (self.bitmap & bit) != 0 {
                return None;
            }
            self.bitmap |= bit;
            self.span = self.span.max(back + 1).min(64);
        }
        if self.span >= 16 + UDP_PID_REORDER_MARGIN && self.since_eval >= UDP_PID_EVAL_STEP {
            self.since_eval = 0;
            let matured_span = (self.span - UDP_PID_REORDER_MARGIN).min(60);
            let mask = (1u64 << matured_span) - 1;
            let seen = ((self.bitmap >> UDP_PID_REORDER_MARGIN) & mask).count_ones();
            let lost = matured_span.saturating_sub(seen);
            let loss_bps = (lost.saturating_mul(10_000)) / matured_span;
            if loss_bps >= 500 {
                self.bad_windows = self.bad_windows.saturating_add(1);
            } else if loss_bps < 300 {
                self.bad_windows = 0;
            }
            return Some((loss_bps, matured_span, self.bad_windows));
        }
        None
    }
}

struct UdpProbeLease {
    owner_id: u64,
    token: u64,
    deadline_ms: u64,
    owner: Weak<UdpRelayCore>,
    alive: Arc<AtomicBool>,
    canary_guard: Option<OwnedFlagGuard>,
}

struct QuicClientAuthGate {
    /// 0 = Pending, 1 = Verified, 2 = Rejected, 3 = Failed
    state: AtomicU8,
    notify: Notify,
}

impl QuicClientAuthGate {
    fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
            notify: Notify::new(),
        }
    }
}

struct HaloQuicExtra {
    conn_id: u64,
    ekm: [u8; 32],
    auth_gate: Arc<QuicClientAuthGate>,
    min_rtt_ms: AtomicU64,
    last_used_ms: AtomicU64,
    next_assoc: AtomicU16,
    active_streams: Arc<AtomicUsize>,
    bulk_streams: Arc<AtomicUsize>,
    draining: AtomicBool,
    udp_loss_degraded: Arc<AtomicBool>,
    udp_loss_epoch: Arc<AtomicU64>,
    next_probe_token: AtomicU64,
    udp_probe_lease: SyncMutex<Option<UdpProbeLease>>,
    udp_pid_reset_seq: Arc<AtomicU64>,
    udp_recovered_seq: Arc<AtomicU64>,
    udp_last_reprobe_ms: Arc<AtomicU64>,
    udp_demux: Arc<DashMap<u16, mpsc::Sender<DeliveredQuicUdp>>>,
    udp_queued_bytes: Arc<AtomicUsize>,
    stats_cursor: SyncMutex<QuicStatsCursor>,
    _ctrl_uni: Option<quinn::SendStream>,
    cancel: CancellationToken,
}

#[inline]
fn rtt_dur_ms(d: Duration) -> u64 {
    if d.is_zero() {
        0
    } else {
        (d.as_millis() as u64).max(1)
    }
}

#[inline]
fn conn_min_rtt_ro(c: &QuicConn<HaloQuicExtra>) -> u64 {
    let cached = c.extra.min_rtt_ms.load(Relaxed);
    if cached > 0 {
        cached
    } else {
        rtt_dur_ms(c.conn.stats().path.min_rtt)
    }
}

#[inline]
fn retire_quic_conn(c: &QuicConn<HaloQuicExtra>, reason: &[u8]) {
    c.extra.draining.store(true, Release);
    if c.extra.active_streams.load(Relaxed) == 0 && c.extra.udp_demux.is_empty() {
        c.conn.close(0u32.into(), reason);
    }
}

#[inline]
fn refresh_conn_min_rtt(c: &QuicConn<HaloQuicExtra>) -> u64 {
    let mut s_min = rtt_dur_ms(c.conn.stats().path.min_rtt);
    if s_min == 0 {
        s_min = rtt_dur_ms(c.conn.rtt());
    }
    if s_min > 0 {
        let prev = c.extra.min_rtt_ms.load(Relaxed);
        let next = if prev == 0 || s_min < prev {
            s_min
        } else {
            (prev.saturating_mul(7) + s_min.saturating_mul(3)) / 10
        };
        c.extra.min_rtt_ms.store(next, Relaxed);
    }
    c.extra.min_rtt_ms.load(Relaxed)
}

async fn wait_quic_auth_gate(
    st: &QuicConn<HaloQuicExtra>,
    timeout: Duration,
    shutdown: Option<&CancellationToken>,
) -> u8 {
    let cur = st.extra.auth_gate.state.load(Acquire);
    if cur != 0 {
        return cur;
    }
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);
    loop {
        let notif = st.extra.auth_gate.notify.notified();
        tokio::pin!(notif);
        notif.as_mut().enable();
        let s = st.extra.auth_gate.state.load(Acquire);
        if s != 0 {
            return s;
        }
        tokio::select! {
            biased;
            _ = st.extra.cancel.cancelled() => return st.extra.auth_gate.state.load(Acquire),
            _ = async {
                if let Some(sd) = shutdown {
                    sd.cancelled().await;
                }
            }, if shutdown.is_some() => return st.extra.auth_gate.state.load(Acquire),
            _ = &mut notif => {}
            _ = &mut deadline => return st.extra.auth_gate.state.load(Acquire),
        }
    }
}

async fn open_1rtt_quic_auth(
    conn: &quinn::Connection,
    mk: &[u8; 32],
    ekm: &[u8; 32],
    sni: &str,
    path: &str,
) -> Result<quinn::RecvStream> {
    let (mut asend, arecv) = conn.open_bi().await?;
    let _ = asend.set_priority(PRIORITY_LOW_LAT);
    let token = encode_auth_token(mk, ekm, false);
    let mut auth_buf = encode_h3_halo_headers(sni, path, &token);
    encode_plain_frame(&mut auth_buf, FLAG_FIN, FRAME_FIN, 0, &[]);
    asend.write_all(&auth_buf).await?;
    let _ = asend.finish();
    Ok(arecv)
}

impl Drop for HaloQuicExtra {
    fn drop(&mut self) {
        self.cancel.cancel();
        HaloTelemetry::global().carriers[CARRIER_QUIC]
            .active_conns
            .fetch_sub(1, Relaxed);
    }
}

impl HaloQuicExtra {
    fn alloc_assoc_id(&self) -> Option<u16> {
        for _ in 0..=u16::MAX {
            let aid = self.next_assoc.fetch_add(1, Relaxed);
            if aid != 0 && !self.udp_demux.contains_key(&aid) {
                return Some(aid);
            }
        }
        None
    }

    fn release_probe_lease(&self, owner_id: u64, token: u64) {
        if token == 0 {
            return;
        }
        let dropped = {
            let mut g = self.udp_probe_lease.lock();
            if g.as_ref()
                .is_some_and(|cur| cur.owner_id == owner_id && cur.token == token)
            {
                g.take()
            } else {
                None
            }
        };
        drop(dropped);
    }

    fn has_active_probe_lease(&self, owner_id: u64, token: u64, now_ms: u64) -> bool {
        if token == 0 {
            return false;
        }
        let g = self.udp_probe_lease.lock();
        g.as_ref().is_some_and(|cur| {
            cur.owner_id == owner_id && cur.token == token && now_ms < cur.deadline_ms
        })
    }

    fn other_probe_lease_active(&self, caller_id: u64, now_ms: u64) -> bool {
        let g = self.udp_probe_lease.lock();
        g.as_ref().is_some_and(|cur| {
            cur.owner_id != caller_id && now_ms < cur.deadline_ms && cur.alive.load(Acquire)
        })
    }
}

type QuicPick = (
    Arc<QuicConn<HaloQuicExtra>>,
    ActiveSlotGuard,
    usize,
    usize,
    usize,
);

struct HaloQuicPool {
    general: SyncMutex<Vec<(Arc<QuicConn<HaloQuicExtra>>, u64)>>,
    fast_lane: SyncMutex<Option<(Arc<QuicConn<HaloQuicExtra>>, u64)>>,
    idle_timeout_ms: u64,
    dialing: Arc<AtomicUsize>,
    fast_prewarming: Arc<AtomicBool>,
    bg_harvesting: Arc<AtomicBool>,
    ecmp_rerolls: AtomicU8,
    ecmp_rerolls_gen: AtomicU64,
    ecmp_rerolling: Arc<AtomicBool>,
    ecmp_swaps: AtomicU64,
    init_lock: Mutex<()>,
    fast_lock: Mutex<()>,
}

impl HaloQuicPool {
    fn new(idle_timeout_ms: u64) -> Self {
        Self {
            general: SyncMutex::new(Vec::with_capacity(QUIC_POOL_WIDTH)),
            fast_lane: SyncMutex::new(None),
            idle_timeout_ms,
            dialing: Arc::new(AtomicUsize::new(0)),
            fast_prewarming: Arc::new(AtomicBool::new(false)),
            bg_harvesting: Arc::new(AtomicBool::new(false)),
            ecmp_rerolls: AtomicU8::new(0),
            ecmp_rerolls_gen: AtomicU64::new(crate::dns::current_egress_generation()),
            ecmp_rerolling: Arc::new(AtomicBool::new(false)),
            ecmp_swaps: AtomicU64::new(0),
            init_lock: Mutex::new(()),
            fast_lock: Mutex::new(()),
        }
    }

    #[inline]
    fn is_live_with(
        &self,
        entry: &(Arc<QuicConn<HaloQuicExtra>>, u64),
        gen: u64,
        now_ms: u64,
    ) -> bool {
        let ex = &entry.0.extra;
        let idle_ok = ex.active_streams.load(Relaxed) > 0
            || !ex.udp_demux.is_empty()
            || now_ms.saturating_sub(ex.last_used_ms.load(Relaxed)) <= self.idle_timeout_ms;
        !ex.draining.load(Acquire)
            && entry.1 == gen
            && entry.0.conn.close_reason().is_none()
            && idle_ok
    }

    fn has_any(&self) -> bool {
        !self.general.lock().is_empty() || self.fast_lane.lock().is_some()
    }

    fn prune_idle(&self) -> usize {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut expired = Vec::new();
        let rem_gen = {
            let mut g = self.general.lock();
            let mut i = 0;
            while i < g.len() {
                if self.is_live_with(&g[i], gen, now_ms) {
                    i += 1;
                } else {
                    expired.push(g.swap_remove(i));
                }
            }
            g.len()
        };
        let rem_fast = {
            let mut f = self.fast_lane.lock();
            if f.as_ref()
                .is_some_and(|e| !self.is_live_with(e, gen, now_ms))
            {
                if let Some(e) = f.take() {
                    expired.push(e);
                }
                0
            } else {
                usize::from(f.is_some())
            }
        };
        for (c, _) in &expired {
            retire_quic_conn(c, b"idle");
        }
        drop(expired);
        rem_gen + rem_fast
    }

    fn has_live_general(&self) -> bool {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut g = self.general.lock();
        g.retain(|e| self.is_live_with(e, gen, now_ms));
        !g.is_empty()
    }

    fn all_general_bulk(&self) -> bool {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut g = self.general.lock();
        g.retain(|e| self.is_live_with(e, gen, now_ms));
        !g.is_empty()
            && g.iter()
                .all(|(c, _)| c.extra.bulk_streams.load(Relaxed) > 0)
    }

    fn snapshot_live_conns(&self) -> Vec<Arc<QuicConn<HaloQuicExtra>>> {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut out = Vec::with_capacity(QUIC_POOL_WIDTH + 1);
        {
            let mut g = self.general.lock();
            g.retain(|e| self.is_live_with(e, gen, now_ms));
            for (c, _) in g.iter() {
                out.push(c.clone());
            }
        }
        {
            let mut f = self.fast_lane.lock();
            if let Some(e) = f.as_ref() {
                if self.is_live_with(e, gen, now_ms) {
                    out.push(e.0.clone());
                } else {
                    *f = None;
                }
            }
        }
        out
    }

    fn drain_all(&self) {
        let gen_conns: Vec<_> = std::mem::take(&mut *self.general.lock());
        for (c, _) in gen_conns {
            retire_quic_conn(&c, b"demote");
        }
        let fast = self.fast_lane.lock().take();
        if let Some((c, _)) = fast {
            retire_quic_conn(&c, b"demote");
        }
    }

    fn maybe_promote_fastest_to_fast_lane(&self) {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut g = self.general.lock();
        g.retain(|e| self.is_live_with(e, gen, now_ms));
        if g.is_empty() {
            return;
        }
        let mut f = self.fast_lane.lock();
        let Some(fe) = f.as_ref() else {
            return;
        };
        if !self.is_live_with(fe, gen, now_ms) {
            *f = None;
            return;
        }
        if fe.0.extra.bulk_streams.load(Acquire) != 0 {
            return;
        }
        let fast_rtt = refresh_conn_min_rtt(&fe.0);
        if fast_rtt == 0 {
            return;
        }
        let mut best_idx: Option<(usize, u64)> = None;
        for (idx, (c, _)) in g.iter().enumerate() {
            if c.extra.bulk_streams.load(Acquire) != 0 {
                continue;
            }
            let r = refresh_conn_min_rtt(c);
            if r > 0 && fast_rtt >= r.saturating_add(10) && best_idx.is_none_or(|(_, br)| r < br) {
                best_idx = Some((idx, r));
            }
        }
        if let Some((idx, _)) = best_idx {
            if let Some(old_fast) = f.take() {
                let faster = std::mem::replace(&mut g[idx], old_fast);
                *f = Some(faster);
                self.ecmp_swaps.fetch_add(1, Relaxed);
            }
        }
    }

    fn find_slow_ecmp_candidate(&self) -> Option<(u64, u64, bool)> {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut g = self.general.lock();
        g.retain(|e| self.is_live_with(e, gen, now_ms));
        let mut f = self.fast_lane.lock();
        if f.as_ref()
            .is_some_and(|e| !self.is_live_with(e, gen, now_ms))
        {
            *f = None;
        }
        let mut best_rtt = u64::MAX;
        if let Some((c, _)) = f.as_ref() {
            let r = refresh_conn_min_rtt(c);
            if r > 0 && r < best_rtt {
                best_rtt = r;
            }
        }
        for (c, _) in g.iter() {
            let r = refresh_conn_min_rtt(c);
            if r > 0 && r < best_rtt {
                best_rtt = r;
            }
        }
        if best_rtt == u64::MAX {
            return None;
        }
        let min_slow = if best_rtt < 5 {
            30
        } else {
            best_rtt
                .saturating_add(12)
                .max(best_rtt.saturating_mul(5) / 4)
        };
        if let Some((c, _)) = f.as_ref() {
            if c.extra.bulk_streams.load(Acquire) == 0 {
                let r = c.extra.min_rtt_ms.load(Relaxed);
                if r >= min_slow {
                    return Some((c.extra.conn_id, r, true));
                }
            }
        }
        let mut slowest: Option<(u64, u64)> = None;
        for (c, _) in g.iter() {
            if c.extra.bulk_streams.load(Acquire) != 0 {
                continue;
            }
            let r = c.extra.min_rtt_ms.load(Relaxed);
            if r >= min_slow && slowest.is_none_or(|(_, sr)| r > sr) {
                slowest = Some((c.extra.conn_id, r));
            }
        }
        slowest.map(|(id, r)| (id, r, false))
    }

    fn replace_slow_conn(
        &self,
        old_id: u64,
        is_fast_lane: bool,
        fresh: Arc<QuicConn<HaloQuicExtra>>,
        gen: u64,
    ) -> bool {
        let evicted = {
            let mut g = self.general.lock();
            let mut f = self.fast_lane.lock();
            if is_fast_lane {
                if f.as_ref().is_some_and(|(c, _)| c.extra.conn_id == old_id) {
                    f.replace((fresh, gen))
                } else if let Some(idx) = g.iter().position(|(c, _)| c.extra.conn_id == old_id) {
                    Some(std::mem::replace(&mut g[idx], (fresh, gen)))
                } else {
                    None
                }
            } else if let Some(idx) = g.iter().position(|(c, _)| c.extra.conn_id == old_id) {
                Some(std::mem::replace(&mut g[idx], (fresh, gen)))
            } else if f.as_ref().is_some_and(|(c, _)| c.extra.conn_id == old_id) {
                f.replace((fresh, gen))
            } else {
                None
            }
        };
        if let Some((old, _)) = evicted {
            retire_quic_conn(&old, b"ecmp-reroll");
            self.ecmp_swaps.fetch_add(1, Relaxed);
            true
        } else {
            false
        }
    }

    fn pick_general(&self) -> Option<QuicPick> {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut g = self.general.lock();
        g.retain(|e| self.is_live_with(e, gen, now_ms));
        let len = g.len();
        if len == 0 {
            return None;
        }
        let mut best_rtt = u64::MAX;
        for (c, _) in g.iter() {
            let r = refresh_conn_min_rtt(c);
            if r > 0 && r < best_rtt {
                best_rtt = r;
            }
        }
        {
            let mut f = self.fast_lane.lock();
            if let Some(e) = f.as_ref() {
                if self.is_live_with(e, gen, now_ms) {
                    let r = refresh_conn_min_rtt(&e.0);
                    if r > 0 && r < best_rtt {
                        best_rtt = r;
                    }
                } else {
                    *f = None;
                }
            }
        }
        let best_rtt = if best_rtt == u64::MAX { 0 } else { best_rtt };
        let best = g
            .iter()
            .min_by_key(|(c, _)| {
                let bulk = c.extra.bulk_streams.load(Relaxed);
                let active = c.extra.active_streams.load(Relaxed);
                let rtt = c.extra.min_rtt_ms.load(Relaxed);
                let rtt_pen = if best_rtt > 0 && rtt > best_rtt.saturating_add(10) {
                    ((rtt - best_rtt) / 10) as usize * 2
                } else {
                    0
                };
                let eff_active = active.saturating_add(rtt_pen);
                let rtt_bucket = if rtt == 0 { u64::MAX / 2 } else { rtt / 4 };
                (bulk, eff_active, rtt_bucket)
            })
            .map(|(c, _)| c.clone())?;
        best.extra.last_used_ms.store(now_ms, Relaxed);
        let bulk = best.extra.bulk_streams.load(Relaxed);
        let active = best.extra.active_streams.load(Relaxed);
        let slot = ActiveSlotGuard::claim(best.extra.active_streams.clone());
        Some((best, slot, len, bulk, active))
    }

    fn rotate_poisoned_fast_lane(
        &self,
        e: (Arc<QuicConn<HaloQuicExtra>>, u64),
        gen: u64,
        now_ms: u64,
    ) {
        let replaced = {
            let mut g = self.general.lock();
            g.retain(|x| self.is_live_with(x, gen, now_ms));
            if g.len() < QUIC_POOL_WIDTH {
                g.push(e);
                None
            } else if let Some(idx) = g.iter().position(|(c, _)| {
                c.extra.active_streams.load(Relaxed) == 0
                    && c.extra.bulk_streams.load(Relaxed) == 0
                    && c.extra.udp_demux.is_empty()
            }) {
                Some(std::mem::replace(&mut g[idx], e))
            } else {
                Some(e)
            }
        };
        if let Some((c, _)) = replaced {
            retire_quic_conn(&c, b"evict");
        }
    }

    fn has_clean_fast_lane(&self) -> bool {
        self.maybe_promote_fastest_to_fast_lane();
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let poisoned = {
            let mut f = self.fast_lane.lock();
            if let Some(e) = f.as_ref() {
                if self.is_live_with(e, gen, now_ms) {
                    if e.0.extra.bulk_streams.load(Acquire) == 0 {
                        return true;
                    }
                    f.take()
                } else {
                    *f = None;
                    None
                }
            } else {
                None
            }
        };
        if let Some(e) = poisoned {
            self.rotate_poisoned_fast_lane(e, gen, now_ms);
        }
        false
    }

    fn pick_fast_lane(&self) -> Option<(Arc<QuicConn<HaloQuicExtra>>, ActiveSlotGuard)> {
        self.maybe_promote_fastest_to_fast_lane();
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let poisoned = {
            let mut f = self.fast_lane.lock();
            if let Some(e) = f.as_ref() {
                if self.is_live_with(e, gen, now_ms) {
                    if e.0.extra.bulk_streams.load(Acquire) == 0 {
                        e.0.extra.last_used_ms.store(now_ms, Relaxed);
                        let slot = ActiveSlotGuard::claim(e.0.extra.active_streams.clone());
                        return Some((e.0.clone(), slot));
                    }
                    f.take()
                } else {
                    *f = None;
                    None
                }
            } else {
                None
            }
        };
        if let Some(e) = poisoned {
            self.rotate_poisoned_fast_lane(e, gen, now_ms);
        }
        None
    }

    fn stats(&self) -> (usize, bool, usize, usize, u64, u64) {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let (g_len, mut active, mut bulk, mut best_rtt) = {
            let g = self.general.lock();
            let mut len = 0usize;
            let mut act = 0usize;
            let mut blk = 0usize;
            let mut best = u64::MAX;
            for (c, _) in g.iter().filter(|e| self.is_live_with(e, gen, now_ms)) {
                len += 1;
                act += c.extra.active_streams.load(Relaxed);
                blk += c.extra.bulk_streams.load(Relaxed);
                let r = conn_min_rtt_ro(c);
                if r > 0 && r < best {
                    best = r;
                }
            }
            (len, act, blk, best)
        };
        let (has_fast, fast_rtt) = {
            let f = self.fast_lane.lock();
            if let Some((c, _)) = f.as_ref().filter(|e| self.is_live_with(e, gen, now_ms)) {
                active += c.extra.active_streams.load(Relaxed);
                bulk += c.extra.bulk_streams.load(Relaxed);
                let r = conn_min_rtt_ro(c);
                if r > 0 && r < best_rtt {
                    best_rtt = r;
                }
                (true, r)
            } else {
                (false, 0)
            }
        };
        let best_rtt_ms = if best_rtt == u64::MAX { 0 } else { best_rtt };
        (g_len, has_fast, active, bulk, best_rtt_ms, fast_rtt)
    }

    fn try_claim_scale_slot(&self, live_len: usize) -> Option<OwnedDialSlotGuard> {
        try_claim_slot(&self.dialing, live_len, QUIC_POOL_WIDTH)
    }

    fn push_general(&self, st: Arc<QuicConn<HaloQuicExtra>>, gen: u64) {
        let now_ms = mono_ms();
        let evicted = {
            let mut g = self.general.lock();
            g.retain(|e| self.is_live_with(e, gen, now_ms));
            let ev = if g.len() >= QUIC_POOL_WIDTH {
                let idx = g
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, (c, _))| {
                        (
                            c.extra.active_streams.load(Relaxed) > 0
                                || !c.extra.udp_demux.is_empty(),
                            c.extra.last_used_ms.load(Relaxed),
                        )
                    })
                    .map(|(idx, _)| idx);
                idx.map(|i| g.remove(i))
            } else {
                None
            };
            g.push((st, gen));
            ev
        };
        if let Some((c, _)) = evicted {
            retire_quic_conn(&c, b"evict");
        }
    }

    fn set_fast_lane(&self, st: Arc<QuicConn<HaloQuicExtra>>, gen: u64) {
        let prev = self.fast_lane.lock().replace((st, gen));
        if let Some((old, _)) = prev {
            retire_quic_conn(&old, b"evict");
        }
    }

    fn invalidate(&self, st: &Arc<QuicConn<HaloQuicExtra>>) {
        self.general.lock().retain(|(c, _)| !Arc::ptr_eq(c, st));
        {
            let mut f = self.fast_lane.lock();
            if f.as_ref().is_some_and(|(c, _)| Arc::ptr_eq(c, st)) {
                *f = None;
            }
        }
        st.conn.close(0u32.into(), b"evict");
    }

    fn evict_by_stable_id(&self, stable_id: usize) {
        self.general
            .lock()
            .retain(|(c, _)| c.conn.stable_id() != stable_id);
        let mut f = self.fast_lane.lock();
        if f.as_ref()
            .is_some_and(|(c, _)| c.conn.stable_id() == stable_id)
        {
            *f = None;
        }
    }
}

struct QuicHealthMonitor {
    egress_gen: AtomicU64,
    /// 0 = Healthy, 1 = Suspect, 2 = Demoted
    state: AtomicU8,
    demote_until_ms: AtomicU64,
    demote_level: AtomicU32,
    cooldown_until_ms: AtomicU64,
    consec_fails: AtomicU32,
    canary_in_flight: Arc<AtomicBool>,
    tx_loss_windows: AtomicU32,
    rtt_bloat_windows: AtomicU32,
    high_ttfb_streams: AtomicU32,
    bulk_stall_windows: AtomicU32,
    last_strike_ms: AtomicU64,
    min_rtt_ms: AtomicU64,
    last_tx_loss_bps: AtomicU32,
    last_udp_loss_bps: AtomicU32,
    last_ack_ratio_pct: AtomicU32,
    cooldown_override_ms: Option<u64>,
    fixed_policy: bool,
    pool: Arc<HaloQuicPool>,
    demote_reason: SyncMutex<&'static str>,
}

impl QuicHealthMonitor {
    fn new(pool: Arc<HaloQuicPool>, cooldown_override_ms: Option<u64>, fixed_policy: bool) -> Self {
        Self {
            egress_gen: AtomicU64::new(crate::dns::current_egress_generation()),
            state: AtomicU8::new(0),
            demote_until_ms: AtomicU64::new(0),
            demote_level: AtomicU32::new(0),
            cooldown_until_ms: AtomicU64::new(0),
            consec_fails: AtomicU32::new(0),
            canary_in_flight: Arc::new(AtomicBool::new(false)),
            tx_loss_windows: AtomicU32::new(0),
            rtt_bloat_windows: AtomicU32::new(0),
            high_ttfb_streams: AtomicU32::new(0),
            bulk_stall_windows: AtomicU32::new(0),
            last_strike_ms: AtomicU64::new(0),
            min_rtt_ms: AtomicU64::new(0),
            last_tx_loss_bps: AtomicU32::new(0),
            last_udp_loss_bps: AtomicU32::new(0),
            last_ack_ratio_pct: AtomicU32::new(0),
            cooldown_override_ms,
            fixed_policy,
            pool,
            demote_reason: SyncMutex::new("none"),
        }
    }

    #[inline]
    fn sync_egress(&self) {
        let eg = crate::dns::current_egress_generation();
        if self.egress_gen.load(Acquire) != eg && self.egress_gen.swap(eg, AcqRel) != eg {
            self.state.store(0, Release);
            self.demote_until_ms.store(0, Release);
            self.demote_level.store(0, Release);
            self.cooldown_until_ms.store(0, Release);
            self.consec_fails.store(0, Relaxed);
            self.canary_in_flight.store(false, Release);
            self.tx_loss_windows.store(0, Relaxed);
            self.rtt_bloat_windows.store(0, Relaxed);
            self.high_ttfb_streams.store(0, Relaxed);
            self.bulk_stall_windows.store(0, Relaxed);
            self.last_strike_ms.store(0, Relaxed);
            self.min_rtt_ms.store(0, Relaxed);
            self.last_tx_loss_bps.store(0, Relaxed);
            self.last_udp_loss_bps.store(0, Relaxed);
            self.last_ack_ratio_pct.store(0, Relaxed);
            *self.demote_reason.lock() = "none";
        }
    }

    #[inline]
    fn decay_stale_strikes(&self, now_ms: u64) {
        let prev = self.last_strike_ms.load(Relaxed);
        if prev > 0 && now_ms.saturating_sub(prev) > QUIC_STRIKE_DECAY_MS {
            self.tx_loss_windows.store(0, Relaxed);
            self.rtt_bloat_windows.store(0, Relaxed);
            self.high_ttfb_streams.store(0, Relaxed);
            self.bulk_stall_windows.store(0, Relaxed);
            let _ = self.state.compare_exchange(1, 0, AcqRel, Acquire);
        }
    }

    #[inline]
    fn mark_suspect(&self, now_ms: u64, reason: &'static str) {
        self.sync_egress();
        self.last_strike_ms.store(now_ms, Relaxed);
        if self.state.compare_exchange(0, 1, AcqRel, Acquire).is_ok() {
            *self.demote_reason.lock() = reason;
        }
    }

    fn demote(&self, reason: &'static str) {
        self.sync_egress();
        let now_ms = mono_ms();
        let prev_state = self.state.swap(2, AcqRel);
        let prev_until = self.demote_until_ms.load(Acquire);
        if prev_state != 2 || now_ms >= prev_until {
            let lvl = self.demote_level.fetch_add(1, AcqRel);
            let cd = if let Some(ov) = self.cooldown_override_ms {
                ov
            } else if self.fixed_policy {
                QUIC_COOLDOWN_MS
            } else {
                match lvl {
                    0 => 30_000,
                    1 => 60_000,
                    2 => 120_000,
                    _ => QUIC_DEMOTE_MAX_MS,
                }
            };
            self.demote_until_ms.store(now_ms + cd, Release);
            HaloTelemetry::global().carriers[CARRIER_QUIC].record_fail(HaloFailKind::Degraded);
        }
        self.last_strike_ms.store(now_ms, Relaxed);
        *self.demote_reason.lock() = reason;
        self.pool.drain_all();
    }

    fn promote_healthy(&self) {
        self.sync_egress();
        self.state.store(0, Release);
        self.demote_until_ms.store(0, Release);
        self.demote_level.store(0, Release);
        self.cooldown_until_ms.store(0, Release);
        self.consec_fails.store(0, Relaxed);
        self.tx_loss_windows.store(0, Relaxed);
        self.rtt_bloat_windows.store(0, Relaxed);
        self.high_ttfb_streams.store(0, Relaxed);
        self.bulk_stall_windows.store(0, Relaxed);
        *self.demote_reason.lock() = "none";
    }

    #[inline]
    fn note_dial_success(&self) {
        self.sync_egress();
        self.consec_fails.store(0, Relaxed);
        self.cooldown_until_ms.store(0, Release);
    }

    #[inline]
    fn note_dial_cooldown(&self, kind: HaloFailKind) {
        self.sync_egress();
        let fails = self.consec_fails.fetch_add(1, AcqRel) + 1;
        HaloTelemetry::global().carriers[CARRIER_QUIC].record_fail(kind);
        let cd = if let Some(ov) = self.cooldown_override_ms {
            ov
        } else if self.fixed_policy {
            QUIC_COOLDOWN_MS
        } else if kind == HaloFailKind::SlowRace {
            10_000
        } else {
            (15_000u64.saturating_mul(1u64 << fails.saturating_sub(1).min(3))).min(120_000)
        };
        self.cooldown_until_ms.store(mono_ms() + cd, Release);
    }

    #[inline]
    fn in_dial_cooldown(&self) -> bool {
        self.sync_egress();
        mono_ms() < self.cooldown_until_ms.load(Acquire)
    }

    #[inline]
    fn is_demoted(&self) -> bool {
        self.sync_egress();
        self.state.load(Acquire) == 2 && mono_ms() < self.demote_until_ms.load(Acquire)
    }

    #[inline]
    fn allows_new_quic(&self) -> bool {
        !self.is_demoted() && !self.in_dial_cooldown()
    }

    #[inline]
    fn is_suspect(&self) -> bool {
        self.sync_egress();
        if self.state.load(Acquire) != 1 {
            return false;
        }
        let now_ms = mono_ms();
        if now_ms.saturating_sub(self.last_strike_ms.load(Relaxed)) > QUIC_STRIKE_DECAY_MS {
            self.decay_stale_strikes(now_ms);
            return false;
        }
        true
    }

    #[inline]
    fn is_suspect_or_demoted(&self) -> bool {
        self.is_demoted() || self.is_suspect()
    }

    #[inline]
    fn needs_canary(&self) -> bool {
        self.sync_egress();
        self.state.load(Acquire) == 2 && mono_ms() >= self.demote_until_ms.load(Acquire)
    }

    #[inline]
    fn try_claim_canary(&self) -> Option<OwnedFlagGuard> {
        self.canary_in_flight
            .compare_exchange(false, true, AcqRel, Acquire)
            .ok()
            .map(|_| OwnedFlagGuard(self.canary_in_flight.clone()))
    }

    #[inline]
    fn state_str_ro(&self, now_ms: u64, eg: u64) -> &'static str {
        if self.egress_gen.load(Acquire) != eg {
            return "healthy";
        }
        match self.state.load(Acquire) {
            2 if now_ms < self.demote_until_ms.load(Acquire) => "demoted",
            1 if {
                let prev = self.last_strike_ms.load(Relaxed);
                prev == 0 || now_ms.saturating_sub(prev) <= QUIC_STRIKE_DECAY_MS
            } =>
            {
                "suspect"
            }
            _ => "healthy",
        }
    }

    #[inline]
    fn reason_str_ro(&self, eg: u64) -> &'static str {
        if self.egress_gen.load(Acquire) != eg {
            "none"
        } else {
            *self.demote_reason.lock()
        }
    }

    #[inline]
    fn cooldown_rem_ms_ro(&self, now_ms: u64, eg: u64) -> u64 {
        if self.egress_gen.load(Acquire) != eg {
            return 0;
        }
        let demote_rem = if self.state.load(Acquire) == 2 {
            self.demote_until_ms.load(Acquire).saturating_sub(now_ms)
        } else {
            0
        };
        let dial_rem = self.cooldown_until_ms.load(Acquire).saturating_sub(now_ms);
        demote_rem.max(dial_rem)
    }

    #[inline]
    fn consec_fails_ro(&self, eg: u64) -> u32 {
        if self.egress_gen.load(Acquire) != eg {
            0
        } else {
            self.consec_fails.load(Relaxed)
        }
    }

    #[inline]
    fn tx_loss_bps_ro(&self, eg: u64) -> u32 {
        if self.egress_gen.load(Acquire) != eg {
            0
        } else {
            self.last_tx_loss_bps.load(Relaxed)
        }
    }

    #[inline]
    fn udp_loss_bps_ro(&self, eg: u64) -> u32 {
        if self.egress_gen.load(Acquire) != eg {
            0
        } else {
            self.last_udp_loss_bps.load(Relaxed)
        }
    }

    fn sample_conn(&self, st: &QuicConn<HaloQuicExtra>) {
        self.sync_egress();
        let now_ms = mono_ms();
        let s = st.conn.stats();
        let (d_bh, tx_loss_opt, ack_pct_opt) = {
            let mut cur = st.extra.stats_cursor.lock();
            if now_ms.saturating_sub(cur.sampled_ms) < QUIC_STATS_SAMPLE_MS {
                return;
            }
            cur.sampled_ms = now_ms;
            let d_bh = s.path.black_holes_detected.saturating_sub(cur.black_holes);
            cur.black_holes = s.path.black_holes_detected;

            let d_sent = s.path.sent_packets.saturating_sub(cur.loss_base_sent);
            let tx_loss_opt = if d_sent >= 20 {
                let d_lost = s.path.lost_packets.saturating_sub(cur.loss_base_lost);
                let tx_dt_ms = now_ms.saturating_sub(cur.tx_base_ms).max(1);
                let d_tx_bytes = s.udp_tx.bytes.saturating_sub(cur.tx_base_bytes);
                let d_rx_since_loss = s.udp_rx.datagrams.saturating_sub(cur.loss_base_rx_dgrams);
                cur.loss_base_sent = s.path.sent_packets;
                cur.loss_base_lost = s.path.lost_packets;
                cur.tx_base_ms = now_ms;
                cur.tx_base_bytes = s.udp_tx.bytes;
                cur.loss_base_rx_dgrams = s.udp_rx.datagrams;
                let loss_bps = ((d_lost.saturating_mul(10_000)) / d_sent).min(10_000) as u32;
                let tx_kbps = d_tx_bytes.saturating_mul(8) / tx_dt_ms;
                Some((loss_bps, tx_kbps, d_rx_since_loss))
            } else {
                None
            };

            let d_rx = s.udp_rx.datagrams.saturating_sub(cur.rx_base_dgrams);
            let rx_dt = now_ms.saturating_sub(cur.rx_base_ms);
            let ack_pct_opt = if d_rx >= 32 && rx_dt <= 1_000 {
                let d_acks = s.frame_tx.acks.saturating_sub(cur.rx_base_acks);
                cur.rx_base_ms = now_ms;
                cur.rx_base_dgrams = s.udp_rx.datagrams;
                cur.rx_base_acks = s.frame_tx.acks;
                Some(((d_acks.saturating_mul(100)) / d_rx).min(200) as u32)
            } else if rx_dt > 1_000 {
                cur.rx_base_ms = now_ms;
                cur.rx_base_dgrams = s.udp_rx.datagrams;
                cur.rx_base_acks = s.frame_tx.acks;
                None
            } else {
                None
            };
            (d_bh, tx_loss_opt, ack_pct_opt)
        };

        let min_ms = s.path.min_rtt.as_millis() as u64;
        let _ = refresh_conn_min_rtt(st);
        if min_ms > 0 {
            let prev = self.min_rtt_ms.load(Relaxed);
            if prev == 0 || min_ms < prev {
                self.min_rtt_ms.store(min_ms, Relaxed);
            } else {
                self.min_rtt_ms.store(
                    (prev.saturating_mul(7) + min_ms.saturating_mul(3)) / 10,
                    Relaxed,
                );
            }
        }
        if let Some(ap) = ack_pct_opt {
            self.last_ack_ratio_pct.store(ap, Relaxed);
        }
        if d_bh > 0 {
            self.demote("quic-blackhole");
            return;
        }
        if let Some((loss_bps, tx_kbps, d_rx_since_loss)) = tx_loss_opt {
            self.last_tx_loss_bps.store(loss_bps, Relaxed);
            let uplink_policer_saturated = tx_kbps >= 3_000
                && d_rx_since_loss > 0
                && d_bh == 0
                && self.last_udp_loss_bps.load(Relaxed) < 1_000;
            if loss_bps < 200 {
                self.tx_loss_windows.store(0, Relaxed);
            } else if !uplink_policer_saturated {
                if loss_bps >= 1_000 {
                    self.demote("quic-tx-loss-severe");
                    return;
                } else if loss_bps >= 400 {
                    self.decay_stale_strikes(now_ms);
                    self.last_strike_ms.store(now_ms, Relaxed);
                    let w = self.tx_loss_windows.fetch_add(1, AcqRel) + 1;
                    if w >= 2 {
                        self.demote("quic-tx-loss-sustained");
                        return;
                    }
                    self.mark_suspect(now_ms, "quic-tx-loss-suspect");
                }
            }
        }
        let rtt_ms = s.path.rtt.as_millis() as u64;
        if min_ms >= 5
            && rtt_ms >= (min_ms.saturating_mul(5)) / 2
            && rtt_ms.saturating_sub(min_ms) >= 120
        {
            self.decay_stale_strikes(now_ms);
            self.last_strike_ms.store(now_ms, Relaxed);
            let w = self.rtt_bloat_windows.fetch_add(1, AcqRel) + 1;
            if w >= 2 {
                self.demote("quic-rtt-bloat");
            } else {
                self.mark_suspect(now_ms, "quic-rtt-bloat-suspect");
            }
        } else if min_ms >= 5 && rtt_ms < min_ms.saturating_mul(2) {
            self.rtt_bloat_windows.store(0, Relaxed);
        }
    }

    fn record_first_rx(&self, ttfb_ms: u64) {
        self.sync_egress();
        let min_rtt = self.min_rtt_ms.load(Relaxed);
        if min_rtt == 0 {
            return;
        }
        let thresh = if min_rtt >= 150 {
            min_rtt.saturating_mul(3) + 180
        } else {
            (min_rtt.saturating_mul(5) / 2 + 80).max(300)
        };
        if ttfb_ms >= thresh {
            let now_ms = mono_ms();
            self.decay_stale_strikes(now_ms);
            self.last_strike_ms.store(now_ms, Relaxed);
            let n = self.high_ttfb_streams.fetch_add(1, AcqRel) + 1;
            let need = if min_rtt >= 150 { 3 } else { 2 };
            if n >= need {
                self.demote("quic-high-ttfb");
            } else {
                self.mark_suspect(now_ms, "quic-high-ttfb-suspect");
            }
        } else if ttfb_ms < min_rtt.saturating_mul(2) + 40 {
            let mut cur = self.high_ttfb_streams.load(Relaxed);
            while cur > 0 {
                match self
                    .high_ttfb_streams
                    .compare_exchange_weak(cur, cur - 1, Relaxed, Relaxed)
                {
                    Ok(_) => break,
                    Err(v) => cur = v,
                }
            }
        }
    }

    fn record_bulk_sample(&self, rx_bytes: u64, elapsed_ms: u64, max_rx_gap_ms: u64) {
        self.sync_egress();
        let mbps_x10 = rx_bytes.saturating_mul(8) / (elapsed_ms.max(1).saturating_mul(100));
        if mbps_x10 >= 200 {
            self.bulk_stall_windows.store(0, Relaxed);
            return;
        }
        let min_rtt = self.min_rtt_ms.load(Relaxed);
        let gap_thresh = (min_rtt.saturating_mul(3) / 2).max(100);
        let tx_loss_bps = self.last_tx_loss_bps.load(Relaxed);
        let udp_loss_bps = self.last_udp_loss_bps.load(Relaxed);
        if tx_loss_bps >= 400 && udp_loss_bps >= 800 {
            self.demote("quic-bulk-collapse");
        } else if max_rx_gap_ms >= gap_thresh {
            let clean_loss = tx_loss_bps < 100 && udp_loss_bps < 200;
            if clean_loss && max_rx_gap_ms > 2_000 {
                return;
            }
            let now_ms = mono_ms();
            self.decay_stale_strikes(now_ms);
            self.last_strike_ms.store(now_ms, Relaxed);
            let w = self.bulk_stall_windows.fetch_add(1, AcqRel) + 1;
            let need = if clean_loss { 3 } else { 2 };
            if w >= need {
                self.demote("quic-bulk-stall");
            } else {
                self.mark_suspect(now_ms, "quic-bulk-stall-suspect");
            }
        }
    }

    fn record_udp_pid_loss(&self, loss_bps: u32, span: u32, auto_demote: bool) {
        self.last_udp_loss_bps.store(loss_bps, Relaxed);
        if auto_demote && span >= 16 && loss_bps >= 1_200 {
            self.demote("quic-udp-pid-loss");
        }
    }
}

struct QuicConnHealthSink {
    health: Arc<QuicHealthMonitor>,
    conn: Arc<QuicConn<HaloQuicExtra>>,
    opened_with_bulk: bool,
}

impl QuicStreamHealthSink for QuicConnHealthSink {
    fn on_first_rx(&self, ttfb_ms: u64) {
        self.health.sample_conn(&self.conn);
        if !self.opened_with_bulk && self.conn.extra.bulk_streams.load(Relaxed) == 0 {
            self.health.record_first_rx(ttfb_ms);
        }
    }

    fn on_bulk_sample(&self, rx_bytes: u64, elapsed_ms: u64, max_rx_gap_ms: u64) {
        self.health.sample_conn(&self.conn);
        self.health
            .record_bulk_sample(rx_bytes, elapsed_ms, max_rx_gap_ms);
    }
}

const UDP_TARGET_IDLE_RESEND_MS: u64 = 30_000;
const UDP_FALLBACK_AID_IDLE_MS: u64 = 60_000;

struct HaloQuicUdpRelay {
    conn: Arc<QuicConn<HaloQuicExtra>>,
    fallback_aid: u16,
    addr_refresh_ms: u64,
    targets: SyncMutex<HashMap<TargetAddr, (u16, u8, u64, u64)>>,
    assoc_targets: Arc<DashMap<u16, (TargetAddr, AtomicU64)>>,
    rx_tx: mpsc::Sender<DeliveredQuicUdp>,
    rx_chan: Mutex<mpsc::Receiver<DeliveredQuicUdp>>,
    next_pid: AtomicU16,
    _sess: UdpSessionActiveGuard,
}

impl Drop for HaloQuicUdpRelay {
    fn drop(&mut self) {
        self.conn.extra.udp_demux.remove(&self.fallback_aid);
        self.conn
            .extra
            .udp_demux
            .remove_if(&0, |_, tx| tx.same_channel(&self.rx_tx));
        for entry in self.assoc_targets.iter() {
            self.conn.extra.udp_demux.remove(entry.key());
        }
        let mut drained = 0usize;
        while let Ok(pkt) = self.rx_chan.get_mut().try_recv() {
            drained += pkt.payload.len();
        }
        if drained > 0 {
            self.conn.extra.udp_queued_bytes.fetch_sub(drained, Relaxed);
            HaloTelemetry::global()
                .udp_queued_bytes
                .fetch_sub(drained as u64, Relaxed);
        }
    }
}

impl HaloQuicUdpRelay {
    #[inline]
    fn is_dead(&self) -> bool {
        is_quic_conn_dead(&self.conn)
    }

    fn drain_queued_on_close(&self) {
        let Ok(mut rx) = self.rx_chan.try_lock() else {
            return;
        };
        let mut drained = 0usize;
        while let Ok(pkt) = rx.try_recv() {
            drained += pkt.payload.len();
        }
        if drained > 0 {
            self.conn.extra.udp_queued_bytes.fetch_sub(drained, Relaxed);
            HaloTelemetry::global()
                .udp_queued_bytes
                .fetch_sub(drained as u64, Relaxed);
        }
    }

    async fn recv_raw(&self) -> Option<DeliveredQuicUdp> {
        let mut rx = self.rx_chan.lock().await;
        if let Ok(pkt) = rx.try_recv() {
            return Some(pkt);
        }
        tokio::select! {
            biased;
            r = rx.recv() => r,
            _ = self.conn.extra.cancel.cancelled() => rx.try_recv().ok(),
            _ = self.conn.conn.closed() => rx.try_recv().ok(),
        }
    }

    fn decode_raw(&self, d: DeliveredQuicUdp, buf: &mut [u8]) -> Option<(usize, TargetAddr)> {
        let plen = d.payload.len();
        self.conn.extra.udp_queued_bytes.fetch_sub(plen, Relaxed);
        HaloTelemetry::global()
            .udp_queued_bytes
            .fetch_sub(plen as u64, Relaxed);
        let rx_ms = mono_ms().max(1);
        let addr = if d.aid == 0 {
            d.addr.unwrap_or(TargetAddr::Ip(HALO_ECHO_TARGET))
        } else if let Some(a) = d.addr {
            if d.aid != self.fallback_aid {
                if let Some(v) = self.assoc_targets.get(&d.aid) {
                    v.1.store(rx_ms, Relaxed);
                }
            }
            a
        } else {
            let v = self.assoc_targets.get(&d.aid)?;
            if d.aid != self.fallback_aid {
                v.1.store(rx_ms, Relaxed);
            }
            v.0.clone()
        };
        Some((copy_out(&d.payload, buf), addr))
    }

    fn try_recv_from(&self, buf: &mut [u8]) -> Option<(usize, TargetAddr)> {
        let Ok(mut rx) = self.rx_chan.try_lock() else {
            return None;
        };
        while let Ok(raw) = rx.try_recv() {
            if let Some(pkt) = self.decode_raw(raw, buf) {
                return Some(pkt);
            }
        }
        None
    }
}

#[async_trait]
impl PacketRelay for HaloQuicUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let now_ms = mono_ms();
        let refresh_ms = self.addr_refresh_ms;
        let idle_resend_ms = UDP_TARGET_IDLE_RESEND_MS.min(refresh_ms.saturating_mul(2));
        let (assoc_id, with_addr) = if target.port() == 0 {
            self.conn.extra.udp_demux.insert(0, self.rx_tx.clone());
            (0u16, false)
        } else {
            let mut map = self.targets.lock();
            if let Some((aid, cnt, last_sent_ms, last_addr_ms)) = map.get_mut(target) {
                let idle_resumed = now_ms.saturating_sub(*last_sent_ms) >= idle_resend_ms;
                *last_sent_ms = now_ms;
                let wa = if idle_resumed {
                    *cnt = 1;
                    if let Some(v) = self.assoc_targets.get(aid) {
                        v.1.store(0, Relaxed);
                    }
                    true
                } else {
                    let last_rx_ms = self
                        .assoc_targets
                        .get(aid)
                        .map(|v| v.1.load(Relaxed))
                        .unwrap_or(0);
                    let addr_stale = now_ms.saturating_sub(*last_addr_ms) >= refresh_ms;
                    let rx_stale =
                        last_rx_ms == 0 || now_ms.saturating_sub(last_rx_ms) >= refresh_ms;
                    let need = addr_stale || rx_stale || *cnt < 4;
                    if *cnt < 4 {
                        *cnt += 1;
                    }
                    need
                };
                if wa {
                    *last_addr_ms = now_ms;
                }
                (*aid, wa)
            } else if let Some(aid) = (map.len() < 128)
                .then(|| self.conn.extra.alloc_assoc_id())
                .flatten()
            {
                self.conn.extra.udp_demux.insert(aid, self.rx_tx.clone());
                self.assoc_targets
                    .insert(aid, (target.clone(), AtomicU64::new(0)));
                map.insert(target.clone(), (aid, 1, now_ms, now_ms));
                (aid, true)
            } else {
                match self.assoc_targets.get_mut(&self.fallback_aid) {
                    Some(mut entry) => {
                        let prev_ms = entry.1.swap(now_ms, Relaxed);
                        if now_ms.saturating_sub(prev_ms) >= UDP_FALLBACK_AID_IDLE_MS {
                            entry.0 = target.clone();
                        }
                    }
                    None => {
                        self.assoc_targets
                            .insert(self.fallback_aid, (target.clone(), AtomicU64::new(now_ms)));
                    }
                }
                (self.fallback_aid, true)
            }
        };
        let pid = self.next_pid.fetch_add(1, Relaxed);
        let max_d = self.conn.conn.max_datagram_size().unwrap_or(1200);
        for_each_halo_quic_dgram(
            data,
            assoc_id,
            pid,
            with_addr.then_some(target),
            max_d,
            |pkt| {
                self.conn
                    .conn
                    .send_datagram(pkt)
                    .map_err(|e| anyhow!("HALO QUIC datagram: {e}"))
            },
        )?;
        self.conn.extra.last_used_ms.store(now_ms, Relaxed);
        HaloTelemetry::global().udp_dgrams_tx.fetch_add(1, Relaxed);
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        loop {
            let raw = self
                .recv_raw()
                .await
                .ok_or_else(|| anyhow!("HALO QUIC connection closed"))?;
            if let Some(pkt) = self.decode_raw(raw, buf) {
                return Ok(pkt);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UdpFallbackKind {
    H2Stream,
    QuicStream,
}

impl UdpFallbackKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::H2Stream => "h2_stream",
            Self::QuicStream => "quic_stream",
        }
    }
}

const UDP_STATE_PRIMARY: u8 = 0;
const UDP_STATE_FALLBACK: u8 = 1;
const UDP_STATE_PROBING: u8 = 2;

#[inline]
fn udp_state_name(st: u8) -> &'static str {
    match st {
        UDP_STATE_PRIMARY => "primary",
        UDP_STATE_FALLBACK => "fallback",
        UDP_STATE_PROBING => "probing_primary",
        _ => "unknown",
    }
}

#[inline]
fn is_quic_conn_dead(c: &QuicConn<HaloQuicExtra>) -> bool {
    c.conn.close_reason().is_some() || c.extra.cancel.is_cancelled()
}

struct FallbackSlot {
    id: u64,
    relay: Arc<dyn PacketRelay>,
    shared_quic_conn: Option<usize>,
    dead: AtomicBool,
    retired_ms: AtomicU64,
}

struct UdpRelayPhase {
    state: u8,
    switched_at_ms: u64,
    probe_token: u64,
    probe_rem_pkts: u8,
    probe_start_epoch: u64,
    probe_reset_seq: u64,
    reprobe_backoff_ms: u64,
    probe_attempts: u64,
}

enum ProbeBudget {
    SendPrimary,
    Exhausted,
    StateChanged,
}

struct UdpRelayCore {
    relay_id: u64,
    alive: Arc<AtomicBool>,
    dial: Arc<HaloDial>,
    primary: SyncMutex<Arc<HaloQuicUdpRelay>>,
    kind: UdpFallbackKind,
    active_fb: SyncMutex<Option<Arc<FallbackSlot>>>,
    retired_fb: SyncMutex<Option<Arc<FallbackSlot>>>,
    next_fb_id: AtomicU64,
    fallback_init: Mutex<()>,
    rebuild_lock: Mutex<()>,
    switch_notify: Notify,
    phase: SyncMutex<UdpRelayPhase>,
    transitions: SyncMutex<VecDeque<(u64, &'static str, &'static str, &'static str)>>,
}

struct AdaptiveHaloUdpRelay {
    core: Arc<UdpRelayCore>,
}

impl Drop for AdaptiveHaloUdpRelay {
    fn drop(&mut self) {
        self.core.release_on_drop();
    }
}

impl AdaptiveHaloUdpRelay {
    fn new(
        dial: Arc<HaloDial>,
        primary: Arc<HaloQuicUdpRelay>,
        kind: UdpFallbackKind,
    ) -> Arc<Self> {
        let base_reprobe = dial.udp_reprobe_ms;
        let core = Arc::new(UdpRelayCore {
            relay_id: NEXT_HALO_UDP_RELAY_ID.fetch_add(1, Relaxed),
            alive: Arc::new(AtomicBool::new(true)),
            dial,
            primary: SyncMutex::new(primary),
            kind,
            active_fb: SyncMutex::new(None),
            retired_fb: SyncMutex::new(None),
            next_fb_id: AtomicU64::new(0),
            fallback_init: Mutex::new(()),
            rebuild_lock: Mutex::new(()),
            switch_notify: Notify::new(),
            phase: SyncMutex::new(UdpRelayPhase {
                state: UDP_STATE_PRIMARY,
                switched_at_ms: 0,
                probe_token: 0,
                probe_rem_pkts: 0,
                probe_start_epoch: 0,
                probe_reset_seq: 0,
                reprobe_backoff_ms: base_reprobe,
                probe_attempts: 0,
            }),
            transitions: SyncMutex::new(VecDeque::with_capacity(UDP_TRANSITION_LOG_CAP)),
        });
        Arc::new(Self { core })
    }
}

impl UdpRelayCore {
    fn release_on_drop(&self) {
        self.alive.store(false, Release);
        let tok = {
            let mut ph = self.phase.lock();
            let t = ph.probe_token;
            ph.probe_token = 0;
            ph.probe_rem_pkts = 0;
            t
        };
        if tok != 0 {
            let primary = self.primary.lock().clone();
            primary.conn.extra.release_probe_lease(self.relay_id, tok);
        }
    }

    fn record_transition(&self, from: &'static str, to: &'static str, reason: &'static str) {
        let mut g = self.transitions.lock();
        if g.len() >= UDP_TRANSITION_LOG_CAP {
            g.pop_front();
        }
        g.push_back((mono_ms(), from, to, reason));
    }

    fn prune_expired_retired(&self) {
        let drain_ms = self.dial.udp_handoff_drain_ms;
        let expired_id = {
            let g = self.retired_fb.lock();
            g.as_ref().and_then(|slot| {
                let dead = slot.dead.load(Acquire)
                    || mono_ms().saturating_sub(slot.retired_ms.load(Acquire)) >= drain_ms;
                dead.then_some(slot.id)
            })
        };
        if let Some(id) = expired_id {
            let removed = {
                let mut g = self.retired_fb.lock();
                if g.as_ref().is_some_and(|s| s.id == id) {
                    g.take()
                } else {
                    None
                }
            };
            if let Some(slot) = removed {
                slot.dead.store(true, Release);
            }
        }
    }

    fn snapshot_json(&self, now_ms: u64, phase_snap: (u8, u64, u64)) -> JsonValue {
        let (state, probe_attempts, reprobe_backoff_ms) = phase_snap;
        let p = self.primary.lock().clone();
        let active_fb = self.active_fb.lock().clone();
        let retired_fb = self.retired_fb.lock().clone();
        let drain_ms = self.dial.udp_handoff_drain_ms;
        let transitions: Vec<JsonValue> = self
            .transitions
            .lock()
            .iter()
            .map(|&(ts, from, to, reason)| {
                json!({
                    "tsMs": ts,
                    "from": from,
                    "to": to,
                    "reason": reason,
                })
            })
            .collect();
        json!({
            "state": udp_state_name(state),
            "kind": self.kind.as_str(),
            "quicConnId": p.conn.extra.conn_id,
            "primaryDead": p.is_dead(),
            "hasActiveFallback": active_fb.as_ref().is_some_and(|s| !s.dead.load(Acquire)),
            "activeFallbackId": active_fb.as_ref().map_or(0, |s| s.id),
            "hasRetiredFallback": retired_fb.as_ref().is_some_and(|s| {
                !s.dead.load(Acquire)
                    && now_ms.saturating_sub(s.retired_ms.load(Acquire)) < drain_ms
            }),
            "probeAttempts": probe_attempts,
            "reprobeBackoffMs": reprobe_backoff_ms,
            "transitions": transitions,
        })
    }

    #[inline]
    fn clear_active_if_matches(&self, id: u64) {
        let removed = {
            let mut g = self.active_fb.lock();
            if g.as_ref().is_some_and(|s| s.id == id) {
                g.take()
            } else {
                None
            }
        };
        drop(removed);
    }

    #[inline]
    fn clear_retired_if_matches(&self, id: u64) {
        let removed = {
            let mut g = self.retired_fb.lock();
            if g.as_ref().is_some_and(|s| s.id == id) {
                g.take()
            } else {
                None
            }
        };
        drop(removed);
    }

    fn on_primary_eof_with_fb(
        &self,
        primary: &Arc<HaloQuicUdpRelay>,
        slot: &FallbackSlot,
        is_active: bool,
    ) -> Result<()> {
        primary.conn.extra.cancel.cancel();
        primary.drain_queued_on_close();
        if self.kind == UdpFallbackKind::QuicStream
            && slot.shared_quic_conn == Some(primary.conn.extra.conn_id as usize)
        {
            slot.dead.store(true, Release);
            if is_active {
                self.clear_active_if_matches(slot.id);
            } else {
                self.clear_retired_if_matches(slot.id);
            }
            if !self.primary_replaced(primary) {
                bail!("HALO QUIC connection closed (shared-fate)");
            }
        }
        Ok(())
    }

    #[inline]
    fn should_switch(&self, primary: &HaloQuicUdpRelay) -> bool {
        match self.kind {
            UdpFallbackKind::H2Stream => {
                self.dial.quic_health.is_demoted()
                    || primary.conn.extra.udp_loss_degraded.load(Acquire)
            }
            UdpFallbackKind::QuicStream => primary.conn.extra.udp_loss_degraded.load(Acquire),
        }
    }

    fn try_enter_probing(
        self: &Arc<Self>,
        primary: &Arc<HaloQuicUdpRelay>,
        now_ms: u64,
        needs_canary: bool,
    ) -> bool {
        if self.phase.lock().state != UDP_STATE_FALLBACK
            || primary
                .conn
                .extra
                .other_probe_lease_active(self.relay_id, now_ms)
        {
            return false;
        }
        let mut evicted_owner: Option<Arc<UdpRelayCore>> = None;
        let mut evicted_weak: Option<Weak<UdpRelayCore>> = None;
        let mut evicted_alive: Option<Arc<AtomicBool>> = None;
        let mut dropped_canary: Option<OwnedFlagGuard> = None;
        let mut evicted_expired = false;
        let (claimed_tok, entered) = {
            let _hand = self.dial.udp_phase_lock.write();
            let (claimed_tok, rseq, start_epoch, evicted) = {
                let mut lease = primary.conn.extra.udp_probe_lease.lock();
                let active_other = lease.as_ref().is_some_and(|cur| {
                    cur.owner_id != self.relay_id
                        && now_ms < cur.deadline_ms
                        && cur.alive.load(Acquire)
                });
                if active_other {
                    (0, 0, 0, None)
                } else {
                    let (evicted, mut stolen_canary) = match lease.take() {
                        Some(old) => {
                            evicted_alive = Some(old.alive);
                            (Some((old.owner_id, old.token, old.owner)), old.canary_guard)
                        }
                        None => (None, None),
                    };
                    let canary_res = if needs_canary {
                        stolen_canary
                            .take()
                            .or_else(|| self.dial.quic_health.try_claim_canary())
                            .map(Some)
                    } else {
                        Some(None)
                    };
                    dropped_canary = stolen_canary;
                    if let Some(canary_guard) = canary_res {
                        let new_tok = primary
                            .conn
                            .extra
                            .next_probe_token
                            .fetch_add(1, Relaxed)
                            .saturating_add(1);
                        primary.conn.extra.udp_loss_degraded.store(true, Release);
                        let rseq = primary
                            .conn
                            .extra
                            .udp_pid_reset_seq
                            .fetch_add(1, AcqRel)
                            .saturating_add(1);
                        let start_epoch = primary.conn.extra.udp_loss_epoch.load(Acquire);
                        *lease = Some(UdpProbeLease {
                            owner_id: self.relay_id,
                            token: new_tok,
                            deadline_ms: now_ms.saturating_add(UDP_REPROBE_WINDOW_MS),
                            owner: Arc::downgrade(self),
                            alive: self.alive.clone(),
                            canary_guard,
                        });
                        (new_tok, rseq, start_epoch, evicted)
                    } else {
                        (0, 0, 0, evicted)
                    }
                }
            };
            if let Some((old_id, old_tok, old_weak)) = evicted {
                if old_id != self.relay_id {
                    if let Some(old_arc) = old_weak.upgrade() {
                        evicted_expired = old_arc.expire_probing_phase_only(
                            old_tok,
                            now_ms,
                            false,
                            "probe-lease-expired",
                        );
                        evicted_owner = Some(old_arc);
                    }
                }
                evicted_weak = Some(old_weak);
            }
            if claimed_tok == 0 {
                (0, false)
            } else {
                let ok = {
                    let mut ph = self.phase.lock();
                    if !self.alive.load(Acquire) || ph.state != UDP_STATE_FALLBACK {
                        false
                    } else {
                        ph.state = UDP_STATE_PROBING;
                        ph.probe_token = claimed_tok;
                        ph.probe_rem_pkts = UDP_REPROBE_MAX_PKTS.saturating_sub(1);
                        ph.probe_start_epoch = start_epoch;
                        ph.probe_reset_seq = rseq;
                        ph.probe_attempts = ph.probe_attempts.saturating_add(1);
                        true
                    }
                };
                if ok {
                    self.record_transition("fallback", "probing_primary", "reprobe-timer");
                }
                (claimed_tok, ok)
            }
        };
        if claimed_tok != 0 && !entered {
            primary
                .conn
                .extra
                .release_probe_lease(self.relay_id, claimed_tok);
        }
        if evicted_expired {
            if let Some(ref old_arc) = evicted_owner {
                old_arc.switch_notify.notify_waiters();
            }
        }
        if entered {
            self.switch_notify.notify_waiters();
        }
        drop(evicted_owner);
        drop(evicted_weak);
        drop(evicted_alive);
        drop(dropped_canary);
        entered
    }

    fn move_active_fb_to_retired(&self) {
        let old = self.active_fb.lock().take();
        if let Some(slot) = old {
            if !slot.dead.load(Acquire) {
                slot.retired_ms.store(mono_ms(), Release);
                let prev = self.retired_fb.lock().replace(slot);
                drop(prev);
            }
        }
    }

    fn promote_probing_to_primary(&self, expected_tok: u64) {
        if expected_tok == 0 {
            return;
        }
        {
            let mut ph = self.phase.lock();
            if ph.state != UDP_STATE_PROBING || ph.probe_token != expected_tok {
                return;
            }
            ph.state = UDP_STATE_PRIMARY;
            ph.probe_token = 0;
            ph.probe_rem_pkts = 0;
            ph.reprobe_backoff_ms = self.dial.udp_reprobe_ms;
        }
        self.move_active_fb_to_retired();
        if self.kind == UdpFallbackKind::H2Stream && self.dial.quic_health.needs_canary() {
            self.dial.quic_health.promote_healthy();
        }
        let primary = self.primary.lock().clone();
        primary
            .conn
            .extra
            .release_probe_lease(self.relay_id, expected_tok);
        self.record_transition("probing_primary", "primary", "probe-recovered");
        self.switch_notify.notify_waiters();
    }

    fn promote_fallback_to_primary_on_conn_recovery(&self) {
        {
            let mut ph = self.phase.lock();
            if ph.state != UDP_STATE_FALLBACK {
                return;
            }
            ph.state = UDP_STATE_PRIMARY;
            ph.reprobe_backoff_ms = self.dial.udp_reprobe_ms;
        }
        self.move_active_fb_to_retired();
        self.record_transition("fallback", "primary", "conn-recovered");
        self.switch_notify.notify_waiters();
    }

    fn expire_probing_phase_only(
        &self,
        expected_tok: u64,
        now_ms: u64,
        stamp_conn_fail: bool,
        reason: &'static str,
    ) -> bool {
        if expected_tok == 0 {
            return false;
        }
        {
            let mut ph = self.phase.lock();
            if ph.state != UDP_STATE_PROBING || ph.probe_token != expected_tok {
                return false;
            }
            ph.state = UDP_STATE_FALLBACK;
            ph.probe_token = 0;
            ph.probe_rem_pkts = 0;
            if stamp_conn_fail {
                let base = self.dial.udp_reprobe_ms;
                let cur_bo = ph.reprobe_backoff_ms.max(base);
                ph.reprobe_backoff_ms = cur_bo
                    .saturating_mul(2)
                    .min(UDP_REPROBE_MAX_BACKOFF_MS.max(base));
            }
            ph.switched_at_ms = now_ms;
        }
        self.record_transition("probing_primary", "fallback", reason);
        true
    }

    fn expire_probing_for_token(
        &self,
        expected_tok: u64,
        now_ms: u64,
        stamp_conn_fail: bool,
        reason: &'static str,
    ) {
        if !self.expire_probing_phase_only(expected_tok, now_ms, stamp_conn_fail, reason) {
            return;
        }
        let primary = self.primary.lock().clone();
        primary
            .conn
            .extra
            .release_probe_lease(self.relay_id, expected_tok);
        if stamp_conn_fail {
            primary
                .conn
                .extra
                .udp_last_reprobe_ms
                .store(now_ms, Release);
        }
        self.switch_notify.notify_waiters();
    }

    fn revert_probing_to_fallback(&self, expected_tok: u64, now_ms: u64, reason: &'static str) {
        self.expire_probing_for_token(expected_tok, now_ms, true, reason);
    }

    #[inline]
    fn primary_replaced(&self, cur: &Arc<HaloQuicUdpRelay>) -> bool {
        let p = self.primary.lock().clone();
        !Arc::ptr_eq(&p, cur)
    }

    #[inline]
    fn live_active_fb_id(&self) -> Option<u64> {
        let g = self.active_fb.lock();
        g.as_ref().filter(|s| !s.dead.load(Acquire)).map(|s| s.id)
    }

    fn try_reuse_live_fallback(&self, reason: &'static str) -> Option<Arc<FallbackSlot>> {
        let existing = self.active_fb.lock().clone();
        if let Some(fb) = existing {
            if !fb.dead.load(Acquire) {
                let (prev, stale_tok) = {
                    let mut ph = self.phase.lock();
                    let prev = ph.state;
                    let stale = if prev == UDP_STATE_PROBING {
                        let t = ph.probe_token;
                        ph.probe_token = 0;
                        ph.probe_rem_pkts = 0;
                        t
                    } else {
                        0
                    };
                    ph.state = UDP_STATE_FALLBACK;
                    if prev != UDP_STATE_FALLBACK {
                        ph.switched_at_ms = mono_ms();
                    }
                    (prev, stale)
                };
                if stale_tok != 0 {
                    let primary = self.primary.lock().clone();
                    primary
                        .conn
                        .extra
                        .release_probe_lease(self.relay_id, stale_tok);
                }
                if prev != UDP_STATE_FALLBACK {
                    self.record_transition(udp_state_name(prev), "fallback", reason);
                    self.switch_notify.notify_waiters();
                }
                return Some(fb);
            }
            self.clear_active_if_matches(fb.id);
        }
        None
    }

    async fn ensure_fallback(
        &self,
        primary: &Arc<HaloQuicUdpRelay>,
        reason: &'static str,
    ) -> Option<Arc<FallbackSlot>> {
        if let Some(fb) = self.try_reuse_live_fallback(reason) {
            return Some(fb);
        }
        let _g = self.fallback_init.lock().await;
        if let Some(fb) = self.try_reuse_live_fallback(reason) {
            return Some(fb);
        }
        let (relay, shared_quic_conn) = match self.kind {
            UdpFallbackKind::H2Stream => (self.dial.dial_h2_udp().await.ok()?, None),
            UdpFallbackKind::QuicStream => (
                self.dial
                    .dial_quic_stream_udp(primary.conn.clone())
                    .await
                    .ok()?,
                Some(primary.conn.extra.conn_id as usize),
            ),
        };
        let slot = Arc::new(FallbackSlot {
            id: self.next_fb_id.fetch_add(1, Relaxed) + 1,
            relay,
            shared_quic_conn,
            dead: AtomicBool::new(false),
            retired_ms: AtomicU64::new(0),
        });
        let prev_slot = self.active_fb.lock().replace(slot.clone());
        drop(prev_slot);
        let (prev, stale_tok) = {
            let mut ph = self.phase.lock();
            let prev = ph.state;
            let stale = if prev == UDP_STATE_PROBING {
                let t = ph.probe_token;
                ph.probe_token = 0;
                ph.probe_rem_pkts = 0;
                t
            } else {
                0
            };
            ph.state = UDP_STATE_FALLBACK;
            ph.switched_at_ms = mono_ms();
            (prev, stale)
        };
        if stale_tok != 0 {
            primary
                .conn
                .extra
                .release_probe_lease(self.relay_id, stale_tok);
        }
        if prev != UDP_STATE_FALLBACK {
            self.record_transition(udp_state_name(prev), "fallback", reason);
        }
        self.switch_notify.notify_waiters();
        Some(slot)
    }

    async fn rebuild_shared_fate_quic(
        &self,
        dead_primary: &Arc<HaloQuicUdpRelay>,
    ) -> Result<Arc<HaloQuicUdpRelay>> {
        let _g = self.rebuild_lock.lock().await;
        let cur = self.primary.lock().clone();
        if !Arc::ptr_eq(&cur, dead_primary) && !cur.is_dead() {
            return Ok(cur);
        }
        let dead_cid = cur.conn.extra.conn_id as usize;
        self.dial.quic_pool.invalidate(&cur.conn);
        let dead_active = {
            let mut g = self.active_fb.lock();
            if g.as_ref()
                .is_some_and(|s| s.shared_quic_conn == Some(dead_cid))
            {
                g.take()
            } else {
                None
            }
        };
        if let Some(slot) = dead_active {
            slot.dead.store(true, Release);
        }
        let dead_retired = {
            let mut g = self.retired_fb.lock();
            if g.as_ref()
                .is_some_and(|s| s.shared_quic_conn == Some(dead_cid))
            {
                g.take()
            } else {
                None
            }
        };
        if let Some(slot) = dead_retired {
            slot.dead.store(true, Release);
        }
        let stale_tok = {
            let mut ph = self.phase.lock();
            let t = ph.probe_token;
            ph.probe_token = 0;
            ph.probe_rem_pkts = 0;
            t
        };
        if stale_tok != 0 {
            cur.conn.extra.release_probe_lease(self.relay_id, stale_tok);
        }
        cur.drain_queued_on_close();
        let fresh = self
            .dial
            .dial_quic_udp()
            .await
            .map_err(|e| anyhow!("HALO QUIC shared-fate rebuild failed: {e}"))?;
        let old_primary = std::mem::replace(&mut *self.primary.lock(), fresh.clone());
        drop(old_primary);
        let prev = {
            let mut ph = self.phase.lock();
            let prev = ph.state;
            ph.state = UDP_STATE_PRIMARY;
            ph.probe_token = 0;
            ph.probe_rem_pkts = 0;
            ph.reprobe_backoff_ms = self.dial.udp_reprobe_ms;
            prev
        };
        self.record_transition(udp_state_name(prev), "primary", "quic-shared-fate-rebuild");
        self.switch_notify.notify_waiters();
        Ok(fresh)
    }

    async fn send_via_fb(
        &self,
        fb: &Arc<FallbackSlot>,
        data: &[u8],
        target: &TargetAddr,
    ) -> Result<usize> {
        match fb.relay.send_to(data, target).await {
            Ok(n) => Ok(n),
            Err(e) => {
                fb.dead.store(true, Release);
                self.clear_active_if_matches(fb.id);
                self.switch_notify.notify_waiters();
                Err(e)
            }
        }
    }

    async fn send_to(self: &Arc<Self>, data: &[u8], target: &TargetAddr) -> Result<usize> {
        self.prune_expired_retired();
        loop {
            let mut primary = self.primary.lock().clone();
            if primary.is_dead() {
                if self.kind == UdpFallbackKind::QuicStream {
                    primary = self.rebuild_shared_fate_quic(&primary).await?;
                } else {
                    primary.drain_queued_on_close();
                }
            }
            let (st, switched_at, reprobe_backoff, my_tok, rseq, start_epoch) = {
                let ph = self.phase.lock();
                (
                    ph.state,
                    ph.switched_at_ms,
                    ph.reprobe_backoff_ms,
                    ph.probe_token,
                    ph.probe_reset_seq,
                    ph.probe_start_epoch,
                )
            };

            match st {
                UDP_STATE_PRIMARY => {
                    let p_dead = primary.is_dead();
                    if self.kind == UdpFallbackKind::H2Stream && !p_dead {
                        self.dial.quic_health.sample_conn(&primary.conn);
                    }
                    if p_dead || self.should_switch(&primary) {
                        let reason = if p_dead {
                            "primary-dead"
                        } else if self.kind == UdpFallbackKind::H2Stream
                            && self.dial.quic_health.is_demoted()
                        {
                            "quic-demoted"
                        } else {
                            "udp-loss-degraded"
                        };
                        if let Some(fb) = self.ensure_fallback(&primary, reason).await {
                            return self.send_via_fb(&fb, data, target).await;
                        }
                    }
                    return match primary.send_to(data, target).await {
                        Ok(n) => Ok(n),
                        Err(_) if self.kind == UdpFallbackKind::QuicStream && primary.is_dead() => {
                            let fresh = self.rebuild_shared_fate_quic(&primary).await?;
                            fresh.send_to(data, target).await
                        }
                        Err(e) => Err(e),
                    };
                }
                UDP_STATE_FALLBACK => {
                    let now_ms = mono_ms();
                    let primary_alive = !primary.is_dead();
                    let node_ok = self.kind != UdpFallbackKind::H2Stream
                        || self.dial.quic_health.allows_new_quic();
                    let needs_canary = self.kind == UdpFallbackKind::H2Stream
                        && self.dial.quic_health.needs_canary();
                    if primary_alive && node_ok {
                        if !primary.conn.extra.udp_loss_degraded.load(Acquire) && !needs_canary {
                            self.promote_fallback_to_primary_on_conn_recovery();
                            return primary.send_to(data, target).await;
                        }
                        let conn_last = primary.conn.extra.udp_last_reprobe_ms.load(Acquire);
                        let ready = now_ms.saturating_sub(switched_at) >= reprobe_backoff
                            && (conn_last == 0
                                || now_ms.saturating_sub(conn_last) >= self.dial.udp_reprobe_ms);
                        if ready && self.try_enter_probing(&primary, now_ms, needs_canary) {
                            return primary.send_to(data, target).await;
                        }
                    }
                    let had_fb = self.live_active_fb_id().is_some();
                    if let Some(fb) = self.ensure_fallback(&primary, "fb-redial").await {
                        match self.send_via_fb(&fb, data, target).await {
                            Ok(n) => return Ok(n),
                            Err(e) => {
                                if had_fb && !primary.is_dead() {
                                    if let Some(rebuilt) =
                                        self.ensure_fallback(&primary, "fb-shard-rebuild").await
                                    {
                                        return self.send_via_fb(&rebuilt, data, target).await;
                                    }
                                }
                                return Err(e);
                            }
                        }
                    }
                    if primary_alive {
                        return primary.send_to(data, target).await;
                    }
                    bail!("HALO UDP primary and fallback unavailable")
                }
                UDP_STATE_PROBING => {
                    let now_ms = mono_ms();
                    if primary.is_dead() {
                        self.revert_probing_to_fallback(my_tok, now_ms, "probe-primary-dead");
                        primary.drain_queued_on_close();
                        if let Some(fb) = self.ensure_fallback(&primary, "probe-primary-dead").await
                        {
                            return self.send_via_fb(&fb, data, target).await;
                        }
                        bail!("HALO UDP primary closed during probe");
                    }
                    if !primary.conn.extra.udp_loss_degraded.load(Acquire)
                        && rseq > 0
                        && primary.conn.extra.udp_recovered_seq.load(Acquire) >= rseq
                    {
                        self.promote_probing_to_primary(my_tok);
                        return primary.send_to(data, target).await;
                    }
                    if !primary
                        .conn
                        .extra
                        .has_active_probe_lease(self.relay_id, my_tok, now_ms)
                    {
                        self.expire_probing_for_token(my_tok, now_ms, false, "probe-lease-expired");
                        if let Some(fb) =
                            self.ensure_fallback(&primary, "probe-lease-expired").await
                        {
                            return self.send_via_fb(&fb, data, target).await;
                        }
                        return primary.send_to(data, target).await;
                    }
                    let epoch_moved =
                        primary.conn.extra.udp_loss_epoch.load(Acquire) != start_epoch;
                    let budget = if epoch_moved {
                        ProbeBudget::Exhausted
                    } else {
                        let mut ph = self.phase.lock();
                        if ph.state != UDP_STATE_PROBING || ph.probe_token != my_tok {
                            ProbeBudget::StateChanged
                        } else if ph.probe_rem_pkts > 0 {
                            ph.probe_rem_pkts -= 1;
                            ProbeBudget::SendPrimary
                        } else {
                            ProbeBudget::Exhausted
                        }
                    };
                    match budget {
                        ProbeBudget::SendPrimary => return primary.send_to(data, target).await,
                        ProbeBudget::StateChanged => continue,
                        ProbeBudget::Exhausted => {
                            let reason = if epoch_moved {
                                "probe-loss-epoch"
                            } else {
                                "probe-budget-exhausted"
                            };
                            self.revert_probing_to_fallback(my_tok, now_ms, reason);
                            if let Some(fb) = self.ensure_fallback(&primary, reason).await {
                                return self.send_via_fb(&fb, data, target).await;
                            }
                            return primary.send_to(data, target).await;
                        }
                    }
                }
                _ => return primary.send_to(data, target).await,
            }
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let drain_ms = self.dial.udp_handoff_drain_ms;
        loop {
            let primary = self.primary.lock().clone();
            let primary_dead = primary.is_dead();
            let (st, switched_at) = {
                let ph = self.phase.lock();
                (ph.state, ph.switched_at_ms)
            };
            let active_fb = self
                .active_fb
                .lock()
                .clone()
                .filter(|s| !s.dead.load(Acquire));
            let active_fb_id = active_fb.as_ref().map(|s| s.id);

            let (retired_fb, retired_sleep) = {
                let r = self.retired_fb.lock().clone();
                if let Some(slot) = r {
                    if slot.dead.load(Acquire) {
                        self.clear_retired_if_matches(slot.id);
                        (None, None)
                    } else {
                        let elapsed = mono_ms().saturating_sub(slot.retired_ms.load(Acquire));
                        if elapsed >= drain_ms {
                            slot.dead.store(true, Release);
                            self.clear_retired_if_matches(slot.id);
                            (None, None)
                        } else {
                            (Some(slot), Some(Duration::from_millis(drain_ms - elapsed)))
                        }
                    }
                } else {
                    (None, None)
                }
            };

            let poll_primary = match st {
                UDP_STATE_PRIMARY | UDP_STATE_PROBING => !primary_dead,
                UDP_STATE_FALLBACK => {
                    if primary_dead {
                        false
                    } else if active_fb.is_none() {
                        true
                    } else {
                        mono_ms().saturating_sub(switched_at) < drain_ms
                    }
                }
                _ => !primary_dead,
            };
            if poll_primary {
                if let Some(pkt) = primary.try_recv_from(buf) {
                    return Ok(pkt);
                }
            } else if primary_dead {
                primary.drain_queued_on_close();
            }

            let notif = self.switch_notify.notified();
            tokio::pin!(notif);
            notif.as_mut().enable();
            let primary_changed = self.primary_replaced(&primary);
            let cur_fb_id = self.live_active_fb_id();
            let cur_state = self.phase.lock().state;
            if primary_changed
                || cur_state != st
                || primary.is_dead() != primary_dead
                || cur_fb_id != active_fb_id
            {
                continue;
            }

            if let Some(fb) = active_fb {
                let drain_rem = if st == UDP_STATE_FALLBACK && poll_primary {
                    let elapsed = mono_ms().saturating_sub(switched_at);
                    (elapsed < drain_ms).then(|| Duration::from_millis(drain_ms - elapsed))
                } else {
                    None
                };
                tokio::select! {
                    biased;
                    r = fb.relay.recv_from(buf) => match r {
                        Ok(pkt) => return Ok(pkt),
                        Err(e) => {
                            fb.dead.store(true, Release);
                            self.clear_active_if_matches(fb.id);
                            if primary.is_dead() {
                                primary.drain_queued_on_close();
                                if self.primary_replaced(&primary) {
                                    continue;
                                }
                                return Err(e);
                            }
                            continue;
                        }
                    },
                    raw = primary.recv_raw(), if poll_primary => match raw {
                        Some(b) => {
                            if let Some(pkt) = primary.decode_raw(b, buf) {
                                return Ok(pkt);
                            }
                        }
                        None => self.on_primary_eof_with_fb(&primary, &fb, true)?,
                    },
                    _ = async {
                        if let Some(d) = drain_rem {
                            tokio::time::sleep(d).await;
                        }
                    }, if drain_rem.is_some() => {}
                    _ = &mut notif => {}
                }
                continue;
            }

            if let Some(ret) = retired_fb {
                let rem = retired_sleep.unwrap_or(Duration::from_millis(1));
                tokio::select! {
                    biased;
                    raw = primary.recv_raw(), if !primary_dead => match raw {
                        Some(b) => {
                            if let Some(pkt) = primary.decode_raw(b, buf) {
                                return Ok(pkt);
                            }
                        }
                        None => self.on_primary_eof_with_fb(&primary, &ret, false)?,
                    },
                    r = ret.relay.recv_from(buf) => match r {
                        Ok(pkt) => return Ok(pkt),
                        Err(_) => {
                            ret.dead.store(true, Release);
                            self.clear_retired_if_matches(ret.id);
                        }
                    },
                    _ = tokio::time::sleep(rem) => {
                        ret.dead.store(true, Release);
                        self.clear_retired_if_matches(ret.id);
                    }
                    _ = &mut notif => {}
                }
                continue;
            }

            if primary_dead {
                primary.drain_queued_on_close();
                if self.primary_replaced(&primary) {
                    continue;
                }
                bail!("HALO UDP primary and fallback closed");
            }
            tokio::select! {
                biased;
                raw = primary.recv_raw() => match raw {
                    Some(b) => {
                        if let Some(pkt) = primary.decode_raw(b, buf) {
                            return Ok(pkt);
                        }
                    }
                    None => {
                        primary.conn.extra.cancel.cancel();
                        primary.drain_queued_on_close();
                        let primary_changed = self.primary_replaced(&primary);
                        let has_live_fb = self.live_active_fb_id().is_some();
                        if primary_changed || has_live_fb {
                            continue;
                        }
                        bail!("HALO QUIC connection closed");
                    }
                },
                _ = &mut notif => {}
            }
        }
    }
}

#[async_trait]
impl PacketRelay for AdaptiveHaloUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        self.core.send_to(data, target).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        self.core.recv_from(buf).await
    }
}

async fn drain_udp_tx(w: &mut tokio::io::WriteHalf<BoxS>, buf: &mut BytesMut) -> Result<()> {
    while !buf.is_empty() {
        let n = w.write(buf).await?;
        if n == 0 {
            bail!("HALO stream UDP write zero");
        }
        buf.advance(n);
    }
    buf.clear();
    Ok(())
}

struct StreamUdpTx {
    w: tokio::io::WriteHalf<BoxS>,
    buf: BytesMut,
    pre_hdr: BytesMut,
    opened: bool,
    addr_refresh_ms: u64,
    targets: HashMap<TargetAddr, (u16, u64, u64)>,
    next_assoc: u16,
}

struct StreamUdpRx {
    r: tokio::io::ReadHalf<BoxS>,
    buf: BytesMut,
    strip_http1: bool,
    peer_cap: Option<Arc<AtomicU8>>,
    assocs: HashMap<u16, TargetAddr>,
}

struct StreamUdpPipe {
    tx: Mutex<StreamUdpTx>,
    rx: Mutex<StreamUdpRx>,
    shared_assocs: SyncMutex<HashMap<u16, TargetAddr>>,
}

impl StreamUdpPipe {
    fn new(
        raw: BoxS,
        pre_hdr: BytesMut,
        opened: bool,
        strip_http1: bool,
        addr_refresh_ms: u64,
        peer_cap: Option<Arc<AtomicU8>>,
    ) -> Self {
        let (r, w) = tokio::io::split(raw);
        Self {
            tx: Mutex::new(StreamUdpTx {
                w,
                buf: BytesMut::with_capacity(2048 + pre_hdr.len()),
                pre_hdr,
                opened,
                addr_refresh_ms,
                targets: HashMap::new(),
                next_assoc: UDP_FALLBACK_STREAM_AID + 1,
            }),
            rx: Mutex::new(StreamUdpRx {
                r,
                buf: BytesMut::with_capacity(16 * 1024),
                strip_http1,
                peer_cap,
                assocs: HashMap::new(),
            }),
            shared_assocs: SyncMutex::new(HashMap::new()),
        }
    }

    fn fast(raw: BoxS, addr_refresh_ms: u64) -> Self {
        let mut pre = BytesMut::with_capacity(2);
        pre.put_u8(FAST_STREAM_MAGIC);
        pre.put_u8(FRAME_OPEN_UDP);
        Self::new(raw, pre, true, false, addr_refresh_ms, None)
    }

    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let StreamUdpTx {
            w,
            buf,
            pre_hdr,
            opened,
            addr_refresh_ms,
            targets,
            next_assoc,
        } = &mut *self.tx.lock().await;
        drain_udp_tx(w, buf).await?;
        if !pre_hdr.is_empty() {
            buf.extend_from_slice(&pre_hdr.split());
        }
        if !*opened {
            encode_plain_frame(buf, 0, FRAME_OPEN_UDP, 0, &[]);
            *opened = true;
        }
        let now_ms = mono_ms();
        let refresh_ms = *addr_refresh_ms;
        let idle_resend_ms = UDP_TARGET_IDLE_RESEND_MS.min(refresh_ms.saturating_mul(2));
        let (assoc_id, with_addr) = if target.port() == 0 {
            (0u16, false)
        } else if let Some((aid, last_sent_ms, last_addr_ms)) = targets.get_mut(target) {
            let idle_resumed = now_ms.saturating_sub(*last_sent_ms) >= idle_resend_ms;
            *last_sent_ms = now_ms;
            let addr_stale = now_ms.saturating_sub(*last_addr_ms) >= refresh_ms;
            let wa = idle_resumed || addr_stale;
            if wa {
                *last_addr_ms = now_ms;
            }
            (*aid, wa)
        } else if targets.len() < 255 {
            let aid = (*next_assoc).max(UDP_FALLBACK_STREAM_AID + 1);
            *next_assoc = aid.wrapping_add(1).max(UDP_FALLBACK_STREAM_AID + 1);
            targets.insert(target.clone(), (aid, now_ms, now_ms));
            self.shared_assocs.lock().insert(aid, target.clone());
            (aid, true)
        } else {
            self.shared_assocs
                .lock()
                .entry(UDP_FALLBACK_STREAM_AID)
                .or_insert_with(|| target.clone());
            (UDP_FALLBACK_STREAM_AID, true)
        };
        let prev_len = buf.len();
        if let Err(e) = encode_halo_stream_udp(buf, assoc_id, with_addr.then_some(target), data) {
            buf.truncate(prev_len);
            return Err(e);
        }
        drain_udp_tx(w, buf).await?;
        w.flush().await?;
        Ok(data.len())
    }

    async fn recv_frame<T>(&self, f: impl FnOnce(&[u8], TargetAddr) -> T) -> Result<T> {
        let StreamUdpRx {
            r,
            buf,
            strip_http1,
            peer_cap,
            assocs,
        } = &mut *self.rx.lock().await;
        loop {
            while *strip_http1 {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let end = pos + 4;
                    let (code, line) = http_status(&buf[..end]);
                    if code != Some(101) {
                        bail!("HALO UDP upgrade rejected: {line}");
                    }
                    if let Some(slot) = peer_cap.take() {
                        slot.store(peer_cap_from_http1_hdrs(&buf[..end]), Release);
                    }
                    buf.advance(end);
                    *strip_http1 = false;
                    break;
                }
                if buf.len() >= 8192 {
                    bail!("HALO UDP response header > 8192B");
                }
                buf.reserve(4096);
                if r.read_buf(buf).await? == 0 {
                    bail!("EOF HALO UDP 101");
                }
            }
            if let Some(frame) = parse_halo_stream_udp_frame(buf)? {
                match frame {
                    StreamUdpFrame::Fin { total } => {
                        buf.advance(total);
                        bail!("HALO stream UDP closed");
                    }
                    StreamUdpFrame::Other { total } => {
                        buf.advance(total);
                        continue;
                    }
                    StreamUdpFrame::Dgram {
                        aid,
                        addr: opt_addr,
                        payload_range: (po, pe),
                        total,
                    } => {
                        let resolved = if aid == 0 {
                            Some(opt_addr.unwrap_or(TargetAddr::Ip(HALO_ECHO_TARGET)))
                        } else if let Some(a) = opt_addr {
                            if aid != UDP_FALLBACK_STREAM_AID {
                                assocs.insert(aid, a.clone());
                            }
                            Some(a)
                        } else {
                            assocs
                                .get(&aid)
                                .cloned()
                                .or_else(|| self.shared_assocs.lock().get(&aid).cloned())
                        };
                        if let Some(a) = resolved {
                            let res = f(&buf[po..pe], a);
                            buf.advance(total);
                            return Ok(res);
                        }
                        buf.advance(total);
                        continue;
                    }
                }
            }
            if buf.is_empty() {
                buf.clear();
            }
            buf.reserve(16 * 1024);
            if r.read_buf(buf).await? == 0 {
                bail!("HALO stream UDP closed");
            }
        }
    }
}

struct HaloStreamUdpRelay {
    pipe: StreamUdpPipe,
    _sess: UdpSessionActiveGuard,
}

impl HaloStreamUdpRelay {
    fn into_relay(raw: BoxS, addr_refresh_ms: u64) -> Arc<dyn PacketRelay> {
        Self::into_relay_with_opts(raw, BytesMut::new(), false, false, addr_refresh_ms, None)
    }

    fn into_fast_relay(raw: BoxS, addr_refresh_ms: u64) -> Arc<dyn PacketRelay> {
        Arc::new(Self {
            pipe: StreamUdpPipe::fast(raw, addr_refresh_ms),
            _sess: UdpSessionActiveGuard::open(),
        })
    }

    fn into_relay_with_opts(
        raw: BoxS,
        pre_hdr: BytesMut,
        opened: bool,
        strip_http1: bool,
        addr_refresh_ms: u64,
        peer_cap: Option<Arc<AtomicU8>>,
    ) -> Arc<dyn PacketRelay> {
        Arc::new(Self {
            pipe: StreamUdpPipe::new(raw, pre_hdr, opened, strip_http1, addr_refresh_ms, peer_cap),
            _sess: UdpSessionActiveGuard::open(),
        })
    }
}

#[async_trait]
impl PacketRelay for HaloStreamUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        self.pipe.send_to(data, target).await
    }

    async fn recv_from(&self, out: &mut [u8]) -> Result<(usize, TargetAddr)> {
        self.pipe.recv_frame(|s, a| (copy_out(s, out), a)).await
    }
}

type ShardPipes = Arc<[Arc<StreamUdpPipe>]>;

fn fail_sharded_udp(
    shards: &SyncMutex<Option<ShardPipes>>,
    failed: &AtomicBool,
    fail_reason: &SyncMutex<Option<String>>,
    cancel: &CancellationToken,
    reason: String,
) {
    {
        let mut r = fail_reason.lock();
        if r.is_none() {
            *r = Some(reason);
        }
    }
    failed.store(true, Release);
    let dropped = shards.lock().take();
    drop(dropped);
    cancel.cancel();
}

fn sharded_udp_err(fail_reason: &SyncMutex<Option<String>>) -> anyhow::Error {
    match fail_reason.lock().clone() {
        Some(msg) => anyhow!("HALO sharded QUIC stream UDP closed: {msg}"),
        None => anyhow!("HALO sharded QUIC stream UDP closed"),
    }
}

struct ShardedQuicStreamUdpRelay {
    shards: Arc<SyncMutex<Option<ShardPipes>>>,
    rr: AtomicUsize,
    rx: Option<Mutex<mpsc::Receiver<(Bytes, TargetAddr)>>>,
    failed: Arc<AtomicBool>,
    fail_reason: Arc<SyncMutex<Option<String>>>,
    cancel: CancellationToken,
    _sess: UdpSessionActiveGuard,
}

impl Drop for ShardedQuicStreamUdpRelay {
    fn drop(&mut self) {
        let dropped = self.shards.lock().take();
        drop(dropped);
        self.cancel.cancel();
    }
}

impl ShardedQuicStreamUdpRelay {
    async fn new(dial: &HaloDial, st: &Arc<QuicConn<HaloQuicExtra>>) -> Result<Self> {
        let first = dial
            .open_quic_udp_pipe(st, true)
            .await?
            .ok_or_else(|| anyhow!("HALO QUIC stream UDP shard 0 unavailable"))?;
        let mut opened = Vec::with_capacity(QUIC_UDP_STREAM_SHARDS);
        opened.push(first);
        for _ in 1..QUIC_UDP_STREAM_SHARDS {
            if dial.shutdown.is_cancelled() {
                bail!("HALO outbound shutdown");
            }
            if is_quic_conn_dead(st) {
                bail!("HALO QUIC connection closed");
            }
            match dial.open_quic_udp_pipe(st, false).await {
                Ok(Some(pipe)) => opened.push(pipe),
                Ok(None) | Err(_) => break,
            }
        }
        let pipes: Arc<[Arc<StreamUdpPipe>]> = Arc::from(opened);
        let shards = Arc::new(SyncMutex::new(Some(pipes.clone())));
        let failed = Arc::new(AtomicBool::new(false));
        let fail_reason = Arc::new(SyncMutex::new(None));
        let cancel = st.extra.cancel.child_token();
        let rx = if pipes.len() == 1 {
            None
        } else {
            let (tx, rx) = mpsc::channel(512);
            for pipe in pipes.iter() {
                let pipe = pipe.clone();
                let tx = tx.clone();
                let c = cancel.clone();
                let sh = shards.clone();
                let fl = failed.clone();
                let fr = fail_reason.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            _ = c.cancelled() => break,
                            r = pipe.recv_frame(|s, a| (Bytes::copy_from_slice(s), a)) => match r {
                                Ok((pkt, addr)) => {
                                    tokio::select! {
                                        biased;
                                        _ = c.cancelled() => break,
                                        sr = tx.send((pkt, addr)) => {
                                            if sr.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    if !c.is_cancelled() {
                                        fail_sharded_udp(&sh, &fl, &fr, &c, e.to_string());
                                    }
                                    break;
                                }
                            }
                        }
                    }
                });
            }
            Some(Mutex::new(rx))
        };
        Ok(Self {
            shards,
            rr: AtomicUsize::new(0),
            rx,
            failed,
            fail_reason,
            cancel,
            _sess: UdpSessionActiveGuard::open(),
        })
    }
}

#[async_trait]
impl PacketRelay for ShardedQuicStreamUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        if self.failed.load(Acquire) || self.cancel.is_cancelled() {
            return Err(sharded_udp_err(&self.fail_reason));
        }
        let pipes = self.shards.lock().clone();
        let Some(pipes) = pipes else {
            return Err(sharded_udp_err(&self.fail_reason));
        };
        let idx = if target.port() == 0 {
            self.rr.fetch_add(1, Relaxed) % pipes.len()
        } else {
            let mut h = DefaultHasher::new();
            target.hash(&mut h);
            (h.finish() as usize) % pipes.len()
        };
        match pipes[idx].send_to(data, target).await {
            Ok(n) => Ok(n),
            Err(e) => {
                fail_sharded_udp(
                    &self.shards,
                    &self.failed,
                    &self.fail_reason,
                    &self.cancel,
                    e.to_string(),
                );
                Err(e)
            }
        }
    }

    async fn recv_from(&self, out: &mut [u8]) -> Result<(usize, TargetAddr)> {
        if let Some(ref rx) = self.rx {
            let Some((pkt, addr)) = rx.lock().await.recv().await else {
                return Err(sharded_udp_err(&self.fail_reason));
            };
            return Ok((copy_out(&pkt, out), addr));
        }
        if self.failed.load(Acquire) || self.cancel.is_cancelled() {
            return Err(sharded_udp_err(&self.fail_reason));
        }
        let pipe = self.shards.lock().as_ref().map(|p| p[0].clone());
        let Some(pipe) = pipe else {
            return Err(sharded_udp_err(&self.fail_reason));
        };
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(sharded_udp_err(&self.fail_reason)),
            r = pipe.recv_frame(|s, a| (copy_out(s, out), a)) => match r {
                Ok(pkt) => Ok(pkt),
                Err(e) => {
                    fail_sharded_udp(
                        &self.shards,
                        &self.failed,
                        &self.fail_reason,
                        &self.cancel,
                        e.to_string(),
                    );
                    Err(e)
                }
            }
        }
    }
}

struct HybridStreamUdpRelay {
    dial: Arc<HaloDial>,
    qconn: Arc<QuicConn<HaloQuicExtra>>,
    quic_relay: Arc<dyn PacketRelay>,
    quic_dead: AtomicBool,
    h2_fb: SyncMutex<Option<Arc<dyn PacketRelay>>>,
    h2_init: Mutex<()>,
    switched_ms: AtomicU64,
    switch_notify: Notify,
}

impl HybridStreamUdpRelay {
    fn new(
        dial: Arc<HaloDial>,
        qconn: Arc<QuicConn<HaloQuicExtra>>,
        quic_relay: Arc<dyn PacketRelay>,
    ) -> Self {
        Self {
            dial,
            qconn,
            quic_relay,
            quic_dead: AtomicBool::new(false),
            h2_fb: SyncMutex::new(None),
            h2_init: Mutex::new(()),
            switched_ms: AtomicU64::new(0),
            switch_notify: Notify::new(),
        }
    }

    #[inline]
    fn quic_usable(&self) -> bool {
        !self.quic_dead.load(Acquire)
            && !self.dial.quic_health.is_demoted()
            && !is_quic_conn_dead(&self.qconn)
    }

    async fn ensure_h2_fb(&self) -> Result<Arc<dyn PacketRelay>> {
        let existing = self.h2_fb.lock().clone();
        if let Some(fb) = existing {
            return Ok(fb);
        }
        let _g = self.h2_init.lock().await;
        let existing = self.h2_fb.lock().clone();
        if let Some(fb) = existing {
            return Ok(fb);
        }
        if self.dial.shutdown.is_cancelled() {
            bail!("HALO outbound shutdown");
        }
        if self.dial.is_auth_rejected() {
            bail!("HALO QUIC auth rejected");
        }
        let fb = self.dial.dial_h2_udp().await?;
        self.dial.spawn_prewarm_h2_pool();
        let now_ms = mono_ms().max(1);
        let _ = self
            .switched_ms
            .compare_exchange(0, now_ms, AcqRel, Acquire);
        *self.h2_fb.lock() = Some(fb.clone());
        self.switch_notify.notify_waiters();
        Ok(fb)
    }
}

#[async_trait]
impl PacketRelay for HybridStreamUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let existing = self.h2_fb.lock().clone();
        if let Some(fb) = existing {
            return fb.send_to(data, target).await;
        }
        if !is_quic_conn_dead(&self.qconn) {
            self.dial.quic_health.sample_conn(&self.qconn);
        }
        if self.quic_usable() {
            match self.quic_relay.send_to(data, target).await {
                Ok(n) => return Ok(n),
                Err(_) => {
                    self.quic_dead.store(true, Release);
                }
            }
        } else if is_quic_conn_dead(&self.qconn) {
            self.quic_dead.store(true, Release);
        }
        let fb = self.ensure_h2_fb().await?;
        fb.send_to(data, target).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let drain_ms = self.dial.udp_handoff_drain_ms;
        let mut drain_buf: Option<Vec<u8>> = None;
        loop {
            let fb_opt = self.h2_fb.lock().clone();
            if let Some(fb) = fb_opt {
                let sw = self.switched_ms.load(Acquire);
                let elapsed = if sw > 0 {
                    mono_ms().saturating_sub(sw)
                } else {
                    drain_ms
                };
                let can_drain = !self.quic_dead.load(Acquire)
                    && !is_quic_conn_dead(&self.qconn)
                    && elapsed < drain_ms;
                if can_drain {
                    let rem = Duration::from_millis(drain_ms - elapsed);
                    let qbuf = drain_buf.get_or_insert_with(|| vec![0u8; buf.len()]);
                    tokio::select! {
                        biased;
                        r = fb.recv_from(buf) => return r,
                        r = self.quic_relay.recv_from(qbuf) => match r {
                            Ok((n, addr)) => return Ok((copy_out(&qbuf[..n], buf), addr)),
                            Err(_) => {
                                self.quic_dead.store(true, Release);
                                continue;
                            }
                        },
                        _ = tokio::time::sleep(rem) => continue,
                    }
                }
                return fb.recv_from(buf).await;
            }

            if !self.quic_usable() {
                if is_quic_conn_dead(&self.qconn) {
                    self.quic_dead.store(true, Release);
                }
                let _ = self.ensure_h2_fb().await?;
                continue;
            }

            let notif = self.switch_notify.notified();
            tokio::pin!(notif);
            notif.as_mut().enable();
            let has_fb = self.h2_fb.lock().is_some();
            if has_fb {
                continue;
            }
            tokio::select! {
                biased;
                r = self.quic_relay.recv_from(buf) => match r {
                    Ok(pkt) => return Ok(pkt),
                    Err(e) => {
                        self.quic_dead.store(true, Release);
                        let has_fb = self.h2_fb.lock().is_some();
                        if has_fb {
                            continue;
                        }
                        if self.ensure_h2_fb().await.is_ok() {
                            continue;
                        }
                        return Err(e);
                    }
                },
                _ = &mut notif => continue,
            }
        }
    }
}

struct HaloDial {
    core: OutboundCore,
    master_key: [u8; 32],
    sni_bind: [u8; 32],
    profile: HaloProfile,
    carrier: HaloCarrier,
    flow: HaloFlow,
    udp_mode: UdpRelayMode,
    traffic_class: TrafficClass,
    auto_policy: AutoPolicy,
    cc_name: String,
    headstart_override_ms: Option<u64>,
    udp_addr_refresh_ms: u64,
    udp_handoff_drain_ms: u64,
    udp_reprobe_ms: u64,
    sni: String,
    path: String,
    h2_uri: Option<Uri>,
    quic_client_cfg: quinn::ClientConfig,
    skip_cert_verify: bool,
    sal_pw: Option<Vec<u8>>,
    port_hop_secs: u64,
    tcp_concurrent: bool,
    dns: Arc<DnsResolver>,
    quic_pool: Arc<HaloQuicPool>,
    quic_health: Arc<QuicHealthMonitor>,
    h2_pool: HaloH2Pool,
    tcp_standby: HaloTcpStandbyPool,
    pool_reap_tick_ms: u64,
    idle_reaper_running: Arc<AtomicBool>,
    shutdown: CancellationToken,
    opened_reqs: AtomicU64,
    next_stream_id: AtomicU32,
    quic_ewma_ms: AtomicU64,
    h2_ewma_ms: AtomicU64,
    zero_rtt_conns: Arc<AtomicU64>,
    peer_v20: Arc<AtomicU8>,
    auth_rejected_gen: Arc<AtomicU64>,
    last_reason: Arc<SyncMutex<&'static str>>,
    udp_relays: SyncMutex<Vec<Weak<UdpRelayCore>>>,
    udp_phase_lock: SyncRwLock<()>,
}

impl HaloPoolInspect for HaloDial {
    fn pool_snapshot(&self) -> JsonValue {
        let (now_ms, eg) = (mono_ms(), crate::dns::current_egress_generation());
        let (qg, qfast, qact, qbulk, q_min_rtt, q_fast_rtt) = self.quic_pool.stats();
        let (h2c, h2fast, h2act, h2bulk) = self.h2_pool.stats(&self.profile);
        let cd_rem = self.quic_health.cooldown_rem_ms_ro(now_ms, eg);
        let live_relays: Vec<Arc<UdpRelayCore>> = {
            let g = self.udp_relays.lock();
            g.iter()
                .filter_map(|w| w.upgrade())
                .filter(|r| r.alive.load(Acquire))
                .collect()
        };
        let mut phase_snaps = Vec::with_capacity(live_relays.len());
        {
            let _g = self.udp_phase_lock.read();
            for r in &live_relays {
                let ph = r.phase.lock();
                phase_snaps.push((ph.state, ph.probe_attempts, ph.reprobe_backoff_ms));
            }
        }
        let udp_sessions: Vec<JsonValue> = live_relays
            .into_iter()
            .zip(phase_snaps)
            .map(|(r, snap)| r.snapshot_json(now_ms, snap))
            .collect();
        json!({
            "name": self.core.name,
            "carrier": self.carrier.as_str(),
            "flow": self.flow.as_str(),
            "udpRelayMode": self.udp_mode.as_str(),
            "trafficClass": self.traffic_class.as_str(),
            "autoPolicy": self.auto_policy.as_str(),
            "congestionController": self.cc_name,
            "quicGeneralConns": qg,
            "quicFastLane": qfast,
            "quicActiveStreams": qact,
            "quicBulkStreams": qbulk,
            "quicMinRttMs": q_min_rtt,
            "quicFastLaneRttMs": q_fast_rtt,
            "quicEcmpSwaps": self.quic_pool.ecmp_swaps.load(Relaxed),
            "quicZeroRttConns": self.zero_rtt_conns.load(Relaxed),
            "quicHealthState": self.quic_health.state_str_ro(now_ms, eg),
            "quicDemoteReason": self.quic_health.reason_str_ro(eg),
            "quicTxLossPct": (self.quic_health.tx_loss_bps_ro(eg) as f64) / 100.0,
            "quicUdpLossPct": (self.quic_health.udp_loss_bps_ro(eg) as f64) / 100.0,
            "h2Conns": h2c,
            "h2FastLane": h2fast,
            "h2ActiveStreams": h2act,
            "h2BulkStreams": h2bulk,
            "tcpStandbyConns": self.tcp_standby.len_live(),
            "quicEwmaMs": self.quic_ewma_ms.load(Relaxed),
            "h2EwmaMs": self.h2_ewma_ms.load(Relaxed),
            "headstartMs": self.effective_headstart_ms(),
            "cooldownRemMs": cd_rem,
            "consecQuicFails": self.quic_health.consec_fails_ro(eg),
            "peerV20": self.peer_v20.load(Relaxed) >= 2,
            "peerV21": self.peer_v20.load(Relaxed) >= 3,
            "lastReason": *self.last_reason.lock(),
            "udpSessions": udp_sessions,
        })
    }
    fn active_streams(&self) -> (usize, usize) {
        let (_, _, qact, _, _, _) = self.quic_pool.stats();
        let (_, _, h2act, _) = self.h2_pool.stats(&self.profile);
        (qact, h2act)
    }
}

impl HaloDial {
    fn register_udp_relay(&self, relay: &Arc<AdaptiveHaloUdpRelay>) {
        let mut g = self.udp_relays.lock();
        g.retain(|w| w.strong_count() > 0);
        if g.len() < 64 {
            g.push(Arc::downgrade(&relay.core));
        }
    }

    fn reclaim_expired_udp_probe_leases(&self, now_ms: u64) {
        let relays: Vec<Arc<UdpRelayCore>> = {
            let g = self.udp_relays.lock();
            g.iter().filter_map(|w| w.upgrade()).collect()
        };
        for r in relays {
            let primary = r.primary.lock().clone();
            let mut expired_owner: Option<Arc<UdpRelayCore>> = None;
            let mut expired_weak: Option<Weak<UdpRelayCore>> = None;
            let mut expired_alive: Option<Arc<AtomicBool>> = None;
            let mut dropped_canary: Option<OwnedFlagGuard> = None;
            let mut did_expire = false;
            {
                let _hand = self.udp_phase_lock.write();
                let expired = {
                    let mut lease = primary.conn.extra.udp_probe_lease.lock();
                    let stale = lease
                        .as_ref()
                        .is_some_and(|cur| now_ms >= cur.deadline_ms || !cur.alive.load(Acquire));
                    if stale {
                        lease.take()
                    } else {
                        None
                    }
                };
                if let Some(old) = expired {
                    let tok = old.token;
                    expired_alive = Some(old.alive);
                    dropped_canary = old.canary_guard;
                    if let Some(o) = old.owner.upgrade() {
                        did_expire =
                            o.expire_probing_phase_only(tok, now_ms, false, "probe-lease-expired");
                        expired_owner = Some(o);
                    }
                    expired_weak = Some(old.owner);
                }
            }
            if did_expire {
                if let Some(ref o) = expired_owner {
                    o.switch_notify.notify_waiters();
                }
            }
            drop(expired_owner);
            drop(expired_weak);
            drop(expired_alive);
            drop(dropped_canary);
        }
    }

    fn is_cdn(&self) -> bool {
        self.flow == HaloFlow::Cdn
    }

    fn effective_class(&self, meta: &Metadata) -> TrafficClass {
        match self.traffic_class {
            TrafficClass::Auto => {
                if meta.dst_port == 53
                    || meta.dst_port == 853
                    || meta.dst_port == 22
                    || meta.dst_port == 123
                    || matches!(meta.network, crate::common::Network::Udp)
                {
                    TrafficClass::Interactive
                } else {
                    TrafficClass::Standard
                }
            }
            explicit => explicit,
        }
    }

    fn tls_opts(&self, alpn: &str) -> TlsOptions {
        TlsOptions {
            sni: self.sni.clone(),
            alpn: vec![alpn.into()],
            skip_cert_verify: self.skip_cert_verify,
        }
    }

    fn wrap_client_halo(
        &self,
        outer: HaloOuter,
        hdr: BytesMut,
        strip: RespStripMode,
        meta: &Metadata,
        splice: bool,
    ) -> BoxS {
        Box::new(
            HaloStream::new_client(
                outer,
                self.next_sid(),
                self.profile.clone(),
                hdr,
                strip,
                self.hints_for_meta(meta),
                meta.target_addr(),
                splice,
            )
            .with_peer_cap_probe(self.peer_v20.clone()),
        )
    }

    #[inline]
    fn is_auth_rejected(&self) -> bool {
        let g = self.auth_rejected_gen.load(Acquire);
        g != u64::MAX && g == crate::dns::current_egress_generation()
    }

    #[inline]
    fn mark_auth_rejected(&self) {
        let eg = crate::dns::current_egress_generation();
        if self.auth_rejected_gen.swap(eg, AcqRel) != eg {
            HaloTelemetry::global().carriers[CARRIER_QUIC].record_fail(HaloFailKind::Auth);
        }
        *self.last_reason.lock() = "quic-auth-rejected";
    }

    fn hints_for_meta(&self, meta: &Metadata) -> u8 {
        let mut h = 0u8;
        if meta.dst_port == 443 || meta.dst_port == 853 || meta.sniffed_host.is_some() {
            h |= HINT_ENCRYPTED;
        }
        if self.effective_class(meta) == TrafficClass::Interactive {
            h |= HINT_LOW_LATENCY;
        }
        h
    }

    fn next_sid(&self) -> u32 {
        let s = self.next_stream_id.fetch_add(1, Relaxed);
        if s == 0 {
            self.next_stream_id.fetch_add(1, Relaxed).max(1)
        } else {
            s
        }
    }

    #[inline]
    fn effective_headstart_ms(&self) -> u64 {
        if let Some(ov) = self.headstart_override_ms {
            return ov.clamp(20, 5000);
        }
        if self.auto_policy == AutoPolicy::Fixed {
            return AUTO_QUIC_HEADSTART_MS;
        }
        let eg = crate::dns::current_egress_generation();
        if self.quic_health.consec_fails_ro(eg) > 0 {
            return 60;
        }
        let q = self.quic_ewma_ms.load(Relaxed);
        let h = self.h2_ewma_ms.load(Relaxed);
        if q > 0 && h > 0 && q > h.saturating_mul(3) / 2 {
            return 50;
        }
        let min_rtt = self.quic_health.min_rtt_ms.load(Relaxed);
        let base = if q > 0 { q } else { min_rtt };
        if base > 0 {
            (base.saturating_mul(9) / 5).clamp(75, 800)
        } else {
            220
        }
    }

    fn sample_quic_pool_health(&self) {
        if self.carrier != HaloCarrier::Auto {
            return;
        }
        for c in self.quic_pool.snapshot_live_conns() {
            self.quic_health.sample_conn(&c);
        }
    }

    fn should_bypass_quic_for_interactive_probe(&self, meta: &Metadata) -> bool {
        self.effective_class(meta) != TrafficClass::Bulk
            && self.h2_pool.has_live(&self.profile)
            && self.quic_pool.all_general_bulk()
            && (!self.quic_pool.has_clean_fast_lane() || self.quic_health.is_suspect_or_demoted())
    }

    #[inline]
    fn note_quic_success(&self, reason: &'static str) {
        self.quic_health.note_dial_success();
        *self.last_reason.lock() = reason;
    }

    #[inline]
    fn note_quic_cooldown_kind(&self, kind: HaloFailKind, reason: &'static str) {
        self.quic_health.note_dial_cooldown(kind);
        *self.last_reason.lock() = reason;
    }

    #[inline]
    fn in_quic_cooldown(&self) -> bool {
        self.quic_health.in_dial_cooldown()
    }

    async fn dial_tcp_raw(&self) -> Result<tokio::net::TcpStream> {
        dial_proxy_tcp(
            &self.dns,
            &self.core.server,
            self.core.port,
            self.tcp_concurrent,
            secs(10),
        )
        .await
    }

    async fn handle_quic_attempt<T, F: Future<Output = Result<T>>>(
        &self,
        res: Result<T>,
        ok_reason: &'static str,
        err_reason: &'static str,
        fb_fut: F,
    ) -> Result<T> {
        match res {
            Ok(v) => {
                self.note_quic_success(ok_reason);
                Ok(v)
            }
            Err(e) => {
                let kind = classify_halo_err(&e);
                if kind == HaloFailKind::Auth {
                    self.mark_auth_rejected();
                    return Err(e);
                }
                self.note_quic_cooldown_kind(kind, err_reason);
                fb_fut.await
            }
        }
    }

    async fn try_quic_or<T, Q, F>(self: &Arc<Self>, quic_fut: Q, fb_fut: F) -> Result<T>
    where
        Q: Future<Output = Result<T>>,
        F: Future<Output = Result<T>>,
    {
        if self.is_auth_rejected() {
            *self.last_reason.lock() = "quic-auth-rejected";
            bail!("HALO QUIC auth rejected");
        }
        self.sample_quic_pool_health();

        // Gate demotion & cooldown BEFORE checking live QUIC pool!
        if self.quic_health.is_demoted() {
            *self.last_reason.lock() = "quic-degraded-fallback";
            return fb_fut.await;
        }
        if self.in_quic_cooldown() {
            *self.last_reason.lock() = "quic-cooldown-fallback";
            return fb_fut.await;
        }
        if self.quic_health.is_suspect() && self.h2_pool.has_live(&self.profile) {
            let q_ms = self.quic_ewma_ms.load(Relaxed);
            let h_ms = self.h2_ewma_ms.load(Relaxed);
            if q_ms == 0 || h_ms == 0 || h_ms <= q_ms.saturating_mul(5) / 4 {
                *self.last_reason.lock() = "quic-suspect-warm-h2";
                return fb_fut.await;
            }
        }

        // Single non-disruptive canary probe when demotion cooldown expires
        if self.quic_health.needs_canary() {
            let _canary_guard = match self.quic_health.try_claim_canary() {
                Some(g) => g,
                None => {
                    self.reclaim_expired_udp_probe_leases(mono_ms());
                    let Some(g) = self.quic_health.try_claim_canary() else {
                        *self.last_reason.lock() = "quic-canary-other-on-h2";
                        return fb_fut.await;
                    };
                    g
                }
            };
            let t0 = Instant::now();
            match timed(secs(2), quic_fut, "HALO QUIC canary timeout").await {
                Ok(v) => {
                    let dial_ms = t0.elapsed().as_millis() as u64;
                    let h2_ms = self.h2_ewma_ms.load(Relaxed);
                    self.sample_quic_pool_health();
                    let tx_loss = self.quic_health.last_tx_loss_bps.load(Relaxed);
                    let too_slow = h2_ms > 0 && dial_ms > (h2_ms.saturating_mul(13) / 10).max(250);
                    if tx_loss >= 200 || too_slow || self.quic_health.is_suspect_or_demoted() {
                        self.quic_health.demote("quic-canary-failed-gate");
                        *self.last_reason.lock() = "quic-canary-failed-gate";
                    } else {
                        self.quic_health.promote_healthy();
                        self.note_quic_success("quic-canary-recovered");
                    }
                    return Ok(v);
                }
                Err(e) => {
                    self.quic_health.demote("quic-canary-err");
                    let kind = classify_halo_err(&e);
                    if kind == HaloFailKind::Auth {
                        self.mark_auth_rejected();
                        return Err(e);
                    }
                    *self.last_reason.lock() = "quic-canary-err-fallback";
                    return fb_fut.await;
                }
            }
        }

        if self.quic_pool.has_live_general() {
            return self
                .handle_quic_attempt(
                    quic_fut.await,
                    "quic-live-pool",
                    "quic-live-failed-fallback",
                    fb_fut,
                )
                .await;
        }

        let hs = self.effective_headstart_ms();
        let race_start = Instant::now();
        tokio::pin!(quic_fut);
        if hs > 0 {
            tokio::select! {
                biased;
                res = &mut quic_fut => {
                    return self
                        .handle_quic_attempt(
                            res,
                            "quic-headstart-win",
                            "quic-headstart-err-fallback",
                            fb_fut,
                        )
                        .await;
                }
                _ = tokio::time::sleep(Duration::from_millis(hs)) => {}
            }
        }
        tokio::pin!(fb_fut);
        tokio::select! {
            res = &mut quic_fut => {
                self.handle_quic_attempt(res, "quic-race-win", "quic-race-err-fallback", fb_fut).await
            }
            res = &mut fb_fut => match res {
                Ok(v) => {
                    *self.last_reason.lock() = "fallback-race-win";
                    let fb_ms = race_start.elapsed().as_millis() as u64;
                    if !self.shutdown.is_cancelled()
                        && !self.quic_health.is_demoted()
                        && self
                            .quic_pool
                            .bg_harvesting
                            .compare_exchange(false, true, AcqRel, Acquire)
                            .is_ok()
                    {
                        let guard = OwnedFlagGuard(self.quic_pool.bg_harvesting.clone());
                        let weak = Arc::downgrade(self);
                        let sd = self.shutdown.clone();
                        let eg = crate::dns::current_egress_generation();
                        tokio::spawn(async move {
                            let _flag = guard;
                            let Some(dial) = weak.upgrade() else {
                                return;
                            };
                            if sd.is_cancelled() || dial.quic_health.is_demoted() {
                                return;
                            }
                            let ht0 = Instant::now();
                            let res = tokio::select! {
                                biased;
                                _ = sd.cancelled() => return,
                                r = timed(
                                    Duration::from_millis(2500),
                                    dial.dial_quic(),
                                    "HALO QUIC harvest timeout",
                                ) => r,
                            };
                            match res {
                                Ok(c) => {
                                    if sd.is_cancelled() || dial.quic_health.is_demoted() {
                                        c.conn.close(0u32.into(), b"demote");
                                    } else {
                                        let dial_ms = ht0.elapsed().as_millis() as u64;
                                        let arc = Arc::new(c);
                                        dial.quic_pool.push_general(arc, eg);
                                        if dial.quic_ewma_ms.load(Relaxed) == 0 {
                                            update_ewma_ms(&dial.quic_ewma_ms, dial_ms);
                                        }
                                        if race_start.elapsed().as_millis() as u64
                                            <= fb_ms.saturating_mul(2).max(1200)
                                        {
                                            dial.quic_health.note_dial_success();
                                        } else {
                                            dial.note_quic_cooldown_kind(
                                                HaloFailKind::SlowRace,
                                                "fallback-race-win",
                                            );
                                        }
                                    }
                                }
                                Err(e) => {
                                    if classify_halo_err(&e) == HaloFailKind::Auth {
                                        dial.mark_auth_rejected();
                                    } else {
                                        dial.note_quic_cooldown_kind(
                                            HaloFailKind::SlowRace,
                                            "fallback-race-win",
                                        );
                                    }
                                }
                            }
                        });
                    }
                    Ok(v)
                }
                Err(e) => match quic_fut.await {
                    Ok(v) => {
                        self.note_quic_success("quic-after-fallback-err");
                        Ok(v)
                    }
                    Err(_) => Err(e),
                },
            }
        }
    }

    async fn dial_quic(&self) -> Result<QuicConn<HaloQuicExtra>> {
        if self.is_auth_rejected() {
            bail!("HALO QUIC auth rejected");
        }
        let dial_to = if self.carrier == HaloCarrier::Auto {
            secs(3)
        } else {
            secs(10)
        };
        let (ep, conn, zr_opt) = timed(
            dial_to,
            dial_quic_connection_0rtt(
                &self.dns,
                &self.core,
                &self.sni,
                self.quic_client_cfg.clone(),
                self.sal_pw.as_deref(),
                "HALO",
            ),
            "HALO QUIC dial timeout",
        )
        .await?;

        let (ctrl_uni, ekm, mut arecv) = if let Some(zr_accepted) = zr_opt {
            let zr_ctrl = open_h3_ctrl_uni(&conn).await;
            let zr_auth_recv =
                match timed(dial_to, conn.open_bi(), "HALO 0-RTT open_bi timeout").await {
                    Ok((mut asend, arecv)) => {
                        let _ = asend.set_priority(PRIORITY_LOW_LAT);
                        let token = encode_0rtt_auth_token(&self.master_key, &self.sni_bind);
                        let mut auth_buf = encode_h3_halo_headers(&self.sni, &self.path, &token);
                        encode_plain_frame(&mut auth_buf, FLAG_FIN, FRAME_FIN, 0, &[]);
                        if asend.write_all(&auth_buf).await.is_ok() {
                            let _ = asend.finish();
                            Some(arecv)
                        } else {
                            None
                        }
                    }
                    Err(_) if conn.close_reason().is_none() => None,
                    Err(e) => return Err(e),
                };
            let accepted = tokio::time::timeout(dial_to, zr_accepted)
                .await
                .map_err(|_| anyhow!("HALO QUIC 0-RTT timeout"))?;
            if let Some(reason) = conn.close_reason() {
                return Err(anyhow!("HALO QUIC handshake closed: {reason}"));
            }
            let mut raw_ekm = [0u8; 32];
            conn.export_keying_material(&mut raw_ekm, EKM_LABEL, EKM_CTX)
                .map_err(|_| anyhow!("HALO QUIC export_keying_material failed"))?;
            if accepted {
                self.zero_rtt_conns.fetch_add(1, Relaxed);
                let arecv = match zr_auth_recv {
                    Some(r) => r,
                    None => {
                        open_1rtt_quic_auth(
                            &conn,
                            &self.master_key,
                            &raw_ekm,
                            &self.sni,
                            &self.path,
                        )
                        .await?
                    }
                };
                (zr_ctrl, raw_ekm, arecv)
            } else {
                let ctrl = open_h3_ctrl_uni(&conn).await;
                let arecv =
                    open_1rtt_quic_auth(&conn, &self.master_key, &raw_ekm, &self.sni, &self.path)
                        .await?;
                (ctrl, raw_ekm, arecv)
            }
        } else {
            let ctrl = open_h3_ctrl_uni(&conn).await;
            let mut raw_ekm = [0u8; 32];
            conn.export_keying_material(&mut raw_ekm, EKM_LABEL, EKM_CTX)
                .map_err(|_| anyhow!("HALO QUIC export_keying_material failed"))?;
            let arecv =
                open_1rtt_quic_auth(&conn, &self.master_key, &raw_ekm, &self.sni, &self.path)
                    .await?;
            (ctrl, raw_ekm, arecv)
        };

        let health_mr = conn.stats().path.min_rtt.as_millis() as u64;
        if health_mr > 0 && self.quic_health.min_rtt_ms.load(Relaxed) == 0 {
            self.quic_health.min_rtt_ms.store(health_mr, Relaxed);
        }
        let init_min_rtt = {
            let r = rtt_dur_ms(conn.stats().path.min_rtt);
            if r > 0 {
                r
            } else {
                rtt_dur_ms(conn.rtt())
            }
        };

        let cancel = CancellationToken::new();
        let auth_gate = Arc::new(QuicClientAuthGate::new());
        {
            let (ac, ag, pv, rej_gen, last_r, pool_w, health_w, cc, eg) = (
                conn.clone(),
                auth_gate.clone(),
                self.peer_v20.clone(),
                self.auth_rejected_gen.clone(),
                self.last_reason.clone(),
                Arc::downgrade(&self.quic_pool),
                Arc::downgrade(&self.quic_health),
                cancel.clone(),
                crate::dns::current_egress_generation(),
            );
            tokio::spawn(async move {
                let res = tokio::select! {
                    biased;
                    _ = cc.cancelled() => return,
                    r = timed(
                        secs(5),
                        read_h3_headers_map(&mut arecv, "HALO auth"),
                        "HALO QUIC auth timeout",
                    ) => r,
                };
                match res {
                    Ok(hdrs) => {
                        let st = hdrs.get(":status").map(String::as_str).unwrap_or("");
                        if st == "200" {
                            let v = if hdrs.contains_key("accept-ranges") {
                                if hdrs.contains_key("x-content-type-options") {
                                    3
                                } else {
                                    2
                                }
                            } else {
                                1
                            };
                            pv.store(v, Release);
                            if let Some(h) = health_w.upgrade() {
                                let mut mr = ac.stats().path.min_rtt.as_millis() as u64;
                                if mr == 0 {
                                    mr = ac.rtt().as_millis() as u64;
                                }
                                if mr > 0 && h.min_rtt_ms.load(Relaxed) == 0 {
                                    h.min_rtt_ms.store(mr, Relaxed);
                                }
                            }
                            ag.state.store(1, Release);
                            ag.notify.notify_waiters();
                        } else {
                            ag.state.store(2, Release);
                            if rej_gen.swap(eg, AcqRel) != eg {
                                HaloTelemetry::global().carriers[CARRIER_QUIC]
                                    .record_fail(HaloFailKind::Auth);
                            }
                            *last_r.lock() = "quic-auth-rejected";
                            ac.close(0x100u32.into(), b"auth rejected");
                            cc.cancel();
                            if let Some(p) = pool_w.upgrade() {
                                p.evict_by_stable_id(ac.stable_id());
                            }
                            ag.notify.notify_waiters();
                        }
                    }
                    Err(_) => {
                        ag.state.store(3, Release);
                        ac.close(0x100u32.into(), b"auth error");
                        cc.cancel();
                        if let Some(p) = pool_w.upgrade() {
                            p.evict_by_stable_id(ac.stable_id());
                        }
                        ag.notify.notify_waiters();
                    }
                }
            });
        }
        let udp_demux: Arc<DashMap<u16, mpsc::Sender<DeliveredQuicUdp>>> = Arc::new(DashMap::new());
        let udp_queued_bytes = Arc::new(AtomicUsize::new(0));
        let udp_loss_degraded = Arc::new(AtomicBool::new(false));
        let udp_loss_epoch = Arc::new(AtomicU64::new(0));
        let udp_pid_reset_seq = Arc::new(AtomicU64::new(0));
        let udp_recovered_seq = Arc::new(AtomicU64::new(0));
        let udp_last_reprobe_ms = Arc::new(AtomicU64::new(0));
        {
            let (
                rc,
                dm,
                qb,
                cc,
                health,
                deg_flag,
                loss_epoch,
                reset_seq,
                recovered_seq,
                auto_demote,
            ) = (
                conn.clone(),
                udp_demux.clone(),
                udp_queued_bytes.clone(),
                cancel.clone(),
                Arc::downgrade(&self.quic_health),
                udp_loss_degraded.clone(),
                udp_loss_epoch.clone(),
                udp_pid_reset_seq.clone(),
                udp_recovered_seq.clone(),
                self.carrier == HaloCarrier::Auto,
            );
            tokio::spawn(async move {
                let mut pid_tracker = UdpPidLossTracker::new();
                let mut recent_pids = RecentPidSet::new();
                let mut reasm = FragAssembler::default();
                let mut last_dgram_ms = 0u64;
                let mut seen_reset_seq = 0u64;
                let mut frag_tick = tokio::time::interval(secs(1));
                frag_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    let pkt = tokio::select! {
                        biased;
                        _ = cc.cancelled() => break,
                        r = rc.read_datagram() => match r {
                            Ok(d) => d,
                            Err(_) => break,
                        },
                        _ = frag_tick.tick() => {
                            let exp = reasm.drain_expired();
                            if exp > 0 {
                                HaloTelemetry::global()
                                    .udp_frag_timeouts
                                    .fetch_add(exp, Relaxed);
                            }
                            continue;
                        }
                    };
                    let Some((aid, pid, fid, fc, opt_addr, payload)) = decode_halo_quic_dgram(&pkt)
                    else {
                        continue;
                    };
                    let tel = HaloTelemetry::global();
                    tel.udp_dgrams_rx.fetch_add(1, Relaxed);
                    if recent_pids.insert(pid) {
                        tel.udp_pids_seen.fetch_add(1, Relaxed);
                    }
                    let delivered = if fc <= 1 {
                        let off = payload.as_ptr() as usize - pkt.as_ptr() as usize;
                        let body = pkt.slice(off..off + payload.len());
                        Some((opt_addr, body))
                    } else {
                        let res =
                            reasm
                                .insert(pid, fid, fc, opt_addr, payload)
                                .map(|(full, ca)| {
                                    tel.udp_frags_reassembled.fetch_add(1, Relaxed);
                                    (ca, Bytes::from(full))
                                });
                        let exp = reasm.drain_expired();
                        if exp > 0 {
                            tel.udp_frag_timeouts.fetch_add(exp, Relaxed);
                        }
                        res
                    };
                    let Some((deliv_addr, deliv_body)) = delivered else {
                        continue;
                    };
                    let now_ms = mono_ms();
                    let cur_reset = reset_seq.load(Acquire);
                    if cur_reset != seen_reset_seq {
                        seen_reset_seq = cur_reset;
                        pid_tracker = UdpPidLossTracker::new();
                    } else if last_dgram_ms > 0 && now_ms.saturating_sub(last_dgram_ms) >= 5_000 {
                        pid_tracker = UdpPidLossTracker::new();
                    }
                    last_dgram_ms = now_ms;
                    if let Some((loss_bps, span, bad_wins)) = pid_tracker.record(pid) {
                        if bad_wins >= 2 || (span >= 24 && loss_bps >= 2500) {
                            deg_flag.store(true, Release);
                            loss_epoch.fetch_add(1, AcqRel);
                            if let Some(h) = health.upgrade() {
                                h.record_udp_pid_loss(loss_bps, span, auto_demote);
                            }
                        } else if deg_flag.load(Acquire) && loss_bps >= 500 {
                            loss_epoch.fetch_add(1, AcqRel);
                            if let Some(h) = health.upgrade() {
                                h.record_udp_pid_loss(loss_bps, span, auto_demote);
                            }
                        } else if bad_wins == 0 && loss_bps < 300 {
                            recovered_seq.store(seen_reset_seq, Release);
                            deg_flag.store(false, Release);
                            if let Some(h) = health.upgrade() {
                                h.last_udp_loss_bps.store(loss_bps, Relaxed);
                            }
                        }
                    }
                    if let Some(tx) = dm.get(&aid) {
                        let plen = deliv_body.len();
                        if qb.load(Relaxed).saturating_add(plen) <= MAX_CLIENT_UDP_QUEUED_BYTES
                            && tx
                                .try_send(DeliveredQuicUdp {
                                    aid,
                                    addr: deliv_addr,
                                    payload: deliv_body,
                                })
                                .is_ok()
                        {
                            qb.fetch_add(plen, Relaxed);
                            tel.udp_queued_bytes.fetch_add(plen as u64, Relaxed);
                            tel.udp_dgrams_delivered.fetch_add(1, Relaxed);
                        } else {
                            tel.udp_queue_drops.fetch_add(1, Relaxed);
                        }
                    }
                }
                let exp = reasm.drain_expired();
                if exp > 0 {
                    HaloTelemetry::global()
                        .udp_frag_timeouts
                        .fetch_add(exp, Relaxed);
                }
                cc.cancel();
                dm.clear();
            });
        }

        if self.port_hop_secs > 0 {
            let (hop_ep, hop_conn, hop_cancel, hop_sd, remote, sal_pw, base_secs) = (
                ep.clone(),
                conn.clone(),
                cancel.clone(),
                self.shutdown.clone(),
                conn.remote_address(),
                self.sal_pw.clone(),
                self.port_hop_secs,
            );
            tokio::spawn(async move {
                loop {
                    let wait_ms = if base_secs == 1 {
                        rand::thread_rng().gen_range(850u64..=1050)
                    } else {
                        let lo = (base_secs * 800).max(1000);
                        rand::thread_rng().gen_range(lo..=(base_secs * 1200).max(lo + 1))
                    };
                    tokio::select! {
                        biased;
                        _ = hop_cancel.cancelled() => break,
                        _ = hop_sd.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                    }
                    if hop_sd.is_cancelled() || hop_conn.close_reason().is_some() {
                        break;
                    }
                    let Ok(udp) = new_quic_client_udp(remote) else {
                        continue;
                    };
                    if let Some(ref pw) = sal_pw {
                        if let Some(rt) = quinn::default_runtime() {
                            if let Ok(wrapped) = rt.wrap_udp_socket(udp) {
                                let obf = Arc::new(SalamanderUdpSocket::new(wrapped, pw.clone()));
                                let _ = hop_ep.rebind_abstract(obf);
                            }
                        }
                    } else {
                        let _ = hop_ep.rebind(udp);
                    }
                }
            });
        }

        HaloTelemetry::global().carriers[CARRIER_QUIC]
            .active_conns
            .fetch_add(1, Relaxed);
        let now_ms = mono_ms();
        Ok(QuicConn {
            _ep: ep,
            conn,
            extra: HaloQuicExtra {
                conn_id: NEXT_HALO_QUIC_CONN_ID.fetch_add(1, Relaxed),
                ekm,
                auth_gate,
                min_rtt_ms: AtomicU64::new(init_min_rtt),
                last_used_ms: AtomicU64::new(now_ms),
                next_assoc: AtomicU16::new(1),
                active_streams: Arc::new(AtomicUsize::new(0)),
                bulk_streams: Arc::new(AtomicUsize::new(0)),
                draining: AtomicBool::new(false),
                udp_loss_degraded,
                udp_loss_epoch,
                next_probe_token: AtomicU64::new(1),
                udp_probe_lease: SyncMutex::new(None),
                udp_pid_reset_seq,
                udp_recovered_seq,
                udp_last_reprobe_ms,
                udp_demux,
                udp_queued_bytes,
                stats_cursor: SyncMutex::new(QuicStatsCursor::new(now_ms)),
                _ctrl_uni: ctrl_uni,
                cancel,
            },
        })
    }

    fn spawn_prewarm_quic_fast_lane(self: &Arc<Self>) {
        if self.opened_reqs.load(Relaxed) < 2
            || self.shutdown.is_cancelled()
            || (self.carrier == HaloCarrier::Auto && self.quic_health.is_demoted())
            || self.quic_pool.has_clean_fast_lane()
        {
            return;
        }
        if self
            .quic_pool
            .fast_prewarming
            .compare_exchange(false, true, AcqRel, Acquire)
            .is_err()
        {
            return;
        }
        let guard = OwnedFlagGuard(self.quic_pool.fast_prewarming.clone());
        let weak = Arc::downgrade(self);
        let sd = self.shutdown.clone();
        tokio::spawn(async move {
            let _flag = guard;
            let Some(dial) = weak.upgrade() else {
                return;
            };
            let _fg = dial.quic_pool.fast_lock.lock().await;
            if sd.is_cancelled() || dial.quic_pool.has_clean_fast_lane() {
                return;
            }
            if dial.carrier == HaloCarrier::Auto && dial.quic_health.is_demoted() {
                return;
            }
            let gen = crate::dns::current_egress_generation();
            let res = tokio::select! {
                biased;
                _ = sd.cancelled() => return,
                r = dial.dial_quic() => r,
            };
            match res {
                Ok(c) => {
                    if sd.is_cancelled() {
                        c.conn.close(0u32.into(), b"shutdown");
                    } else if dial.carrier == HaloCarrier::Auto && dial.quic_health.is_demoted() {
                        c.conn.close(0u32.into(), b"demote");
                    } else {
                        dial.quic_pool.set_fast_lane(Arc::new(c), gen);
                    }
                }
                Err(e) => {
                    let kind = classify_halo_err(&e);
                    HaloTelemetry::global().carriers[CARRIER_QUIC].record_fail(kind);
                    if dial.carrier == HaloCarrier::Auto && kind != HaloFailKind::Auth {
                        dial.quic_health
                            .mark_suspect(mono_ms(), "quic-fastlane-dial-err");
                    }
                }
            }
        });
    }

    async fn try_scale_general(
        &self,
        live_len: usize,
    ) -> Option<(Arc<QuicConn<HaloQuicExtra>>, ActiveSlotGuard)> {
        let _scale = self.quic_pool.try_claim_scale_slot(live_len)?;
        let gen = crate::dns::current_egress_generation();
        match self.dial_quic().await {
            Ok(c) => {
                let arc = Arc::new(c);
                let slot = ActiveSlotGuard::claim(arc.extra.active_streams.clone());
                self.quic_pool.push_general(arc.clone(), gen);
                Some((arc, slot))
            }
            Err(e) => {
                let kind = classify_halo_err(&e);
                HaloTelemetry::global().carriers[CARRIER_QUIC].record_fail(kind);
                if self.carrier == HaloCarrier::Auto && kind != HaloFailKind::Auth {
                    self.quic_health
                        .mark_suspect(mono_ms(), "quic-scale-dial-err");
                }
                None
            }
        }
    }

    fn maybe_reroll_slow_ecmp(self: &Arc<Self>) {
        if self.shutdown.is_cancelled() || self.quic_health.is_suspect_or_demoted() {
            return;
        }
        let eg = crate::dns::current_egress_generation();
        if self.quic_pool.ecmp_rerolls_gen.load(Acquire) != eg
            && self.quic_pool.ecmp_rerolls_gen.swap(eg, AcqRel) != eg
        {
            self.quic_pool.ecmp_rerolls.store(0, Release);
        }
        if self.quic_pool.ecmp_rerolls.load(Acquire) >= 6
            || self.quic_pool.ecmp_rerolling.load(Relaxed)
        {
            return;
        }
        if self
            .quic_pool
            .ecmp_rerolling
            .compare_exchange(false, true, AcqRel, Acquire)
            .is_err()
        {
            return;
        }
        let guard = OwnedFlagGuard(self.quic_pool.ecmp_rerolling.clone());
        let Some((old_id, slow_rtt, is_fast)) = self.quic_pool.find_slow_ecmp_candidate() else {
            drop(guard);
            return;
        };
        self.quic_pool.ecmp_rerolls.fetch_add(1, AcqRel);
        let weak = Arc::downgrade(self);
        let sd = self.shutdown.clone();
        tokio::spawn(async move {
            let _flag = guard;
            let Some(dial) = weak.upgrade() else {
                return;
            };
            if sd.is_cancelled()
                || dial.quic_health.is_suspect_or_demoted()
                || crate::dns::current_egress_generation() != eg
            {
                return;
            }
            let res = tokio::select! {
                biased;
                _ = sd.cancelled() => return,
                r = timed(
                    Duration::from_millis(2500),
                    dial.dial_quic(),
                    "HALO ECMP reroll dial timeout",
                ) => r,
            };
            let Ok(c) = res else {
                return;
            };
            let fresh = Arc::new(c);
            let auth_st = wait_quic_auth_gate(&fresh, Duration::from_millis(1500), Some(&sd)).await;
            if sd.is_cancelled()
                || dial.quic_health.is_suspect_or_demoted()
                || crate::dns::current_egress_generation() != eg
                || auth_st != 1
                || fresh.conn.close_reason().is_some()
            {
                fresh.conn.close(0u32.into(), b"ecmp-discard");
                return;
            }
            let fresh_rtt = refresh_conn_min_rtt(&fresh);
            if fresh_rtt > 0 && fresh_rtt.saturating_add(6) < slow_rtt {
                if dial
                    .quic_pool
                    .replace_slow_conn(old_id, is_fast, fresh.clone(), eg)
                {
                    dial.quic_pool.maybe_promote_fastest_to_fast_lane();
                } else {
                    fresh.conn.close(0u32.into(), b"ecmp-stale");
                }
            } else {
                fresh.conn.close(0u32.into(), b"ecmp-not-faster");
            }
        });
    }

    fn ensure_idle_reaper(self: &Arc<Self>) {
        if self.shutdown.is_cancelled()
            || self
                .idle_reaper_running
                .compare_exchange(false, true, AcqRel, Acquire)
                .is_err()
        {
            return;
        }
        let weak = Arc::downgrade(self);
        let sd = self.shutdown.clone();
        let running = self.idle_reaper_running.clone();
        let tick_ms = self.pool_reap_tick_ms;
        tokio::spawn(async move {
            let mut guard = Some(OwnedFlagGuard(running.clone()));
            loop {
                tokio::select! {
                    biased;
                    _ = sd.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_millis(tick_ms)) => {}
                }
                let Some(dial) = weak.upgrade() else {
                    return;
                };
                let rem = dial.quic_pool.prune_idle()
                    + dial.h2_pool.prune_idle(&dial.profile)
                    + dial.tcp_standby.prune_idle();
                let busy = dial.quic_pool.dialing.load(Acquire) > 0
                    || dial.quic_pool.fast_prewarming.load(Acquire)
                    || dial.h2_pool.dialing.load(Acquire) > 0
                    || dial.h2_pool.prewarming.load(Acquire)
                    || dial.tcp_standby.replenishing.load(Acquire);
                if rem == 0 && !busy {
                    // Release flag then double-check so a concurrent push cannot miss reaping.
                    drop(guard.take());
                    let has_more = !sd.is_cancelled()
                        && (dial.quic_pool.has_any()
                            || dial.h2_pool.has_any()
                            || dial.tcp_standby.has_any());
                    if has_more
                        && running
                            .compare_exchange(false, true, AcqRel, Acquire)
                            .is_ok()
                    {
                        guard = Some(OwnedFlagGuard(running.clone()));
                        continue;
                    }
                    return;
                }
            }
        });
    }

    async fn get_quic_conn(
        self: &Arc<Self>,
        prefer_fast_lane: bool,
        never_fast_lane: bool,
        allow_prewarm: bool,
    ) -> Result<(Arc<QuicConn<HaloQuicExtra>>, ActiveSlotGuard, bool)> {
        for _ in 0..2 {
            if prefer_fast_lane && !never_fast_lane {
                if let Some((fast, slot)) = self.quic_pool.pick_fast_lane() {
                    if allow_prewarm {
                        self.maybe_reroll_slow_ecmp();
                    }
                    return Ok((fast, slot, true));
                }
                if let Some((best, slot, len, bulk, active)) = self.quic_pool.pick_general() {
                    if allow_prewarm && (bulk > 0 || active >= 1) && len < QUIC_POOL_WIDTH {
                        if let Some((arc, fresh_slot)) = self.try_scale_general(len).await {
                            drop(slot);
                            self.spawn_prewarm_quic_fast_lane();
                            return Ok((arc, fresh_slot, false));
                        }
                    }
                    if allow_prewarm {
                        self.spawn_prewarm_quic_fast_lane();
                        self.maybe_reroll_slow_ecmp();
                    }
                    return Ok((best, slot, true));
                }
            } else if let Some((best, slot, len, bulk, active)) = self.quic_pool.pick_general() {
                if bulk == 0 && active == 0 {
                    if allow_prewarm {
                        self.spawn_prewarm_quic_fast_lane();
                        self.maybe_reroll_slow_ecmp();
                    }
                    return Ok((best, slot, true));
                }
                if allow_prewarm
                    && (bulk > 0 || (!prefer_fast_lane && active >= 1))
                    && len < QUIC_POOL_WIDTH
                {
                    if let Some((arc, fresh_slot)) = self.try_scale_general(len).await {
                        drop(slot);
                        self.spawn_prewarm_quic_fast_lane();
                        return Ok((arc, fresh_slot, false));
                    }
                }
                if !never_fast_lane && (bulk > 0 || (len >= QUIC_POOL_WIDTH && active > 0)) {
                    if let Some((fast, fast_slot)) = self.quic_pool.pick_fast_lane() {
                        drop(slot);
                        if allow_prewarm {
                            self.spawn_prewarm_quic_fast_lane();
                            self.maybe_reroll_slow_ecmp();
                        }
                        return Ok((fast, fast_slot, true));
                    }
                }
                if allow_prewarm {
                    self.spawn_prewarm_quic_fast_lane();
                    self.maybe_reroll_slow_ecmp();
                }
                return Ok((best, slot, true));
            }

            let _ig = self.quic_pool.init_lock.lock().await;
            if self.quic_pool.has_live_general() {
                drop(_ig);
                continue;
            }
            let gen = crate::dns::current_egress_generation();
            let arc = Arc::new(self.dial_quic().await?);
            let slot = ActiveSlotGuard::claim(arc.extra.active_streams.clone());
            self.quic_pool.push_general(arc.clone(), gen);
            self.ensure_idle_reaper();
            if allow_prewarm {
                self.spawn_prewarm_quic_fast_lane();
            }
            return Ok((arc, slot, false));
        }

        let gen = crate::dns::current_egress_generation();
        let arc = Arc::new(self.dial_quic().await?);
        let slot = ActiveSlotGuard::claim(arc.extra.active_streams.clone());
        self.quic_pool.push_general(arc.clone(), gen);
        self.ensure_idle_reaper();
        if allow_prewarm {
            self.spawn_prewarm_quic_fast_lane();
        }
        Ok((arc, slot, false))
    }

    fn check_quic_auth_gate(&self, st: &QuicConn<HaloQuicExtra>) -> Result<u8> {
        let auth_st = st.extra.auth_gate.state.load(Acquire);
        if self.is_auth_rejected() || auth_st == 2 {
            self.mark_auth_rejected();
            bail!("HALO QUIC auth rejected");
        }
        if auth_st == 3 {
            bail!("HALO QUIC auth stream closed");
        }
        Ok(auth_st)
    }

    async fn open_quic_bi_bounded(
        &self,
        st: &QuicConn<HaloQuicExtra>,
        to: Duration,
    ) -> Result<(quinn::SendStream, quinn::RecvStream)> {
        tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => bail!("HALO outbound shutdown"),
            _ = st.extra.cancel.cancelled() => bail!("HALO QUIC connection closed"),
            r = tokio::time::timeout(to, st.conn.open_bi()) => match r {
                Ok(Ok(pair)) => Ok(pair),
                Ok(Err(e)) => Err(e.into()),
                Err(_) => bail!("HALO QUIC stream credit exhausted"),
            }
        }
    }

    async fn open_quic_tcp_stream(
        &self,
        st: Arc<QuicConn<HaloQuicExtra>>,
        slot: ActiveSlotGuard,
        target: TargetAddr,
        hints: u8,
        immediate_bulk: bool,
    ) -> Result<BoxS> {
        if self.shutdown.is_cancelled() {
            bail!("HALO outbound shutdown");
        }
        let _ = self.check_quic_auth_gate(&st)?;
        st.extra.last_used_ms.store(mono_ms(), Relaxed);
        let (send, recv) = self
            .open_quic_bi_bounded(&st, Duration::from_millis(1200))
            .await?;
        if self.shutdown.is_cancelled() {
            bail!("HALO outbound shutdown");
        }
        let auth_st = self.check_quic_auth_gate(&st)?;
        let opened_with_bulk = st.extra.bulk_streams.load(Relaxed) > 0;
        let low_lat = (hints & HINT_LOW_LATENCY) != 0;
        let mut prio = PriorityQuicBiStream::new(
            send,
            recv,
            low_lat,
            Some((
                st.extra.active_streams.clone(),
                st.extra.bulk_streams.clone(),
            )),
        )
        .with_owner(st.clone());
        drop(slot);
        if immediate_bulk {
            prio = prio.with_immediate_bulk();
        }
        if self.carrier == HaloCarrier::Auto {
            prio = prio.with_health_sink(Arc::new(QuicConnHealthSink {
                health: self.quic_health.clone(),
                conn: st.clone(),
                opened_with_bulk,
            }));
        }
        if auth_st == 1 {
            prio = prio.with_halo_fast_bytes();
            wrap_fast_tcp_stream(Box::new(prio), hints, &target)
        } else {
            let tok = encode_auth_token(&self.master_key, &st.extra.ekm, false);
            let pre_hdr = encode_h3_halo_headers(&self.sni, &self.path, &tok);
            let eg = crate::dns::current_egress_generation();
            Ok(Box::new(
                HaloStream::new_client(
                    HaloOuter::Boxed(Box::new(prio)),
                    self.next_sid(),
                    self.profile.clone(),
                    pre_hdr,
                    RespStripMode::H3Headers(0),
                    hints,
                    target,
                    false,
                )
                .with_peer_cap_probe(self.peer_v20.clone())
                .with_h3_auth_reject(self.auth_rejected_gen.clone(), eg),
            ))
        }
    }

    async fn dial_quic_tcp(self: &Arc<Self>, meta: &Metadata) -> Result<BoxS> {
        let t0 = Instant::now();
        let cm = &HaloTelemetry::global().carriers[CARRIER_QUIC];
        cm.dials.fetch_add(1, Relaxed);
        let cls = self.effective_class(meta);
        let (target, hints) = (meta.target_addr(), self.hints_for_meta(meta));
        let (low_lat, imm_bulk) = (cls == TrafficClass::Interactive, cls == TrafficClass::Bulk);
        let allow_prewarm = !is_delay_probe(meta);
        let (st, slot, mut pool_hit) = self.get_quic_conn(low_lat, imm_bulk, allow_prewarm).await?;
        if pool_hit {
            cm.pool_hits.fetch_add(1, Relaxed);
        }
        let res = match self
            .open_quic_tcp_stream(st.clone(), slot, target.clone(), hints, imm_bulk)
            .await
        {
            Ok(s) => Ok(s),
            Err(e)
                if !self.is_auth_rejected()
                    && !self.shutdown.is_cancelled()
                    && (st.conn.close_reason().is_some()
                        || e.to_string().contains("stream credit exhausted")) =>
            {
                if st.conn.close_reason().is_some() {
                    self.quic_pool.invalidate(&st);
                }
                let fresh = Arc::new(self.dial_quic().await?);
                if self.shutdown.is_cancelled() {
                    fresh.conn.close(0u32.into(), b"shutdown");
                    bail!("HALO outbound shutdown");
                }
                let fresh_slot = ActiveSlotGuard::claim(fresh.extra.active_streams.clone());
                self.quic_pool
                    .push_general(fresh.clone(), crate::dns::current_egress_generation());
                pool_hit = false;
                self.open_quic_tcp_stream(fresh, fresh_slot, target, hints, imm_bulk)
                    .await
            }
            Err(e) => Err(e),
        };
        if res.is_ok() {
            record_carrier_ok(cm, Some(&self.quic_ewma_ms), pool_hit, t0);
        }
        res
    }

    async fn dial_quic_udp(self: &Arc<Self>) -> Result<Arc<HaloQuicUdpRelay>> {
        let t0 = Instant::now();
        let cm = &HaloTelemetry::global().carriers[CARRIER_QUIC];
        cm.dials.fetch_add(1, Relaxed);
        let (st, slot, pool_hit) = self.get_quic_conn(true, false, true).await?;
        if pool_hit {
            cm.pool_hits.fetch_add(1, Relaxed);
        }
        let (rx_tx, rx_rx) = mpsc::channel(1024);
        let fallback_aid = st
            .extra
            .alloc_assoc_id()
            .ok_or_else(|| anyhow!("HALO QUIC UDP assoc IDs exhausted"))?;
        st.extra.udp_demux.insert(fallback_aid, rx_tx.clone());
        drop(slot);
        record_carrier_ok(cm, Some(&self.quic_ewma_ms), pool_hit, t0);
        Ok(Arc::new(HaloQuicUdpRelay {
            conn: st,
            fallback_aid,
            addr_refresh_ms: self.udp_addr_refresh_ms,
            targets: SyncMutex::new(HashMap::new()),
            assoc_targets: Arc::new(DashMap::new()),
            rx_tx,
            rx_chan: Mutex::new(rx_rx),
            next_pid: AtomicU16::new(1),
            _sess: UdpSessionActiveGuard::open(),
        }))
    }

    async fn open_quic_udp_pipe(
        &self,
        st: &Arc<QuicConn<HaloQuicExtra>>,
        first_shard: bool,
    ) -> Result<Option<Arc<StreamUdpPipe>>> {
        if self.shutdown.is_cancelled() {
            bail!("HALO outbound shutdown");
        }
        if is_quic_conn_dead(st) {
            bail!("HALO QUIC connection closed");
        }
        let auth_st = self.check_quic_auth_gate(st)?;
        st.extra.last_used_ms.store(mono_ms(), Relaxed);
        let (send, recv) = if first_shard {
            let to = if auth_st == 1 && self.carrier == HaloCarrier::Auto {
                Duration::from_millis(150)
            } else {
                Duration::from_millis(800)
            };
            self.open_quic_bi_bounded(st, to).await?
        } else {
            match st.conn.open_bi().now_or_never() {
                Some(Ok(pair)) => pair,
                None | Some(Err(_)) => return Ok(None),
            }
        };
        if self.shutdown.is_cancelled() {
            bail!("HALO outbound shutdown");
        }
        if is_quic_conn_dead(st) {
            bail!("HALO QUIC connection closed");
        }
        let _ = self.check_quic_auth_gate(st)?;
        let prio = PriorityQuicBiStream::new(
            send,
            recv,
            true,
            Some((
                st.extra.active_streams.clone(),
                st.extra.bulk_streams.clone(),
            )),
        )
        .with_owner(st.clone());
        Ok(Some(Arc::new(StreamUdpPipe::fast(
            Box::new(prio),
            self.udp_addr_refresh_ms,
        ))))
    }

    async fn dial_quic_stream_udp(
        &self,
        st: Arc<QuicConn<HaloQuicExtra>>,
    ) -> Result<Arc<dyn PacketRelay>> {
        Ok(Arc::new(ShardedQuicStreamUdpRelay::new(self, &st).await?))
    }

    async fn connect_h2_transport(
        &self,
        base: BoxS,
    ) -> Result<(h2::client::SendRequest<Bytes>, [u8; 32], Arc<AtomicBool>)> {
        let tls = connect_tls(base, &self.tls_opts("h2"), secs(10)).await?;
        let mut ekm = [0u8; 32];
        tls.get_ref()
            .1
            .export_keying_material(&mut ekm, EKM_LABEL, Some(EKM_CTX))
            .map_err(|e| anyhow!("HALO H2 export_keying_material: {e}"))?;
        let (sender, conn) =
            h2_client_handshake(tls, secs(10), "HALO H2 handshake timeout").await?;
        let dead = Arc::new(AtomicBool::new(false));
        let dead_bg = dead.clone();
        tokio::spawn(async move {
            let _ = conn.await;
            dead_bg.store(true, Release);
        });
        Ok((sender, ekm, dead))
    }

    fn send_h2_halo_request(
        &self,
        cli: &mut h2::client::SendRequest<Bytes>,
        ekm: &[u8; 32],
        bytes: Arc<AtomicU64>,
        slot: ActiveSlotGuard,
        bulk: Option<(Arc<AtomicUsize>, bool)>,
        fast_bytes: bool,
    ) -> Result<BoxS> {
        let bearer = encode_bearer_token_stack(&self.master_key, ekm, self.is_cdn());
        let auth_val = HeaderValue::from_bytes(&bearer)?;
        let mut rb = Request::builder().method(Method::POST);
        rb = if let Some(ref uri) = self.h2_uri {
            rb.uri(uri.clone())
        } else {
            rb.uri(format!(
                "https://{}{}",
                format_uri_host(&self.sni),
                clean_path(&self.path)
            ))
        };
        let req = rb
            .header("content-type", "application/octet-stream")
            .header("user-agent", "Mozilla/5.0")
            .header("authorization", auth_val)
            .body(())?;
        let (resp, send) = cli.send_request(req, false)?;
        let active = slot.disarm();
        let mut stream = H2Stream::from_client_parts(send, resp, bytes, active)
            .with_peer_cap_probe(self.peer_v20.clone());
        if fast_bytes {
            stream = stream.with_fast_stream_bytes();
        }
        if let Some((bc, imm)) = bulk {
            stream = stream.with_bulk_counter(bc, imm);
        }
        Ok(Box::new(stream))
    }

    async fn dial_new_h2_entry(&self) -> Result<Arc<H2ConnEntry>> {
        let egress_gen = crate::dns::current_egress_generation();
        let tcp = self.dial_tcp_raw().await?;
        let (sender, ekm, dead) = self.connect_h2_transport(Box::new(tcp)).await?;
        HaloTelemetry::global().carriers[CARRIER_H2]
            .active_conns
            .fetch_add(1, Relaxed);
        Ok(Arc::new(H2ConnEntry {
            sender,
            ekm,
            created: Instant::now(),
            last_used_ms: AtomicU64::new(mono_ms()),
            bytes: Arc::new(AtomicU64::new(0)),
            active: Arc::new(AtomicUsize::new(0)),
            bulk_streams: Arc::new(AtomicUsize::new(0)),
            egress_gen,
            dead,
        }))
    }

    fn spawn_prewarm_h2_pool(self: &Arc<Self>) {
        if self.opened_reqs.load(Relaxed) < 2 || self.shutdown.is_cancelled() {
            return;
        }
        let need_fast = !self.h2_pool.has_clean_fast_lane(&self.profile);
        let cur_len = self.h2_pool.general_len(&self.profile);
        if !need_fast && cur_len >= H2_POOL_WIDTH {
            return;
        }
        if self
            .h2_pool
            .prewarming
            .compare_exchange(false, true, AcqRel, Acquire)
            .is_err()
        {
            return;
        }
        let guard = OwnedFlagGuard(self.h2_pool.prewarming.clone());
        let weak = Arc::downgrade(self);
        let sd = self.shutdown.clone();
        tokio::spawn(async move {
            let _flag = guard;
            let Some(dial) = weak.upgrade() else {
                return;
            };
            if !sd.is_cancelled() && !dial.h2_pool.has_clean_fast_lane(&dial.profile) {
                let _fg = dial.h2_pool.fast_lock.lock().await;
                if !sd.is_cancelled() && !dial.h2_pool.has_clean_fast_lane(&dial.profile) {
                    let res = tokio::select! {
                        biased;
                        _ = sd.cancelled() => return,
                        r = dial.dial_new_h2_entry() => r,
                    };
                    if let Ok(entry) = res {
                        if !sd.is_cancelled() {
                            dial.h2_pool.set_fast_lane(entry);
                        }
                    }
                }
            }
            if sd.is_cancelled() {
                return;
            }
            let live = dial.h2_pool.general_len(&dial.profile);
            let mut slots = Vec::new();
            while slots.len() + live < H2_POOL_WIDTH {
                let Some(s) = dial.h2_pool.try_claim_scale_slot(live) else {
                    break;
                };
                slots.push(s);
            }
            if slots.is_empty() {
                return;
            }
            let futs = slots.into_iter().map(|slot| {
                let d = dial.clone();
                let sdc = sd.clone();
                async move {
                    let _slot = slot;
                    let res = tokio::select! {
                        biased;
                        _ = sdc.cancelled() => return,
                        r = d.dial_new_h2_entry() => r,
                    };
                    if let Ok(entry) = res {
                        if !sdc.is_cancelled() {
                            d.h2_pool.push_entry(entry, &d.profile);
                        }
                    }
                }
            });
            let _ = join_all(futs).await;
        });
    }

    async fn get_h2_entry(
        self: &Arc<Self>,
        prefer_fast_lane: bool,
        never_fast_lane: bool,
        allow_prewarm: bool,
    ) -> Result<(Arc<H2ConnEntry>, ActiveSlotGuard, bool)> {
        if prefer_fast_lane && !never_fast_lane {
            if let Some((fast, slot)) = self.h2_pool.pick_fast_lane(&self.profile) {
                if allow_prewarm {
                    self.spawn_prewarm_h2_pool();
                }
                return Ok((fast, slot, true));
            }
            if let Some((entry, slot, _, min_bulk, min_active)) =
                self.h2_pool.pick_best(&self.profile)
            {
                if min_bulk == 0 && min_active == 0 {
                    if allow_prewarm {
                        self.spawn_prewarm_h2_pool();
                    }
                    return Ok((entry, slot, true));
                }
                drop(slot);
            }
            let _fg = self.h2_pool.fast_lock.lock().await;
            if let Some((fast, slot)) = self.h2_pool.pick_fast_lane(&self.profile) {
                if allow_prewarm {
                    self.spawn_prewarm_h2_pool();
                }
                return Ok((fast, slot, true));
            }
            let fresh = self.dial_new_h2_entry().await?;
            let slot = ActiveSlotGuard::claim(fresh.active.clone());
            self.h2_pool.set_fast_lane(fresh.clone());
            self.ensure_idle_reaper();
            if allow_prewarm {
                self.spawn_prewarm_h2_pool();
            }
            return Ok((fresh, slot, false));
        }

        if let Some((entry, slot, len, min_bulk, min_active)) =
            self.h2_pool.pick_best(&self.profile)
        {
            if min_bulk == 0 && min_active == 0 {
                if allow_prewarm {
                    self.spawn_prewarm_h2_pool();
                }
                return Ok((entry, slot, true));
            }
            if allow_prewarm && len < H2_POOL_WIDTH {
                if let Some(_scale) = self.h2_pool.try_claim_scale_slot(len) {
                    if let Ok(fresh) = self.dial_new_h2_entry().await {
                        drop(slot);
                        let fresh_slot = ActiveSlotGuard::claim(fresh.active.clone());
                        self.h2_pool.push_entry(fresh.clone(), &self.profile);
                        self.ensure_idle_reaper();
                        self.spawn_prewarm_h2_pool();
                        return Ok((fresh, fresh_slot, false));
                    }
                }
            }
            if !never_fast_lane && (min_bulk > 0 || (len >= H2_POOL_WIDTH && min_active > 0)) {
                if let Some((fast, fast_slot)) = self.h2_pool.pick_fast_lane(&self.profile) {
                    drop(slot);
                    if allow_prewarm {
                        self.spawn_prewarm_h2_pool();
                    }
                    return Ok((fast, fast_slot, true));
                }
            }
            if allow_prewarm {
                self.spawn_prewarm_h2_pool();
            }
            return Ok((entry, slot, true));
        }

        let _g = self.h2_pool.init_lock.lock().await;
        if let Some((entry, slot, _, _, _)) = self.h2_pool.pick_best(&self.profile) {
            return Ok((entry, slot, true));
        }
        let entry = self.dial_new_h2_entry().await?;
        let slot = ActiveSlotGuard::claim(entry.active.clone());
        self.h2_pool.push_entry(entry.clone(), &self.profile);
        self.ensure_idle_reaper();
        if allow_prewarm {
            self.spawn_prewarm_h2_pool();
        }
        Ok((entry, slot, false))
    }

    async fn open_h2_raw_stream(
        self: &Arc<Self>,
        prefer_fast_lane: bool,
        never_fast_lane: bool,
        track_bulk: bool,
        immediate_bulk: bool,
        fast_bytes: bool,
        allow_prewarm: bool,
    ) -> Result<BoxS> {
        if self.shutdown.is_cancelled() {
            bail!("HALO outbound shutdown");
        }
        let t0 = Instant::now();
        let cm = &HaloTelemetry::global().carriers[CARRIER_H2];
        cm.dials.fetch_add(1, Relaxed);
        let mut last_err = anyhow!("HALO H2 pool open failed");
        for _ in 0..2 {
            let (entry, slot, pool_hit) = self
                .get_h2_entry(prefer_fast_lane, never_fast_lane, allow_prewarm)
                .await?;
            if pool_hit {
                cm.pool_hits.fetch_add(1, Relaxed);
            }
            let mut cli = match timed(
                secs(8),
                entry.sender.clone().ready(),
                "HALO H2 ready timeout",
            )
            .await
            {
                Ok(c) => c,
                Err(e) => {
                    drop(slot);
                    self.h2_pool.evict(&entry);
                    last_err = e;
                    continue;
                }
            };
            let bulk = track_bulk.then(|| (entry.bulk_streams.clone(), immediate_bulk));
            match self.send_h2_halo_request(
                &mut cli,
                &entry.ekm,
                entry.bytes.clone(),
                slot,
                bulk,
                fast_bytes,
            ) {
                Ok(stream) => {
                    entry.last_used_ms.store(mono_ms(), Relaxed);
                    record_carrier_ok(cm, Some(&self.h2_ewma_ms), pool_hit, t0);
                    return Ok(stream);
                }
                Err(e) => {
                    self.h2_pool.evict(&entry);
                    last_err = e;
                }
            }
        }
        cm.record_fail(classify_halo_err(&last_err));
        Err(last_err)
    }

    async fn dial_h2_tcp(self: &Arc<Self>, meta: &Metadata) -> Result<BoxS> {
        let cls = self.effective_class(meta);
        let (prefer_fast, never_fast) =
            (cls == TrafficClass::Interactive, cls == TrafficClass::Bulk);
        let use_fast = self.peer_v20.load(Acquire) >= 2;
        let allow_prewarm = !is_delay_probe(meta);
        let raw = self
            .open_h2_raw_stream(
                prefer_fast,
                never_fast,
                cls != TrafficClass::Interactive,
                cls == TrafficClass::Bulk,
                use_fast,
                allow_prewarm,
            )
            .await?;
        if use_fast {
            return wrap_fast_tcp_stream(raw, self.hints_for_meta(meta), &meta.target_addr());
        }
        Ok(self.wrap_client_halo(
            HaloOuter::Boxed(raw),
            BytesMut::new(),
            RespStripMode::None,
            meta,
            false,
        ))
    }

    async fn dial_h2_udp(self: &Arc<Self>) -> Result<Arc<dyn PacketRelay>> {
        let use_fast = self.peer_v20.load(Acquire) >= 2;
        let raw = self
            .open_h2_raw_stream(true, false, false, false, false, true)
            .await?;
        if use_fast {
            return Ok(HaloStreamUdpRelay::into_fast_relay(
                raw,
                self.udp_addr_refresh_ms,
            ));
        }
        Ok(HaloStreamUdpRelay::into_relay(
            raw,
            self.udp_addr_refresh_ms,
        ))
    }

    async fn wrap_h2_over(&self, base: BoxS, meta: &Metadata) -> Result<BoxS> {
        let (sender, ekm, _) = self.connect_h2_transport(base).await?;
        let mut cli = timed(secs(8), sender.ready(), "HALO H2 relay ready timeout").await?;
        let slot = ActiveSlotGuard::claim(Arc::new(AtomicUsize::new(0)));
        let use_fast = self.peer_v20.load(Acquire) >= 2;
        let raw = self.send_h2_halo_request(
            &mut cli,
            &ekm,
            Arc::new(AtomicU64::new(0)),
            slot,
            None,
            use_fast,
        )?;
        if use_fast {
            return wrap_fast_tcp_stream(raw, self.hints_for_meta(meta), &meta.target_addr());
        }
        Ok(self.wrap_client_halo(
            HaloOuter::Boxed(raw),
            BytesMut::new(),
            RespStripMode::None,
            meta,
            false,
        ))
    }

    async fn dial_raw_tls_http1(&self) -> Result<(RustlsRecordStream<BoxS>, [u8; 32])> {
        let tcp = self.dial_tcp_raw().await?;
        let tls = RustlsRecordStream::connect(
            Box::new(tcp) as BoxS,
            &self.tls_opts("http/1.1"),
            secs(10),
        )
        .await?;
        let mut ekm = [0u8; 32];
        tls.engine()
            .export_keying_material(&mut ekm, EKM_LABEL, EKM_CTX)?;
        Ok((tls, ekm))
    }

    fn spawn_replenish_tcp_standby(self: &Arc<Self>) {
        if self.shutdown.is_cancelled() {
            return;
        }
        let cur = self.tcp_standby.len_live();
        if cur > TCP_STANDBY_LOW_WATERMARK || cur >= TCP_STANDBY_MAX {
            return;
        }
        if self
            .tcp_standby
            .replenishing
            .compare_exchange(false, true, AcqRel, Acquire)
            .is_err()
        {
            return;
        }
        let guard = OwnedFlagGuard(self.tcp_standby.replenishing.clone());
        let weak = Arc::downgrade(self);
        let sd = self.shutdown.clone();
        tokio::spawn(async move {
            let _flag = guard;
            let Some(dial) = weak.upgrade() else {
                return;
            };
            for _ in 0..2 {
                if sd.is_cancelled() {
                    break;
                }
                let need = TCP_STANDBY_MAX.saturating_sub(dial.tcp_standby.len_live());
                if need == 0 {
                    break;
                }
                let mut handles = Vec::with_capacity(need);
                for _ in 0..need {
                    let d = dial.clone();
                    let sdc = sd.clone();
                    handles.push(tokio::spawn(async move {
                        let eg = crate::dns::current_egress_generation();
                        let res = tokio::select! {
                            biased;
                            _ = sdc.cancelled() => return,
                            r = d.dial_raw_tls_http1() => r,
                        };
                        if let Ok((tls, ekm)) = res {
                            if !sdc.is_cancelled() {
                                d.tcp_standby.push(TcpStandbyEntry {
                                    tls,
                                    ekm,
                                    created_ms: mono_ms(),
                                    egress_gen: eg,
                                });
                            }
                        }
                    }));
                }
                for h in handles {
                    let _ = h.await;
                }
                if dial.tcp_standby.len_live() > TCP_STANDBY_LOW_WATERMARK {
                    break;
                }
            }
        });
    }

    async fn wrap_tcp_splice(&self, base: BoxS, meta: &Metadata) -> Result<BoxS> {
        let tls = RustlsRecordStream::connect(base, &self.tls_opts("http/1.1"), secs(10)).await?;
        let mut ekm = [0u8; 32];
        tls.engine()
            .export_keying_material(&mut ekm, EKM_LABEL, EKM_CTX)?;
        let token = encode_auth_token(&self.master_key, &ekm, self.is_cdn());
        let hdr = build_http1_upgrade_request(&self.sni, &self.path, &token);
        Ok(self.wrap_client_halo(
            HaloOuter::Splice(tls),
            hdr,
            RespStripMode::Http1Upgrade,
            meta,
            !self.is_cdn(),
        ))
    }

    async fn acquire_tcp_standby_or_dial(
        self: &Arc<Self>,
        allow_replenish: bool,
    ) -> Result<(RustlsRecordStream<BoxS>, BytesMut)> {
        let t0 = Instant::now();
        let cm = &HaloTelemetry::global().carriers[CARRIER_TCP];
        cm.dials.fetch_add(1, Relaxed);
        let (pool_hit, tls_res) = if let Some(pair) = self.tcp_standby.take() {
            (true, Ok(pair))
        } else {
            (false, self.dial_raw_tls_http1().await)
        };
        if pool_hit {
            cm.pool_hits.fetch_add(1, Relaxed);
        }
        let (tls, ekm) = match tls_res {
            Ok(v) => v,
            Err(e) => {
                cm.record_fail(classify_halo_err(&e));
                return Err(e);
            }
        };
        if allow_replenish {
            self.spawn_replenish_tcp_standby();
            self.ensure_idle_reaper();
        }
        let token = encode_auth_token(&self.master_key, &ekm, self.is_cdn());
        let req = build_http1_upgrade_request(&self.sni, &self.path, &token);
        record_carrier_ok(cm, None, pool_hit, t0);
        Ok((tls, req))
    }

    async fn dial_tcp_splice(self: &Arc<Self>, meta: &Metadata) -> Result<BoxS> {
        let (tls, hdr) = self
            .acquire_tcp_standby_or_dial(!is_delay_probe(meta))
            .await?;
        Ok(self.wrap_client_halo(
            HaloOuter::Splice(tls),
            hdr,
            RespStripMode::Http1Upgrade,
            meta,
            !self.is_cdn(),
        ))
    }

    async fn dial_tcp_splice_udp(self: &Arc<Self>) -> Result<Arc<dyn PacketRelay>> {
        let (mut tls, req) = self.acquire_tcp_standby_or_dial(true).await?;
        tls.set_batch_records(true);
        Ok(HaloStreamUdpRelay::into_relay_with_opts(
            Box::new(tls),
            req,
            false,
            true,
            self.udp_addr_refresh_ms,
            Some(self.peer_v20.clone()),
        ))
    }

    async fn dial_tcp_fallback(self: &Arc<Self>, meta: &Metadata) -> Result<BoxS> {
        if self.flow == HaloFlow::Splice {
            self.dial_tcp_splice(meta).await
        } else {
            self.dial_h2_tcp(meta).await
        }
    }
}

pub struct HaloOutbound {
    p: Arc<HaloDial>,
}

impl Drop for HaloOutbound {
    fn drop(&mut self) {
        self.p.shutdown.cancel();
        self.p.quic_pool.drain_all();
        self.p.h2_pool.drain_all();
        self.p.tcp_standby.clear();
    }
}

impl HaloOutbound {
    pub fn from_config_with_concurrency(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        conc: bool,
    ) -> Result<Arc<Self>> {
        let pw = cfg
            .password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("HALO '{}' requires password", cfg.name))?;
        let master_key = derive_master_key(pw);
        let profile = HaloProfile::from_master_key(&master_key);
        let flow = match norm_opt(cfg.flow.as_deref()).as_deref() {
            None | Some("") | Some("auto") => HaloFlow::Auto,
            Some("halo-splice" | "splice") => HaloFlow::Splice,
            Some("halo-cdn" | "cdn") => HaloFlow::Cdn,
            Some(o) => bail!("HALO '{}' unsupported flow '{o}'", cfg.name),
        };
        let carrier = match norm_opt(cfg.network.as_deref()).as_deref() {
            None | Some("") | Some("auto") => {
                if flow == HaloFlow::Cdn {
                    HaloCarrier::H2
                } else {
                    HaloCarrier::Auto
                }
            }
            Some("quic" | "h3") => HaloCarrier::Quic,
            Some("h2") => HaloCarrier::H2,
            Some("tcp") => HaloCarrier::TcpSplice,
            Some(o) => bail!("HALO '{}' unsupported network '{o}'", cfg.name),
        };
        let custom_path = cfg
            .h2_opts
            .as_ref()
            .map(|h| h.path.as_str())
            .or_else(|| cfg.http_opts.as_ref()?.path.first().map(String::as_str))
            .or_else(|| cfg.ws_opts.as_ref().map(|w| w.path.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "/");
        let path = custom_path
            .map(clean_path)
            .unwrap_or_else(|| profile.default_path.to_string());
        let extra_u64 = |k: &str| -> Option<u64> {
            cfg.extra.get(k).and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
            })
        };
        let extra_str = |k: &str| norm_opt(cfg.extra.get(k).and_then(|v| v.as_str()));
        let port_hop_secs = extra_u64("port-hop-interval").unwrap_or(0);
        let udp_mode = match norm_opt(cfg.udp_relay_mode.as_deref()).as_deref() {
            Some("quic" | "native") => UdpRelayMode::Quic,
            Some("stream" | "h2" | "tcp") => UdpRelayMode::Stream,
            _ => UdpRelayMode::Auto,
        };
        let traffic_class = match extra_str("traffic-class").as_deref() {
            Some("interactive" | "low-latency") => TrafficClass::Interactive,
            Some("standard") => TrafficClass::Standard,
            Some("bulk") => TrafficClass::Bulk,
            _ => TrafficClass::Auto,
        };
        let auto_policy = match extra_str("auto-policy").as_deref() {
            Some("fixed") => AutoPolicy::Fixed,
            _ => AutoPolicy::Dynamic,
        };
        let headstart_override_ms = extra_u64("auto-headstart-ms");
        let cooldown_override_ms = extra_u64("auto-cooldown-ms");
        let udp_addr_refresh_ms = extra_u64("udp-addr-refresh-ms")
            .filter(|&v| v > 0)
            .unwrap_or(UDP_TARGET_ADDR_REFRESH_MS);
        let udp_handoff_drain_ms = extra_u64("udp-handoff-drain-ms")
            .filter(|&v| v > 0)
            .unwrap_or(UDP_HANDOFF_DRAIN_MS);
        let udp_reprobe_ms = extra_u64("udp-reprobe-ms")
            .filter(|&v| v > 0)
            .unwrap_or(UDP_FALLBACK_REPROBE_MS);
        let sni = cfg.effective_sni();
        let sni_bind = derive_0rtt_bind_key(&sni);
        let h2_uri = format!("https://{}{}", format_uri_host(&sni), clean_path(&path))
            .parse::<Uri>()
            .ok();
        let skip_cert_verify = cfg.skip_cert_verify.unwrap_or(false);
        let sal_pw = parse_salamander_pw(cfg);
        let quic_alpn = cfg
            .alpn
            .clone()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["h3".to_string()]);
        let cc_name = norm_opt(cfg.congestion_controller.as_deref())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "bbr".to_string());
        let mut quic_tr = halo_quic_transport(32, sal_pw.is_some());
        apply_quic_congestion(&mut quic_tr, Some(cc_name.as_str()));
        let quic_client_cfg =
            build_quic_client_config(&sni, &quic_alpn, skip_cert_verify, quic_tr)?;
        let pool_idle_timeout_ms = extra_u64("pool-idle-timeout-ms")
            .filter(|&v| v > 0)
            .unwrap_or(POOL_IDLE_TIMEOUT_MS);
        let pool_reap_tick_ms = extra_u64("pool-reap-tick-ms")
            .filter(|&v| v > 0)
            .map(|v| v.clamp(25, 60_000))
            .unwrap_or(POOL_REAP_TICK_MS);
        let quic_pool = Arc::new(HaloQuicPool::new(pool_idle_timeout_ms));
        let quic_health = Arc::new(QuicHealthMonitor::new(
            quic_pool.clone(),
            cooldown_override_ms,
            auto_policy == AutoPolicy::Fixed,
        ));
        let p = Arc::new(HaloDial {
            core: OutboundCore::from_config(cfg, true),
            master_key,
            sni_bind,
            profile,
            carrier,
            flow,
            udp_mode,
            traffic_class,
            auto_policy,
            cc_name,
            headstart_override_ms,
            udp_addr_refresh_ms,
            udp_handoff_drain_ms,
            udp_reprobe_ms,
            sni,
            path,
            h2_uri,
            quic_client_cfg,
            skip_cert_verify,
            sal_pw,
            port_hop_secs,
            tcp_concurrent: conc,
            dns,
            quic_pool,
            quic_health,
            h2_pool: HaloH2Pool::new(pool_idle_timeout_ms),
            tcp_standby: HaloTcpStandbyPool::new(),
            pool_reap_tick_ms,
            idle_reaper_running: Arc::new(AtomicBool::new(false)),
            shutdown: CancellationToken::new(),
            opened_reqs: AtomicU64::new(0),
            next_stream_id: AtomicU32::new(1),
            quic_ewma_ms: AtomicU64::new(0),
            h2_ewma_ms: AtomicU64::new(0),
            zero_rtt_conns: Arc::new(AtomicU64::new(0)),
            peer_v20: Arc::new(AtomicU8::new(0)),
            auth_rejected_gen: Arc::new(AtomicU64::new(u64::MAX)),
            last_reason: Arc::new(SyncMutex::new("init")),
            udp_relays: SyncMutex::new(Vec::new()),
            udp_phase_lock: SyncRwLock::new(()),
        });
        HaloTelemetry::global().register_pool(Arc::downgrade(&p) as Weak<dyn HaloPoolInspect>);
        Ok(Arc::new(Self { p }))
    }
}

#[async_trait]
impl OutboundHandler for HaloOutbound {
    impl_outbound_core!(relay p.core, "Halo");

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        if !is_delay_probe(meta) {
            self.p.opened_reqs.fetch_add(1, Relaxed);
        }
        let stream = match self.p.carrier {
            HaloCarrier::Quic => self.p.dial_quic_tcp(meta).await?,
            HaloCarrier::H2 => self.p.dial_h2_tcp(meta).await?,
            HaloCarrier::TcpSplice => self.p.dial_tcp_splice(meta).await?,
            HaloCarrier::Auto => {
                if self.p.should_bypass_quic_for_interactive_probe(meta) {
                    *self.p.last_reason.lock() = "quic-bulk-warm-h2-bypass";
                    self.p.dial_tcp_fallback(meta).await?
                } else {
                    self.p
                        .try_quic_or(self.p.dial_quic_tcp(meta), self.p.dial_tcp_fallback(meta))
                        .await?
                }
            }
        };
        self.p.ensure_idle_reaper();
        Ok(self.p.core.lazy_tcp(stream))
    }

    async fn dial_tcp_over(&self, stream: BoxS, meta: &Metadata) -> Result<DialedTcp> {
        let wrapped = if self.p.carrier == HaloCarrier::H2 || self.p.is_cdn() {
            self.p.wrap_h2_over(stream, meta).await?
        } else {
            self.p.wrap_tcp_splice(stream, meta).await?
        };
        Ok(self.p.core.lazy_tcp(wrapped))
    }

    async fn dial_udp(&self, _meta: &Metadata) -> Result<DialedUdp> {
        self.p.opened_reqs.fetch_add(1, Relaxed);
        self.p.core.require_udp("HALO")?;
        let relay: Arc<dyn PacketRelay> = match self.p.udp_mode {
            UdpRelayMode::Quic => self.p.dial_quic_udp().await? as Arc<dyn PacketRelay>,
            UdpRelayMode::Stream => {
                if self.p.carrier == HaloCarrier::TcpSplice || self.p.flow == HaloFlow::Splice {
                    self.p.dial_tcp_splice_udp().await?
                } else if self.p.carrier == HaloCarrier::Auto {
                    self.p.sample_quic_pool_health();
                    let live_quic = if self.p.quic_health.allows_new_quic() {
                        self.p.quic_pool.pick_fast_lane().or_else(|| {
                            self.p
                                .quic_pool
                                .pick_general()
                                .map(|(c, slot, ..)| (c, slot))
                        })
                    } else {
                        None
                    };
                    if let Some((qconn, qslot)) = live_quic {
                        self.p.spawn_prewarm_quic_fast_lane();
                        let res = self.p.dial_quic_stream_udp(qconn.clone()).await;
                        drop(qslot);
                        match res {
                            Ok(qr) => {
                                Arc::new(HybridStreamUdpRelay::new(self.p.clone(), qconn, qr))
                            }
                            Err(e)
                                if self.p.shutdown.is_cancelled() || self.p.is_auth_rejected() =>
                            {
                                return Err(e);
                            }
                            Err(_) => {
                                let r = self.p.dial_h2_udp().await?;
                                self.p.spawn_prewarm_h2_pool();
                                r
                            }
                        }
                    } else {
                        let r = self.p.dial_h2_udp().await?;
                        self.p.spawn_prewarm_h2_pool();
                        r
                    }
                } else {
                    self.p.dial_h2_udp().await?
                }
            }
            UdpRelayMode::Auto => match self.p.carrier {
                HaloCarrier::Quic => {
                    let primary = self.p.dial_quic_udp().await?;
                    let adaptive = AdaptiveHaloUdpRelay::new(
                        self.p.clone(),
                        primary,
                        UdpFallbackKind::QuicStream,
                    );
                    self.p.register_udp_relay(&adaptive);
                    adaptive
                }
                HaloCarrier::H2 => self.p.dial_h2_udp().await?,
                HaloCarrier::TcpSplice => self.p.dial_tcp_splice_udp().await?,
                HaloCarrier::Auto => {
                    self.p
                        .try_quic_or(
                            async {
                                let primary = self.p.dial_quic_udp().await?;
                                let adaptive = AdaptiveHaloUdpRelay::new(
                                    self.p.clone(),
                                    primary,
                                    UdpFallbackKind::H2Stream,
                                );
                                self.p.register_udp_relay(&adaptive);
                                Ok(adaptive as Arc<dyn PacketRelay>)
                            },
                            self.p.dial_h2_udp(),
                        )
                        .await?
                }
            },
        };
        self.p.ensure_idle_reaper();
        Ok(DialedUdp::simple(relay, &self.p.core.name))
    }
}
