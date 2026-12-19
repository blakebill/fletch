use super::{
    apply_quic_congestion, build_quic_client_config, dial_quic_connection, halo_quic_transport,
    hysteria2::SalamanderUdpSocket, mono_ms, new_quic_client_udp, open_h3_ctrl_uni,
    parse_salamander_pw, prelude::*, FragAssembler, PriorityQuicBiStream, QuicConn,
    PRIORITY_LOW_LAT,
};
use crate::{
    common::stream::PrefixedStream,
    transport::{
        clean_path, format_uri_host,
        h2::{h2_client_handshake, read_h3_headers_map, H2Stream},
        halo::{
            build_http1_upgrade_request, decode_halo_quic_dgram, derive_master_key,
            encode_auth_token, encode_bearer_token_stack, encode_h3_halo_headers,
            encode_halo_stream_udp, encode_plain_frame, for_each_halo_quic_dgram,
            http1_has_fast1_cap, parse_halo_stream_udp_frame, CarrierMetrics, HaloFailKind,
            HaloOuter, HaloPoolInspect, HaloProfile, HaloStream, HaloTelemetry, RespStripMode,
            StreamUdpFrame, CARRIER_H2, CARRIER_QUIC, CARRIER_TCP, EKM_CTX, EKM_LABEL,
            FAST_STREAM_MAGIC, FLAG_FIN, FLAG_PASSTHROUGH_CAP, FRAME_FIN, FRAME_OPEN_TCP,
            FRAME_OPEN_UDP, HALO_CAP_FAST1, HALO_CAP_HDR, HINT_ENCRYPTED, HINT_LOW_LATENCY,
            PEER_CAP_FAST1, PEER_CAP_LEGACY, PEER_CAP_UNKNOWN,
        },
        http_status, read_http_raw,
        tls::{connect_tls, TlsOptions},
        vision::RustlsRecordStream,
    },
};
use dashmap::DashMap;
use http::{HeaderValue, Method, Request, Uri};
use parking_lot::Mutex as SyncMutex;
use rand::Rng;
use serde_json::{json, Value as JsonValue};
use std::{
    collections::HashMap,
    future::Future,
    sync::{
        atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering::*},
        Weak,
    },
    time::Instant,
};
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;

const H2_POOL_WIDTH: usize = 4;
const QUIC_POOL_WIDTH: usize = 4;
const QUIC_COOLDOWN_MS: u64 = 30_000;
const AUTO_QUIC_HEADSTART_MS: u64 = 300;
const POOL_IDLE_TIMEOUT_MS: u64 = 180_000;
const MAX_CLIENT_UDP_QUEUED_BYTES: usize = 4 << 20;
const UDP_FALLBACK_STREAM_AID: u16 = 1;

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

struct DialSlotGuard<'a>(&'a AtomicUsize);

impl Drop for DialSlotGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, AcqRel);
    }
}

fn try_claim_slot(
    dialing: &AtomicUsize,
    live_len: usize,
    width: usize,
) -> Option<DialSlotGuard<'_>> {
    let mut cur = dialing.load(Acquire);
    loop {
        if live_len + cur >= width {
            return None;
        }
        match dialing.compare_exchange_weak(cur, cur + 1, AcqRel, Acquire) {
            Ok(_) => return Some(DialSlotGuard(dialing)),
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
    egress_gen: u64,
    dead: Arc<AtomicBool>,
    cap: Arc<AtomicU8>,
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
    fn is_eligible_at(&self, profile: &HaloProfile, now_ms: u64, now: Instant, eg: u64) -> bool {
        let act = self.active.load(Relaxed);
        let idle_ok = act > 0
            || now_ms.saturating_sub(self.last_used_ms.load(Relaxed)) <= POOL_IDLE_TIMEOUT_MS;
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
    dialing: AtomicUsize,
    init_lock: Mutex<()>,
}

impl HaloH2Pool {
    fn new() -> Self {
        Self {
            entries: SyncMutex::new(Vec::with_capacity(H2_POOL_WIDTH)),
            dialing: AtomicUsize::new(0),
            init_lock: Mutex::new(()),
        }
    }

    fn pick_best(&self, profile: &HaloProfile) -> Option<(Arc<H2ConnEntry>, usize, usize)> {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let mut guard = self.entries.lock();
        guard.retain(|e| e.is_eligible_at(profile, now_ms, now, eg));
        let len = guard.len();
        if len == 0 {
            return None;
        }
        let best = guard
            .iter()
            .min_by_key(|e| e.active.load(Relaxed))
            .cloned()?;
        best.last_used_ms.store(now_ms, Relaxed);
        let min_active = best.active.load(Relaxed);
        Some((best, len, min_active))
    }

    fn stats(&self, profile: &HaloProfile) -> (usize, usize) {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let mut guard = self.entries.lock();
        guard.retain(|e| e.is_eligible_at(profile, now_ms, now, eg));
        let active: usize = guard.iter().map(|e| e.active.load(Relaxed)).sum();
        (guard.len(), active)
    }

    fn try_claim_scale_slot(&self, live_len: usize) -> Option<DialSlotGuard<'_>> {
        try_claim_slot(&self.dialing, live_len, H2_POOL_WIDTH)
    }

    fn push_entry(&self, entry: Arc<H2ConnEntry>, profile: &HaloProfile) {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let mut guard = self.entries.lock();
        guard.retain(|e| e.is_eligible_at(profile, now_ms, now, eg));
        if guard.len() >= H2_POOL_WIDTH {
            guard.remove(0);
        }
        guard.push(entry);
    }

    fn evict(&self, entry: &Arc<H2ConnEntry>) {
        entry.dead.store(true, Release);
        self.entries.lock().retain(|e| !Arc::ptr_eq(e, entry));
    }
}

struct HaloQuicExtra {
    ekm: [u8; 32],
    fast_streams: bool,
    last_used_ms: AtomicU64,
    next_sid: AtomicU32,
    next_assoc: AtomicU16,
    active_streams: Arc<AtomicUsize>,
    bulk_streams: Arc<AtomicUsize>,
    udp_demux: Arc<DashMap<u16, mpsc::Sender<Bytes>>>,
    udp_queued_bytes: Arc<AtomicUsize>,
    _ctrl_uni: Option<quinn::SendStream>,
    cancel: CancellationToken,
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
}

struct HaloQuicPool {
    general: SyncMutex<Vec<(Arc<QuicConn<HaloQuicExtra>>, u64)>>,
    fast_lane: SyncMutex<Option<(Arc<QuicConn<HaloQuicExtra>>, u64)>>,
    dialing: AtomicUsize,
    init_lock: Mutex<()>,
    fast_lock: Mutex<()>,
}

impl HaloQuicPool {
    fn new() -> Self {
        Self {
            general: SyncMutex::new(Vec::with_capacity(QUIC_POOL_WIDTH)),
            fast_lane: SyncMutex::new(None),
            dialing: AtomicUsize::new(0),
            init_lock: Mutex::new(()),
            fast_lock: Mutex::new(()),
        }
    }

    #[inline]
    fn is_live(entry: &(Arc<QuicConn<HaloQuicExtra>>, u64), gen: u64, now_ms: u64) -> bool {
        let ex = &entry.0.extra;
        let idle_ok = ex.active_streams.load(Relaxed) > 0
            || !ex.udp_demux.is_empty()
            || now_ms.saturating_sub(ex.last_used_ms.load(Relaxed)) <= POOL_IDLE_TIMEOUT_MS;
        entry.1 == gen && entry.0.conn.close_reason().is_none() && idle_ok
    }

    fn has_live(&self) -> bool {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut g = self.general.lock();
        g.retain(|e| Self::is_live(e, gen, now_ms));
        if !g.is_empty() {
            return true;
        }
        drop(g);
        let mut f = self.fast_lane.lock();
        if f.as_ref().is_some_and(|e| !Self::is_live(e, gen, now_ms)) {
            *f = None;
        }
        f.is_some()
    }

    fn pick_general(&self) -> Option<(Arc<QuicConn<HaloQuicExtra>>, usize, usize, usize)> {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut g = self.general.lock();
        g.retain(|e| Self::is_live(e, gen, now_ms));
        let len = g.len();
        if len == 0 {
            return None;
        }
        let best = g
            .iter()
            .min_by_key(|(c, _)| {
                (
                    c.extra.bulk_streams.load(Relaxed),
                    c.extra.active_streams.load(Relaxed),
                )
            })
            .map(|(c, _)| c.clone())?;
        best.extra.last_used_ms.store(now_ms, Relaxed);
        let bulk = best.extra.bulk_streams.load(Relaxed);
        let active = best.extra.active_streams.load(Relaxed);
        Some((best, len, bulk, active))
    }

    fn pick_fast_lane(&self) -> Option<Arc<QuicConn<HaloQuicExtra>>> {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut f = self.fast_lane.lock();
        if let Some(e) = f.as_ref() {
            if Self::is_live(e, gen, now_ms) {
                e.0.extra.last_used_ms.store(now_ms, Relaxed);
                return Some(e.0.clone());
            }
            *f = None;
        }
        None
    }

    fn stats(&self) -> (usize, bool, usize, usize) {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut g = self.general.lock();
        g.retain(|e| Self::is_live(e, gen, now_ms));
        let g_len = g.len();
        let mut active: usize = g
            .iter()
            .map(|(c, _)| c.extra.active_streams.load(Relaxed))
            .sum();
        let mut bulk: usize = g
            .iter()
            .map(|(c, _)| c.extra.bulk_streams.load(Relaxed))
            .sum();
        drop(g);
        let mut f = self.fast_lane.lock();
        if f.as_ref().is_some_and(|e| !Self::is_live(e, gen, now_ms)) {
            *f = None;
        }
        let has_fast = if let Some((c, _)) = f.as_ref() {
            active += c.extra.active_streams.load(Relaxed);
            bulk += c.extra.bulk_streams.load(Relaxed);
            true
        } else {
            false
        };
        (g_len, has_fast, active, bulk)
    }

    fn try_claim_scale_slot(&self, live_len: usize) -> Option<DialSlotGuard<'_>> {
        try_claim_slot(&self.dialing, live_len, QUIC_POOL_WIDTH)
    }

    fn push_general(&self, st: Arc<QuicConn<HaloQuicExtra>>, gen: u64) {
        let now_ms = mono_ms();
        let mut g = self.general.lock();
        g.retain(|e| Self::is_live(e, gen, now_ms));
        if g.len() < QUIC_POOL_WIDTH {
            g.push((st, gen));
        } else {
            g[0] = (st, gen);
        }
    }

    fn set_fast_lane(&self, st: Arc<QuicConn<HaloQuicExtra>>, gen: u64) {
        *self.fast_lane.lock() = Some((st, gen));
    }

    fn invalidate(&self, st: &Arc<QuicConn<HaloQuicExtra>>) {
        self.general.lock().retain(|(c, _)| !Arc::ptr_eq(c, st));
        let mut f = self.fast_lane.lock();
        if f.as_ref().is_some_and(|(c, _)| Arc::ptr_eq(c, st)) {
            *f = None;
        }
        st.conn.close(0u32.into(), b"evict");
    }
}

const UDP_TARGET_IDLE_RESEND_MS: u64 = 30_000;

struct HaloQuicUdpRelay {
    conn: Arc<QuicConn<HaloQuicExtra>>,
    fallback_aid: u16,
    targets: SyncMutex<HashMap<TargetAddr, (u16, u8, u64)>>,
    assoc_targets: Arc<DashMap<u16, (TargetAddr, AtomicBool)>>,
    rx_tx: mpsc::Sender<Bytes>,
    rx: Mutex<(mpsc::Receiver<Bytes>, FragAssembler)>,
    next_pid: AtomicU16,
}

impl Drop for HaloQuicUdpRelay {
    fn drop(&mut self) {
        self.conn.extra.udp_demux.remove(&self.fallback_aid);
        for entry in self.assoc_targets.iter() {
            self.conn.extra.udp_demux.remove(entry.key());
        }
        let mut drained = 0usize;
        while let Ok(pkt) = self.rx.get_mut().0.try_recv() {
            drained += pkt.len();
        }
        if drained > 0 {
            self.conn.extra.udp_queued_bytes.fetch_sub(drained, Relaxed);
            HaloTelemetry::global()
                .udp_queued_bytes
                .fetch_sub(drained as u64, Relaxed);
        }
        HaloTelemetry::global()
            .udp_sessions_active
            .fetch_sub(1, Relaxed);
    }
}

#[async_trait]
impl PacketRelay for HaloQuicUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let now_ms = mono_ms();
        let (assoc_id, with_addr) = {
            let mut map = self.targets.lock();
            if let Some((aid, cnt, last_ms)) = map.get_mut(target) {
                let idle_resumed = now_ms.saturating_sub(*last_ms) >= UDP_TARGET_IDLE_RESEND_MS;
                *last_ms = now_ms;
                if idle_resumed {
                    *cnt = 1;
                    if let Some(v) = self.assoc_targets.get(aid) {
                        v.1.store(false, Relaxed);
                    }
                    (*aid, true)
                } else {
                    let is_acked = self
                        .assoc_targets
                        .get(aid)
                        .is_some_and(|v| v.1.load(Relaxed));
                    let wa = !is_acked || *cnt < 4;
                    if *cnt < 4 {
                        *cnt += 1;
                    }
                    (*aid, wa)
                }
            } else if let Some(aid) = (map.len() < 128)
                .then(|| self.conn.extra.alloc_assoc_id())
                .flatten()
            {
                self.conn.extra.udp_demux.insert(aid, self.rx_tx.clone());
                self.assoc_targets
                    .insert(aid, (target.clone(), AtomicBool::new(false)));
                map.insert(target.clone(), (aid, 1, now_ms));
                (aid, true)
            } else {
                self.assoc_targets
                    .insert(self.fallback_aid, (target.clone(), AtomicBool::new(false)));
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
        let (rx, reasm) = &mut *self.rx.lock().await;
        loop {
            let raw = match rx.try_recv() {
                Ok(pkt) => pkt,
                Err(_) => tokio::select! {
                    biased;
                    r = rx.recv() => match r {
                        Some(pkt) => pkt,
                        None => bail!("HALO QUIC UDP closed"),
                    },
                    _ = self.conn.extra.cancel.cancelled() => match rx.try_recv() {
                        Ok(pkt) => pkt,
                        Err(_) => bail!("HALO QUIC connection closed"),
                    },
                    _ = self.conn.conn.closed() => match rx.try_recv() {
                        Ok(pkt) => pkt,
                        Err(_) => bail!("HALO QUIC connection closed"),
                    },
                },
            };
            let rlen = raw.len();
            self.conn.extra.udp_queued_bytes.fetch_sub(rlen, Relaxed);
            let tel = HaloTelemetry::global();
            tel.udp_queued_bytes.fetch_sub(rlen as u64, Relaxed);
            tel.udp_dgrams_rx.fetch_add(1, Relaxed);
            let Some((aid, pid, fid, fc, opt_addr, payload)) = decode_halo_quic_dgram(&raw) else {
                continue;
            };
            let addr = if let Some(a) = opt_addr {
                if aid != self.fallback_aid {
                    if let Some(v) = self.assoc_targets.get(&aid) {
                        v.1.store(true, Relaxed);
                    }
                }
                a
            } else {
                let Some(v) = self.assoc_targets.get(&aid) else {
                    continue;
                };
                if aid != self.fallback_aid {
                    v.1.store(true, Relaxed);
                }
                v.0.clone()
            };
            if fc <= 1 {
                return Ok((copy_out(payload, buf), addr));
            }
            if let Some((full, ca)) = reasm.insert(pid, fid, fc, Some(addr.clone()), payload) {
                tel.udp_frags_reassembled.fetch_add(1, Relaxed);
                return Ok((copy_out(&full, buf), ca.unwrap_or(addr)));
            }
        }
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
    opened: bool,
    targets: HashMap<TargetAddr, (u16, u64)>,
    next_assoc: u16,
}

struct StreamUdpRx {
    r: tokio::io::ReadHalf<BoxS>,
    buf: BytesMut,
    assocs: HashMap<u16, TargetAddr>,
}

struct HaloStreamUdpRelay {
    tx: Mutex<StreamUdpTx>,
    rx: Mutex<StreamUdpRx>,
    shared_assocs: Arc<DashMap<u16, TargetAddr>>,
    peer_cap: Arc<AtomicU8>,
}

impl Drop for HaloStreamUdpRelay {
    fn drop(&mut self) {
        HaloTelemetry::global()
            .udp_sessions_active
            .fetch_sub(1, Relaxed);
    }
}

impl HaloStreamUdpRelay {
    fn into_relay(raw: BoxS, peer_cap: Arc<AtomicU8>) -> Arc<dyn PacketRelay> {
        let tel = HaloTelemetry::global();
        tel.udp_sessions_opened.fetch_add(1, Relaxed);
        tel.udp_sessions_active.fetch_add(1, Relaxed);
        let (r, w) = tokio::io::split(raw);
        Arc::new(Self {
            tx: Mutex::new(StreamUdpTx {
                w,
                buf: BytesMut::with_capacity(2048),
                opened: false,
                targets: HashMap::new(),
                next_assoc: UDP_FALLBACK_STREAM_AID + 1,
            }),
            rx: Mutex::new(StreamUdpRx {
                r,
                buf: BytesMut::with_capacity(16 * 1024),
                assocs: HashMap::new(),
            }),
            shared_assocs: Arc::new(DashMap::new()),
            peer_cap,
        })
    }
}

#[async_trait]
impl PacketRelay for HaloStreamUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let StreamUdpTx {
            w,
            buf,
            opened,
            targets,
            next_assoc,
        } = &mut *self.tx.lock().await;
        drain_udp_tx(w, buf).await?;
        if !*opened {
            encode_plain_frame(buf, FLAG_PASSTHROUGH_CAP, FRAME_OPEN_UDP, 0, &[]);
            *opened = true;
        }
        let compact_ok = self.peer_cap.load(Acquire) == PEER_CAP_FAST1;
        let now_ms = mono_ms();
        let (assoc_id, with_addr) = if let Some((aid, last_ms)) = targets.get_mut(target) {
            let idle_resumed = now_ms.saturating_sub(*last_ms) >= UDP_TARGET_IDLE_RESEND_MS;
            *last_ms = now_ms;
            (*aid, !compact_ok || idle_resumed)
        } else if targets.len() < 255 {
            let aid = (*next_assoc).max(UDP_FALLBACK_STREAM_AID + 1);
            *next_assoc = aid.wrapping_add(1).max(UDP_FALLBACK_STREAM_AID + 1);
            targets.insert(target.clone(), (aid, now_ms));
            self.shared_assocs.insert(aid, target.clone());
            (aid, true)
        } else {
            self.shared_assocs
                .insert(UDP_FALLBACK_STREAM_AID, target.clone());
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

    async fn recv_from(&self, out: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let StreamUdpRx { r, buf, assocs } = &mut *self.rx.lock().await;
        loop {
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
                        let resolved = if let Some(a) = opt_addr {
                            if aid != UDP_FALLBACK_STREAM_AID {
                                assocs.insert(aid, a.clone());
                            }
                            Some(a)
                        } else {
                            assocs
                                .get(&aid)
                                .cloned()
                                .or_else(|| self.shared_assocs.get(&aid).map(|v| v.clone()))
                        };
                        let pkt = resolved.map(|a| (copy_out(&buf[po..pe], out), a));
                        buf.advance(total);
                        if let Some(p) = pkt {
                            return Ok(p);
                        }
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

struct HaloDial {
    core: OutboundCore,
    master_key: [u8; 32],
    profile: HaloProfile,
    carrier: HaloCarrier,
    flow: HaloFlow,
    udp_mode: UdpRelayMode,
    traffic_class: TrafficClass,
    auto_policy: AutoPolicy,
    cc_name: String,
    headstart_override_ms: Option<u64>,
    cooldown_override_ms: Option<u64>,
    sni: String,
    path: String,
    h2_uri: Option<Uri>,
    quic_client_cfg: quinn::ClientConfig,
    skip_cert_verify: bool,
    sal_pw: Option<Vec<u8>>,
    port_hop_secs: u64,
    tcp_concurrent: bool,
    dns: Arc<DnsResolver>,
    quic_pool: HaloQuicPool,
    h2_pool: HaloH2Pool,
    next_stream_id: AtomicU32,
    quic_retry_after_ms: AtomicU64,
    quic_cooldown_gen: AtomicU64,
    quic_ewma_ms: AtomicU64,
    h2_ewma_ms: AtomicU64,
    consec_quic_fails: AtomicU32,
    last_reason: SyncMutex<&'static str>,
}

impl HaloPoolInspect for HaloDial {
    fn pool_snapshot(&self) -> JsonValue {
        let (qg, qfast, qact, qbulk) = self.quic_pool.stats();
        let (h2c, h2act) = self.h2_pool.stats(&self.profile);
        let cd_rem = if self.in_quic_cooldown() {
            self.quic_retry_after_ms
                .load(Acquire)
                .saturating_sub(mono_ms())
        } else {
            0
        };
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
            "h2Conns": h2c,
            "h2ActiveStreams": h2act,
            "quicEwmaMs": self.quic_ewma_ms.load(Relaxed),
            "h2EwmaMs": self.h2_ewma_ms.load(Relaxed),
            "headstartMs": self.effective_headstart_ms(),
            "cooldownRemMs": cd_rem,
            "consecQuicFails": self.consec_quic_fails.load(Relaxed),
            "lastReason": *self.last_reason.lock(),
        })
    }
    fn active_streams(&self) -> (usize, usize) {
        let (_, _, qact, _) = self.quic_pool.stats();
        let (_, h2act) = self.h2_pool.stats(&self.profile);
        (qact, h2act)
    }
}

impl HaloDial {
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
        peer_cap: Option<Arc<AtomicU8>>,
    ) -> BoxS {
        let mut s = HaloStream::new_client(
            outer,
            self.next_sid(),
            self.profile.clone(),
            hdr,
            strip,
            self.hints_for_meta(meta),
            meta.target_addr(),
            splice,
        );
        if let Some(cap) = peer_cap {
            s = s.with_peer_cap(cap);
        }
        Box::new(s)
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
        if self.quic_cooldown_gen.load(Acquire) == eg && self.consec_quic_fails.load(Relaxed) > 0 {
            return 90;
        }
        let q = self.quic_ewma_ms.load(Relaxed);
        if q > 0 {
            (q.saturating_mul(9) / 4).clamp(100, 600)
        } else {
            AUTO_QUIC_HEADSTART_MS
        }
    }

    #[inline]
    fn note_quic_success(&self, reason: &'static str) {
        self.consec_quic_fails.store(0, Relaxed);
        *self.last_reason.lock() = reason;
    }

    #[inline]
    fn note_quic_cooldown_kind(&self, kind: HaloFailKind, reason: &'static str) {
        let eg = crate::dns::current_egress_generation();
        let prev_eg = self.quic_cooldown_gen.swap(eg, AcqRel);
        let fails = if prev_eg == eg {
            self.consec_quic_fails.fetch_add(1, Relaxed) + 1
        } else {
            self.consec_quic_fails.store(1, Relaxed);
            1
        };
        HaloTelemetry::global().carriers[CARRIER_QUIC].record_fail(kind);
        let cd = if let Some(ov) = self.cooldown_override_ms {
            ov
        } else if self.auto_policy == AutoPolicy::Fixed {
            QUIC_COOLDOWN_MS
        } else if kind == HaloFailKind::SlowRace {
            10_000
        } else {
            (15_000u64.saturating_mul(1u64 << fails.saturating_sub(1).min(3))).min(120_000)
        };
        self.quic_retry_after_ms.store(mono_ms() + cd, Release);
        *self.last_reason.lock() = reason;
    }

    #[inline]
    fn in_quic_cooldown(&self) -> bool {
        let eg = crate::dns::current_egress_generation();
        if self.quic_cooldown_gen.load(Acquire) != eg {
            return false;
        }
        mono_ms() < self.quic_retry_after_ms.load(Acquire)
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
                    HaloTelemetry::global().carriers[CARRIER_QUIC].record_fail(kind);
                    *self.last_reason.lock() = "quic-auth-rejected";
                    return Err(e);
                }
                self.note_quic_cooldown_kind(kind, err_reason);
                fb_fut.await
            }
        }
    }

    async fn try_quic_or<T, Q, F>(&self, quic_fut: Q, fb_fut: F) -> Result<T>
    where
        Q: Future<Output = Result<T>>,
        F: Future<Output = Result<T>>,
    {
        if self.quic_pool.has_live() {
            return self
                .handle_quic_attempt(
                    quic_fut.await,
                    "quic-live-pool",
                    "quic-live-failed-fallback",
                    fb_fut,
                )
                .await;
        }
        if self.in_quic_cooldown() {
            *self.last_reason.lock() = "quic-cooldown-fallback";
            return fb_fut.await;
        }
        let hs = self.effective_headstart_ms();
        tokio::pin!(quic_fut);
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
        tokio::pin!(fb_fut);
        tokio::select! {
            res = &mut quic_fut => {
                self.handle_quic_attempt(res, "quic-race-win", "quic-race-err-fallback", fb_fut).await
            }
            res = &mut fb_fut => match res {
                Ok(v) => {
                    self.note_quic_cooldown_kind(HaloFailKind::SlowRace, "fallback-race-win");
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
        let dial_to = if self.carrier == HaloCarrier::Auto {
            secs(3)
        } else {
            secs(10)
        };
        let (ep, conn) = timed(
            dial_to,
            dial_quic_connection(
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
        let mut ekm = [0u8; 32];
        conn.export_keying_material(&mut ekm, EKM_LABEL, EKM_CTX)
            .map_err(|_| anyhow!("HALO QUIC export_keying_material failed"))?;

        let ctrl_uni = open_h3_ctrl_uni(&conn).await;

        let (mut asend, mut arecv) = conn.open_bi().await?;
        let _ = asend.set_priority(PRIORITY_LOW_LAT);
        let token = encode_auth_token(&self.master_key, &ekm, false);
        let mut auth_buf = encode_h3_halo_headers(&self.sni, &self.path, &token, true);
        encode_plain_frame(&mut auth_buf, FLAG_FIN, FRAME_FIN, 0, &[]);
        asend.write_all(&auth_buf).await?;
        let _ = asend.finish();
        let hdrs = timed(
            secs(5),
            read_h3_headers_map(&mut arecv, "HALO auth"),
            "HALO QUIC auth timeout",
        )
        .await?;
        let st = hdrs.get(":status").map(String::as_str).unwrap_or("");
        if st != "200" {
            conn.close(0x100u32.into(), b"auth rejected");
            bail!("HALO QUIC auth rejected (status '{st}')");
        }
        let fast_streams = hdrs
            .get(HALO_CAP_HDR)
            .is_some_and(|v| v.eq_ignore_ascii_case(HALO_CAP_FAST1));

        let cancel = CancellationToken::new();
        let udp_demux: Arc<DashMap<u16, mpsc::Sender<Bytes>>> = Arc::new(DashMap::new());
        let udp_queued_bytes = Arc::new(AtomicUsize::new(0));
        {
            let (rc, dm, qb, cc) = (
                conn.clone(),
                udp_demux.clone(),
                udp_queued_bytes.clone(),
                cancel.clone(),
            );
            tokio::spawn(async move {
                loop {
                    let pkt = tokio::select! {
                        biased;
                        _ = cc.cancelled() => break,
                        r = rc.read_datagram() => match r {
                            Ok(d) => d,
                            Err(_) => break,
                        }
                    };
                    if pkt.len() >= 7 {
                        if let Some(tx) = dm.get(&be16(&pkt[1..3])) {
                            let plen = pkt.len();
                            if qb.load(Relaxed).saturating_add(plen) <= MAX_CLIENT_UDP_QUEUED_BYTES
                                && tx.try_send(pkt).is_ok()
                            {
                                qb.fetch_add(plen, Relaxed);
                                HaloTelemetry::global()
                                    .udp_queued_bytes
                                    .fetch_add(plen as u64, Relaxed);
                            } else {
                                HaloTelemetry::global()
                                    .udp_queue_drops
                                    .fetch_add(1, Relaxed);
                            }
                        }
                    }
                }
                cc.cancel();
                dm.clear();
            });
        }

        if self.port_hop_secs > 0 {
            let (hop_ep, hop_conn, hop_cancel, remote, sal_pw, base_secs) = (
                ep.clone(),
                conn.clone(),
                cancel.clone(),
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
                        _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                    }
                    if hop_conn.close_reason().is_some() {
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
        Ok(QuicConn {
            _ep: ep,
            conn,
            extra: HaloQuicExtra {
                ekm,
                fast_streams,
                last_used_ms: AtomicU64::new(mono_ms()),
                next_sid: AtomicU32::new(1),
                next_assoc: AtomicU16::new(1),
                active_streams: Arc::new(AtomicUsize::new(0)),
                bulk_streams: Arc::new(AtomicUsize::new(0)),
                udp_demux,
                udp_queued_bytes,
                _ctrl_uni: ctrl_uni,
                cancel,
            },
        })
    }

    async fn get_or_dial_fast_lane(&self) -> Option<Arc<QuicConn<HaloQuicExtra>>> {
        let _fg = self.quic_pool.fast_lock.lock().await;
        if let Some(fast) = self.quic_pool.pick_fast_lane() {
            return Some(fast);
        }
        let gen = crate::dns::current_egress_generation();
        let arc = Arc::new(self.dial_quic().await.ok()?);
        self.quic_pool.set_fast_lane(arc.clone(), gen);
        Some(arc)
    }

    async fn try_scale_general(&self, live_len: usize) -> Option<Arc<QuicConn<HaloQuicExtra>>> {
        let _slot = self.quic_pool.try_claim_scale_slot(live_len)?;
        let gen = crate::dns::current_egress_generation();
        let arc = Arc::new(self.dial_quic().await.ok()?);
        self.quic_pool.push_general(arc.clone(), gen);
        Some(arc)
    }

    async fn get_quic_conn(
        &self,
        prefer_fast_lane: bool,
        never_fast_lane: bool,
    ) -> Result<(Arc<QuicConn<HaloQuicExtra>>, bool)> {
        if prefer_fast_lane && !never_fast_lane {
            if let Some(fast) = self
                .quic_pool
                .pick_fast_lane()
                .filter(|f| f.extra.bulk_streams.load(Relaxed) == 0)
            {
                return Ok((fast, true));
            }
            if let Some((best, len, bulk, active)) = self.quic_pool.pick_general() {
                if len == 1 && bulk == 0 && active == 0 {
                    return Ok((best, true));
                }
                return Ok((self.get_or_dial_fast_lane().await.unwrap_or(best), false));
            }
        } else if let Some((best, len, bulk, active)) = self.quic_pool.pick_general() {
            if bulk == 0 {
                if !prefer_fast_lane && active >= 1 {
                    if let Some(arc) = self.try_scale_general(len).await {
                        return Ok((arc, false));
                    }
                }
                return Ok((best, true));
            }
            if len < QUIC_POOL_WIDTH {
                if let Some(arc) = self.try_scale_general(len).await {
                    return Ok((arc, false));
                }
            }
            if !never_fast_lane {
                if let Some(fast) = self
                    .quic_pool
                    .pick_fast_lane()
                    .filter(|f| prefer_fast_lane || f.extra.bulk_streams.load(Relaxed) == 0)
                {
                    return Ok((fast, true));
                }
                if prefer_fast_lane || bulk > 0 {
                    if let Some(arc) = self.get_or_dial_fast_lane().await {
                        return Ok((arc, false));
                    }
                }
            }
            return Ok((best, true));
        }

        let _ig = self.quic_pool.init_lock.lock().await;
        if let Some((best, _, _, _)) = self.quic_pool.pick_general() {
            return Ok((best, true));
        }
        let gen = crate::dns::current_egress_generation();
        let arc = Arc::new(self.dial_quic().await?);
        self.quic_pool.push_general(arc.clone(), gen);
        Ok((arc, false))
    }

    async fn open_quic_tcp_stream(
        &self,
        st: Arc<QuicConn<HaloQuicExtra>>,
        target: TargetAddr,
        hints: u8,
        immediate_bulk: bool,
    ) -> Result<BoxS> {
        st.extra.last_used_ms.store(mono_ms(), Relaxed);
        let (send, recv) = st.conn.open_bi().await?;
        let low_lat = (hints & HINT_LOW_LATENCY) != 0;
        let mut prio = PriorityQuicBiStream::new(
            send,
            recv,
            low_lat,
            Some((
                st.extra.active_streams.clone(),
                st.extra.bulk_streams.clone(),
            )),
        );
        if immediate_bulk {
            prio = prio.with_immediate_bulk();
        }
        if st.extra.fast_streams {
            HaloTelemetry::global().fast_streams.fetch_add(1, Relaxed);
            let mut hdr = BytesMut::with_capacity(32);
            hdr.put_u8(FAST_STREAM_MAGIC);
            hdr.put_u8(FRAME_OPEN_TCP);
            hdr.put_u8(hints);
            target.write_socks5(&mut hdr)?;
            return Ok(Box::new(LazyHeaderStream::new(
                prio,
                hdr,
                RespHeaderMode::None,
            )));
        }
        let sid = st.extra.next_sid.fetch_add(1, Relaxed).max(1);
        let token = encode_auth_token(&self.master_key, &st.extra.ekm, false);
        let h3_hdr = encode_h3_halo_headers(&self.sni, &self.path, &token, false);
        Ok(Box::new(HaloStream::new_client(
            HaloOuter::Boxed(Box::new(prio)),
            sid,
            self.profile.clone(),
            h3_hdr,
            RespStripMode::H3Headers,
            hints,
            target,
            false,
        )))
    }

    async fn dial_quic_tcp(&self, meta: &Metadata) -> Result<BoxS> {
        let t0 = Instant::now();
        let cm = &HaloTelemetry::global().carriers[CARRIER_QUIC];
        cm.dials.fetch_add(1, Relaxed);
        let cls = self.effective_class(meta);
        let (target, hints) = (meta.target_addr(), self.hints_for_meta(meta));
        let (low_lat, imm_bulk) = (cls == TrafficClass::Interactive, cls == TrafficClass::Bulk);
        let (st, pool_hit) = self.get_quic_conn(low_lat, imm_bulk).await?;
        if pool_hit {
            cm.pool_hits.fetch_add(1, Relaxed);
        }
        let res = match self
            .open_quic_tcp_stream(st.clone(), target.clone(), hints, imm_bulk)
            .await
        {
            Ok(s) => Ok(s),
            Err(_) if st.conn.close_reason().is_some() => {
                self.quic_pool.invalidate(&st);
                let (fresh, _) = self.get_quic_conn(low_lat, imm_bulk).await?;
                self.open_quic_tcp_stream(fresh, target, hints, imm_bulk)
                    .await
            }
            Err(e) => Err(e),
        };
        if res.is_ok() {
            record_carrier_ok(cm, Some(&self.quic_ewma_ms), pool_hit, t0);
        }
        res
    }

    async fn dial_quic_udp(&self) -> Result<Arc<dyn PacketRelay>> {
        let t0 = Instant::now();
        let cm = &HaloTelemetry::global().carriers[CARRIER_QUIC];
        cm.dials.fetch_add(1, Relaxed);
        let (st, pool_hit) = self.get_quic_conn(true, false).await?;
        if pool_hit {
            cm.pool_hits.fetch_add(1, Relaxed);
        }
        let (rx_tx, rx_rx) = mpsc::channel(1024);
        let fallback_aid = st
            .extra
            .alloc_assoc_id()
            .ok_or_else(|| anyhow!("HALO QUIC UDP assoc IDs exhausted"))?;
        st.extra.udp_demux.insert(fallback_aid, rx_tx.clone());
        let tel = HaloTelemetry::global();
        tel.udp_sessions_opened.fetch_add(1, Relaxed);
        tel.udp_sessions_active.fetch_add(1, Relaxed);
        record_carrier_ok(cm, Some(&self.quic_ewma_ms), pool_hit, t0);
        Ok(Arc::new(HaloQuicUdpRelay {
            conn: st,
            fallback_aid,
            targets: SyncMutex::new(HashMap::new()),
            assoc_targets: Arc::new(DashMap::new()),
            rx_tx,
            rx: Mutex::new((rx_rx, FragAssembler::default())),
            next_pid: AtomicU16::new(1),
        }))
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
        active: Arc<AtomicUsize>,
        cap: Arc<AtomicU8>,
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
        active.fetch_add(1, AcqRel);
        Ok(Box::new(
            H2Stream::from_client_parts(send, resp, bytes, active).with_cap_probe(
                HALO_CAP_HDR,
                HALO_CAP_FAST1,
                cap,
            ),
        ))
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
            egress_gen,
            dead,
            cap: Arc::new(AtomicU8::new(PEER_CAP_UNKNOWN)),
        }))
    }

    async fn get_h2_entry(&self) -> Result<(Arc<H2ConnEntry>, bool)> {
        if let Some((entry, len, min_active)) = self.h2_pool.pick_best(&self.profile) {
            if min_active == 0 || len >= H2_POOL_WIDTH {
                return Ok((entry, true));
            }
            if let Some(_slot) = self.h2_pool.try_claim_scale_slot(len) {
                if let Ok(fresh) = self.dial_new_h2_entry().await {
                    self.h2_pool.push_entry(fresh.clone(), &self.profile);
                    return Ok((fresh, false));
                }
            }
            return Ok((entry, true));
        }
        let _g = self.h2_pool.init_lock.lock().await;
        if let Some((entry, _, _)) = self.h2_pool.pick_best(&self.profile) {
            return Ok((entry, true));
        }
        let entry = self.dial_new_h2_entry().await?;
        self.h2_pool.push_entry(entry.clone(), &self.profile);
        Ok((entry, false))
    }

    async fn open_h2_raw_stream(&self) -> Result<(BoxS, Arc<AtomicU8>)> {
        let t0 = Instant::now();
        let cm = &HaloTelemetry::global().carriers[CARRIER_H2];
        cm.dials.fetch_add(1, Relaxed);
        let mut last_err = anyhow!("HALO H2 pool open failed");
        for _ in 0..2 {
            let (entry, pool_hit) = self.get_h2_entry().await?;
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
                    self.h2_pool.evict(&entry);
                    last_err = e;
                    continue;
                }
            };
            match self.send_h2_halo_request(
                &mut cli,
                &entry.ekm,
                entry.bytes.clone(),
                entry.active.clone(),
                entry.cap.clone(),
            ) {
                Ok(stream) => {
                    entry.last_used_ms.store(mono_ms(), Relaxed);
                    record_carrier_ok(cm, Some(&self.h2_ewma_ms), pool_hit, t0);
                    return Ok((stream, entry.cap.clone()));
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

    async fn dial_h2_tcp(&self, meta: &Metadata) -> Result<BoxS> {
        let (raw, cap) = self.open_h2_raw_stream().await?;
        Ok(self.wrap_client_halo(
            HaloOuter::Boxed(raw),
            BytesMut::new(),
            RespStripMode::None,
            meta,
            false,
            Some(cap),
        ))
    }

    async fn dial_h2_udp(&self) -> Result<Arc<dyn PacketRelay>> {
        let (raw, cap) = self.open_h2_raw_stream().await?;
        Ok(HaloStreamUdpRelay::into_relay(raw, cap))
    }

    async fn wrap_h2_over(&self, base: BoxS, meta: &Metadata) -> Result<BoxS> {
        let (sender, ekm, _) = self.connect_h2_transport(base).await?;
        let mut cli = timed(secs(8), sender.ready(), "HALO H2 relay ready timeout").await?;
        let cap = Arc::new(AtomicU8::new(PEER_CAP_UNKNOWN));
        let raw = self.send_h2_halo_request(
            &mut cli,
            &ekm,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicUsize::new(0)),
            cap.clone(),
        )?;
        Ok(self.wrap_client_halo(
            HaloOuter::Boxed(raw),
            BytesMut::new(),
            RespStripMode::None,
            meta,
            false,
            Some(cap),
        ))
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
            None,
        ))
    }

    async fn dial_tcp_splice(&self, meta: &Metadata) -> Result<BoxS> {
        let t0 = Instant::now();
        let cm = &HaloTelemetry::global().carriers[CARRIER_TCP];
        cm.dials.fetch_add(1, Relaxed);
        let res = async {
            let tcp = self.dial_tcp_raw().await?;
            self.wrap_tcp_splice(Box::new(tcp), meta).await
        }
        .await;
        match &res {
            Ok(_) => record_carrier_ok(cm, None, false, t0),
            Err(e) => cm.record_fail(classify_halo_err(e)),
        }
        res
    }

    async fn dial_tcp_splice_udp(&self) -> Result<Arc<dyn PacketRelay>> {
        let t0 = Instant::now();
        let cm = &HaloTelemetry::global().carriers[CARRIER_TCP];
        cm.dials.fetch_add(1, Relaxed);
        let tcp = self.dial_tcp_raw().await?;
        let tls = connect_tls(tcp, &self.tls_opts("http/1.1"), secs(10)).await?;
        let mut ekm = [0u8; 32];
        tls.get_ref()
            .1
            .export_keying_material(&mut ekm, EKM_LABEL, Some(EKM_CTX))
            .map_err(|e| anyhow!("HALO UDP export_keying_material: {e}"))?;
        let token = encode_auth_token(&self.master_key, &ekm, self.is_cdn());
        let req = build_http1_upgrade_request(&self.sni, &self.path, &token);
        let (tls, cap_v, left) = timed(
            secs(10),
            async {
                let mut s = tls;
                s.write_all(&req).await?;
                s.flush().await?;
                let (raw, end) = read_http_raw(&mut s, 8192, "EOF HALO UDP 101").await?;
                let (code, line) = http_status(&raw[..end]);
                if code != Some(101) {
                    bail!("HALO UDP upgrade rejected: {line}");
                }
                let cap_v = if http1_has_fast1_cap(&raw[..end]) {
                    PEER_CAP_FAST1
                } else {
                    PEER_CAP_LEGACY
                };
                Ok::<_, anyhow::Error>((s, cap_v, raw[end..].to_vec()))
            },
            "HALO UDP upgrade timeout",
        )
        .await?;
        record_carrier_ok(cm, None, false, t0);
        let raw: BoxS = if left.is_empty() {
            Box::new(tls)
        } else {
            Box::new(PrefixedStream::new(left, tls))
        };
        Ok(HaloStreamUdpRelay::into_relay(
            raw,
            Arc::new(AtomicU8::new(cap_v)),
        ))
    }

    async fn dial_tcp_fallback(&self, meta: &Metadata) -> Result<BoxS> {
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
        let sni = cfg.effective_sni();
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
        let p = Arc::new(HaloDial {
            core: OutboundCore::from_config(cfg, true),
            master_key,
            profile,
            carrier,
            flow,
            udp_mode,
            traffic_class,
            auto_policy,
            cc_name,
            headstart_override_ms,
            cooldown_override_ms,
            sni,
            path,
            h2_uri,
            quic_client_cfg,
            skip_cert_verify,
            sal_pw,
            port_hop_secs,
            tcp_concurrent: conc,
            dns,
            quic_pool: HaloQuicPool::new(),
            h2_pool: HaloH2Pool::new(),
            next_stream_id: AtomicU32::new(1),
            quic_retry_after_ms: AtomicU64::new(0),
            quic_cooldown_gen: AtomicU64::new(0),
            quic_ewma_ms: AtomicU64::new(0),
            h2_ewma_ms: AtomicU64::new(0),
            consec_quic_fails: AtomicU32::new(0),
            last_reason: SyncMutex::new("init"),
        });
        HaloTelemetry::global().register_pool(Arc::downgrade(&p) as Weak<dyn HaloPoolInspect>);
        Ok(Arc::new(Self { p }))
    }
}

#[async_trait]
impl OutboundHandler for HaloOutbound {
    impl_outbound_core!(relay p.core, "Halo");

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let stream = match self.p.carrier {
            HaloCarrier::Quic => self.p.dial_quic_tcp(meta).await?,
            HaloCarrier::H2 => self.p.dial_h2_tcp(meta).await?,
            HaloCarrier::TcpSplice => self.p.dial_tcp_splice(meta).await?,
            HaloCarrier::Auto => {
                self.p
                    .try_quic_or(self.p.dial_quic_tcp(meta), self.p.dial_tcp_fallback(meta))
                    .await?
            }
        };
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
        self.p.core.require_udp("HALO")?;
        let relay: Arc<dyn PacketRelay> = match self.p.udp_mode {
            UdpRelayMode::Quic => self.p.dial_quic_udp().await?,
            UdpRelayMode::Stream => {
                if self.p.carrier == HaloCarrier::TcpSplice || self.p.flow == HaloFlow::Splice {
                    self.p.dial_tcp_splice_udp().await?
                } else {
                    self.p.dial_h2_udp().await?
                }
            }
            UdpRelayMode::Auto => match self.p.carrier {
                HaloCarrier::Quic => self.p.dial_quic_udp().await?,
                HaloCarrier::H2 => self.p.dial_h2_udp().await?,
                HaloCarrier::TcpSplice => self.p.dial_tcp_splice_udp().await?,
                HaloCarrier::Auto => {
                    self.p
                        .try_quic_or(self.p.dial_quic_udp(), self.p.dial_h2_udp())
                        .await?
                }
            },
        };
        Ok(DialedUdp::simple(relay, &self.p.core.name))
    }
}
