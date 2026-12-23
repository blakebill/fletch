pub mod mixed;
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "client")]
pub mod tun;
#[cfg(feature = "server")]
use server::start_configured_listeners;
use {
    crate::{
        common::{Metadata, TargetAddr},
        config::{ListenerConfig, RawConfig, TunConfig},
        dns::{start_dns_listener, DnsConfigView},
        log_store::LogLevel::Warning,
        proxy::{OutboundHandler, PacketRelay, TrySendUdp},
        routing::RoutingSnapshot,
        tunnel::{ActiveConnection, InboundRebinder, Tunnel},
    },
    anyhow::{anyhow, Result},
    mixed::{resolve_inbound_bind_ips, start_mixed_listener},
    parking_lot::{Mutex as SyncMutex, RwLock as SyncRwLock},
    std::{
        collections::{hash_map::Entry, HashMap, HashSet},
        future::Future,
        net::{IpAddr, SocketAddr},
        path::PathBuf,
        pin::Pin,
        sync::{
            atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::*},
            Arc, OnceLock, Weak,
        },
        time::{Duration, Instant},
    },
    tokio::{
        sync::{mpsc, Mutex, Notify},
        task::JoinHandle,
        time::sleep,
    },
    tokio_util::sync::CancellationToken,
};
/// Minimum byte charge per queued UDP packet (bounds small-packet metadata/count DoS).
const MIN_UDP_QUEUE_CHARGE_BYTES: usize = 256;
/// Maximum concurrent UDP relays retained per `UdpRelayPool`.
const MAX_UDP_RELAYS: usize = 64;
const MAX_FAKE_REV: usize = 512;
/// Maximum distinct targets with active slow UDP worker queues per `UdpRelayPool`.
const MAX_SLOW_UDP_TARGETS: usize = 64;
/// Maximum queued + active slow jobs per target queue (`mpsc` channel capacity).
const SLOW_UDP_QUEUE_CAP: usize = 256;
/// Maximum shared queued payload bytes per pool.
const SLOW_UDP_MAX_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UdpPoolStatsSnapshot {
    pub active_relays: u64,
    pub peak_relays: u64,
    pub inflight_dials: u64,
    pub peak_inflight_dials: u64,
    pub slow_targets: u64,
    pub queued_packets: u64,
    pub peak_queued_packets: u64,
    pub queued_bytes: u64,
    pub drop_target_cap: u64,
    pub drop_queue_full: u64,
    pub drop_byte_cap: u64,
    pub drop_cancelled: u64,
    pub drop_stale_gen: u64,
    pub dial_errors: u64,
    pub send_errors: u64,
}

pub(crate) struct UdpPoolStats {
    active_relays: AtomicU64,
    peak_relays: AtomicU64,
    inflight_dials: AtomicU64,
    peak_inflight_dials: AtomicU64,
    slow_targets: AtomicU64,
    queued_packets: AtomicU64,
    peak_queued_packets: AtomicU64,
    queued_bytes: AtomicU64,
    drop_target_cap: AtomicU64,
    drop_queue_full: AtomicU64,
    drop_byte_cap: AtomicU64,
    drop_cancelled: AtomicU64,
    drop_stale_gen: AtomicU64,
    dial_errors: AtomicU64,
    send_errors: AtomicU64,
}

impl UdpPoolStats {
    pub(crate) const fn new() -> Self {
        Self {
            active_relays: AtomicU64::new(0),
            peak_relays: AtomicU64::new(0),
            inflight_dials: AtomicU64::new(0),
            peak_inflight_dials: AtomicU64::new(0),
            slow_targets: AtomicU64::new(0),
            queued_packets: AtomicU64::new(0),
            peak_queued_packets: AtomicU64::new(0),
            queued_bytes: AtomicU64::new(0),
            drop_target_cap: AtomicU64::new(0),
            drop_queue_full: AtomicU64::new(0),
            drop_byte_cap: AtomicU64::new(0),
            drop_cancelled: AtomicU64::new(0),
            drop_stale_gen: AtomicU64::new(0),
            dial_errors: AtomicU64::new(0),
            send_errors: AtomicU64::new(0),
        }
    }

    #[inline]
    fn add_gauge(cur: &AtomicU64, peak: &AtomicU64, delta: u64) {
        let now = cur.fetch_add(delta, AcqRel) + delta;
        peak.fetch_max(now, AcqRel);
    }

    fn record_relays_change(&self, before: usize, after: usize) {
        if after > before {
            let d = (after - before) as u64;
            Self::add_gauge(&self.active_relays, &self.peak_relays, d);
        } else if before > after {
            let d = (before - after) as u64;
            self.active_relays.fetch_sub(d, AcqRel);
        }
    }

    fn record_slow_targets_change(&self, before: usize, after: usize) {
        if after > before {
            let d = (after - before) as u64;
            self.slow_targets.fetch_add(d, AcqRel);
        } else if before > after {
            let d = (before - after) as u64;
            self.slow_targets.fetch_sub(d, AcqRel);
        }
    }

    fn inc_inflight_dial(&self) {
        Self::add_gauge(&self.inflight_dials, &self.peak_inflight_dials, 1);
    }

    fn dec_inflight_dial(&self) {
        self.inflight_dials.fetch_sub(1, AcqRel);
    }

    fn inc_queued_packet(&self, cost: usize) {
        let c = cost as u64;
        Self::add_gauge(&self.queued_packets, &self.peak_queued_packets, 1);
        self.queued_bytes.fetch_add(c, AcqRel);
    }

    fn dec_queued_packet(&self, cost: usize) {
        let c = cost as u64;
        self.queued_packets.fetch_sub(1, AcqRel);
        self.queued_bytes.fetch_sub(c, AcqRel);
    }

    pub(crate) fn inc_drop_target_cap(&self) {
        self.drop_target_cap.fetch_add(1, Relaxed);
    }

    pub(crate) fn inc_drop_queue_full(&self) {
        self.drop_queue_full.fetch_add(1, Relaxed);
    }

    pub(crate) fn inc_drop_byte_cap(&self) {
        self.drop_byte_cap.fetch_add(1, Relaxed);
    }

    pub(crate) fn inc_drop_cancelled(&self) {
        self.drop_cancelled.fetch_add(1, Relaxed);
    }

    pub(crate) fn inc_drop_stale_gen(&self) {
        self.drop_stale_gen.fetch_add(1, Relaxed);
    }

    pub(crate) fn inc_dial_error(&self) {
        self.dial_errors.fetch_add(1, Relaxed);
    }

    pub(crate) fn inc_send_error(&self) {
        self.send_errors.fetch_add(1, Relaxed);
    }

    pub(crate) fn snapshot(&self) -> UdpPoolStatsSnapshot {
        UdpPoolStatsSnapshot {
            active_relays: self.active_relays.load(Acquire),
            peak_relays: self.peak_relays.load(Acquire),
            inflight_dials: self.inflight_dials.load(Acquire),
            peak_inflight_dials: self.peak_inflight_dials.load(Acquire),
            slow_targets: self.slow_targets.load(Acquire),
            queued_packets: self.queued_packets.load(Acquire),
            peak_queued_packets: self.peak_queued_packets.load(Acquire),
            queued_bytes: self.queued_bytes.load(Acquire),
            drop_target_cap: self.drop_target_cap.load(Acquire),
            drop_queue_full: self.drop_queue_full.load(Acquire),
            drop_byte_cap: self.drop_byte_cap.load(Acquire),
            drop_cancelled: self.drop_cancelled.load(Acquire),
            drop_stale_gen: self.drop_stale_gen.load(Acquire),
            dial_errors: self.dial_errors.load(Acquire),
            send_errors: self.send_errors.load(Acquire),
        }
    }
}

#[inline]
pub(crate) fn inbound_mono_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

#[inline]
pub(crate) fn canon_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

#[derive(Default)]
pub(crate) struct FakeRev {
    host: HashMap<String, IpAddr>,
    host_fb: HashMap<String, IpAddr>,
    ip_port: HashMap<(IpAddr, u16), Option<IpAddr>>,
    ip: HashMap<IpAddr, Option<IpAddr>>,
    real_ips: HashSet<IpAddr>,
    port: HashMap<u16, Option<IpAddr>>,
    shared_port_owner: HashMap<u16, IpAddr>,
}

impl FakeRev {
    fn trim_if_full(&mut self) {
        if self.host.len() >= MAX_FAKE_REV
            || self.ip_port.len() >= MAX_FAKE_REV
            || self.real_ips.len() >= MAX_FAKE_REV
        {
            self.host.clear();
            self.host_fb.clear();
            self.ip_port.clear();
            self.ip.clear();
            self.real_ips.clear();
            self.port.clear();
            self.shared_port_owner.clear();
        }
    }

    fn insert_ambig<K: Eq + std::hash::Hash>(
        map: &mut HashMap<K, Option<IpAddr>>,
        k: K,
        fip: IpAddr,
    ) {
        match map.entry(k) {
            Entry::Vacant(v) => {
                v.insert(Some(fip));
            }
            Entry::Occupied(mut o) if *o.get() != Some(fip) => {
                o.insert(None);
            }
            _ => {}
        }
    }

    pub(crate) fn plan_udp_slot(
        &mut self,
        ob_name: &str,
        m: &Metadata,
        f_orig: Option<IpAddr>,
        cached_ips: &[IpAddr],
    ) -> (String, Option<IpAddr>) {
        self.trim_if_full();
        let Some(fip) = f_orig else {
            if let Some(rip) = m.dst_ip {
                self.record_real_target(rip, &m.dst_host);
            }
            return (ob_name.to_string(), None);
        };
        let ip_conflict = m
            .dst_ip
            .into_iter()
            .chain(cached_ips.iter().copied())
            .any(|rip| {
                let c = canon_ip(rip);
                self.real_ips.contains(&c)
                    || self
                        .ip_port
                        .get(&(c, m.dst_port))
                        .is_some_and(|&v| v != Some(fip))
            });
        let can_share = !ip_conflict
            && match self.shared_port_owner.entry(m.dst_port) {
                Entry::Vacant(v) => {
                    v.insert(fip);
                    true
                }
                Entry::Occupied(o) => *o.get() == fip,
            };
        if can_share {
            if !m.dst_host.is_empty() {
                self.host.insert(m.dst_host.to_ascii_lowercase(), fip);
            }
            for rip in m.dst_ip.into_iter().chain(cached_ips.iter().copied()) {
                let c = canon_ip(rip);
                Self::insert_ambig(&mut self.ip_port, (c, m.dst_port), fip);
                Self::insert_ambig(&mut self.ip, c, fip);
            }
            Self::insert_ambig(&mut self.port, m.dst_port, fip);
            (ob_name.to_string(), None)
        } else {
            (format!("{ob_name}@{fip}"), Some(fip))
        }
    }

    pub(crate) fn record_cached_ips(&mut self, fip: IpAddr, dst_port: u16, ips: &[IpAddr]) {
        for &r in ips {
            let c = canon_ip(r);
            Self::insert_ambig(&mut self.ip_port, (c, dst_port), fip);
            Self::insert_ambig(&mut self.ip, c, fip);
        }
    }

    pub(crate) fn record_real_target(&mut self, ip: IpAddr, sniffed_host: &str) {
        let cip = canon_ip(ip);
        self.real_ips.insert(cip);
        if !sniffed_host.is_empty() {
            self.host_fb
                .entry(sniffed_host.to_ascii_lowercase())
                .or_insert(cip);
        }
    }

    pub(crate) fn rewrite_with_pin(&self, src: TargetAddr, pinned: Option<IpAddr>) -> TargetAddr {
        if let Some(fip) = pinned {
            return TargetAddr::Ip(SocketAddr::new(fip, src.port()));
        }
        match src {
            TargetAddr::Domain(h, p) => match self.host.get(&h.to_ascii_lowercase()) {
                Some(&f) => TargetAddr::Ip((f, p).into()),
                None => TargetAddr::Domain(h, p),
            },
            TargetAddr::Ip(sa) => {
                let cip = canon_ip(sa.ip());
                if let Some(&Some(f)) = self.ip_port.get(&(cip, sa.port())) {
                    TargetAddr::Ip((f, sa.port()).into())
                } else if self.real_ips.contains(&cip) {
                    TargetAddr::Ip((cip, sa.port()).into())
                } else if let Some(&Some(f)) = self.port.get(&sa.port()) {
                    TargetAddr::Ip((f, sa.port()).into())
                } else if let Some(&Some(f)) = self.ip.get(&cip) {
                    TargetAddr::Ip((f, sa.port()).into())
                } else {
                    TargetAddr::Ip((cip, sa.port()).into())
                }
            }
        }
    }

    #[cfg_attr(not(feature = "client"), allow(dead_code))]
    pub(crate) fn resolve_tun_src(
        &self,
        src: TargetAddr,
        pinned: Option<IpAddr>,
        want_v6: bool,
        fallback_ip: IpAddr,
    ) -> Option<SocketAddr> {
        match self.rewrite_with_pin(src, pinned) {
            TargetAddr::Ip(sa) => {
                let ip = canon_ip(sa.ip());
                (ip.is_ipv6() == want_v6).then(|| SocketAddr::new(ip, sa.port()))
            }
            TargetAddr::Domain(h, p) => {
                let ip = self
                    .host_fb
                    .get(&h.to_ascii_lowercase())
                    .copied()
                    .or_else(|| self.port.get(&p).and_then(|&x| x))
                    .unwrap_or(fallback_ip);
                let cip = canon_ip(ip);
                (cip.is_ipv6() == want_v6).then(|| SocketAddr::new(cip, p))
            }
        }
    }
}

struct UdpRelayEntry {
    relay: Arc<dyn PacketRelay>,
    act: Arc<ActiveConnection>,
    dead: Arc<AtomicBool>,
    task: JoinHandle<()>,
    cfg_gen: u64,
    selected: Option<String>,
    pinned_fake: bool,
    last_used_ms: AtomicU64,
}

type BoxSlowJob = Pin<Box<dyn Future<Output = ()> + Send>>;
type DialLockKey = (String, u64, Option<String>);

struct InflightDialGuard<'a> {
    stats: &'a UdpPoolStats,
}

impl<'a> InflightDialGuard<'a> {
    fn enter(stats: &'a UdpPoolStats) -> Self {
        stats.inc_inflight_dial();
        Self { stats }
    }
}

impl Drop for InflightDialGuard<'_> {
    fn drop(&mut self) {
        self.stats.dec_inflight_dial();
    }
}

struct UdpQueuedBytesGuard {
    ctr: Arc<AtomicUsize>,
    cost: usize,
}

impl UdpQueuedBytesGuard {
    fn try_acquire(ctr: &Arc<AtomicUsize>, payload_bytes: usize, had_prior: bool) -> Option<Self> {
        let cost = payload_bytes.max(MIN_UDP_QUEUE_CHARGE_BYTES);
        let limit = if had_prior {
            SLOW_UDP_MAX_BYTES
        } else {
            SLOW_UDP_MAX_BYTES * 2
        };
        let prev = ctr.fetch_add(cost, AcqRel);
        if prev > 0 && prev.saturating_add(cost) > limit {
            ctr.fetch_sub(cost, AcqRel);
            return None;
        }
        Some(Self {
            ctr: ctr.clone(),
            cost,
        })
    }
}

impl Drop for UdpQueuedBytesGuard {
    fn drop(&mut self) {
        self.ctr.fetch_sub(self.cost, AcqRel);
    }
}

struct QueuedPacketGuard {
    stats: Arc<UdpPoolStats>,
    cost: usize,
}

impl QueuedPacketGuard {
    fn enter(stats: &Arc<UdpPoolStats>, cost: usize) -> Self {
        stats.inc_queued_packet(cost);
        Self {
            stats: stats.clone(),
            cost,
        }
    }
}

impl Drop for QueuedPacketGuard {
    fn drop(&mut self) {
        self.stats.dec_queued_packet(self.cost);
    }
}

struct TargetInFlightGuard {
    ctr: Arc<AtomicUsize>,
}

impl TargetInFlightGuard {
    fn from_incremented(ctr: Arc<AtomicUsize>) -> Self {
        Self { ctr }
    }
}

impl Drop for TargetInFlightGuard {
    fn drop(&mut self) {
        self.ctr.fetch_sub(1, AcqRel);
    }
}

struct SlowUdpJob {
    fut: BoxSlowJob,
    _bytes: UdpQueuedBytesGuard,
    _pkt: QueuedPacketGuard,
    _target: TargetInFlightGuard,
}

struct SlowTargetQueue {
    tx: mpsc::Sender<SlowUdpJob>,
    in_flight: Arc<AtomicUsize>,
}

struct UdpRelayPoolInner {
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
    stats: Arc<UdpPoolStats>,
    relays: SyncMutex<HashMap<String, UdpRelayEntry>>,
    dial_locks: SyncMutex<HashMap<DialLockKey, Arc<Mutex<()>>>>,
    slow_count: AtomicUsize,
    slow_bytes: Arc<AtomicUsize>,
    slow_queues: SyncMutex<HashMap<TargetAddr, SlowTargetQueue>>,
}

impl UdpRelayPoolInner {
    fn pick_evict_victim(relays: &HashMap<String, UdpRelayEntry>) -> Option<String> {
        relays
            .iter()
            .filter(|(_, e)| e.pinned_fake)
            .min_by_key(|(_, e)| e.last_used_ms.load(Relaxed))
            .or_else(|| {
                relays
                    .iter()
                    .min_by_key(|(_, e)| e.last_used_ms.load(Relaxed))
            })
            .map(|(k, _)| k.clone())
    }

    fn close_entry(&self, e: UdpRelayEntry) {
        e.dead.store(true, Release);
        e.act.stats.cancel.cancel();
        e.task.abort();
        self.tun.connections.unregister(e.act.id);
    }

    fn sweep_dead(&self) {
        let mut stale = Vec::new();
        {
            let mut relays = self.relays.lock();
            let before = relays.len();
            let dead_keys: Vec<String> = relays
                .iter()
                .filter(|(_, e)| {
                    e.dead.load(Acquire)
                        || e.act.stats.cancel.is_cancelled()
                        || e.task.is_finished()
                })
                .map(|(k, _)| k.clone())
                .collect();
            for k in dead_keys {
                if let Some(e) = relays.remove(&k) {
                    stale.push(e);
                }
            }
            self.stats.record_relays_change(before, relays.len());
        }
        for e in stale {
            self.close_entry(e);
        }
    }

    fn try_get_warm(
        &self,
        slot_key: &str,
        route_gen: u64,
        ob: &Arc<dyn OutboundHandler>,
    ) -> Option<(Arc<dyn PacketRelay>, Arc<ActiveConnection>)> {
        if self.tun.config_generation() != route_gen {
            return None;
        }
        let cur_sel = ob.current_selected();
        let now_ms = inbound_mono_ms();
        let relays = self.relays.lock();
        let e = relays.get(slot_key)?;
        if e.cfg_gen == route_gen
            && e.selected == cur_sel
            && !e.dead.load(Acquire)
            && !e.act.stats.cancel.is_cancelled()
            && !e.task.is_finished()
        {
            e.last_used_ms.store(now_ms, Relaxed);
            return Some((e.relay.clone(), e.act.clone()));
        }
        None
    }

    fn is_outbound_target_fast_with_view(
        &self,
        ob: &Arc<dyn OutboundHandler>,
        dns_view: &DnsConfigView,
        target: &TargetAddr,
    ) -> bool {
        if ob.proto_type().eq_ignore_ascii_case("Direct") {
            if let TargetAddr::Domain(host, _) = target {
                return self
                    .tun
                    .dns
                    .try_resolve_direct_cached_with_view(dns_view, host)
                    .is_some();
            }
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    async fn get_or_dial<F, Fut>(
        &self,
        slot_key: String,
        pinned_fake: bool,
        ob: Arc<dyn OutboundHandler>,
        rt: String,
        rp: String,
        route_gen: u64,
        meta: &Metadata,
        on_dead: Option<Arc<Notify>>,
        on_rx: F,
    ) -> Result<Option<(String, Arc<dyn PacketRelay>, Arc<ActiveConnection>)>>
    where
        F: Fn(TargetAddr, Vec<u8>) -> Fut + Send + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        if self.cancel.is_cancelled() {
            self.stats.inc_drop_cancelled();
            return Ok(None);
        }
        let cur_sel = ob.current_selected();
        if self.tun.config_generation() != route_gen || ob.current_selected() != cur_sel {
            self.stats.inc_drop_stale_gen();
            return Ok(None);
        }
        self.sweep_dead();
        if let Some((relay, act)) = self.try_get_warm(&slot_key, route_gen, &ob) {
            return Ok(Some((slot_key, relay, act)));
        }
        let lock_key = (slot_key.clone(), route_gen, cur_sel.clone());
        let slot_lock = {
            let mut locks = self.dial_locks.lock();
            if locks.len() > MAX_UDP_RELAYS * 2 {
                locks.retain(|_, lk| Arc::strong_count(lk) > 1);
            }
            locks
                .entry(lock_key)
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let _dial_guard = slot_lock.lock().await;
        if self.cancel.is_cancelled() {
            self.stats.inc_drop_cancelled();
            return Ok(None);
        }
        if self.tun.config_generation() != route_gen || ob.current_selected() != cur_sel {
            self.stats.inc_drop_stale_gen();
            return Ok(None);
        }
        let now_ms = inbound_mono_ms();
        let mut evicted = Vec::new();
        {
            let mut relays = self.relays.lock();
            if self.tun.config_generation() != route_gen || ob.current_selected() != cur_sel {
                self.stats.inc_drop_stale_gen();
                return Ok(None);
            }
            if let Some(e) = relays.get(&slot_key) {
                if e.cfg_gen == route_gen
                    && e.selected == cur_sel
                    && !e.dead.load(Acquire)
                    && !e.act.stats.cancel.is_cancelled()
                    && !e.task.is_finished()
                {
                    e.last_used_ms.store(now_ms, Relaxed);
                    return Ok(Some((slot_key, e.relay.clone(), e.act.clone())));
                }
            }
            let before = relays.len();
            if let Some(stale) = relays.remove(&slot_key) {
                evicted.push(stale);
            }
            if relays.len() >= MAX_UDP_RELAYS {
                if let Some(vk) = Self::pick_evict_victim(&relays) {
                    if let Some(e) = relays.remove(&vk) {
                        evicted.push(e);
                    }
                } else {
                    self.stats.record_relays_change(before, relays.len());
                    drop(relays);
                    for e in evicted {
                        self.close_entry(e);
                    }
                    return Ok(None);
                }
            }
            self.stats.record_relays_change(before, relays.len());
        }
        for e in evicted {
            self.close_entry(e);
        }
        let dialed = {
            let _inflight = InflightDialGuard::enter(&self.stats);
            ob.dial_udp(meta).await
        };
        let dialed = match dialed {
            Ok(d) => d,
            Err(e) => {
                self.stats.inc_dial_error();
                Tunnel::log_dial("UDP", meta, &rt, &rp, ob.name(), Err(&e));
                return Err(e);
            }
        };
        if self.cancel.is_cancelled() {
            self.stats.inc_drop_cancelled();
            return Ok(None);
        }
        if self.tun.config_generation() != route_gen || ob.current_selected() != cur_sel {
            self.stats.inc_drop_stale_gen();
            return Ok(None);
        }
        Tunnel::log_dial("UDP", meta, &rt, &rp, ob.name(), Ok(&dialed.chain));
        let act = self
            .tun
            .connections
            .register_with_gen(meta, rt, rp, dialed.chain, route_gen);
        let dead = Arc::new(AtomicBool::new(false));
        let relay = dialed.conn;
        let (rr, ar, tun, ac, dflag) = (
            relay.clone(),
            act.clone(),
            self.tun.clone(),
            self.cancel.clone(),
            dead.clone(),
        );
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let res = tokio::select! {
                    biased;
                    _ = ac.cancelled() => break,
                    _ = ar.stats.cancel.cancelled() => break,
                    r = rr.recv_from(&mut buf) => r,
                };
                let (n, src) = match res {
                    Ok(v) => v,
                    Err(err)
                        if err
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(crate::common::is_transient_udp_err) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                };
                if !on_rx(src, buf[..n].to_vec()).await {
                    break;
                }
                ar.stats.download.fetch_add(n as u64, Relaxed);
                tun.connections.traffic.add_download(n as u64);
            }
            dflag.store(true, Release);
            if let Some(n) = on_dead {
                n.notify_one();
            }
        });
        let entry = UdpRelayEntry {
            relay: relay.clone(),
            act: act.clone(),
            dead,
            task,
            cfg_gen: route_gen,
            selected: cur_sel.clone(),
            pinned_fake,
            last_used_ms: AtomicU64::new(inbound_mono_ms()),
        };
        let mut post_evicted = Vec::new();
        {
            let mut relays = self.relays.lock();
            if self.cancel.is_cancelled() {
                self.stats.inc_drop_cancelled();
                drop(relays);
                self.close_entry(entry);
                return Ok(None);
            }
            if self.tun.config_generation() != route_gen || ob.current_selected() != cur_sel {
                self.stats.inc_drop_stale_gen();
                drop(relays);
                self.close_entry(entry);
                return Ok(None);
            }
            let before = relays.len();
            if let Some(old) = relays.remove(&slot_key) {
                post_evicted.push(old);
            }
            while relays.len() >= MAX_UDP_RELAYS {
                let Some(vk) = Self::pick_evict_victim(&relays) else {
                    break;
                };
                if let Some(e) = relays.remove(&vk) {
                    post_evicted.push(e);
                }
            }
            relays.insert(slot_key.clone(), entry);
            self.stats.record_relays_change(before, relays.len());
        }
        for e in post_evicted {
            self.close_entry(e);
        }
        Ok(Some((slot_key, relay, act)))
    }

    fn finish_send(
        &self,
        name: &str,
        act: &Arc<ActiveConnection>,
        res: Result<usize>,
    ) -> Result<()> {
        match res {
            Ok(n) => {
                act.stats.upload.fetch_add(n as u64, Relaxed);
                self.tun.connections.traffic.add_upload(n as u64);
                Ok(())
            }
            Err(e) => {
                self.stats.inc_send_error();
                let removed = {
                    let mut relays = self.relays.lock();
                    let before = relays.len();
                    let r = if relays.get(name).is_some_and(|entry| entry.act.id == act.id) {
                        relays.remove(name)
                    } else {
                        None
                    };
                    self.stats.record_relays_change(before, relays.len());
                    r
                };
                if let Some(entry) = removed {
                    self.close_entry(entry);
                } else {
                    self.tun.connections.unregister(act.id);
                }
                Err(e)
            }
        }
    }

    fn try_send_payload_fast(
        &self,
        name: &str,
        relay: &Arc<dyn PacketRelay>,
        act: &Arc<ActiveConnection>,
        target: &TargetAddr,
        data: &[u8],
    ) -> Option<Result<()>> {
        match relay.try_send_to(data, target) {
            TrySendUdp::Sent(res) => Some(self.finish_send(name, act, res)),
            TrySendUdp::NeedAsync => None,
        }
    }

    async fn send_payload(
        &self,
        name: &str,
        relay: &Arc<dyn PacketRelay>,
        act: &Arc<ActiveConnection>,
        target: &TargetAddr,
        data: &[u8],
    ) -> Result<()> {
        let res = relay.send_to(data, target).await;
        self.finish_send(name, act, res)
    }

    fn has_slow_queue(&self, key: &TargetAddr) -> bool {
        self.slow_count.load(Acquire) > 0 && self.slow_queues.lock().contains_key(key)
    }

    fn teardown(&self) {
        self.cancel.cancel();
        {
            let mut sq = self.slow_queues.lock();
            let before = sq.len();
            sq.clear();
            if before > 0 {
                self.slow_count.store(0, Release);
                self.stats.record_slow_targets_change(before, 0);
            }
        }
        let drained: Vec<_> = {
            let mut relays = self.relays.lock();
            let before = relays.len();
            let d: Vec<_> = relays.drain().map(|(_, e)| e).collect();
            self.stats.record_relays_change(before, 0);
            d
        };
        for e in drained {
            self.close_entry(e);
        }
        self.dial_locks.lock().clear();
    }
}

#[inline]
pub(crate) fn fake_orig_ip(meta: &Metadata, raw: &TargetAddr) -> Option<IpAddr> {
    meta.is_fake_ip
        .then(|| match raw {
            TargetAddr::Ip(sa) => Some(sa.ip()),
            TargetAddr::Domain(h, _) => h.parse().ok(),
        })
        .flatten()
}

pub(crate) struct PreRoutedUdp {
    pub(crate) snap: Arc<RoutingSnapshot>,
    pub(crate) route_gen: u64,
    pub(crate) meta: Metadata,
    pub(crate) f_orig: Option<IpAddr>,
    pub(crate) ob: Arc<dyn OutboundHandler>,
    pub(crate) rt: String,
    pub(crate) rp: String,
    pub(crate) slot_key: String,
    pub(crate) pinned: Option<IpAddr>,
}

pub(crate) enum FastDispatchOutcome {
    #[cfg_attr(not(feature = "server"), allow(dead_code))]
    SentFast(Result<()>),
    EnqueuedWarm,
    Rejected(String),
    PrepareErr(anyhow::Error),
    NeedDial(Option<Box<PreRoutedUdp>>),
}

fn record_fake_post_send_inner(
    tun: &Tunnel,
    dns_view: &DnsConfigView,
    fake: &Arc<SyncRwLock<FakeRev>>,
    f_orig: Option<IpAddr>,
    pinned: Option<IpAddr>,
    dst_host: &str,
    dst_port: u16,
) {
    if let Some(fip) = f_orig.filter(|_| pinned.is_none() && !dst_host.is_empty()) {
        let ips = tun.dns.lookup_cached_ips_any_with_view(dns_view, dst_host);
        if !ips.is_empty() {
            fake.write().record_cached_ips(fip, dst_port, &ips);
        }
    }
}

#[derive(Clone)]
pub(crate) struct UdpRelayPoolHandle(Arc<UdpRelayPoolInner>);

impl UdpRelayPoolHandle {
    #[inline]
    pub(crate) fn tun(&self) -> &Arc<Tunnel> {
        &self.0.tun
    }

    pub(crate) async fn resolve_pre_routed<M>(
        &self,
        pre: Option<Box<PreRoutedUdp>>,
        raw_target: &TargetAddr,
        payload: &[u8],
        fake: Option<&Arc<SyncRwLock<FakeRev>>>,
        short_circuit_reject: bool,
        build_meta: M,
    ) -> Option<PreRoutedUdp>
    where
        M: FnOnce() -> Metadata,
    {
        if let Some(p) = pre {
            if self.tun().config_generation() == p.route_gen {
                return Some(*p);
            }
        }
        let snap = self.tun().routing_snapshot();
        let mut meta = build_meta();
        if self
            .tun()
            .prepare_udp_meta_with_snap(&snap, &mut meta, Some(payload))
            .is_err()
        {
            return None;
        }
        let d = self.tun().resolve_route_decision(&snap, &mut meta).await;
        let (route_gen, ob, rt, rp) = (d.generation, d.handler, d.rule_type, d.rule_payload);
        let ob_name = ob.name();
        if short_circuit_reject
            && (ob_name.eq_ignore_ascii_case("REJECT")
                || ob_name.eq_ignore_ascii_case("REJECT-DROP"))
        {
            return None;
        }
        let f_orig = fake.and_then(|_| fake_orig_ip(&meta, raw_target));
        let (slot_key, pinned) = if let Some(fk) = fake {
            let pre_ips = if f_orig.is_some() && !meta.dst_host.is_empty() {
                self.tun()
                    .dns
                    .lookup_cached_ips_any_with_view(&snap.dns_cfg, &meta.dst_host)
            } else {
                Vec::new()
            };
            fk.write().plan_udp_slot(ob_name, &meta, f_orig, &pre_ips)
        } else {
            (ob_name.to_string(), None)
        };
        Some(PreRoutedUdp {
            snap,
            route_gen,
            meta,
            f_orig,
            ob,
            rt,
            rp,
            slot_key,
            pinned,
        })
    }

    pub(crate) fn record_fake_post_send(
        &self,
        pre: &PreRoutedUdp,
        fake: &Arc<SyncRwLock<FakeRev>>,
    ) {
        record_fake_post_send_inner(
            &self.0.tun,
            &pre.snap.dns_cfg,
            fake,
            pre.f_orig,
            pre.pinned,
            &pre.meta.dst_host,
            pre.meta.dst_port,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn get_or_dial<F, Fut>(
        &self,
        slot_key: String,
        pinned_fake: bool,
        ob: Arc<dyn OutboundHandler>,
        rt: String,
        rp: String,
        route_gen: u64,
        meta: &Metadata,
        on_dead: Option<Arc<Notify>>,
        on_rx: F,
    ) -> Result<Option<(String, Arc<dyn PacketRelay>, Arc<ActiveConnection>)>>
    where
        F: Fn(TargetAddr, Vec<u8>) -> Fut + Send + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        self.0
            .get_or_dial(
                slot_key,
                pinned_fake,
                ob,
                rt,
                rp,
                route_gen,
                meta,
                on_dead,
                on_rx,
            )
            .await
    }

    pub(crate) async fn send_payload(
        &self,
        name: &str,
        relay: &Arc<dyn PacketRelay>,
        act: &Arc<ActiveConnection>,
        target: &TargetAddr,
        data: &[u8],
    ) -> Result<()> {
        self.0.send_payload(name, relay, act, target, data).await
    }
}

pub(crate) struct UdpRelayPool {
    pub(crate) tun: Arc<Tunnel>,
    pub(crate) cancel: CancellationToken,
    inner: Arc<UdpRelayPoolInner>,
}

impl UdpRelayPool {
    pub(crate) fn new(tun: Arc<Tunnel>, cancel: CancellationToken) -> Self {
        let stats = tun.udp_stats.clone();
        let inner = Arc::new(UdpRelayPoolInner {
            tun: tun.clone(),
            cancel: cancel.clone(),
            stats,
            relays: SyncMutex::new(HashMap::new()),
            dial_locks: SyncMutex::new(HashMap::new()),
            slow_count: AtomicUsize::new(0),
            slow_bytes: Arc::new(AtomicUsize::new(0)),
            slow_queues: SyncMutex::new(HashMap::new()),
        });
        Self { tun, cancel, inner }
    }

    pub(crate) fn handle(&self) -> UdpRelayPoolHandle {
        UdpRelayPoolHandle(self.inner.clone())
    }

    pub(crate) fn sweep_dead(&self) {
        self.inner.sweep_dead();
    }

    pub(crate) fn try_get_warm(
        &self,
        slot_key: &str,
        route_gen: u64,
        ob: &Arc<dyn OutboundHandler>,
    ) -> Option<(Arc<dyn PacketRelay>, Arc<ActiveConnection>)> {
        self.inner.try_get_warm(slot_key, route_gen, ob)
    }

    pub(crate) fn is_outbound_target_fast_with_view(
        &self,
        ob: &Arc<dyn OutboundHandler>,
        dns_view: &DnsConfigView,
        target: &TargetAddr,
    ) -> bool {
        self.inner
            .is_outbound_target_fast_with_view(ob, dns_view, target)
    }

    pub(crate) fn has_slow_queue(&self, key: &TargetAddr) -> bool {
        self.inner.has_slow_queue(key)
    }

    pub(crate) fn try_send_payload_fast(
        &self,
        name: &str,
        relay: &Arc<dyn PacketRelay>,
        act: &Arc<ActiveConnection>,
        target: &TargetAddr,
        data: &[u8],
    ) -> Option<Result<()>> {
        self.inner
            .try_send_payload_fast(name, relay, act, target, data)
    }

    pub(crate) fn try_dispatch_fast<M, A>(
        &self,
        raw_key: &TargetAddr,
        payload: &[u8],
        fake: Option<&Arc<SyncRwLock<FakeRev>>>,
        short_circuit_reject: bool,
        build_meta: M,
        on_activity: A,
    ) -> FastDispatchOutcome
    where
        M: FnOnce() -> Metadata,
        A: Fn() + Send + 'static,
    {
        if self.has_slow_queue(raw_key) {
            return FastDispatchOutcome::NeedDial(None);
        }
        let snap = self.tun.routing_snapshot();
        let mut meta = build_meta();
        if let Err(e) = self
            .tun
            .prepare_udp_meta_with_snap(&snap, &mut meta, Some(payload))
        {
            return FastDispatchOutcome::PrepareErr(e);
        }
        let Some(decision) = self.tun.try_resolve_route_decision_fast(&snap, &mut meta) else {
            return FastDispatchOutcome::NeedDial(None);
        };
        let (route_gen, ob, rt, rp) = (
            decision.generation,
            decision.handler,
            decision.rule_type,
            decision.rule_payload,
        );
        let ob_name = ob.name();
        if short_circuit_reject
            && (ob_name.eq_ignore_ascii_case("REJECT")
                || ob_name.eq_ignore_ascii_case("REJECT-DROP"))
        {
            return FastDispatchOutcome::Rejected(ob_name.to_string());
        }
        let f_orig = fake.and_then(|_| fake_orig_ip(&meta, raw_key));
        let (slot_key, pinned) = if let Some(fk) = fake {
            let pre_ips = if f_orig.is_some() && !meta.dst_host.is_empty() {
                self.tun
                    .dns
                    .lookup_cached_ips_any_with_view(&snap.dns_cfg, &meta.dst_host)
            } else {
                Vec::new()
            };
            fk.write().plan_udp_slot(ob_name, &meta, f_orig, &pre_ips)
        } else {
            (ob_name.to_string(), None)
        };
        let eff_target = meta.target_addr();
        if self.is_outbound_target_fast_with_view(&ob, &snap.dns_cfg, &eff_target) {
            if let Some((relay, act)) = self.try_get_warm(&slot_key, route_gen, &ob) {
                if let Some(res) =
                    self.try_send_payload_fast(&slot_key, &relay, &act, &eff_target, payload)
                {
                    on_activity();
                    if res.is_ok() {
                        if let Some(fk) = fake {
                            record_fake_post_send_inner(
                                &self.tun,
                                &snap.dns_cfg,
                                fk,
                                f_orig,
                                pinned,
                                &meta.dst_host,
                                meta.dst_port,
                            );
                        }
                    }
                    return FastDispatchOutcome::SentFast(res);
                }
                let ph = self.handle();
                let fk = fake.cloned();
                let dns_cfg = snap.dns_cfg.clone();
                let payload_vec = payload.to_vec();
                let dst_host = meta.dst_host.clone();
                let dst_port = meta.dst_port;
                self.run_or_enqueue_slow(raw_key.clone(), payload_vec.len(), async move {
                    on_activity();
                    if ph
                        .send_payload(&slot_key, &relay, &act, &eff_target, &payload_vec)
                        .await
                        .is_ok()
                    {
                        if let Some(fk) = fk {
                            record_fake_post_send_inner(
                                ph.tun(),
                                &dns_cfg,
                                &fk,
                                f_orig,
                                pinned,
                                &dst_host,
                                dst_port,
                            );
                        }
                    }
                });
                return FastDispatchOutcome::EnqueuedWarm;
            }
        }
        FastDispatchOutcome::NeedDial(Some(Box::new(PreRoutedUdp {
            snap,
            route_gen,
            meta,
            f_orig,
            ob,
            rt,
            rp,
            slot_key,
            pinned,
        })))
    }

    fn spawn_slow_worker(
        inner: Arc<UdpRelayPoolInner>,
        key: TargetAddr,
        tx_for_worker: mpsc::Sender<SlowUdpJob>,
        mut rx: mpsc::Receiver<SlowUdpJob>,
        initial: Option<SlowUdpJob>,
    ) {
        tokio::spawn(async move {
            let mut cur: Option<SlowUdpJob> = initial;
            loop {
                let mut job = match cur.take() {
                    Some(j) => j,
                    None => tokio::select! {
                        biased;
                        _ = inner.cancel.cancelled() => break,
                        j = rx.recv() => match j {
                            Some(j) => j,
                            None => break,
                        },
                    },
                };
                tokio::select! {
                    biased;
                    _ = inner.cancel.cancelled() => break,
                    _ = &mut job.fut => {}
                }
                drop(job);
                match rx.try_recv() {
                    Ok(next) => {
                        cur = Some(next);
                        continue;
                    }
                    Err(_) => {
                        let mut map = inner.slow_queues.lock();
                        match rx.try_recv() {
                            Ok(next) => {
                                drop(map);
                                cur = Some(next);
                                continue;
                            }
                            Err(_) => {
                                if map
                                    .get(&key)
                                    .is_some_and(|e| e.tx.same_channel(&tx_for_worker))
                                {
                                    let before = map.len();
                                    map.remove(&key);
                                    inner.slow_count.store(map.len(), Release);
                                    inner.stats.record_slow_targets_change(before, map.len());
                                }
                                break;
                            }
                        }
                    }
                }
            }
            let mut map = inner.slow_queues.lock();
            if map
                .get(&key)
                .is_some_and(|e| e.tx.same_channel(&tx_for_worker))
            {
                let before = map.len();
                map.remove(&key);
                inner.slow_count.store(map.len(), Release);
                inner.stats.record_slow_targets_change(before, map.len());
            }
        });
    }

    /// Enqueue a slow/cold UDP job into a bounded per-target FIFO worker queue.
    /// Pre-checks cancel, target cap, per-target queue cap, and byte budget before admission.
    pub(crate) fn run_or_enqueue_slow<Fut>(&self, key: TargetAddr, payload_bytes: usize, job: Fut)
    where
        Fut: Future<Output = ()> + Send + 'static,
    {
        if self.cancel.is_cancelled() {
            self.inner.stats.inc_drop_cancelled();
            return;
        }
        let fresh = {
            let mut map = self.inner.slow_queues.lock();
            if self.cancel.is_cancelled() {
                self.inner.stats.inc_drop_cancelled();
                return;
            }
            if map.get(&key).is_some_and(|e| e.tx.is_closed()) {
                let before = map.len();
                map.remove(&key);
                self.inner.slow_count.store(map.len(), Release);
                self.inner
                    .stats
                    .record_slow_targets_change(before, map.len());
            }
            if let Some(entry) = map.get(&key) {
                let cur = entry.in_flight.load(Acquire);
                if cur >= SLOW_UDP_QUEUE_CAP {
                    self.inner.stats.inc_drop_queue_full();
                    return;
                }
                let Some(bytes_guard) = UdpQueuedBytesGuard::try_acquire(
                    &self.inner.slow_bytes,
                    payload_bytes,
                    cur > 0,
                ) else {
                    self.inner.stats.inc_drop_byte_cap();
                    return;
                };
                let Ok(permit) = entry.tx.clone().try_reserve_owned() else {
                    self.inner.stats.inc_drop_queue_full();
                    return;
                };
                entry.in_flight.fetch_add(1, AcqRel);
                let target_guard = TargetInFlightGuard::from_incremented(entry.in_flight.clone());
                let cost = bytes_guard.cost;
                let item = SlowUdpJob {
                    fut: Box::pin(job),
                    _bytes: bytes_guard,
                    _pkt: QueuedPacketGuard::enter(&self.inner.stats, cost),
                    _target: target_guard,
                };
                permit.send(item);
                return;
            }
            if map.len() >= MAX_SLOW_UDP_TARGETS {
                self.inner.stats.inc_drop_target_cap();
                return;
            }
            let Some(bytes_guard) =
                UdpQueuedBytesGuard::try_acquire(&self.inner.slow_bytes, payload_bytes, false)
            else {
                self.inner.stats.inc_drop_byte_cap();
                return;
            };
            let (tx, rx) = mpsc::channel::<SlowUdpJob>(SLOW_UDP_QUEUE_CAP);
            let in_flight = Arc::new(AtomicUsize::new(1));
            let target_guard = TargetInFlightGuard::from_incremented(in_flight.clone());
            let before = map.len();
            map.insert(
                key.clone(),
                SlowTargetQueue {
                    tx: tx.clone(),
                    in_flight,
                },
            );
            self.inner.slow_count.store(map.len(), Release);
            self.inner
                .stats
                .record_slow_targets_change(before, map.len());
            (tx, rx, bytes_guard, target_guard)
        };
        let (tx, rx, bytes_guard, target_guard) = fresh;
        let cost = bytes_guard.cost;
        let item = SlowUdpJob {
            fut: Box::pin(job),
            _bytes: bytes_guard,
            _pkt: QueuedPacketGuard::enter(&self.inner.stats, cost),
            _target: target_guard,
        };
        Self::spawn_slow_worker(self.inner.clone(), key, tx, rx, Some(item));
    }

    pub(crate) fn teardown(&self) {
        self.inner.teardown();
    }
}

impl Drop for UdpRelayPool {
    fn drop(&mut self) {
        self.teardown();
    }
}
type Slot<T> = (CancellationToken, Option<T>);
type MixedSlot = (bool, String, bool, Vec<u16>);
#[cfg(feature = "client")]
type TunSlot = (TunConfig, bool, CancellationToken, tun::TunHandle);
pub fn should_use_system_tcp(stack: &str) -> bool {
    #[cfg(feature = "client")]
    {
        tun::should_use_system_tcp(stack)
    }
    #[cfg(not(feature = "client"))]
    {
        let _ = stack;
        false
    }
}
async fn pause(ms: u64) {
    sleep(Duration::from_millis(ms)).await;
}
pub async fn bind_mixed_listeners(
    t: &Arc<Tunnel>,
    lan: bool,
    addr: &str,
    v6: bool,
    ports: &[u16],
    c: &CancellationToken,
    ph: &str,
) -> Result<()> {
    let ips = resolve_inbound_bind_ips(lan, addr, v6);
    for &p in ports {
        for &(ip, req) in &ips {
            let Err(e) = start_mixed_listener((ip, p).into(), t.clone(), c.clone()).await else {
                continue;
            };
            if req {
                c.cancel();
                return Err(e);
            }
            crate::flog_event!(
                Warning,
                "inbound",
                "ipv6_bind_skipped",
                "Optional {ph} ({ip}:{p}): {e:#}"
            );
        }
    }
    Ok(())
}
pub fn tun_same_cfg(a: &TunConfig, a6: bool, b: &TunConfig, b6: bool) -> bool {
    let (mut x, mut y) = (a.clone(), b.clone());
    (x.mtu, y.mtu, x.stack, y.stack) = (0, 0, String::new(), String::new());
    a6 == b6 && should_use_system_tcp(&a.stack) == should_use_system_tcp(&b.stack) && x == y
}
macro_rules! swap_slot {
    ($st:expr, $r:expr, $w:expr, $rel:expr, $rb:expr, |$v:ident, $tok:ident, $ph:ident| $go:expr) => {{
        let (prev, rel, want): (Option<_>, Option<u64>, Option<_>) = ($st.1.clone(), $rel, $w);
        if let Some(ms) = rel {
            $st.0.cancel();
            if ms > 0 {
                pause(ms).await;
            }
        }
        let (next, $ph) = (
            $r.child_token(),
            if prev.is_some() { "rebind" } else { "bind" },
        );
        let res = match &want {
            Some($v) => {
                let $tok = next.clone();
                $go.await.map(|_| ())
            }
            None => Ok(()),
        };
        let Err(e) = res else {
            $st.0.cancel();
            *$st = (next, want);
            return Ok(());
        };
        next.cancel();
        if let Some($v) = prev.as_ref().filter(|_| rel.is_some()) {
            if $rb > 0 {
                pause($rb).await;
            }
            let (rb, $ph) = ($r.child_token(), "rollback");
            let $tok = rb.clone();
            if $go.await.is_ok() {
                $st.0 = rb;
            } else {
                rb.cancel();
                *$st = (rb, None);
            }
        }
        Err(e)
    }};
}

pub struct LiveInboundRebinder {
    tunnel: Weak<Tunnel>,
    #[allow(dead_code)]
    workdir: PathBuf,
    root: CancellationToken,
    manage_tun: bool,
    #[cfg(feature = "client")]
    orphan_checked: AtomicBool,
    pending_tun_mtu: AtomicU32,
    op_lock: Mutex<()>,
    mixed: Mutex<Slot<MixedSlot>>,
    listeners: Mutex<Slot<(bool, Vec<ListenerConfig>)>>,
    dns: Mutex<Slot<String>>,
    #[cfg(feature = "client")]
    tun: Mutex<Option<TunSlot>>,
}
impl LiveInboundRebinder {
    pub fn new(
        t: &Arc<Tunnel>,
        wd: PathBuf,
        root: CancellationToken,
        manage_tun: bool,
    ) -> Arc<Self> {
        let (m, l, d) = (
            Mutex::new((root.child_token(), None)),
            Mutex::new((root.child_token(), None)),
            Mutex::new((root.child_token(), None)),
        );
        Arc::new(Self {
            tunnel: Arc::downgrade(t),
            workdir: wd,
            root,
            manage_tun,
            #[cfg(feature = "client")]
            orphan_checked: AtomicBool::new(false),
            pending_tun_mtu: AtomicU32::new(0),
            op_lock: Mutex::new(()),
            mixed: m,
            listeners: l,
            dns: d,
            #[cfg(feature = "client")]
            tun: Mutex::new(None),
        })
    }
    pub async fn bind_initial_mixed(&self, c: &RawConfig) -> Result<()> {
        let ps = Tunnel::listen_ports_from_config(c);
        self.rebind(c.allow_lan, c.bind_address.clone(), c.ipv6, ps)
            .await
    }
    async fn rebind_locked(
        &self,
        lan: bool,
        addr: String,
        v6: bool,
        ports: Vec<u16>,
    ) -> Result<()> {
        let Some(t) = self.tunnel.upgrade() else {
            return Ok(());
        };
        let mut st = self.mixed.lock().await;
        let ov =
            st.1.as_ref()
                .is_some_and(|p| p.3.iter().any(|x| ports.contains(x)));
        swap_slot!(
            st,
            self.root,
            Some((lan, addr, v6, ports)),
            ov.then_some(25),
            15,
            |s, tok, ph| { bind_mixed_listeners(&t, s.0, &s.1, s.2, &s.3, &tok, ph) }
        )
    }
    async fn sync_listeners_locked(&self, ls: &[ListenerConfig], v6: bool) -> Result<()> {
        #[cfg(not(feature = "server"))]
        {
            let _ = v6;
            if ls.is_empty() {
                return Ok(());
            }
            return Err(anyhow!(
                "Server listeners are disabled in this client-only build (rebuild with `--features server`)"
            ));
        }
        #[cfg(feature = "server")]
        {
            let Some(t) = self.tunnel.upgrade() else {
                return Ok(());
            };
            let want = (!ls.is_empty()).then(|| (v6, ls.to_vec()));
            let mut st = self.listeners.lock().await;
            if st.1 == want {
                return Ok(());
            }
            let ov = st
                .1
                .as_ref()
                .is_some_and(|(_, prev)| ls.iter().any(|n| prev.iter().any(|p| p.port == n.port)));
            let wd = self.workdir.clone();
            swap_slot!(
                st,
                self.root,
                want,
                ov.then_some(35),
                20,
                |cfg_pair, tok, _p| {
                    start_configured_listeners(&t, &wd, &cfg_pair.1, cfg_pair.0, &tok)
                }
            )
        }
    }
    pub async fn sync_listeners(&self, ls: &[ListenerConfig], v6: bool) -> Result<()> {
        let _op = self.op_lock.lock().await;
        self.sync_listeners_locked(ls, v6).await
    }
    #[cfg(feature = "client")]
    async fn open_tun(&self, t: &Arc<Tunnel>, c: TunConfig, v6: bool) -> Result<TunSlot> {
        let tok = self.root.child_token();
        let h = tun::start_tun(c.clone(), v6, &self.workdir, t.clone(), tok.clone())
            .await
            .inspect_err(|_| tok.cancel())?;
        let mut actual = c;
        actual.stack = h.effective_stack().to_string();
        actual.mtu = t.get_tun_mtu();
        Ok((actual, v6, tok, h))
    }
    async fn sync_dns_locked(&self, enable: bool, listen: &str) -> Result<()> {
        let Some(t) = self.tunnel.upgrade() else {
            return Ok(());
        };
        let want = enable
            .then(|| listen.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(a) = &want {
            let n = if a.starts_with(':') {
                format!("0.0.0.0{a}")
            } else {
                a.clone()
            };
            n.parse::<SocketAddr>()
                .map_err(|e| anyhow!("Invalid dns.listen '{a}': {e}"))?;
        }
        let mut st = self.dns.lock().await;
        if st.1 == want {
            return Ok(());
        }
        let rel = Some(if st.1.is_some() && want.is_some() {
            20
        } else {
            0
        });
        swap_slot!(
            st,
            self.root,
            want,
            rel,
            0,
            |a, tok, _p| start_dns_listener(a, t.dns.clone(), tok)
        )
    }
    pub async fn sync_dns(&self, enable: bool, listen: &str) -> Result<()> {
        let _op = self.op_lock.lock().await;
        self.sync_dns_locked(enable, listen).await
    }
    async fn sync_tun_locked(&self, c: &TunConfig, v6: bool) -> Result<()> {
        #[cfg(not(feature = "client"))]
        {
            let _ = v6;
            if !c.enable || !self.manage_tun {
                return Ok(());
            }
            return Err(anyhow!(
                "TUN inbound is disabled in this server-only build (rebuild with `--features client`)"
            ));
        }
        #[cfg(feature = "client")]
        {
            let Some(t) = self.tunnel.upgrade().filter(|_| self.manage_tun) else {
                return Ok(());
            };
            if self
                .orphan_checked
                .compare_exchange(false, true, AcqRel, Acquire)
                .is_ok()
            {
                tun::win_route::recover_stale_tun_ownership(&self.workdir);
            }
            let mut st = self.tun.lock().await;
            let pend = self.pending_tun_mtu.swap(0, AcqRel);
            if pend != 0 {
                if let Some(s) = st.as_mut() {
                    s.0.mtu = pend;
                }
            }
            if let Some(s) = st.as_mut() {
                if c.enable && tun_same_cfg(&s.0, s.1, c, v6) {
                    s.0.mtu = crate::config::normalize_tun_mtu(c.mtu);
                    return Ok(());
                }
            } else if !c.enable {
                return Ok(());
            }
            let prev_mtu = t.get_tun_mtu();
            let prev = match st.take() {
                Some((oc, o6, tok, h)) => {
                    tok.cancel();
                    h.close().await;
                    Some((oc, o6))
                }
                None => None,
            };
            if !c.enable {
                return Ok(());
            }
            match self.open_tun(&t, c.clone(), v6).await {
                Ok(s) => {
                    *st = Some(s);
                    Ok(())
                }
                Err(e) => {
                    let restored = if let Some((o, o6)) = prev {
                        self.open_tun(&t, o, o6).await.ok()
                    } else {
                        None
                    };
                    if restored.is_none() {
                        t.tun_mtu.store(prev_mtu, Release);
                        t.config.write().tun.mtu = prev_mtu;
                    }
                    *st = restored;
                    Err(e)
                }
            }
        }
    }
    pub async fn sync_tun(&self, c: &TunConfig, v6: bool) -> Result<()> {
        let _op = self.op_lock.lock().await;
        self.sync_tun_locked(c, v6).await
    }
    pub async fn shutdown_all(&self) {
        let _op = self.op_lock.lock().await;
        {
            let mut s = self.mixed.lock().await;
            s.0.cancel();
            s.1 = None;
        }
        {
            let mut s = self.listeners.lock().await;
            s.0.cancel();
            s.1 = None;
        }
        {
            let mut s = self.dns.lock().await;
            s.0.cancel();
            s.1 = None;
        }
        #[cfg(feature = "client")]
        if let Some((_, _, tok, h)) = self.tun.lock().await.take() {
            tok.cancel();
            h.close().await;
        }
    }
}
#[async_trait::async_trait]
impl InboundRebinder for LiveInboundRebinder {
    fn manages_tun(&self) -> bool {
        self.manage_tun
    }
    fn sync_tun_mtu(&self, mtu: u32) {
        self.pending_tun_mtu.store(mtu, Release);
        #[cfg(feature = "client")]
        if let Ok(mut g) = self.tun.try_lock() {
            if let Some(s) = g.as_mut() {
                s.0.mtu = mtu;
                let _ = self
                    .pending_tun_mtu
                    .compare_exchange(mtu, 0, AcqRel, Acquire);
            }
        }
    }
    async fn rebind(&self, lan: bool, addr: String, v6: bool, ports: Vec<u16>) -> Result<()> {
        let _op = self.op_lock.lock().await;
        self.rebind_locked(lan, addr, v6, ports).await
    }
    async fn sync_runtime_services(&self, c: &RawConfig) -> Result<()> {
        let _op = self.op_lock.lock().await;
        let (pm, pl, pd) = (
            self.mixed.lock().await.1.clone(),
            self.listeners.lock().await.1.clone(),
            self.dns.lock().await.1.clone(),
        );
        let w = (
            c.allow_lan,
            c.bind_address.clone(),
            c.ipv6,
            Tunnel::listen_ports_from_config(c),
        );
        let chg = pm.as_ref() != Some(&w);
        if chg {
            self.rebind_locked(w.0, w.1, w.2, w.3).await?;
        }
        let mut res = self.sync_listeners_locked(&c.listeners, c.ipv6).await;
        if res.is_ok() {
            res = self.sync_dns_locked(c.dns.enable, &c.dns.listen).await;
            if res.is_ok() {
                res = self.sync_tun_locked(&c.tun, c.ipv6).await;
                if res.is_err() {
                    let _ = self
                        .sync_dns_locked(pd.is_some(), pd.as_deref().unwrap_or(""))
                        .await;
                }
            }
            if res.is_err() {
                let (pv6, pls) = pl.clone().unwrap_or((false, Vec::new()));
                let _ = self.sync_listeners_locked(&pls, pv6).await;
            }
        }
        if res.is_err() && chg {
            for ms in [25, 50].into_iter().filter(|_| pm.is_some()) {
                pause(ms).await;
                let (l, a, v6, ps) = pm.as_ref().unwrap();
                if self
                    .rebind_locked(*l, a.clone(), *v6, ps.clone())
                    .await
                    .is_ok()
                {
                    return res;
                }
            }
            let mut s = self.mixed.lock().await;
            s.0.cancel();
            *s = (self.root.child_token(), None);
        }
        res
    }
}
