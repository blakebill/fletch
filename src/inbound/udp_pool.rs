use {
    super::fake_rev::{
        canon_ip, inbound_mono_ms, FakeRev, PlannedUdpSlot, UdpReturnMode, UdpSlotKey,
    },
    crate::{
        common::{Metadata, TargetAddr},
        dns::DnsConfigView,
        proxy::{OutboundHandler, PacketRelay, TrySendUdp},
        routing::RoutingSnapshot,
        tunnel::{ActiveConnection, Tunnel},
    },
    anyhow::Result,
    parking_lot::{Mutex as SyncMutex, RwLock as SyncRwLock},
    std::{
        collections::HashMap,
        future::Future,
        net::IpAddr,
        pin::Pin,
        sync::{
            atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::*},
            Arc,
        },
    },
    tokio::{
        sync::{mpsc, Mutex, Notify},
        task::JoinHandle,
    },
    tokio_util::sync::CancellationToken,
};
/// Minimum byte charge per queued UDP packet (bounds small-packet metadata/count DoS).
const MIN_UDP_QUEUE_CHARGE_BYTES: usize = 256;
/// Maximum concurrent UDP relays retained per `UdpRelayPool`.
#[doc(hidden)]
pub const MAX_UDP_RELAYS: usize = 64;
#[doc(hidden)]
const MAX_POOL_OB_INTERN: usize = 64;
/// Maximum distinct targets with active slow UDP worker queues per `UdpRelayPool`.
const MAX_SLOW_UDP_TARGETS: usize = 64;
/// Maximum queued + active slow jobs per target queue (`mpsc` channel capacity).
const SLOW_UDP_QUEUE_CAP: usize = 256;
/// Maximum shared queued payload bytes per pool.
const SLOW_UDP_MAX_BYTES: usize = 256 * 1024;

/// Zero-allocation async handler for inbound UDP reply packets received by `UdpRelayPool`.
#[doc(hidden)]
pub trait UdpRxHandler: Send + 'static {
    fn on_rx(&self, src: TargetAddr, payload: &[u8]) -> impl Future<Output = bool> + Send;
}

/// No-op `UdpRxHandler` that accepts every packet without inspecting it (for tests/benchmarks).
#[doc(hidden)]
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopUdpRxHandler;

impl UdpRxHandler for NoopUdpRxHandler {
    fn on_rx(&self, _src: TargetAddr, _payload: &[u8]) -> impl Future<Output = bool> + Send {
        std::future::ready(true)
    }
}

/// Synchronous closure adapter implementing `UdpRxHandler` without boxing or allocations.
#[doc(hidden)]
pub struct SyncUdpRxHandler<F>(pub F);

impl<F> UdpRxHandler for SyncUdpRxHandler<F>
where
    F: Fn(TargetAddr, &[u8]) -> bool + Send + 'static,
{
    fn on_rx(&self, src: TargetAddr, payload: &[u8]) -> impl Future<Output = bool> + Send {
        std::future::ready((self.0)(src, payload))
    }
}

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
type DialLockKey = (UdpSlotKey, u64, Option<String>);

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
    relays: SyncMutex<HashMap<UdpSlotKey, UdpRelayEntry>>,
    dial_locks: SyncMutex<HashMap<DialLockKey, Arc<Mutex<()>>>>,
    ob_intern: SyncRwLock<HashMap<Box<str>, Arc<str>>>,
    slow_count: AtomicUsize,
    slow_bytes: Arc<AtomicUsize>,
    slow_queues: SyncMutex<HashMap<TargetAddr, SlowTargetQueue>>,
}

impl UdpRelayPoolInner {
    fn intern_ob(&self, ob_name: &str) -> Arc<str> {
        let cached = self.ob_intern.read().get(ob_name).cloned();
        if let Some(s) = cached {
            return s;
        }
        let mut map = self.ob_intern.write();
        if let Some(s) = map.get(ob_name) {
            return s.clone();
        }
        if map.len() >= MAX_POOL_OB_INTERN {
            map.clear();
        }
        let arc: Arc<str> = Arc::from(ob_name);
        map.insert(ob_name.into(), arc.clone());
        arc
    }

    fn plan_slot(
        &self,
        dns_view: &DnsConfigView,
        fake: Option<&Arc<SyncRwLock<FakeRev>>>,
        ob_name: &str,
        meta: &Metadata,
        f_orig: Option<IpAddr>,
    ) -> PlannedUdpSlot {
        let Some(fk) = fake else {
            let ob = self.intern_ob(ob_name);
            return PlannedUdpSlot {
                slot_key: UdpSlotKey::Shared(ob),
                ret_mode: UdpReturnMode::PassThrough,
                needs_post_dns_seed: false,
            };
        };
        let fast = fk.read().try_plan_udp_slot_fast(ob_name, meta, f_orig);
        if let Some(p) = fast {
            return p;
        }
        let pre_ips = if f_orig.is_some() && !meta.dst_host.is_empty() {
            self.tun
                .dns
                .lookup_cached_ips_any_with_view(dns_view, &meta.dst_host)
        } else {
            Vec::new()
        };
        fk.write().plan_udp_slot(ob_name, meta, f_orig, &pre_ips)
    }

    fn pick_evict_victim(relays: &HashMap<UdpSlotKey, UdpRelayEntry>) -> Option<UdpSlotKey> {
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

    #[inline]
    fn is_entry_dead(e: &UdpRelayEntry) -> bool {
        e.dead.load(Acquire) || e.act.stats.cancel.is_cancelled() || e.task.is_finished()
    }

    fn drain_dead_locked(
        relays: &mut HashMap<UdpSlotKey, UdpRelayEntry>,
        stale: &mut Vec<UdpRelayEntry>,
    ) {
        stale.extend(
            relays
                .extract_if(|_, e| Self::is_entry_dead(e))
                .map(|(_, e)| e),
        );
    }

    fn sweep_dead(&self) {
        let mut stale = Vec::new();
        {
            let mut relays = self.relays.lock();
            let before = relays.len();
            Self::drain_dead_locked(&mut relays, &mut stale);
            self.stats.record_relays_change(before, relays.len());
        }
        for e in stale {
            self.close_entry(e);
        }
    }

    fn try_get_warm(
        &self,
        slot_key: &UdpSlotKey,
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
        if e.cfg_gen == route_gen && e.selected == cur_sel && !Self::is_entry_dead(e) {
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
    async fn get_or_dial<H>(
        &self,
        slot_key: UdpSlotKey,
        ob: Arc<dyn OutboundHandler>,
        rt: String,
        rp: String,
        route_gen: u64,
        meta: &Metadata,
        on_dead: Option<Arc<Notify>>,
        on_rx: H,
    ) -> Result<Option<(UdpSlotKey, Arc<dyn PacketRelay>, Arc<ActiveConnection>)>>
    where
        H: UdpRxHandler,
    {
        let pinned_fake = slot_key.is_pinned_fake();
        if self.cancel.is_cancelled() {
            self.stats.inc_drop_cancelled();
            return Ok(None);
        }
        let cur_sel = ob.current_selected();
        if self.tun.config_generation() != route_gen || ob.current_selected() != cur_sel {
            self.stats.inc_drop_stale_gen();
            return Ok(None);
        }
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
                if e.cfg_gen == route_gen && e.selected == cur_sel && !Self::is_entry_dead(e) {
                    e.last_used_ms.store(now_ms, Relaxed);
                    return Ok(Some((slot_key, e.relay.clone(), e.act.clone())));
                }
            }
            let before = relays.len();
            if let Some(stale) = relays.remove(&slot_key) {
                evicted.push(stale);
            }
            if relays.len() >= MAX_UDP_RELAYS {
                Self::drain_dead_locked(&mut relays, &mut evicted);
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
                if !on_rx.on_rx(src, &buf[..n]).await {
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
            if relays.len() >= MAX_UDP_RELAYS {
                Self::drain_dead_locked(&mut relays, &mut post_evicted);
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
        name: &UdpSlotKey,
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
        name: &UdpSlotKey,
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
        name: &UdpSlotKey,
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
        self.ob_intern.write().clear();
    }
}

#[inline]
pub(crate) fn fake_orig_ip(meta: &Metadata, raw: &TargetAddr) -> Option<IpAddr> {
    meta.is_fake_ip
        .then(|| match raw {
            TargetAddr::Ip(sa) => Some(canon_ip(sa.ip())),
            TargetAddr::Domain(h, _) => h.parse().ok().map(canon_ip),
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
    pub(crate) slot_key: UdpSlotKey,
    pub(crate) ret_mode: UdpReturnMode,
    pub(crate) needs_post_dns_seed: bool,
}

pub(crate) enum FastDispatchOutcome {
    #[cfg_attr(not(feature = "server"), allow(dead_code))]
    SentFast(Result<()>),
    EnqueuedWarm,
    Rejected(String),
    PrepareErr(anyhow::Error),
    NeedDial(Option<Box<PreRoutedUdp>>),
}

#[allow(clippy::too_many_arguments)]
fn record_fake_post_send_inner(
    tun: &Tunnel,
    dns_view: &DnsConfigView,
    fake: &Arc<SyncRwLock<FakeRev>>,
    needs_post_dns_seed: bool,
    ob_name: &str,
    f_orig: Option<IpAddr>,
    dst_host: &str,
    dst_port: u16,
) {
    if !needs_post_dns_seed {
        return;
    }
    if let Some(fip) = f_orig.filter(|_| !dst_host.is_empty()) {
        let ips = tun.dns.lookup_cached_ips_any_with_view(dns_view, dst_host);
        if !ips.is_empty() {
            fake.write().record_cached_ips(ob_name, fip, dst_port, &ips);
        }
    }
}

#[doc(hidden)]
#[derive(Clone)]
pub struct UdpRelayPoolHandle(Arc<UdpRelayPoolInner>);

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
            .prepare_udp_meta_with_snap_async(&snap, &mut meta, Some(payload))
            .await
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
        let planned = self
            .0
            .plan_slot(&snap.dns_cfg, fake, ob_name, &meta, f_orig);
        Some(PreRoutedUdp {
            snap,
            route_gen,
            meta,
            f_orig,
            ob,
            rt,
            rp,
            slot_key: planned.slot_key,
            ret_mode: planned.ret_mode,
            needs_post_dns_seed: planned.needs_post_dns_seed,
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
            pre.needs_post_dns_seed,
            pre.ob.name(),
            pre.f_orig,
            &pre.meta.dst_host,
            pre.meta.dst_port,
        );
    }

    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub async fn get_or_dial<H>(
        &self,
        slot_key: UdpSlotKey,
        ob: Arc<dyn OutboundHandler>,
        rt: String,
        rp: String,
        route_gen: u64,
        meta: &Metadata,
        on_dead: Option<Arc<Notify>>,
        on_rx: H,
    ) -> Result<Option<(UdpSlotKey, Arc<dyn PacketRelay>, Arc<ActiveConnection>)>>
    where
        H: UdpRxHandler,
    {
        self.0
            .get_or_dial(slot_key, ob, rt, rp, route_gen, meta, on_dead, on_rx)
            .await
    }

    pub(crate) async fn send_payload(
        &self,
        name: &UdpSlotKey,
        relay: &Arc<dyn PacketRelay>,
        act: &Arc<ActiveConnection>,
        target: &TargetAddr,
        data: &[u8],
    ) -> Result<()> {
        self.0.send_payload(name, relay, act, target, data).await
    }
}

#[doc(hidden)]
pub struct UdpRelayPool {
    pub(crate) tun: Arc<Tunnel>,
    pub(crate) cancel: CancellationToken,
    inner: Arc<UdpRelayPoolInner>,
}

impl UdpRelayPool {
    #[doc(hidden)]
    pub fn new(tun: Arc<Tunnel>, cancel: CancellationToken) -> Self {
        let stats = tun.udp_stats.clone();
        let inner = Arc::new(UdpRelayPoolInner {
            tun: tun.clone(),
            cancel: cancel.clone(),
            stats,
            relays: SyncMutex::new(HashMap::new()),
            dial_locks: SyncMutex::new(HashMap::new()),
            ob_intern: SyncRwLock::new(HashMap::new()),
            slow_count: AtomicUsize::new(0),
            slow_bytes: Arc::new(AtomicUsize::new(0)),
            slow_queues: SyncMutex::new(HashMap::new()),
        });
        Self { tun, cancel, inner }
    }

    #[doc(hidden)]
    pub fn handle(&self) -> UdpRelayPoolHandle {
        UdpRelayPoolHandle(self.inner.clone())
    }

    #[doc(hidden)]
    pub fn sweep_dead(&self) {
        self.inner.sweep_dead();
    }

    #[doc(hidden)]
    pub fn try_get_warm(
        &self,
        slot_key: &UdpSlotKey,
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
        name: &UdpSlotKey,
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
        match self
            .tun
            .try_prepare_udp_meta_with_snap_fast(&snap, &mut meta, Some(payload))
        {
            Ok(Some(())) => {}
            Ok(None) => return FastDispatchOutcome::NeedDial(None),
            Err(e) => return FastDispatchOutcome::PrepareErr(e),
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
        let planned = self
            .inner
            .plan_slot(&snap.dns_cfg, fake, ob_name, &meta, f_orig);
        let eff_target = meta.target_addr();
        if self.is_outbound_target_fast_with_view(&ob, &snap.dns_cfg, &eff_target) {
            if let Some((relay, act)) = self.try_get_warm(&planned.slot_key, route_gen, &ob) {
                if let Some(res) = self.try_send_payload_fast(
                    &planned.slot_key,
                    &relay,
                    &act,
                    &eff_target,
                    payload,
                ) {
                    on_activity();
                    if res.is_ok() && planned.needs_post_dns_seed {
                        if let Some(fk) = fake {
                            record_fake_post_send_inner(
                                &self.tun,
                                &snap.dns_cfg,
                                fk,
                                true,
                                ob_name,
                                f_orig,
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
                let slot_key = planned.slot_key;
                let needs_post_dns_seed = planned.needs_post_dns_seed;
                let ob_for_seed = ob.clone();
                let dst_host = if needs_post_dns_seed {
                    meta.dst_host.clone()
                } else {
                    String::new()
                };
                let dst_port = meta.dst_port;
                self.run_or_enqueue_slow(raw_key.clone(), payload_vec.len(), async move {
                    on_activity();
                    if ph
                        .send_payload(&slot_key, &relay, &act, &eff_target, &payload_vec)
                        .await
                        .is_ok()
                        && needs_post_dns_seed
                    {
                        if let Some(fk) = fk {
                            record_fake_post_send_inner(
                                ph.tun(),
                                &dns_cfg,
                                &fk,
                                true,
                                ob_for_seed.name(),
                                f_orig,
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
            slot_key: planned.slot_key,
            ret_mode: planned.ret_mode,
            needs_post_dns_seed: planned.needs_post_dns_seed,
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

    #[doc(hidden)]
    pub fn teardown(&self) {
        self.inner.teardown();
    }
}

impl Drop for UdpRelayPool {
    fn drop(&mut self) {
        self.teardown();
    }
}
