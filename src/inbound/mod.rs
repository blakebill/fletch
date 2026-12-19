pub mod mixed;
pub mod server;
pub mod tun;
use {
    crate::{
        common::{Metadata, TargetAddr},
        config::{ListenerConfig, RawConfig, TunConfig},
        dns::start_dns_listener,
        log_store::LogLevel::Warning,
        proxy::{OutboundHandler, PacketRelay},
        tunnel::{ActiveConnection, InboundRebinder, Tunnel},
    },
    anyhow::{anyhow, Result},
    mixed::{resolve_inbound_bind_ips, start_mixed_listener},
    parking_lot::Mutex as SyncMutex,
    server::start_configured_listeners,
    std::{
        collections::{hash_map::Entry, HashMap, HashSet},
        future::Future,
        net::{IpAddr, SocketAddr},
        path::PathBuf,
        pin::Pin,
        sync::{
            atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::*},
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
const MAX_UDP_RELAYS: usize = 64;
const MAX_FAKE_REV: usize = 512;
const MAX_SLOW_UDP_TARGETS: usize = 64;
const SLOW_UDP_QUEUE_CAP: usize = 32;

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
            .any(|rip| self.ip.get(&canon_ip(rip)).is_some_and(|&v| v != Some(fip)));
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
                } else if let Some(&Some(f)) = self.ip.get(&cip) {
                    TargetAddr::Ip((f, sa.port()).into())
                } else if let Some(&Some(f)) = self.port.get(&sa.port()) {
                    TargetAddr::Ip((f, sa.port()).into())
                } else {
                    TargetAddr::Ip((cip, sa.port()).into())
                }
            }
        }
    }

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

struct UdpRelayPoolInner {
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
    relays: SyncMutex<HashMap<String, UdpRelayEntry>>,
    dial_locks: SyncMutex<HashMap<String, Arc<Mutex<()>>>>,
    slow_count: AtomicUsize,
    slow_queues: SyncMutex<HashMap<TargetAddr, mpsc::Sender<BoxSlowJob>>>,
}

impl UdpRelayPoolInner {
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
        }
        for e in stale {
            self.close_entry(e);
        }
    }

    fn try_get_warm(
        &self,
        slot_key: &str,
        ob: &Arc<dyn OutboundHandler>,
    ) -> Option<(Arc<dyn PacketRelay>, Arc<ActiveConnection>)> {
        let cur_gen = self.tun.config_generation();
        let cur_sel = ob.current_selected();
        let now_ms = inbound_mono_ms();
        let relays = self.relays.lock();
        let e = relays.get(slot_key)?;
        if e.cfg_gen == cur_gen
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

    fn is_outbound_target_fast(&self, ob: &Arc<dyn OutboundHandler>, target: &TargetAddr) -> bool {
        if ob.proto_type().eq_ignore_ascii_case("Direct") {
            if let TargetAddr::Domain(host, _) = target {
                return self.tun.dns.try_resolve_direct_cached(host).is_some();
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
        meta: &Metadata,
        on_dead: Option<Arc<Notify>>,
        on_rx: F,
    ) -> Result<Option<(String, Arc<dyn PacketRelay>, Arc<ActiveConnection>)>>
    where
        F: Fn(TargetAddr, Vec<u8>) -> Fut + Send + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        if self.cancel.is_cancelled() {
            return Ok(None);
        }
        self.sweep_dead();
        if let Some((relay, act)) = self.try_get_warm(&slot_key, &ob) {
            return Ok(Some((slot_key, relay, act)));
        }
        let slot_lock = {
            let mut locks = self.dial_locks.lock();
            if locks.len() > MAX_UDP_RELAYS * 2 {
                locks.retain(|_, lk| Arc::strong_count(lk) > 1);
            }
            locks
                .entry(slot_key.clone())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let _dial_guard = slot_lock.lock().await;
        if self.cancel.is_cancelled() {
            return Ok(None);
        }
        let cur_gen = self.tun.config_generation();
        let cur_sel = ob.current_selected();
        let now_ms = inbound_mono_ms();
        let mut evicted = Vec::new();
        {
            let mut relays = self.relays.lock();
            if let Some(e) = relays.get(&slot_key) {
                if e.cfg_gen == cur_gen
                    && e.selected == cur_sel
                    && !e.dead.load(Acquire)
                    && !e.act.stats.cancel.is_cancelled()
                    && !e.task.is_finished()
                {
                    e.last_used_ms.store(now_ms, Relaxed);
                    return Ok(Some((slot_key, e.relay.clone(), e.act.clone())));
                }
            }
            if let Some(stale) = relays.remove(&slot_key) {
                evicted.push(stale);
            }
            if relays.len() >= MAX_UDP_RELAYS {
                let victim = relays
                    .iter()
                    .filter(|(_, e)| e.pinned_fake)
                    .min_by_key(|(_, e)| e.last_used_ms.load(Relaxed))
                    .or_else(|| {
                        relays
                            .iter()
                            .min_by_key(|(_, e)| e.last_used_ms.load(Relaxed))
                    })
                    .map(|(k, _)| k.clone());
                if let Some(vk) = victim {
                    if let Some(e) = relays.remove(&vk) {
                        evicted.push(e);
                    }
                } else {
                    drop(relays);
                    for e in evicted {
                        self.close_entry(e);
                    }
                    return Ok(None);
                }
            }
        }
        for e in evicted {
            self.close_entry(e);
        }
        let dialed = ob
            .dial_udp(meta)
            .await
            .inspect_err(|e| Tunnel::log_dial("UDP", meta, &rt, &rp, ob.name(), Err(e)))?;
        if self.cancel.is_cancelled() {
            return Ok(None);
        }
        Tunnel::log_dial("UDP", meta, &rt, &rp, ob.name(), Ok(&dialed.chain));
        let act = self.tun.connections.register(meta, rt, rp, dialed.chain);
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
            cfg_gen: cur_gen,
            selected: cur_sel,
            pinned_fake,
            last_used_ms: AtomicU64::new(now_ms),
        };
        if self.cancel.is_cancelled() {
            self.close_entry(entry);
            return Ok(None);
        }
        let replaced = self.relays.lock().insert(slot_key.clone(), entry);
        if let Some(old) = replaced {
            self.close_entry(old);
        }
        Ok(Some((slot_key, relay, act)))
    }

    async fn send_payload(
        &self,
        name: &str,
        relay: &Arc<dyn PacketRelay>,
        act: &Arc<ActiveConnection>,
        target: &TargetAddr,
        data: &[u8],
    ) -> Result<()> {
        match relay.send_to(data, target).await {
            Ok(n) => {
                act.stats.upload.fetch_add(n as u64, Relaxed);
                self.tun.connections.traffic.add_upload(n as u64);
                Ok(())
            }
            Err(e) => {
                let removed = {
                    let mut relays = self.relays.lock();
                    if relays.get(name).is_some_and(|entry| entry.act.id == act.id) {
                        relays.remove(name)
                    } else {
                        None
                    }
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

    fn has_slow_queue(&self, key: &TargetAddr) -> bool {
        self.slow_count.load(Relaxed) > 0 && self.slow_queues.lock().contains_key(key)
    }

    fn teardown(&self) {
        self.cancel.cancel();
        {
            let mut sq = self.slow_queues.lock();
            let n = sq.len();
            sq.clear();
            if n > 0 {
                self.slow_count.store(0, Release);
            }
        }
        let drained: Vec<_> = self.relays.lock().drain().map(|(_, e)| e).collect();
        for e in drained {
            self.close_entry(e);
        }
        self.dial_locks.lock().clear();
    }
}

#[derive(Clone)]
pub(crate) struct UdpRelayPoolHandle(Arc<UdpRelayPoolInner>);

impl UdpRelayPoolHandle {
    #[inline]
    pub(crate) fn tun(&self) -> &Arc<Tunnel> {
        &self.0.tun
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn get_or_dial<F, Fut>(
        &self,
        slot_key: String,
        pinned_fake: bool,
        ob: Arc<dyn OutboundHandler>,
        rt: String,
        rp: String,
        meta: &Metadata,
        on_dead: Option<Arc<Notify>>,
        on_rx: F,
    ) -> Result<Option<(String, Arc<dyn PacketRelay>, Arc<ActiveConnection>)>>
    where
        F: Fn(TargetAddr, Vec<u8>) -> Fut + Send + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        self.0
            .get_or_dial(slot_key, pinned_fake, ob, rt, rp, meta, on_dead, on_rx)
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
        let inner = Arc::new(UdpRelayPoolInner {
            tun: tun.clone(),
            cancel: cancel.clone(),
            relays: SyncMutex::new(HashMap::new()),
            dial_locks: SyncMutex::new(HashMap::new()),
            slow_count: AtomicUsize::new(0),
            slow_queues: SyncMutex::new(HashMap::new()),
        });
        Self { tun, cancel, inner }
    }

    pub(crate) fn handle(&self) -> UdpRelayPoolHandle {
        UdpRelayPoolHandle(self.inner.clone())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.inner.relays.lock().is_empty() && self.inner.slow_count.load(Acquire) == 0
    }

    pub(crate) fn sweep_dead(&self) {
        self.inner.sweep_dead();
    }

    pub(crate) fn try_get_warm(
        &self,
        slot_key: &str,
        ob: &Arc<dyn OutboundHandler>,
    ) -> Option<(Arc<dyn PacketRelay>, Arc<ActiveConnection>)> {
        self.inner.try_get_warm(slot_key, ob)
    }

    pub(crate) fn is_outbound_target_fast(
        &self,
        ob: &Arc<dyn OutboundHandler>,
        target: &TargetAddr,
    ) -> bool {
        self.inner.is_outbound_target_fast(ob, target)
    }

    pub(crate) fn has_slow_queue(&self, key: &TargetAddr) -> bool {
        self.inner.has_slow_queue(key)
    }

    pub(crate) fn enqueue_slow<Fut>(&self, key: TargetAddr, job: Fut)
    where
        Fut: Future<Output = ()> + Send + 'static,
    {
        if self.cancel.is_cancelled() {
            return;
        }
        let (tx_for_worker, mut rx) = {
            let mut map = self.inner.slow_queues.lock();
            if let Some(tx) = map.get(&key) {
                if !tx.is_closed() {
                    let _ = tx.try_send(Box::pin(job));
                    return;
                }
                map.remove(&key);
                self.inner.slow_count.fetch_sub(1, AcqRel);
            }
            if map.len() >= MAX_SLOW_UDP_TARGETS {
                return;
            }
            let (tx, rx) = mpsc::channel::<BoxSlowJob>(SLOW_UDP_QUEUE_CAP);
            let _ = tx.try_send(Box::pin(job));
            self.inner.slow_count.fetch_add(1, AcqRel);
            map.insert(key.clone(), tx.clone());
            (tx, rx)
        };
        let inner = self.inner.clone();
        tokio::spawn(async move {
            let mut cur: Option<BoxSlowJob> = None;
            loop {
                let job = match cur.take() {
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
                    _ = job => {}
                }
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
                                    .is_some_and(|e| e.same_channel(&tx_for_worker))
                                {
                                    map.remove(&key);
                                    inner.slow_count.fetch_sub(1, AcqRel);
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
                .is_some_and(|e| e.same_channel(&tx_for_worker))
            {
                map.remove(&key);
                inner.slow_count.fetch_sub(1, AcqRel);
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn get_or_dial<F, Fut>(
        &self,
        slot_key: String,
        pinned_fake: bool,
        ob: Arc<dyn OutboundHandler>,
        rt: String,
        rp: String,
        meta: &Metadata,
        on_dead: Option<Arc<Notify>>,
        on_rx: F,
    ) -> Result<Option<(String, Arc<dyn PacketRelay>, Arc<ActiveConnection>)>>
    where
        F: Fn(TargetAddr, Vec<u8>) -> Fut + Send + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        self.inner
            .get_or_dial(slot_key, pinned_fake, ob, rt, rp, meta, on_dead, on_rx)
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
        self.inner
            .send_payload(name, relay, act, target, data)
            .await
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
type TunSlot = (TunConfig, bool, CancellationToken, tun::TunHandle);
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
    a6 == b6
        && tun::should_use_system_tcp(&a.stack) == tun::should_use_system_tcp(&b.stack)
        && x == y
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
    workdir: PathBuf,
    root: CancellationToken,
    manage_tun: bool,
    orphan_checked: AtomicBool,
    op_lock: Mutex<()>,
    mixed: Mutex<Slot<(bool, String, bool, Vec<u16>)>>,
    listeners: Mutex<Slot<(bool, Vec<ListenerConfig>)>>,
    dns: Mutex<Slot<String>>,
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
            orphan_checked: AtomicBool::new(false),
            op_lock: Mutex::new(()),
            mixed: m,
            listeners: l,
            dns: d,
            tun: Mutex::new(None),
        })
    }
    pub async fn bind_initial_mixed(&self, c: &RawConfig) -> Result<()> {
        let ps = Tunnel::listen_ports_from_config(c);
        self.rebind(c.allow_lan, c.bind_address.clone(), c.ipv6, ps)
            .await
    }
    pub async fn sync_listeners(&self, ls: &[ListenerConfig], v6: bool) -> Result<()> {
        let Some(t) = self.tunnel.upgrade() else {
            return Ok(());
        };
        let want = (!ls.is_empty()).then(|| (v6, ls.to_vec()));
        let mut st = self.listeners.lock().await;
        if st.1 == want {
            return Ok(());
        }
        let ov =
            st.1.as_ref()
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
    pub async fn sync_dns(&self, enable: bool, listen: &str) -> Result<()> {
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
    pub async fn sync_tun(&self, c: &TunConfig, v6: bool) -> Result<()> {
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
        if let Some(s) = st.as_mut() {
            if c.enable && tun_same_cfg(&s.0, s.1, c, v6) {
                s.0.mtu = crate::config::normalize_tun_mtu(c.mtu);
                return Ok(());
            }
        } else if !c.enable {
            return Ok(());
        }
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
                if let Some((o, o6)) = prev {
                    *st = self.open_tun(&t, o, o6).await.ok();
                }
                Err(e)
            }
        }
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
        if let Ok(mut g) = self.tun.try_lock() {
            if let Some(s) = g.as_mut() {
                s.0.mtu = mtu;
            }
        }
    }
    async fn rebind(&self, lan: bool, addr: String, v6: bool, ports: Vec<u16>) -> Result<()> {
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
            self.rebind(w.0, w.1, w.2, w.3).await?;
        }
        let mut res = self.sync_listeners(&c.listeners, c.ipv6).await;
        if res.is_ok() {
            res = self.sync_dns(c.dns.enable, &c.dns.listen).await;
            if res.is_ok() {
                res = self.sync_tun(&c.tun, c.ipv6).await;
                if res.is_err() {
                    let _ = self
                        .sync_dns(pd.is_some(), pd.as_deref().unwrap_or(""))
                        .await;
                }
            }
            if res.is_err() {
                let (pv6, pls) = pl.clone().unwrap_or((false, Vec::new()));
                let _ = self.sync_listeners(&pls, pv6).await;
            }
        }
        if res.is_err() && chg {
            for ms in [25, 50].into_iter().filter(|_| pm.is_some()) {
                pause(ms).await;
                let (l, a, v6, ps) = pm.as_ref().unwrap();
                if self.rebind(*l, a.clone(), *v6, ps.clone()).await.is_ok() {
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
