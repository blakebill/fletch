mod connections;
mod reload;
use crate::common::{
    process_win::{
        find_process_for_socket, find_process_for_socket_async, try_find_process_for_socket,
        ProcessLookup,
    },
    stream::{
        relay_bidirectional_managed, AbortOnDropTcpStream, BoxedStream, ConnCounters,
        PrefixedStream, TrackedStream, TrafficCounters, DEFAULT_HALF_CLOSE_IDLE_TIMEOUT,
    },
    Metadata, Network,
};
use crate::proxy::{
    group::DynamicProviderLookup, DialedTcp, DialedUdp, PacketRelay, ProxyInfoJson,
};
use crate::routing::{parse_target_hp, strip_brackets, Handler, ProxyRegistry, DEFAULT_TEST_URL};
pub use crate::routing::{RouteDecision, RoutingSnapshot, TunnelMode};
use crate::{
    config::{normalize_tun_mtu, ProxyGroupConfig, RawConfig},
    dns::{resolver::DnsDetourDialer, DnsResolver},
    geodata::{fgd::normalize_ip, GeoDatabase},
    log_store::{LogHub, LogLevel},
    rules::{RuleSetLookup, RuleSummary},
    transport::{
        http_status,
        tls::{connect_tls, TlsOptions},
    },
};
pub use connections::{
    ActiveConnection, ConnectionItemJson, ConnectionManager, ConnectionMetadataJson,
    ConnectionsSnapshotJson, ConnectionsSummaryJson, ProxyRegistryReadGuard, ProxyRegistrySlot,
    ProxyRegistryWriteGuard,
};
pub use reload::{InboundRebinder, ReloadReport};
use std::{
    collections::{HashMap, HashSet},
    io::ErrorKind,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{
            AtomicBool, AtomicU32, AtomicU64,
            Ordering::{AcqRel, Acquire, Relaxed, Release},
        },
        Arc, OnceLock, Weak,
    },
    time::{Duration, Instant, SystemTime},
};
use {
    anyhow::{anyhow, bail, Result},
    arc_swap::ArcSwap,
    async_trait::async_trait,
    bytes::Bytes,
    dashmap::DashMap,
    futures_util::{stream, StreamExt},
    parking_lot::{Mutex, MutexGuard, RwLock},
    serde::Serialize,
    tokio::io::{AsyncReadExt, AsyncWriteExt},
    tokio_util::sync::CancellationToken,
};
type Waker = tokio::sync::mpsc::UnboundedSender<()>;
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelayProbeError {
    ProxyNotFound(String),
    InvalidUrl(String),
    ProbeFailed(String),
}
impl std::fmt::Display for DelayProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProxyNotFound(m) | Self::InvalidUrl(m) | Self::ProbeFailed(m) => f.write_str(m),
        }
    }
}
impl std::error::Error for DelayProbeError {}

type ProbeOutcome = std::result::Result<u16, DelayProbeError>;
type ProbeWatchRx = tokio::sync::watch::Receiver<Option<ProbeOutcome>>;
const BG_PROBE_CONCURRENCY: usize = 12;

use crate::common::mono_ms as mono_probe_ms;

struct InflightProbeGuard {
    inflight: Arc<Mutex<HashMap<(String, String), ProbeWatchRx>>>,
    key: (String, String),
    tx: Option<tokio::sync::watch::Sender<Option<ProbeOutcome>>>,
}

impl InflightProbeGuard {
    fn finish(mut self, res: &ProbeOutcome) {
        self.inflight.lock().remove(&self.key);
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(res.clone()));
        }
    }
}

impl Drop for InflightProbeGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            self.inflight.lock().remove(&self.key);
            let _ = tx.send(Some(Err(DelayProbeError::ProbeFailed(
                "delay probe cancelled".into(),
            ))));
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyHandshake {
    HttpConnect,
    HttpPlain,
    Socks4,
    Socks5,
}
use crate::common::socks5_reply_bytes as s5_rep;
async fn write_proxy_ack(s: &mut BoxedStream, hs: ProxyHandshake) -> Result<()> {
    match hs {
        ProxyHandshake::HttpConnect => {
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            s.flush().await?;
        }
        ProxyHandshake::Socks4 => {
            s.write_all(&[0, 0x5a, 0, 0, 0, 0, 0, 0]).await?;
            s.flush().await?;
        }
        ProxyHandshake::Socks5 => {
            s.write_all(&s5_rep(0)).await?;
            s.flush().await?;
        }
        ProxyHandshake::HttpPlain => {}
    }
    Ok(())
}
async fn write_proxy_err(s: &mut BoxedStream, hs: ProxyHandshake, ob_name: &str) {
    if ob_name.eq_ignore_ascii_case("REJECT-DROP") {
        return;
    }
    let is_rej = ob_name.eq_ignore_ascii_case("REJECT");
    let bytes: &[u8] = match hs {
        ProxyHandshake::HttpConnect | ProxyHandshake::HttpPlain => {
            if is_rej {
                b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            } else {
                b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            }
        }
        ProxyHandshake::Socks4 => &[0, 0x5b, 0, 0, 0, 0, 0, 0],
        ProxyHandshake::Socks5 => {
            let rep = s5_rep(if is_rej { 0x02 } else { 0x05 });
            let _ = s.write_all(&rep).await;
            let _ = s.flush().await;
            return;
        }
    };
    let _ = s.write_all(bytes).await;
    let _ = s.flush().await;
}
fn find_line_end(buf: &[u8]) -> Option<usize> {
    buf.windows(2)
        .position(|w| w == b"\r\n")
        .or_else(|| buf.iter().position(|&b| b == b'\n'))
}
fn find_header_end(buf: &[u8]) -> Option<usize> {
    let crlf = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
    let lf = buf.windows(2).position(|w| w == b"\n\n").map(|p| p + 2);
    match (crlf, lf) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}
type ProxyCacheKey = (u64, u64, u64);
pub struct Tunnel {
    pub config: RwLock<RawConfig>,
    pub geo: Arc<GeoDatabase>,
    pub dns: Arc<DnsResolver>,
    pub egress: Arc<crate::egress::EgressContext>,
    routing: ArcSwap<RoutingSnapshot>,
    proxies_json_cache: RwLock<Option<(ProxyCacheKey, Bytes)>>,
    pub proxies: ProxyRegistrySlot,
    pub connections: Arc<ConnectionManager>,
    pub(crate) udp_stats: Arc<crate::inbound::UdpPoolStats>,
    pub tun_active: AtomicBool,
    pub tun_mtu: Arc<AtomicU32>,
    tun_stack: RwLock<String>,
    tun_iface: RwLock<Option<(u64, bool)>>,
    #[cfg(target_os = "linux")]
    linux_tun_dev: RwLock<Option<String>>,
    wakers: RwLock<Vec<Waker>>,
    local_ports: Arc<RwLock<HashSet<u16>>>,
    workdir: PathBuf,
    cfg_path: RwLock<Option<PathBuf>>,
    rebinder: RwLock<Option<Arc<dyn InboundRebinder>>>,
    hc_cancel: RwLock<CancellationToken>,
    self_weak: RwLock<Weak<Self>>,
    hc_ms: AtomicU64,
    probe_sem: Arc<tokio::sync::Semaphore>,
    probe_inflight: Arc<Mutex<HashMap<(String, String), ProbeWatchRx>>>,
    probe_recent_ms: Mutex<HashMap<(String, String), u64>>,
    reload_lock: tokio::sync::Mutex<()>,
    commit_lock: tokio::sync::Mutex<()>,
}
pub(crate) fn normalize_stack_name(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        "gvisor".into()
    } else {
        try_normalize_stack_name(t).unwrap_or_else(|_| t.to_ascii_lowercase())
    }
}
pub(crate) fn try_normalize_stack_name(raw: &str) -> std::result::Result<String, String> {
    let t = raw.trim();
    let lower = t.to_ascii_lowercase();
    match lower.as_str() {
        "gvisor" | "system" | "mixed" => Ok(lower),
        _ => Err(format!(
            "invalid tun.stack '{t}' (expected 'gvisor', 'system', or 'mixed')"
        )),
    }
}
fn collect_local_ports(cfg: &RawConfig) -> HashSet<u16> {
    let mut ps: HashSet<u16> = Tunnel::listen_ports_from_config(cfg).into_iter().collect();
    for p in [cfg.redir_port, cfg.tproxy_port] {
        if p > 0 {
            ps.insert(p);
        }
    }
    if cfg.dns.enable {
        if let Some(p) = cfg
            .dns
            .listen
            .trim()
            .rsplit_once(':')
            .and_then(|(_, s)| s.parse::<u16>().ok())
            .filter(|&p| p > 0)
        {
            ps.insert(p);
        }
    }
    for l in &cfg.listeners {
        if l.port > 0 {
            ps.insert(l.port);
        }
    }
    if let Some(p) = cfg
        .external_controller
        .trim()
        .rsplit_once(':')
        .and_then(|(_, s)| s.parse::<u16>().ok())
        .filter(|&p| p > 0)
    {
        ps.insert(p);
    }
    ps
}
fn needs_more_sniff_bytes(buf: &[u8]) -> bool {
    let Some(&first) = buf.first() else {
        return true;
    };
    if first == 0x16 {
        if buf.len() >= 2 && buf[1] != 0x03 {
            return false;
        }
        let (mut off, mut avail, mut hs, mut got) = (0usize, 0usize, [0u8; 4], 0usize);
        while off + 5 <= buf.len() && buf[off] == 0x16 && buf[off + 1] == 0x03 {
            let rec = u16::from_be_bytes([buf[off + 3], buf[off + 4]]) as usize;
            off += 5;
            let take = rec.min(buf.len().saturating_sub(off));
            if got < 4 && take > 0 {
                let c = (4 - got).min(take);
                hs[got..got + c].copy_from_slice(&buf[off..off + c]);
                got += c;
            }
            avail = avail.saturating_add(take);
            off += take;
            if take < rec {
                break;
            }
        }
        if got < 4 {
            return !(off < buf.len()
                && (buf[off] != 0x16 || (off + 1 < buf.len() && buf[off + 1] != 0x03)));
        }
        if hs[0] != 0x01 {
            return false;
        }
        let tot = 4usize
            .saturating_add(((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize);
        return tot <= 16_384 && avail < tot;
    }
    const HTTP: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
    ];
    HTTP.iter()
        .any(|p| buf[..buf.len().min(p.len())] == p[..buf.len().min(p.len())])
        && !buf.windows(4).any(|w| w == b"\r\n\r\n")
        && !buf.windows(2).any(|w| w == b"\n\n")
}
impl Tunnel {
    pub fn from_config(cfg: RawConfig, workdir: &Path) -> Result<Arc<Self>> {
        Self::from_config_with_egress(cfg, workdir, crate::egress::EgressContext::global().clone())
    }
    pub fn from_config_isolated(cfg: RawConfig, workdir: &Path) -> Result<Arc<Self>> {
        Self::from_config_with_egress(cfg, workdir, crate::egress::EgressContext::new_isolated())
    }
    pub fn from_config_with_egress(
        mut cfg: RawConfig,
        workdir: &Path,
        egress: Arc<crate::egress::EgressContext>,
    ) -> Result<Arc<Self>> {
        crate::init_crypto_provider();
        egress.set_linux_options(cfg.routing_mark, &cfg.interface_name);
        let (mtu, geo) = (
            normalize_tun_mtu(cfg.tun.mtu),
            Arc::new(GeoDatabase::open(workdir)),
        );
        cfg.tun.mtu = mtu;
        let store_fake = cfg.profile.store_fake_ip && (cfg.dns.enable || cfg.tun.enable);
        let dns = DnsResolver::new_with_egress(
            &cfg.dns,
            &cfg.hosts,
            geo.clone(),
            store_fake,
            None,
            egress.clone(),
        );
        let local_ports = Arc::new(RwLock::new(collect_local_ports(&cfg)));
        let initial_snap = RoutingSnapshot::from_config(
            1,
            &cfg,
            geo.clone(),
            dns.clone(),
            local_ports.clone(),
            None,
            None,
        );
        geo.prewarm_bound_dat();
        if let Some(warn) = initial_snap.geo_deps.audit(&geo).format_warning() {
            crate::flog_event!(LogLevel::Warning, "geodata", "missing_dependency", "{warn}");
        }
        let proxies = ProxyRegistrySlot::new(&initial_snap.proxies);
        cfg.rules.clear();
        egress.set_tcp_keepalive(cfg.keep_alive_idle, cfg.keep_alive_interval);
        let stack = normalize_stack_name(&cfg.tun.stack);
        let groups = cfg.proxy_groups.clone();
        let tun = Arc::new(Self {
            config: RwLock::new(cfg),
            geo,
            dns,
            egress,
            routing: ArcSwap::from_pointee(initial_snap),
            proxies_json_cache: RwLock::new(None),
            proxies,
            connections: Arc::new(ConnectionManager::new()),
            udp_stats: Arc::new(crate::inbound::UdpPoolStats::new()),
            tun_active: AtomicBool::default(),
            tun_mtu: Arc::new(AtomicU32::new(mtu)),
            tun_stack: RwLock::new(stack),
            tun_iface: RwLock::default(),
            #[cfg(target_os = "linux")]
            linux_tun_dev: RwLock::default(),
            wakers: RwLock::default(),
            local_ports,
            workdir: workdir.to_path_buf(),
            cfg_path: RwLock::default(),
            rebinder: RwLock::default(),
            hc_cancel: RwLock::default(),
            self_weak: RwLock::default(),
            hc_ms: AtomicU64::new(DEFAULT_HALF_CLOSE_IDLE_TIMEOUT.as_millis() as u64),
            probe_sem: Arc::new(tokio::sync::Semaphore::new(BG_PROBE_CONCURRENCY)),
            probe_inflight: Arc::new(Mutex::new(HashMap::new())),
            probe_recent_ms: Mutex::new(HashMap::new()),
            reload_lock: tokio::sync::Mutex::new(()),
            commit_lock: tokio::sync::Mutex::new(()),
        });
        *tun.self_weak.write() = Arc::downgrade(&tun);
        tun.dns
            .set_detour_dialer(Arc::downgrade(&tun) as Weak<dyn DnsDetourDialer>);
        tun.restart_health_checks(&groups);
        Ok(tun)
    }
    #[inline]
    pub fn routing_snapshot(&self) -> Arc<RoutingSnapshot> {
        self.routing.load_full()
    }
    pub fn udp_pool_stats(&self) -> crate::inbound::UdpPoolStatsSnapshot {
        self.udp_stats.snapshot()
    }
    pub async fn lock_config_op(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.reload_lock.lock().await
    }
    pub fn local_inbound_ports(&self) -> Arc<RwLock<HashSet<u16>>> {
        self.local_ports.clone()
    }
    pub fn workdir(&self) -> &Path {
        &self.workdir
    }
    pub fn set_config_path(&self, p: PathBuf) {
        *self.cfg_path.write() = Some(p);
    }
    pub fn config_path(&self) -> Option<PathBuf> {
        self.cfg_path.read().clone()
    }
    #[inline]
    pub fn config_generation(&self) -> u64 {
        self.routing.load().generation
    }
    pub fn set_inbound_rebinder(&self, rb: Arc<dyn InboundRebinder>) {
        *self.rebinder.write() = Some(rb);
    }
    pub fn listen_ports_from_config(c: &RawConfig) -> Vec<u16> {
        let mut ps = Vec::new();
        for p in [c.mixed_port, c.port, c.socks_port] {
            if p > 0 && !ps.contains(&p) {
                ps.push(p);
            }
        }
        ps
    }
    pub fn get_tun_stack(&self) -> String {
        self.tun_stack.read().clone()
    }
    pub fn set_tun_stack(&self, s: impl Into<String>) {
        let s = s.into();
        self.config.write().tun.stack = s.clone();
        *self.tun_stack.write() = s;
    }
    pub fn effective_tun_enabled(&self) -> bool {
        let active = self.tun_active.load(Acquire);
        let managed = self
            .rebinder
            .read()
            .as_ref()
            .is_some_and(|r| r.manages_tun());
        if managed {
            active
        } else {
            active || self.config.read().tun.enable
        }
    }
    pub fn register_tun_interface(&self, luid: u64, v6: bool) {
        *self.tun_iface.write() = Some((luid, v6));
    }
    #[cfg(target_os = "linux")]
    pub fn register_linux_tun_device(&self, dev: &str) {
        *self.linux_tun_dev.write() = Some(dev.to_string());
    }
    pub fn unregister_tun_interface(&self) {
        *self.tun_iface.write() = None;
        #[cfg(target_os = "linux")]
        {
            *self.linux_tun_dev.write() = None;
        }
    }
    pub fn add_tun_stack_waker(&self, w: Waker) {
        self.wakers.write().push(w);
    }
    pub fn clear_tun_stack_wakers(&self) {
        self.wakers.write().clear();
    }
    pub fn set_tun_stack_waker(&self, w: Option<Waker>) {
        let mut g = self.wakers.write();
        g.clear();
        if let Some(w) = w {
            g.push(w);
        }
    }
    pub fn get_tun_mtu(&self) -> u32 {
        self.tun_mtu.load(Relaxed)
    }
    #[inline]
    pub fn get_mode(&self) -> TunnelMode {
        self.routing.load().mode
    }
    pub fn set_mode(&self, m: TunnelMode) {
        self.config.write().mode = m.as_str().into();
        self.routing.rcu(|cur| cur.with_mode(m));
    }
    pub fn rules_summary(&self) -> Vec<RuleSummary> {
        self.routing.load().rules.summaries()
    }
    pub fn rules_json_bytes(&self) -> Bytes {
        self.routing.load().rules.rules_json_bytes()
    }
    #[inline]
    pub fn proxy_state_version(&self) -> u64 {
        crate::proxy::proxy_state_version()
    }
    #[inline]
    pub fn bump_proxy_state_version(&self) -> u64 {
        crate::proxy::bump_proxy_state_version()
    }
    pub fn set_half_close_timeout(&self, t: Duration) {
        self.hc_ms
            .store(t.as_millis().clamp(1, u64::MAX as u128) as u64, Relaxed);
    }
    pub fn get_proxy(&self, name: &str) -> Option<Handler> {
        self.routing_snapshot().get_proxy(name)
    }
    pub fn all_proxies_json(&self) -> HashMap<String, ProxyInfoJson> {
        self.routing_snapshot().all_proxies_json()
    }
    pub fn proxies_json_bytes(&self) -> Bytes {
        #[derive(Serialize)]
        struct ProxiesResponse {
            proxies: HashMap<String, ProxyInfoJson>,
        }
        let snap = self.routing_snapshot();
        let cache_key = |s: &RoutingSnapshot| -> ProxyCacheKey {
            (
                s.generation,
                s.dynamic_providers.as_ref().map_or(0, |p| p.generation()),
                crate::proxy::proxy_state_version(),
            )
        };
        let key_before = cache_key(&snap);
        if let Some((cached_key, cached_bytes)) = self.proxies_json_cache.read().as_ref() {
            if *cached_key == key_before {
                return cached_bytes.clone();
            }
        }
        let payload = ProxiesResponse {
            proxies: snap.all_proxies_json(),
        };
        let bytes = serde_json::to_vec(&payload)
            .map(Bytes::from)
            .unwrap_or_else(|_| Bytes::from_static(b"{\"proxies\":{}}"));
        if cache_key(&snap) == key_before {
            let mut slot = self.proxies_json_cache.write();
            if slot.as_ref().is_none_or(|(k, _)| *k < key_before) {
                *slot = Some((key_before, bytes.clone()));
            }
        }
        bytes
    }
    pub fn try_resolve_route_decision_fast(
        &self,
        snap: &RoutingSnapshot,
        meta: &mut Metadata,
    ) -> Option<RouteDecision> {
        snap.try_resolve_route_decision_fast(&self.dns, meta)
    }
    pub async fn resolve_route_decision(
        &self,
        snap: &RoutingSnapshot,
        meta: &mut Metadata,
    ) -> RouteDecision {
        snap.resolve_route_decision(&self.dns, meta).await
    }
    pub async fn resolve_route(&self, meta: &mut Metadata) -> (Handler, String, String) {
        let snap = self.routing_snapshot();
        let d = self.resolve_route_decision(&snap, meta).await;
        (d.handler, d.rule_type, d.rule_payload)
    }
    fn normalize_and_resolve_fake_ip(snap: &RoutingSnapshot, m: &mut Metadata) {
        if m.dst_ip.is_none() && !m.dst_host.is_empty() {
            if let Ok(ip) = strip_brackets(&m.dst_host).parse::<IpAddr>() {
                (m.dst_ip, m.dst_host) = (Some(ip), String::new());
            }
        }
        if let Some(host) = m.dst_ip.and_then(|ip| snap.dns_cfg.lookup_fake_ip(ip)) {
            (m.dst_host, m.is_fake_ip, m.dst_ip) = (host, true, None);
        }
    }
    fn enrich_metadata(&self, snap: &RoutingSnapshot, m: &mut Metadata) {
        Self::normalize_and_resolve_fake_ip(snap, m);
        if snap.find_process && m.process_name.is_none() {
            if let Some(p) = m
                .src_addr
                .and_then(|s| find_process_for_socket(m.network, s))
            {
                (m.process_name, m.process_path) = (Some(p.name.clone()), Some(p.path.clone()));
            }
        }
    }
    async fn enrich_metadata_async(&self, snap: &RoutingSnapshot, m: &mut Metadata) {
        Self::normalize_and_resolve_fake_ip(snap, m);
        if snap.find_process && m.process_name.is_none() {
            if let Some(s) = m.src_addr {
                if let Some(p) = find_process_for_socket_async(m.network, s).await {
                    (m.process_name, m.process_path) = (Some(p.name.clone()), Some(p.path.clone()));
                }
            }
        }
    }
    fn try_enrich_metadata_fast(&self, snap: &RoutingSnapshot, m: &mut Metadata) -> bool {
        Self::normalize_and_resolve_fake_ip(snap, m);
        if snap.find_process && m.process_name.is_none() {
            if let Some(s) = m.src_addr {
                match try_find_process_for_socket(m.network, s) {
                    ProcessLookup::Ready(Some(p)) => {
                        (m.process_name, m.process_path) =
                            (Some(p.name.clone()), Some(p.path.clone()));
                    }
                    ProcessLookup::Ready(None) => {}
                    ProcessLookup::NeedRefresh => return false,
                }
            }
        }
        true
    }
    pub fn is_self_loop_ip(ports: &HashSet<u16>, ip: IpAddr, port: u16) -> bool {
        let c = normalize_ip(ip);
        ports.contains(&port) && (c.is_loopback() || c.is_unspecified())
    }
    pub fn is_self_loop_target(&self, m: &Metadata) -> bool {
        let ports = self.local_ports.read();
        if !ports.contains(&m.dst_port) {
            return false;
        }
        if m.dst_ip
            .is_some_and(|ip| Self::is_self_loop_ip(&ports, ip, m.dst_port))
        {
            return true;
        }
        let h = strip_brackets(m.effective_host()).trim_end_matches('.');
        h.parse::<IpAddr>()
            .is_ok_and(|ip| Self::is_self_loop_ip(&ports, ip, m.dst_port))
            || h.eq_ignore_ascii_case("localhost")
            || h.eq_ignore_ascii_case("ip6-localhost")
    }
    fn pre_route_after_enrich(
        &self,
        snap: &RoutingSnapshot,
        m: &Metadata,
        proto: &str,
    ) -> Result<(bool, bool)> {
        if self.is_self_loop_target(m) {
            crate::klog_debug!(
                "[{proto}] blocked loopback self-dial to port {}",
                m.dst_port
            );
            bail!(
                "blocked loopback {proto} self-dial to local Fletch port {}",
                m.dst_port
            );
        }
        let sn = &snap.sniffer;
        let in_fake = m.is_fake_ip || m.dst_ip.is_some_and(|ip| snap.dns_cfg.is_fake_ip(ip));
        let can = (in_fake || !m.dst_ip.is_some_and(|ip| sn.should_skip_ip(ip)))
            && (!(m.dst_host.is_empty() && !in_fake) || sn.parse_pure_ip)
            && (m.dst_host.is_empty() || m.is_fake_ip || in_fake || sn.force_dns_mapping);
        Ok((in_fake, can))
    }
    fn pre_route(
        &self,
        snap: &RoutingSnapshot,
        m: &mut Metadata,
        proto: &str,
    ) -> Result<(bool, bool)> {
        self.enrich_metadata(snap, m);
        self.pre_route_after_enrich(snap, m, proto)
    }
    async fn pre_route_async(
        &self,
        snap: &RoutingSnapshot,
        m: &mut Metadata,
        proto: &str,
    ) -> Result<(bool, bool)> {
        self.enrich_metadata_async(snap, m).await;
        self.pre_route_after_enrich(snap, m, proto)
    }
    fn try_pre_route_fast(
        &self,
        snap: &RoutingSnapshot,
        m: &mut Metadata,
        proto: &str,
    ) -> Result<Option<(bool, bool)>> {
        if !self.try_enrich_metadata_fast(snap, m) {
            return Ok(None);
        }
        self.pre_route_after_enrich(snap, m, proto).map(Some)
    }
    fn apply_sniffed(tag: &str, m: &mut Metadata, in_fake: bool, host: String, ovr: bool) {
        crate::klog_debug!(
            "[Sniff] {tag} {}:{} -> {host}",
            m.destination_ip_string(),
            m.dst_port
        );
        m.sniffed_host = Some(host.clone());
        if ovr || (in_fake && m.dst_host.is_empty()) {
            m.dst_host = host;
        }
    }
    fn finalize_fake_ip(m: &mut Metadata, in_fake: bool, proto: &str) -> Result<()> {
        if !in_fake {
            Ok(())
        } else if !m.dst_host.is_empty() {
            (m.is_fake_ip, m.dst_ip) = (true, None);
            Ok(())
        } else {
            bail!(
                "dropping stale unmapped Fake-IP {proto} connection to {:?}",
                m.dst_ip
            )
        }
    }
    pub(crate) fn log_dial(
        proto: &str,
        m: &Metadata,
        rt: &str,
        rp: &str,
        ob: &str,
        res: Result<&[String], &anyhow::Error>,
    ) {
        let is_srv = !m.inbound_name.is_empty();
        let is_dir = ob.eq_ignore_ascii_case("DIRECT");
        let is_rej = ob.eq_ignore_ascii_case("REJECT") || ob.eq_ignore_ascii_case("REJECT-DROP");
        let lvl = LogHub::global().level();
        if is_srv {
            if lvl < LogLevel::Debug && (res.is_ok() || is_dir || is_rej) || lvl < LogLevel::Warning
            {
                return;
            }
        } else if (res.is_ok() || is_rej) && lvl < LogLevel::Info || lvl < LogLevel::Warning {
            return;
        }
        let (src, ip) = (
            m.src_addr
                .map(|s| s.to_string())
                .unwrap_or_else(|| m.inbound_type.clone()),
            m.dst_ip.map(|i| i.to_string()).unwrap_or_default(),
        );
        let dst = format!(
            "{}:{}",
            if m.effective_host().is_empty() {
                &ip
            } else {
                m.effective_host()
            },
            m.dst_port
        );
        if is_srv {
            let tag = &m.inbound_name;
            match res {
                Err(_) if is_rej => {
                    crate::klog_debug!("[{proto}] [{tag}] {src} --> {dst} blocked ({ob})");
                }
                Err(e) if is_dir => {
                    crate::klog_debug!("[{proto}] [{tag}] dial {dst} failed: {e:#}");
                }
                Err(e) => {
                    crate::klog_warn!("[{proto}] [{tag}] relay via {ob} failed: {e:#}");
                }
                Ok(_) if is_dir => {
                    crate::klog_debug!("[{proto}] [{tag}] {src} --> {dst}");
                }
                Ok(c) => {
                    let via = if c.is_empty() {
                        ob.to_string()
                    } else {
                        c.iter()
                            .rev()
                            .map(String::as_str)
                            .collect::<Vec<_>>()
                            .join(" --> ")
                    };
                    crate::klog_debug!("[{proto}] [{tag}] {src} --> {dst} via {via}");
                }
            }
            return;
        }
        let rule = if rp.is_empty() {
            rt.to_string()
        } else {
            format!("{rt}({rp})")
        };
        match res {
            Err(_) if is_rej => {
                crate::klog_info!("[{proto}] {src} --> {dst} match {rule} using {ob}")
            }
            Err(e) => crate::klog_warn!("[{proto}] dial {dst} match {rule} via {ob} failed: {e:#}"),
            Ok(c) => {
                let via = if c.is_empty() {
                    ob.to_string()
                } else {
                    c.iter()
                        .rev()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(" --> ")
                };
                crate::klog_info!("[{proto}] {src} --> {dst} match {rule} using {via}");
            }
        }
    }
    pub async fn handle_tcp_stream(&self, c: BoxedStream, m: Metadata) -> Result<()> {
        self.handle_tcp_stream_with_abort(c, m, None).await
    }
    pub async fn handle_inbound_tcp_socket(
        &self,
        s: tokio::net::TcpStream,
        pfx: Vec<u8>,
        m: Metadata,
    ) -> Result<()> {
        let (w, af) = AbortOnDropTcpStream::pair(s);
        let c: BoxedStream = if pfx.is_empty() {
            Box::new(w)
        } else {
            Box::new(PrefixedStream::new(pfx, w))
        };
        self.handle_tcp_stream_with_abort(c, m, Some(&af)).await
    }
    async fn sniff_tcp_bytes(
        client: &mut BoxedStream,
        peek: &mut Vec<u8>,
        snap: &RoutingSnapshot,
        meta: &mut Metadata,
        in_fake: bool,
    ) {
        let (mut chunk, dl) = (
            [0u8; 2048],
            tokio::time::Instant::now() + Duration::from_millis(80),
        );
        loop {
            let rem = dl.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() || peek.len() >= 8192 {
                break;
            }
            let lim = (8192 - peek.len()).min(chunk.len());
            match tokio::time::timeout(rem, client.read(&mut chunk[..lim])).await {
                Ok(Ok(n)) if n > 0 => {
                    peek.extend_from_slice(&chunk[..n]);
                    if let Some((h, o)) = snap.sniffer.sniff_tcp(meta.dst_port, peek) {
                        Self::apply_sniffed("TCP", meta, in_fake, h, o);
                        break;
                    }
                    if !needs_more_sniff_bytes(peek) {
                        break;
                    }
                }
                _ => break,
            }
        }
    }
    async fn stabilize_tcp_route(
        &self,
        snap: &mut Arc<RoutingSnapshot>,
        raw_meta: &Metadata,
        meta: &mut Metadata,
        peek: &[u8],
        mut in_fake: bool,
        err_prefix: &str,
    ) -> Result<RouteDecision> {
        let mut re_eval = false;
        let mut retries = 0usize;
        loop {
            if re_eval || self.config_generation() != snap.generation {
                *snap = self.routing_snapshot();
                *meta = raw_meta.clone();
                let (inf, can) = self.pre_route_async(snap, meta, "TCP").await?;
                in_fake = inf;
                if can && !peek.is_empty() && snap.sniffer.should_sniff_tcp_port(meta.dst_port) {
                    if let Some((h, o)) = snap.sniffer.sniff_tcp(meta.dst_port, peek) {
                        Self::apply_sniffed("TCP", meta, in_fake, h, o);
                    }
                }
            }
            Self::finalize_fake_ip(meta, in_fake, "TCP")?;
            let decision = self.resolve_route_decision(snap, meta).await;
            if self.config_generation() == decision.generation {
                return Ok(decision);
            }
            if retries >= 8 {
                bail!(
                    "{err_prefix} routing generation did not stabilize after {retries} concurrent config reloads"
                );
            }
            re_eval = true;
            retries += 1;
        }
    }
    pub async fn handle_proxy_tcp_stream(
        &self,
        mut client: BoxedStream,
        left: Vec<u8>,
        mut meta: Metadata,
        hs: ProxyHandshake,
        abort: Option<&AtomicBool>,
        sd: &CancellationToken,
    ) -> Result<()> {
        let raw_meta = meta.clone();
        let mut snap = self.routing_snapshot();
        let (in_fake, can_sniff) = match self.pre_route_async(&snap, &mut meta, "TCP").await {
            Ok(v) => v,
            Err(e) => {
                write_proxy_err(&mut client, hs, "").await;
                return Err(e);
            }
        };
        let mut peek = left;
        let mut sniff_done = false;
        if can_sniff && snap.sniffer.should_sniff_tcp_port(meta.dst_port) && !peek.is_empty() {
            if let Some((h, o)) = snap.sniffer.sniff_tcp(meta.dst_port, &peek) {
                Self::apply_sniffed("TCP", &mut meta, in_fake, h, o);
                sniff_done = true;
            } else if !needs_more_sniff_bytes(&peek) {
                sniff_done = true;
            }
        }
        let need_pre_ack_sniff = hs != ProxyHandshake::HttpPlain
            && can_sniff
            && snap.sniffer.should_sniff_tcp_port(meta.dst_port)
            && !sniff_done
            && snap.sniff_can_change_outcome(&meta, in_fake);
        let mut ack_sent = false;
        if need_pre_ack_sniff {
            if sd.is_cancelled() {
                return Ok(());
            }
            write_proxy_ack(&mut client, hs).await?;
            ack_sent = true;
            Self::sniff_tcp_bytes(&mut client, &mut peek, &snap, &mut meta, in_fake).await;
        }
        let decision = match self
            .stabilize_tcp_route(&mut snap, &raw_meta, &mut meta, &peek, in_fake, "TCP proxy")
            .await
        {
            Ok(d) => d,
            Err(e) => {
                if !ack_sent {
                    write_proxy_err(&mut client, hs, "").await;
                }
                return Err(e);
            }
        };
        let (ob, rt, rp) = (decision.handler, decision.rule_type, decision.rule_payload);
        let dialed = match ob.dial_tcp(&meta).await {
            Ok(d) => d,
            Err(e) => {
                Self::log_dial("TCP", &meta, &rt, &rp, ob.name(), Err(&e));
                if !ack_sent {
                    write_proxy_err(&mut client, hs, ob.name()).await;
                }
                return Err(e);
            }
        };
        Self::log_dial("TCP", &meta, &rt, &rp, ob.name(), Ok(&dialed.chain));
        drop(ob);
        drop(snap);
        if !ack_sent {
            if sd.is_cancelled() {
                return Ok(());
            }
            write_proxy_ack(&mut client, hs).await?;
        }
        if !peek.is_empty() {
            client = Box::new(PrefixedStream::new(peek, client));
        }
        self.relay_dialed_tcp(client, dialed, &meta, rt, rp, decision.generation, abort)
            .await
    }
    #[allow(clippy::too_many_arguments)]
    async fn relay_dialed_tcp(
        &self,
        mut client: BoxedStream,
        dialed: DialedTcp,
        meta: &Metadata,
        rt: String,
        rp: String,
        config_gen: u64,
        abort: Option<&AtomicBool>,
    ) -> Result<()> {
        let (hc, active) = (
            Duration::from_millis(self.hc_ms.load(Relaxed)),
            self.connections
                .register_with_gen(meta, rt, rp, dialed.chain, config_gen),
        );
        struct Unreg<'a>(&'a ConnectionManager, u64);
        impl Drop for Unreg<'_> {
            fn drop(&mut self) {
                self.0.unregister(self.1);
            }
        }
        let _unreg = Unreg(&self.connections, active.id);
        let mut tracked = TrackedStream::new(
            dialed.stream,
            active.stats.clone(),
            self.connections.traffic.clone(),
        );
        let res =
            relay_bidirectional_managed(&mut client, &mut tracked, active.stats.cancel.clone(), hc)
                .await;
        if res
            .as_ref()
            .is_err_and(|e| matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::ConnectionAborted))
        {
            if let Some(f) = abort {
                f.store(true, Release);
            }
        }
        drop(client);
        drop(tracked);
        drop(_unreg);
        res.map(|_| ()).map_err(Into::into)
    }
    pub async fn handle_tcp_stream_with_abort(
        &self,
        mut client: BoxedStream,
        mut meta: Metadata,
        abort: Option<&AtomicBool>,
    ) -> Result<()> {
        let raw_meta = meta.clone();
        let mut snap = self.routing_snapshot();
        let (in_fake, can_sniff) = self.pre_route_async(&snap, &mut meta, "TCP").await?;
        let mut peek = Vec::new();
        if can_sniff && snap.sniffer.should_sniff_tcp_port(meta.dst_port) {
            peek.reserve(2048);
            Self::sniff_tcp_bytes(&mut client, &mut peek, &snap, &mut meta, in_fake).await;
        }
        let decision = self
            .stabilize_tcp_route(&mut snap, &raw_meta, &mut meta, &peek, in_fake, "TCP")
            .await?;
        if !peek.is_empty() {
            client = Box::new(PrefixedStream::new(peek, client));
        }
        let (ob, rt, rp) = (decision.handler, decision.rule_type, decision.rule_payload);
        let dialed = ob
            .dial_tcp(&meta)
            .await
            .inspect_err(|e| Self::log_dial("TCP", &meta, &rt, &rp, ob.name(), Err(e)))?;
        Self::log_dial("TCP", &meta, &rt, &rp, ob.name(), Ok(&dialed.chain));
        drop(ob);
        drop(snap);
        self.relay_dialed_tcp(client, dialed, &meta, rt, rp, decision.generation, abort)
            .await
    }
    fn finish_udp_meta(
        snap: &RoutingSnapshot,
        meta: &mut Metadata,
        first_pkt: Option<&[u8]>,
        in_fake: bool,
        can: bool,
    ) -> Result<()> {
        let sn = &snap.sniffer;
        if let Some((h, o)) = first_pkt
            .filter(|_| can && sn.should_sniff_quic_port(meta.dst_port))
            .and_then(|p| sn.sniff_quic(meta.dst_port, p))
        {
            Self::apply_sniffed("QUIC", meta, in_fake, h, o);
        }
        Self::finalize_fake_ip(meta, in_fake, "UDP")
    }
    pub fn prepare_udp_meta_with_snap(
        &self,
        snap: &RoutingSnapshot,
        meta: &mut Metadata,
        first_pkt: Option<&[u8]>,
    ) -> Result<()> {
        let (in_fake, can) = self.pre_route(snap, meta, "UDP")?;
        Self::finish_udp_meta(snap, meta, first_pkt, in_fake, can)
    }
    pub async fn prepare_udp_meta_with_snap_async(
        &self,
        snap: &RoutingSnapshot,
        meta: &mut Metadata,
        first_pkt: Option<&[u8]>,
    ) -> Result<()> {
        let (in_fake, can) = self.pre_route_async(snap, meta, "UDP").await?;
        Self::finish_udp_meta(snap, meta, first_pkt, in_fake, can)
    }
    pub fn try_prepare_udp_meta_with_snap_fast(
        &self,
        snap: &RoutingSnapshot,
        meta: &mut Metadata,
        first_pkt: Option<&[u8]>,
    ) -> Result<Option<()>> {
        let Some((in_fake, can)) = self.try_pre_route_fast(snap, meta, "UDP")? else {
            return Ok(None);
        };
        Self::finish_udp_meta(snap, meta, first_pkt, in_fake, can)?;
        Ok(Some(()))
    }
    pub fn prepare_udp_meta(&self, meta: &mut Metadata, first_pkt: Option<&[u8]>) -> Result<()> {
        let snap = self.routing_snapshot();
        self.prepare_udp_meta_with_snap(&snap, meta, first_pkt)
    }
    pub async fn dial_udp_for_meta(
        &self,
        meta: &mut Metadata,
        first_pkt: Option<&[u8]>,
    ) -> Result<(DialedUdp, Arc<ActiveConnection>)> {
        let raw_meta = meta.clone();
        let mut retries = 0usize;
        let decision = loop {
            let snap = self.routing_snapshot();
            *meta = raw_meta.clone();
            self.prepare_udp_meta_with_snap_async(&snap, meta, first_pkt)
                .await?;
            let decision = self.resolve_route_decision(&snap, meta).await;
            if self.config_generation() == decision.generation {
                break decision;
            }
            if retries >= 8 {
                bail!(
                    "UDP routing generation did not stabilize after {retries} concurrent config reloads"
                );
            }
            retries += 1;
        };
        let (ob, rt, rp) = (decision.handler, decision.rule_type, decision.rule_payload);
        let dialed = ob
            .dial_udp(meta)
            .await
            .inspect_err(|e| Self::log_dial("UDP", meta, &rt, &rp, ob.name(), Err(e)))?;
        Self::log_dial("UDP", meta, &rt, &rp, ob.name(), Ok(&dialed.chain));
        let active = self.connections.register_with_gen(
            meta,
            rt,
            rp,
            dialed.chain.clone(),
            decision.generation,
        );
        Ok((dialed, active))
    }
    pub async fn probe_proxy_delay(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u64,
    ) -> std::result::Result<u16, DelayProbeError> {
        let snap = self.routing_snapshot();
        let proxy = snap
            .get_proxy(name)
            .ok_or_else(|| DelayProbeError::ProxyNotFound(format!("proxy '{name}' not found")))?;
        let u = url::Url::parse(test_url).map_err(|e| {
            DelayProbeError::InvalidUrl(format!("invalid delay test URL '{test_url}': {e}"))
        })?;
        let tls = match u.scheme().to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            s => {
                return Err(DelayProbeError::InvalidUrl(format!(
                    "unsupported scheme '{s}'"
                )));
            }
        };
        let rh = u
            .host_str()
            .ok_or_else(|| DelayProbeError::InvalidUrl("delay test URL missing host".into()))?;
        let bare = strip_brackets(rh);
        if bare.is_empty() {
            return Err(DelayProbeError::InvalidUrl(
                "delay test URL has empty host".into(),
            ));
        }
        let key = (name.to_string(), test_url.to_string());
        let role = {
            let mut map = self.probe_inflight.lock();
            if let Some(existing) = map.get(&key) {
                Err(existing.clone())
            } else {
                let (tx, rx) = tokio::sync::watch::channel(None);
                map.insert(key.clone(), rx);
                Ok(InflightProbeGuard {
                    inflight: self.probe_inflight.clone(),
                    key: key.clone(),
                    tx: Some(tx),
                })
            }
        };
        let leader_guard = match role {
            Ok(guard) => guard,
            Err(mut rx) => loop {
                if let Some(out) = rx.borrow_and_update().clone() {
                    return out;
                }
                if rx.changed().await.is_err() {
                    return Err(DelayProbeError::ProbeFailed("delay probe closed".into()));
                }
            },
        };
        let res = self
            .probe_proxy_delay_inner(
                proxy,
                snap.unified_delay,
                test_url,
                &u,
                tls,
                rh,
                bare,
                timeout_ms,
            )
            .await;
        {
            let mut rec = self.probe_recent_ms.lock();
            if rec.len() >= 2048 {
                rec.clear();
            }
            rec.insert(key, mono_probe_ms());
        }
        leader_guard.finish(&res);
        res
    }
    #[allow(clippy::too_many_arguments)]
    async fn probe_proxy_delay_inner(
        &self,
        proxy: Handler,
        unified: bool,
        test_url: &str,
        u: &url::Url,
        tls: bool,
        rh: &str,
        bare: &str,
        timeout_ms: u64,
    ) -> std::result::Result<u16, DelayProbeError> {
        let (def_p, path, q) = (
            if tls { 443 } else { 80 },
            if u.path().is_empty() { "/" } else { u.path() },
            u.query().map(|q| format!("?{q}")).unwrap_or_default(),
        );
        let port = u.port().unwrap_or(def_p);
        let hh = if port == def_p {
            rh.to_string()
        } else {
            format!("{rh}:{port}")
        };
        let req = format!("GET {path}{q} HTTP/1.1\r\nHost: {hh}\r\nUser-Agent: Fletch/{}\r\nConnection: close\r\n\r\n", crate::cli::FLETCH_VERSION);
        let (meta, budget, t0, mut last_err) = (
            Metadata::from_target(
                Network::Tcp,
                "DelayProbe",
                None,
                parse_target_hp(bare, port),
            ),
            Duration::from_millis(timeout_ms.clamp(500, 60_000)),
            Instant::now(),
            anyhow!("delay probe failed"),
        );
        for attempt in 0..2 {
            let rem = budget.saturating_sub(t0.elapsed());
            if rem.is_zero() {
                break;
            }
            let start = Instant::now();
            let res =
                tokio::time::timeout(rem, async {
                    let d = proxy.dial_tcp(&meta).await?;
                    let mut s: BoxedStream = if tls {
                        Box::new(
                            connect_tls(
                                d.stream,
                                &TlsOptions {
                                    sni: bare.into(),
                                    alpn: vec!["http/1.1".into()],
                                    skip_cert_verify: false,
                                },
                                rem,
                            )
                            .await?,
                        )
                    } else {
                        d.stream
                    };
                    let rt0 = if unified { Instant::now() } else { start };
                    s.write_all(req.as_bytes()).await?;
                    s.flush().await?;
                    let (mut resp, mut tmp) = (Vec::with_capacity(512), [0u8; 512]);
                    let mut interim_seen = 0u8;
                    let code = loop {
                        let mut eof = false;
                        let end = loop {
                            if let Some(p) = find_line_end(&resp) {
                                break p;
                            }
                            if resp.len() >= 16 * 1024 {
                                bail!("HTTP probe status line exceeded 16KiB");
                            }
                            let n = s.read(&mut tmp).await?;
                            if n == 0 {
                                if resp.is_empty() {
                                    bail!("EOF before HTTP probe response");
                                }
                                eof = true;
                                break resp.len();
                            }
                            resp.extend_from_slice(&tmp[..n]);
                        };
                        let (code_opt, st) = http_status(&resp[..end]);
                        let code = code_opt
                            .ok_or_else(|| anyhow!("malformed HTTP probe response: '{st}'"))?;
                        if (100..200).contains(&code) && code != 101 {
                            interim_seen += 1;
                            if interim_seen > 4 {
                                bail!("too many interim HTTP probe responses");
                            }
                            let hdr_end = loop {
                                if let Some(p) = find_header_end(&resp) {
                                    break p;
                                }
                                if eof {
                                    bail!("EOF after interim HTTP probe status {code}");
                                }
                                if resp.len() >= 16 * 1024 {
                                    bail!("HTTP probe interim headers exceeded 16KiB");
                                }
                                let n = s.read(&mut tmp).await?;
                                if n == 0 {
                                    bail!("EOF after interim HTTP probe status {code}");
                                }
                                resp.extend_from_slice(&tmp[..n]);
                            };
                            resp.drain(..hdr_end);
                            continue;
                        }
                        break code;
                    };
                    if !(200..400).contains(&code) {
                        bail!("HTTP probe status {code}");
                    }
                    Ok::<u16, anyhow::Error>(
                        rt0.elapsed().as_millis().clamp(1, u16::MAX as u128) as u16
                    )
                })
                .await
                .map_err(|_| anyhow!("delay probe timed out after {timeout_ms}ms"))
                .and_then(|r| r);
            match res {
                Ok(ms) => {
                    proxy.record_delay(test_url, ms);
                    return Ok(ms);
                }
                Err(e) => {
                    last_err = e;
                    if attempt == 0 && t0.elapsed() + Duration::from_millis(200) < budget {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    } else {
                        break;
                    }
                }
            }
        }
        proxy.record_delay(test_url, 0);
        Err(DelayProbeError::ProbeFailed(format!("{last_err:#}")))
    }
    pub fn restart_health_checks(&self, groups: &[ProxyGroupConfig]) {
        let next = CancellationToken::new();
        {
            let mut g = self.hc_cancel.write();
            g.cancel();
            *g = next.clone();
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let weak = self.self_weak.read().clone();
        for g in groups {
            if !matches!(
                g.group_type.trim().to_ascii_lowercase().as_str(),
                "url-test" | "fallback" | "smart"
            ) {
                continue;
            }
            let Some(secs) = g.interval.filter(|&v| v > 0).map(|v| v.max(5)) else {
                continue;
            };
            let lazy = g.lazy.unwrap_or(true);
            let timeout_ms = g.timeout.unwrap_or(5000);
            let fresh_ms = (secs.saturating_mul(1000) / 2).clamp(2_000, 10_000);
            let (name, url, wt, ct) = (
                g.name.clone(),
                g.url.clone().unwrap_or_else(|| DEFAULT_TEST_URL.into()),
                weak.clone(),
                next.clone(),
            );
            handle.spawn(async move {
                let mut iv = tokio::time::interval(Duration::from_secs(secs));
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                iv.tick().await;
                loop {
                    tokio::select! { biased; _ = ct.cancelled() => break, _ = iv.tick() => {} }
                    let Some(tun) = wt.upgrade() else { break };
                    let Some(grp) = tun.get_proxy(&name) else {
                        continue;
                    };
                    if lazy && !grp.take_group_touched() {
                        continue;
                    }
                    let members = grp.members().unwrap_or_default();
                    if members.is_empty() {
                        continue;
                    }
                    let is_recent = |t: &Tunnel, member: &str, u: &str| -> bool {
                        let now = mono_probe_ms();
                        let g = t.probe_recent_ms.lock();
                        g.get(&(member.to_string(), u.to_string()))
                            .is_some_and(|&ts| now.saturating_sub(ts) < fresh_ms)
                    };
                    stream::iter(members)
                        .for_each_concurrent(Some(8), |m| {
                            let (t, u, c) = (tun.clone(), url.clone(), ct.clone());
                            async move {
                                if c.is_cancelled() || is_recent(&t, &m, &u) {
                                    return;
                                }
                                let _permit = tokio::select! {
                                    biased;
                                    _ = c.cancelled() => return,
                                    p = t.probe_sem.acquire() => match p {
                                        Ok(p) => p,
                                        Err(_) => return,
                                    }
                                };
                                if c.is_cancelled() || is_recent(&t, &m, &u) {
                                    return;
                                }
                                let _ = t.probe_proxy_delay(&m, &u, timeout_ms).await;
                            }
                        })
                        .await;
                }
            });
        }
    }
    fn resolve_dns_detour_ob(
        &self,
        net: Network,
        name: &str,
        host: &str,
        port: u16,
    ) -> Result<(Handler, Metadata)> {
        let snap = self.routing_snapshot();
        let eff = if snap.mode == TunnelMode::Direct && name.eq_ignore_ascii_case("GLOBAL") {
            "DIRECT"
        } else {
            name
        };
        let ob = snap
            .get_proxy(eff)
            .ok_or_else(|| anyhow!("DNS detour proxy '{eff}' not found"))?;
        Ok((
            ob,
            Metadata::from_target(net, "DNSDetour", None, parse_target_hp(host, port)),
        ))
    }
}
impl Drop for Tunnel {
    fn drop(&mut self) {
        self.hc_cancel.get_mut().cancel();
    }
}
#[async_trait]
impl DnsDetourDialer for Tunnel {
    fn resolve_dns_detour(&self, net: Network, host: &str, port: u16) -> Option<String> {
        let snap = self.routing_snapshot();
        snap.resolve_dns_detour(net, host, port, &self.dns)
    }
    async fn dial_dns_tcp(&self, p: &str, h: &str, port: u16) -> Result<BoxedStream> {
        let (ob, m) = self.resolve_dns_detour_ob(Network::Tcp, p, h, port)?;
        Ok(ob.dial_tcp(&m).await?.stream)
    }
    async fn dial_dns_udp(&self, p: &str, h: &str, port: u16) -> Result<Arc<dyn PacketRelay>> {
        let (ob, m) = self.resolve_dns_detour_ob(Network::Udp, p, h, port)?;
        Ok(ob.dial_udp(&m).await?.conn)
    }
}
