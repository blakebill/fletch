use crate::common::{
    process_win::find_process_for_socket,
    stream::{
        relay_bidirectional_managed, AbortOnDropTcpStream, BoxedStream, ConnCounters,
        PrefixedStream, TrackedStream, TrafficCounters, DEFAULT_HALF_CLOSE_IDLE_TIMEOUT,
    },
    Metadata, Network, TargetAddr,
};
use crate::config::{ProxyGroupConfig, RawConfig};
use crate::dns::{resolver::DnsDetourDialer, DnsResolver};
use crate::geodata::GeoDatabase;
use crate::log_store::{LogHub, LogLevel};
use crate::proxy::{
    group::{
        enter_sync_group_depth, run_with_group_depth, smart::SmartGroup, DynamicProviderLookup,
        FallbackGroup, LoadBalanceGroup, MemberSource, RelayGroup, SelectorGroup, UrlTestGroup,
    },
    outbound::{build_outbound, direct::{DirectOutbound, RejectOutbound}},
    DialedTcp, DialedUdp, OutboundHandler, PacketRelay, ProxyInfoJson,
};
use crate::rules::{RuleEngine, RuleSetLookup, RuleSummary};
use crate::sniffer::Sniffer;
use crate::transport::tls::{connect_tls, TlsOptions};
use anyhow::{anyhow, bail, Result};
use arc_swap::{ArcSwap, ArcSwapOption};
use async_trait::async_trait;
use dashmap::DashMap;
use parking_lot::RwLock;
use regex::Regex;
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering}, Arc, Weak},
    time::{Duration, Instant, SystemTime},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

#[async_trait]
pub trait InboundRebinder: Send + Sync {
    async fn rebind(&self, allow_lan: bool, bind_address: String, ipv6: bool, ports: Vec<u16>) -> Result<()>;
    async fn sync_runtime_services(&self, _cfg: &RawConfig) -> Result<()> { Ok(()) }
}

pub struct SharedRuleSets(pub Arc<dyn RuleSetLookup>);

struct LazyNamedFallback {
    name: String,
    registry: Arc<RwLock<HashMap<String, Arc<dyn OutboundHandler>>>>,
    default_fallback: Arc<dyn OutboundHandler>,
}
impl LazyNamedFallback {
    fn resolve(&self) -> Arc<dyn OutboundHandler> {
        self.registry.read().get(&self.name).cloned().unwrap_or_else(|| self.default_fallback.clone())
    }
}

#[async_trait]
impl OutboundHandler for LazyNamedFallback {
    fn name(&self) -> &str { &self.name }
    fn proto_type(&self) -> &str { "FallbackRef" }
    fn support_udp(&self) -> bool { enter_sync_group_depth().is_some_and(|_| self.resolve().support_udp()) }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async { self.resolve().dial_tcp(meta).await }).await
    }
    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        run_with_group_depth(&self.name, async { self.resolve().dial_udp(meta).await }).await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelMode { Rule, Global, Direct }

impl TunnelMode {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "global" => Self::Global, "direct" => Self::Direct, _ => Self::Rule,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self { Self::Rule => "rule", Self::Global => "global", Self::Direct => "direct" }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionMetadataJson {
    pub host: String,
    #[serde(rename = "destinationIP")] pub destination_ip: String,
    #[serde(rename = "destinationPort")] pub destination_port: String,
    pub network: String,
    #[serde(rename = "type")] pub inbound_type: String,
    #[serde(rename = "sourceIP")] pub source_ip: String,
    #[serde(rename = "sourcePort")] pub source_port: String,
    pub process: String,
    #[serde(rename = "processPath")] pub process_path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionItemJson {
    pub id: String, pub start: String, pub upload: u64, pub download: u64, pub rule: String,
    #[serde(rename = "rulePayload")] pub rule_payload: String,
    pub chains: Vec<String>, pub metadata: ConnectionMetadataJson,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionsSnapshotJson {
    #[serde(rename = "uploadTotal")] pub upload_total: u64,
    #[serde(rename = "downloadTotal")] pub download_total: u64,
    pub connections: Vec<ConnectionItemJson>,
}

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

pub struct ActiveConnection {
    pub id: u64, started_at: SystemTime, pub stats: Arc<ConnCounters>,
    pub rule: String, pub rule_payload: String, pub chains: Vec<String>,
    host: String, dst_ip: Option<IpAddr>, dst_port: u16, network: Network, inbound_type: String,
    src_addr: Option<SocketAddr>, process_name: Option<String>, process_path: Option<String>,
}

impl ActiveConnection {
    pub fn to_json(&self) -> ConnectionItemJson {
        let (source_ip, source_port) = self.src_addr.map(|s| (s.ip().to_string(), s.port().to_string())).unwrap_or_default();
        ConnectionItemJson {
            id: self.id.to_string(),
            start: chrono::DateTime::<chrono::Utc>::from(self.started_at).to_rfc3339(),
            upload: self.stats.upload.load(Ordering::Relaxed),
            download: self.stats.download.load(Ordering::Relaxed),
            rule: self.rule.clone(), rule_payload: self.rule_payload.clone(), chains: self.chains.clone(),
            metadata: ConnectionMetadataJson {
                host: self.host.clone(), destination_ip: self.dst_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                destination_port: self.dst_port.to_string(), network: self.network.as_str().into(),
                inbound_type: self.inbound_type.clone(), source_ip, source_port,
                process: self.process_name.clone().unwrap_or_default(),
                process_path: self.process_path.clone().unwrap_or_default(),
            },
        }
    }
}

pub struct ConnectionManager { pub traffic: Arc<TrafficCounters>, conns: DashMap<u64, Arc<ActiveConnection>> }

impl ConnectionManager {
    pub fn new() -> Self { Self { traffic: Arc::new(TrafficCounters::default()), conns: DashMap::new() } }
    pub fn register(&self, meta: &Metadata, rule: String, rule_payload: String, chains: Vec<String>) -> Arc<ActiveConnection> {
        let id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
        let conn = Arc::new(ActiveConnection {
            id, started_at: SystemTime::now(), stats: Arc::new(ConnCounters::new()), rule, rule_payload, chains,
            host: meta.effective_host().into(), dst_ip: meta.dst_ip, dst_port: meta.dst_port,
            network: meta.network, inbound_type: meta.inbound_type.clone(), src_addr: meta.src_addr,
            process_name: meta.process_name.clone(), process_path: meta.process_path.clone(),
        });
        self.conns.insert(id, conn.clone());
        conn
    }
    pub fn unregister(&self, id: u64) { self.conns.remove(&id); }
    pub fn close_one(&self, id: &str) -> bool {
        id.parse::<u64>().ok().and_then(|n| self.conns.remove(&n)).map(|(_, c)| c.stats.cancel.cancel()).is_some()
    }
    pub fn close_all(&self) {
        let keys: Vec<u64> = self.conns.iter().map(|e| *e.key()).collect();
        for k in keys { if let Some((_, c)) = self.conns.remove(&k) { c.stats.cancel.cancel(); } }
    }
    pub fn snapshot(&self) -> ConnectionsSnapshotJson {
        let (upload_total, download_total) = self.traffic.totals();
        ConnectionsSnapshotJson { upload_total, download_total, connections: self.conns.iter().map(|e| e.value().to_json()).collect() }
    }
}

pub struct Tunnel {
    pub config: RwLock<RawConfig>,
    pub mode: RwLock<TunnelMode>,
    pub geo: Arc<GeoDatabase>,
    pub dns: Arc<DnsResolver>,
    pub sniffer: ArcSwap<Sniffer>,
    pub rules: ArcSwap<RuleEngine>,
    pub proxies: Arc<RwLock<HashMap<String, Arc<dyn OutboundHandler>>>>,
    pub dynamic_providers: Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    pub rule_providers: ArcSwapOption<SharedRuleSets>,
    pub connections: Arc<ConnectionManager>,
    pub find_process: AtomicBool,
    pub unified_delay: AtomicBool,
    pub tun_active: AtomicBool,
    pub tun_mtu: Arc<AtomicU32>,
    tun_stack: RwLock<String>,
    tun_iface_ctl: RwLock<Option<(u64, bool)>>,
    tun_wakers: RwLock<Vec<tokio::sync::mpsc::UnboundedSender<()>>>,
    local_inbound_ports: Arc<RwLock<HashSet<u16>>>,
    config_path: RwLock<Option<PathBuf>>,
    inbound_rebinder: RwLock<Option<Arc<dyn InboundRebinder>>>,
    health_check_cancel: RwLock<CancellationToken>,
    self_weak: RwLock<Weak<Self>>,
    half_close_timeout_ms: AtomicU64,
}

fn normalize_stack_name(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() { "gvisor".into() } else { t.to_ascii_lowercase() }
}

fn collect_local_inbound_ports(cfg: &RawConfig) -> HashSet<u16> {
    let mut ports: HashSet<u16> = [cfg.mixed_port, cfg.port, cfg.socks_port].into_iter().filter(|&p| p > 0).collect();
    if let Some(p) = cfg.external_controller.trim().rsplit_once(':').and_then(|(_, s)| s.parse::<u16>().ok()).filter(|&p| p > 0) {
        ports.insert(p);
    }
    ports
}

fn parse_target_host_port(host: &str, port: u16) -> TargetAddr {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    match clean.parse::<IpAddr>() {
        Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
        Err(_) => TargetAddr::Domain(clean.to_string(), port),
    }
}

fn build_proxies_and_groups(
    cfg: &RawConfig, dns: &Arc<DnsResolver>,
    proxies_map: &Arc<RwLock<HashMap<String, Arc<dyn OutboundHandler>>>>,
    dynamic_providers: &Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    local_inbound_ports: &Arc<RwLock<HashSet<u16>>>,
) {
    let direct: Arc<dyn OutboundHandler> = DirectOutbound::with_local_ports("DIRECT", dns.clone(), cfg.tcp_concurrent, local_inbound_ports.clone());
    {
        let mut reg = proxies_map.write();
        reg.clear();
        for (k, v) in [
            ("DIRECT", direct.clone()), ("REJECT", RejectOutbound::new("REJECT")),
            ("REJECT-DROP", RejectOutbound::new("REJECT-DROP")),
            ("PASS", direct.clone()), ("COMPATIBLE", direct.clone()),
        ] { reg.insert(k.into(), v); }
    }
    let mut static_names = Vec::new();
    for p in &cfg.proxies {
        match build_outbound(p, dns.clone(), cfg.tcp_concurrent) {
            Ok(h) => { static_names.push(p.name.clone()); proxies_map.write().insert(p.name.clone(), h); }
            Err(e) => crate::klog_warn!("skipping proxy '{}': {e:#}", p.name),
        }
    }
    let mut has_global = false;
    for g in &cfg.proxy_groups {
        if g.name == "GLOBAL" { has_global = true; }
        let cre = |o: &Option<String>| o.as_deref().filter(|s| !s.is_empty()).and_then(|p| Regex::new(p).ok());
        let inc = g.include_all.unwrap_or(false);
        let source = MemberSource::new(
            g.proxies.clone(), g.use_providers.clone(),
            inc || g.include_all_proxies.unwrap_or(false), inc || g.include_all_providers.unwrap_or(false),
            static_names.clone(), cre(&g.filter), cre(&g.exclude_filter),
            g.exclude_type.as_deref(), proxies_map.clone(), dynamic_providers.clone(),
        );
        let fb: Arc<dyn OutboundHandler> = match g.empty_fallback.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(n) => proxies_map.read().get(n).cloned().unwrap_or_else(|| Arc::new(LazyNamedFallback {
                name: n.into(), registry: proxies_map.clone(), default_fallback: direct.clone(),
            })),
            None => direct.clone(),
        };
        let (du, hid, icon) = (g.disable_udp.unwrap_or(false), g.hidden.unwrap_or(false), g.icon.clone());
        let url = g.url.clone().unwrap_or_else(|| "http://www.gstatic.com/generate_204".into());
        let group: Arc<dyn OutboundHandler> = match g.group_type.trim().to_ascii_lowercase().as_str() {
            "smart" => SmartGroup::new(g.name.clone(), g.mode.clone().unwrap_or_else(|| "balanced".into()), url, du, hid, icon, source, fb),
            "url-test" => UrlTestGroup::new(g.name.clone(), url, g.tolerance.unwrap_or(150), du, hid, icon, source, fb),
            "fallback" => FallbackGroup::with_url(g.name.clone(), url, du, hid, icon, source, fb),
            "relay" => RelayGroup::new(g.name.clone(), hid, icon, source, fb),
            "load-balance" => LoadBalanceGroup::new(g.name.clone(), g.strategy.clone().unwrap_or_else(|| "consistent-hashing".into()), du, hid, icon, source, fb),
            _ => SelectorGroup::new(g.name.clone(), du, hid, icon, source, fb),
        };
        proxies_map.write().insert(g.name.clone(), group);
    }
    if !has_global {
        let mut members: Vec<String> = cfg.proxy_groups.iter().map(|g| g.name.clone()).collect();
        members.extend(static_names.iter().cloned());
        members.push("DIRECT".into());
        let src = MemberSource::new(members, Vec::new(), false, true, static_names, None, None, None, proxies_map.clone(), dynamic_providers.clone());
        proxies_map.write().insert("GLOBAL".into(), SelectorGroup::new("GLOBAL".into(), false, false, None, src, direct));
    }
}

fn needs_more_sniff_bytes(buf: &[u8]) -> bool {
    let Some(&first) = buf.first() else { return true };
    if first == 0x16 {
        if buf.len() < 9 { return buf.len() < 2 || buf[1] == 0x03; }
        if buf[1] != 0x03 || buf[5] != 0x01 { return false; }
        let total = 4usize.saturating_add(((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize));
        if total > 16_384 { return false; }
        let (mut off, mut avail) = (0usize, 0usize);
        while off + 5 <= buf.len() && buf[off] == 0x16 && buf[off + 1] == 0x03 {
            let rec = u16::from_be_bytes([buf[off + 3], buf[off + 4]]) as usize;
            off += 5;
            let take = rec.min(buf.len().saturating_sub(off));
            avail = avail.saturating_add(take);
            off += take;
            if take < rec { break; }
        }
        return avail < total;
    }
    const HTTP_PFX: &[&[u8]] = &[b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT "];
    HTTP_PFX.iter().any(|p| buf[..buf.len().min(p.len())] == p[..buf.len().min(p.len())])
        && !buf.windows(4).any(|w| w == b"\r\n\r\n") && !buf.windows(2).any(|w| w == b"\n\n")
}

impl Tunnel {
    pub fn from_config(mut cfg: RawConfig, workdir: &Path) -> Result<Arc<Self>> {
        crate::init_crypto_provider();
        crate::common::stream::set_tcp_keepalive_config(cfg.keep_alive_idle, cfg.keep_alive_interval);
        let init_mtu = crate::config::normalize_tun_mtu(cfg.tun.mtu);
        cfg.tun.mtu = init_mtu;
        let geo = Arc::new(GeoDatabase::open(workdir));
        let dns = DnsResolver::new(&cfg.dns, &cfg.hosts, geo.clone(), cfg.profile.store_fake_ip);
        let sniffer = ArcSwap::from_pointee(Sniffer::from_config(&cfg.sniffer));
        let rules = ArcSwap::from_pointee(RuleEngine::compile(&cfg.rules, geo.clone()));
        cfg.rules = Vec::new();
        let (mode, find_proc, unified, init_stack) = (
            TunnelMode::parse(&cfg.mode), !cfg.find_process_mode.eq_ignore_ascii_case("off"),
            cfg.unified_delay, normalize_stack_name(&cfg.tun.stack),
        );
        let (proxies, dynamic_providers, local_ports) = (
            Arc::new(RwLock::new(HashMap::new())), Arc::new(RwLock::new(None)),
            Arc::new(RwLock::new(collect_local_inbound_ports(&cfg))),
        );
        let groups_snap = cfg.proxy_groups.clone();
        build_proxies_and_groups(&cfg, &dns, &proxies, &dynamic_providers, &local_ports);

        let tunnel = Arc::new(Self {
            config: RwLock::new(cfg), mode: RwLock::new(mode), geo, dns, sniffer, rules, proxies,
            dynamic_providers, rule_providers: ArcSwapOption::empty(),
            connections: Arc::new(ConnectionManager::new()),
            find_process: AtomicBool::new(find_proc), unified_delay: AtomicBool::new(unified),
            tun_active: AtomicBool::new(false), tun_mtu: Arc::new(AtomicU32::new(init_mtu)),
            tun_stack: RwLock::new(init_stack), tun_iface_ctl: RwLock::new(None),
            tun_wakers: RwLock::new(Vec::new()), local_inbound_ports: local_ports,
            config_path: RwLock::new(None), inbound_rebinder: RwLock::new(None),
            health_check_cancel: RwLock::new(CancellationToken::new()), self_weak: RwLock::new(Weak::new()),
            half_close_timeout_ms: AtomicU64::new(DEFAULT_HALF_CLOSE_IDLE_TIMEOUT.as_millis() as u64),
        });
        *tunnel.self_weak.write() = Arc::downgrade(&tunnel);
        tunnel.dns.set_detour_dialer(Arc::downgrade(&tunnel) as Weak<dyn DnsDetourDialer>);
        tunnel.restart_health_checks(&groups_snap);
        Ok(tunnel)
    }

    pub fn local_inbound_ports(&self) -> Arc<RwLock<HashSet<u16>>> { self.local_inbound_ports.clone() }
    pub fn set_config_path(&self, path: PathBuf) { *self.config_path.write() = Some(path); }
    pub fn config_path(&self) -> Option<PathBuf> { self.config_path.read().clone() }
    pub fn set_inbound_rebinder(&self, rebinder: Arc<dyn InboundRebinder>) { *self.inbound_rebinder.write() = Some(rebinder); }
    pub fn listen_ports_from_config(cfg: &RawConfig) -> Vec<u16> {
        let mut ports = Vec::new();
        for p in [cfg.mixed_port, cfg.port, cfg.socks_port] { if p > 0 && !ports.contains(&p) { ports.push(p); } }
        ports
    }
    pub fn get_tun_stack(&self) -> String { self.tun_stack.read().clone() }
    pub fn register_tun_interface(&self, luid: u64, ipv6: bool) { *self.tun_iface_ctl.write() = Some((luid, ipv6)); }
    pub fn unregister_tun_interface(&self) { *self.tun_iface_ctl.write() = None; }
    pub fn add_tun_stack_waker(&self, w: tokio::sync::mpsc::UnboundedSender<()>) { self.tun_wakers.write().push(w); }
    pub fn clear_tun_stack_wakers(&self) { self.tun_wakers.write().clear(); }
    pub fn get_tun_mtu(&self) -> u32 { self.tun_mtu.load(Ordering::Relaxed) }
    pub fn get_mode(&self) -> TunnelMode { *self.mode.read() }
    pub fn rules_summary(&self) -> Vec<RuleSummary> { self.rules.load().summaries() }
    pub fn cancel_health_checks(&self) { self.health_check_cancel.read().cancel(); }
    pub fn set_tun_stack(&self, stack: impl Into<String>) {
        let s = stack.into(); self.config.write().tun.stack = s.clone(); *self.tun_stack.write() = s;
    }
    pub fn set_tun_stack_waker(&self, waker: Option<tokio::sync::mpsc::UnboundedSender<()>>) {
        let mut g = self.tun_wakers.write(); g.clear(); if let Some(w) = waker { g.push(w); }
    }
    pub fn set_tun_mtu(&self, raw_mtu: u32) -> u32 {
        let mtu = crate::config::normalize_tun_mtu(raw_mtu);
        let prev = { self.config.write().tun.mtu = mtu; self.tun_mtu.swap(mtu, Ordering::AcqRel) };
        if let Some((luid, ipv6)) = *self.tun_iface_ctl.read() {
            crate::inbound::tun::win_route::update_interface_mtu(luid, mtu, ipv6);
        }
        if prev != mtu {
            for w in self.tun_wakers.read().iter() { let _ = w.send(()); }
            crate::klog_info!("[TUN] Updated TUN MTU: {prev} -> {mtu}");
        }
        mtu
    }

    pub async fn apply_inbound_rebind(&self) -> Result<()> {
        let Some(rebinder) = self.inbound_rebinder.read().clone() else { return Ok(()) };
        let (allow_lan, bind_addr, ipv6, ports) = {
            let cfg = self.config.read();
            (cfg.allow_lan, cfg.bind_address.clone(), cfg.ipv6, Self::listen_ports_from_config(&cfg))
        };
        rebinder.rebind(allow_lan, bind_addr, ipv6, ports).await
    }

    pub async fn reload_config(&self, mut cfg: RawConfig) -> Result<()> {
        let next_mtu = crate::config::normalize_tun_mtu(cfg.tun.mtu);
        cfg.tun.mtu = next_mtu;
        let (next_sniffer, next_rules) = (
            Arc::new(Sniffer::from_config(&cfg.sniffer)),
            Arc::new(RuleEngine::compile(&cfg.rules, self.geo.clone())),
        );
        cfg.rules = Vec::new();
        let (next_mode, next_log, next_stack) = (
            TunnelMode::parse(&cfg.mode), LogLevel::parse(&cfg.log_level), normalize_stack_name(&cfg.tun.stack),
        );
        let next_ports = collect_local_inbound_ports(&cfg);
        let prev_ports = self.local_inbound_ports.read().clone();
        let rebinder = self.inbound_rebinder.read().clone();
        if let Some(rb) = rebinder {
            {
                let mut g = self.local_inbound_ports.write();
                g.extend(next_ports.iter().copied());
            }
            if let Err(err) = rb.sync_runtime_services(&cfg).await {
                *self.local_inbound_ports.write() = prev_ports;
                return Err(err);
            }
        }
        let groups_snap = cfg.proxy_groups.clone();
        *self.local_inbound_ports.write() = next_ports;
        self.dns.reload_from_config(&cfg.dns, &cfg.hosts, cfg.profile.store_fake_ip);
        self.sniffer.store(next_sniffer);
        self.rules.store(next_rules);
        build_proxies_and_groups(&cfg, &self.dns, &self.proxies, &self.dynamic_providers, &self.local_inbound_ports);
        self.sync_all_groups();
        self.find_process.store(!cfg.find_process_mode.eq_ignore_ascii_case("off"), Ordering::Relaxed);
        self.unified_delay.store(cfg.unified_delay, Ordering::Relaxed);
        crate::common::stream::set_tcp_keepalive_config(cfg.keep_alive_idle, cfg.keep_alive_interval);
        LogHub::global().set_level(next_log);
        {
            *self.config.write() = cfg;
            *self.mode.write() = next_mode;
            if !self.tun_active.load(Ordering::Relaxed) { *self.tun_stack.write() = next_stack; }
        }
        self.set_tun_mtu(next_mtu);
        self.restart_health_checks(&groups_snap);
        Ok(())
    }

    pub fn set_providers(&self, proxy_prov: Arc<dyn DynamicProviderLookup>, rule_prov: Arc<dyn RuleSetLookup>) {
        *self.dynamic_providers.write() = Some(proxy_prov);
        self.rule_providers.store(Some(Arc::new(SharedRuleSets(rule_prov.clone()))));
        self.dns.set_rule_sets(Some(rule_prov));
        self.sync_all_groups();
    }
    pub fn sync_all_groups(&self) {
        let hs: Vec<Arc<dyn OutboundHandler>> = self.proxies.read().values().cloned().collect();
        for h in hs { h.sync_dynamic_members(); }
    }
    pub fn set_mode(&self, mode: TunnelMode) { self.config.write().mode = mode.as_str().into(); *self.mode.write() = mode; }

    pub fn get_proxy(&self, name: &str) -> Option<Arc<dyn OutboundHandler>> {
        if let Some(p) = self.proxies.read().get(name).cloned() { return Some(p); }
        self.dynamic_providers.read().as_ref().and_then(|p| p.all_provider_proxies().into_iter().find(|h| h.name() == name))
    }

    pub fn all_proxies_json(&self) -> HashMap<String, ProxyInfoJson> {
        let entries: Vec<(String, Arc<dyn OutboundHandler>)> = self.proxies.read().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let mut map: HashMap<String, ProxyInfoJson> = entries.into_iter().map(|(k, v)| (k, v.info_json())).collect();
        if let Some(prov) = self.dynamic_providers.read().as_ref() {
            for p in prov.all_provider_proxies() { map.entry(p.name().into()).or_insert_with(|| p.info_json()); }
        }
        map
    }

    pub async fn resolve_route(&self, meta: &mut Metadata) -> (Arc<dyn OutboundHandler>, String, String) {
        let (target_name, rule_type, rule_payload) = match self.get_mode() {
            TunnelMode::Direct => ("DIRECT".into(), "DIRECT".into(), String::new()),
            TunnelMode::Global => ("GLOBAL".into(), "GLOBAL".into(), String::new()),
            TunnelMode::Rule => {
                let (rp, rules) = (self.rule_providers.load_full(), self.rules.load_full());
                rules.match_rule(meta, &self.dns, rp.as_ref().map(|s| s.0.as_ref())).await
            }
        };
        let ob = self.get_proxy(&target_name).or_else(|| self.get_proxy("DIRECT")).expect("DIRECT outbound always present");
        (ob, rule_type, rule_payload)
    }

    fn enrich_metadata(&self, meta: &mut Metadata) {
        if meta.dst_ip.is_none() && !meta.dst_host.is_empty() {
            if let Ok(ip) = meta.dst_host.trim().trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
                (meta.dst_ip, meta.dst_host) = (Some(ip), String::new());
            }
        }
        if let Some(host) = meta.dst_ip.and_then(|ip| self.dns.fakeip.lookup(ip)) {
            (meta.dst_host, meta.is_fake_ip, meta.dst_ip) = (host, true, None);
        }
        if self.find_process.load(Ordering::Relaxed) && meta.process_name.is_none() {
            if let Some(p) = meta.src_addr.and_then(|s| find_process_for_socket(meta.network, s)) {
                (meta.process_name, meta.process_path) = (Some(p.name), Some(p.path));
            }
        }
    }

    pub fn is_self_loop_ip(ports: &HashSet<u16>, ip: IpAddr, port: u16) -> bool {
        if !ports.contains(&port) { return false; }
        let canon = match ip { IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip), v4 => v4 };
        canon.is_loopback() || canon.is_unspecified()
    }

    pub fn is_self_loop_target(&self, meta: &Metadata) -> bool {
        let ports = self.local_inbound_ports.read();
        if !ports.contains(&meta.dst_port) { return false; }
        if meta.dst_ip.is_some_and(|ip| Self::is_self_loop_ip(&ports, ip, meta.dst_port)) { return true; }
        let h = meta.effective_host().trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.');
        h.parse::<IpAddr>().is_ok_and(|ip| Self::is_self_loop_ip(&ports, ip, meta.dst_port))
            || h.eq_ignore_ascii_case("localhost") || h.eq_ignore_ascii_case("ip6-localhost")
    }

    fn pre_route_check(&self, meta: &mut Metadata, proto: &str) -> Result<(Arc<Sniffer>, bool, bool)> {
        self.enrich_metadata(meta);
        if self.is_self_loop_target(meta) {
            crate::klog_debug!("[{proto}] blocked loopback self-dial to local Fletch port {}", meta.dst_port);
            bail!("blocked loopback {proto} self-dial to local Fletch port {}", meta.dst_port);
        }
        let sniffer = self.sniffer.load_full();
        let in_fake = meta.is_fake_ip || meta.dst_ip.is_some_and(|ip| self.dns.fakeip.is_fake_ip(ip));
        let skip_ip = !in_fake && meta.dst_ip.is_some_and(|ip| sniffer.should_skip_ip(ip));
        let pure_ok = !(meta.dst_host.is_empty() && !in_fake) || sniffer.parse_pure_ip;
        Ok((sniffer, in_fake, !skip_ip && pure_ok))
    }

    fn finalize_fake_ip(meta: &mut Metadata, in_fake: bool, proto: &str) -> Result<()> {
        if !in_fake { return Ok(()); }
        if !meta.dst_host.is_empty() { (meta.is_fake_ip, meta.dst_ip) = (true, None); Ok(()) } else {
            crate::klog_debug!("[{proto}] dropped stale unmapped Fake-IP connection to {:?}:{}", meta.dst_ip, meta.dst_port);
            bail!("dropping stale unmapped Fake-IP {proto} connection to {:?}", meta.dst_ip);
        }
    }

    fn log_dial(proto: &str, meta: &Metadata, rt: &str, rp: &str, ob: &str, chain: Option<&[String]>, err: Option<&anyhow::Error>) {
        let src = meta.src_addr.map(|s| s.to_string()).unwrap_or_else(|| meta.inbound_type.clone());
        let host = meta.effective_host();
        let dst = if !host.is_empty() { format!("{host}:{}", meta.dst_port) }
            else if let Some(ip) = meta.dst_ip { format!("{ip}:{}", meta.dst_port) }
            else { format!(":{}", meta.dst_port) };
        let rule = if rp.is_empty() { rt.to_string() } else { format!("{rt}({rp})") };
        if let Some(err) = err {
            if ob.eq_ignore_ascii_case("REJECT") || ob.eq_ignore_ascii_case("REJECT-DROP") {
                crate::klog_info!("[{proto}] {src} --> {dst} match {rule} using {ob}");
            } else { crate::klog_warn!("[{proto}] dial {dst} match {rule} via {ob} failed: {err:#}"); }
        } else {
            let via = match chain {
                Some(c) if !c.is_empty() => c.iter().rev().cloned().collect::<Vec<_>>().join(" --> "),
                _ => ob.to_string(),
            };
            crate::klog_info!("[{proto}] {src} --> {dst} match {rule} using {via}");
        }
    }

    pub fn set_half_close_timeout(&self, timeout: Duration) {
        self.half_close_timeout_ms.store(timeout.as_millis().clamp(1, u64::MAX as u128) as u64, Ordering::Relaxed);
    }

    pub async fn handle_tcp_stream(&self, client: BoxedStream, meta: Metadata) -> Result<()> {
        self.handle_tcp_stream_with_abort(client, meta, None).await
    }

    pub async fn handle_inbound_tcp_socket(&self, stream: tokio::net::TcpStream, prefix: Vec<u8>, meta: Metadata) -> Result<()> {
        let (wrapped, abort_flag) = AbortOnDropTcpStream::pair(stream);
        let client: BoxedStream = if prefix.is_empty() { Box::new(wrapped) } else { Box::new(PrefixedStream::new(prefix, wrapped)) };
        self.handle_tcp_stream_with_abort(client, meta, Some(&abort_flag)).await
    }

    pub async fn handle_tcp_stream_with_abort(
        &self, mut client: BoxedStream, mut meta: Metadata, abort_flag: Option<&AtomicBool>,
    ) -> Result<()> {
        let (sniffer, in_fake, sniff_ok) = self.pre_route_check(&mut meta, "TCP")?;
        if sniff_ok && sniffer.should_sniff_tcp_port(meta.dst_port)
            && (meta.dst_host.is_empty() || meta.is_fake_ip || in_fake || sniffer.force_dns_mapping)
        {
            const MAX_SNIFF: usize = 8192;
            let (mut peek, mut chunk, dl) = (Vec::with_capacity(2048), [0u8; 2048], tokio::time::Instant::now() + Duration::from_millis(80));
            loop {
                let rem = dl.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() || peek.len() >= MAX_SNIFF { break; }
                let max_rd = (MAX_SNIFF - peek.len()).min(chunk.len());
                match tokio::time::timeout(rem, client.read(&mut chunk[..max_rd])).await {
                    Ok(Ok(n)) if n > 0 => {
                        peek.extend_from_slice(&chunk[..n]);
                        if let Some((host, ovr)) = sniffer.sniff_tcp(meta.dst_port, &peek) {
                            crate::klog_debug!("[Sniff] TCP {}:{} -> {host}", meta.destination_ip_string(), meta.dst_port);
                            meta.sniffed_host = Some(host.clone());
                            if ovr || (in_fake && meta.dst_host.is_empty()) { meta.dst_host = host; }
                            break;
                        }
                        if !needs_more_sniff_bytes(&peek) { break; }
                    }
                    _ => break,
                }
            }
            if !peek.is_empty() { client = Box::new(PrefixedStream::new(peek, client)); }
        }
        Self::finalize_fake_ip(&mut meta, in_fake, "TCP")?;
        let (outbound, rt, rp) = self.resolve_route(&mut meta).await;
        let ob = outbound.name();
        let dialed = match outbound.dial_tcp(&meta).await {
            Ok(d) => d,
            Err(err) => { Self::log_dial("TCP", &meta, &rt, &rp, ob, None, Some(&err)); return Err(err); }
        };
        Self::log_dial("TCP", &meta, &rt, &rp, ob, Some(&dialed.chain), None);
        let half_close = Duration::from_millis(self.half_close_timeout_ms.load(Ordering::Relaxed));
        let active = self.connections.register(&meta, rt, rp, dialed.chain);
        let mut tracked = TrackedStream::new(dialed.stream, active.stats.clone(), self.connections.traffic.clone());
        let res = relay_bidirectional_managed(&mut client, &mut tracked, active.stats.cancel.clone(), half_close).await;
        if let Err(ref e) = res {
            if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::ConnectionAborted) {
                if let Some(f) = abort_flag { f.store(true, Ordering::Release); }
            }
        }
        drop(client);
        drop(tracked);
        self.connections.unregister(active.id);
        res.map(|_| ()).map_err(Into::into)
    }

    pub fn prepare_udp_meta(&self, meta: &mut Metadata, first_pkt: Option<&[u8]>) -> Result<()> {
        let (sniffer, in_fake, sniff_ok) = self.pre_route_check(meta, "UDP")?;
        if let Some(pkt) = first_pkt {
            if sniff_ok && sniffer.should_sniff_quic_port(meta.dst_port) {
                if let Some((host, ovr)) = sniffer.sniff_quic(meta.dst_port, pkt) {
                    crate::klog_debug!("[Sniff] QUIC {}:{} -> {host}", meta.destination_ip_string(), meta.dst_port);
                    meta.sniffed_host = Some(host.clone());
                    if ovr || (in_fake && meta.dst_host.is_empty()) { meta.dst_host = host; }
                }
            }
        }
        Self::finalize_fake_ip(meta, in_fake, "UDP")
    }

    pub async fn dial_udp_for_meta(&self, meta: &mut Metadata, first_pkt: Option<&[u8]>) -> Result<(DialedUdp, Arc<ActiveConnection>)> {
        self.prepare_udp_meta(meta, first_pkt)?;
        let (outbound, rt, rp) = self.resolve_route(meta).await;
        let ob = outbound.name();
        let dialed = match outbound.dial_udp(meta).await {
            Ok(d) => d,
            Err(err) => { Self::log_dial("UDP", meta, &rt, &rp, ob, None, Some(&err)); return Err(err); }
        };
        Self::log_dial("UDP", meta, &rt, &rp, ob, Some(&dialed.chain), None);
        let active = self.connections.register(meta, rt, rp, dialed.chain.clone());
        Ok((dialed, active))
    }

    pub async fn probe_proxy_delay(&self, proxy_name: &str, test_url: &str, timeout_ms: u64) -> Result<u16> {
        let proxy = self.get_proxy(proxy_name).ok_or_else(|| anyhow!("proxy '{proxy_name}' not found"))?;
        let parsed = url::Url::parse(test_url).map_err(|e| anyhow!("invalid delay test URL '{test_url}': {e}"))?;
        let is_https = match parsed.scheme().to_ascii_lowercase().as_str() {
            "https" => true, "http" => false,
            s => bail!("unsupported delay test URL scheme '{s}' (expected http or https)"),
        };
        let raw_h = parsed.host_str().ok_or_else(|| anyhow!("delay test URL missing host"))?.to_string();
        let bare = raw_h.trim_start_matches('[').trim_end_matches(']').to_string();
        if bare.is_empty() { bail!("delay test URL has empty host"); }
        let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
        let mut path = if parsed.path().is_empty() { "/".into() } else { parsed.path().to_string() };
        if let Some(q) = parsed.query() { path.push('?'); path.push_str(q); }
        let meta = Metadata::from_target(Network::Tcp, "DelayProbe", None, parse_target_host_port(&bare, port));
        let budget = Duration::from_millis(timeout_ms.clamp(500, 60_000));
        let host_hdr = if (is_https && port == 443) || (!is_https && port == 80) { raw_h } else { format!("{raw_h}:{port}") };
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Fletch/{}\r\nConnection: close\r\n\r\n", crate::cli::FLETCH_VERSION);
        let (unified, total_start) = (self.unified_delay.load(Ordering::Relaxed), Instant::now());
        let (mut last_err, mut delay_opt) = (anyhow!("delay probe failed"), None);

        for attempt in 0..2 {
            let rem = budget.saturating_sub(total_start.elapsed());
            if rem.is_zero() { break; }
            let attempt_start = Instant::now();
            let res = tokio::time::timeout(rem, async {
                let dialed = proxy.dial_tcp(&meta).await?;
                let mut stream: BoxedStream = if is_https {
                    Box::new(connect_tls(dialed.stream, &TlsOptions { sni: bare.clone(), alpn: vec!["http/1.1".into()], skip_cert_verify: false }, rem).await?)
                } else { dialed.stream };
                let req_start = if unified { Instant::now() } else { attempt_start };
                stream.write_all(req.as_bytes()).await?;
                stream.flush().await?;
                let (mut resp, mut tmp) = (Vec::with_capacity(256), [0u8; 256]);
                let line_end = loop {
                    let n = stream.read(&mut tmp).await?;
                    if n == 0 { if resp.is_empty() { bail!("EOF before HTTP probe response"); } break resp.len(); }
                    resp.extend_from_slice(&tmp[..n]);
                    if let Some(p) = resp.windows(2).position(|w| w == b"\r\n").or_else(|| resp.iter().position(|&b| b == b'\n')) { break p; }
                    if resp.len() >= 1024 { bail!("HTTP probe status line exceeded 1024 bytes"); }
                };
                let status = std::str::from_utf8(&resp[..line_end]).unwrap_or("").trim();
                if !status.starts_with("HTTP/") { bail!("unexpected non-HTTP probe response: '{status}'"); }
                let code: u16 = status.split_whitespace().nth(1).and_then(|s| s.parse().ok())
                    .ok_or_else(|| anyhow!("malformed HTTP probe status line: '{status}'"))?;
                if !(100..400).contains(&code) { bail!("HTTP probe returned error status {code}"); }
                Ok::<u16, anyhow::Error>(req_start.elapsed().as_millis().clamp(1, u16::MAX as u128) as u16)
            }).await.map_err(|_| anyhow!("delay probe timed out after {timeout_ms}ms")).and_then(|r| r);
            match res {
                Ok(ms) => { delay_opt = Some(ms); break; }
                Err(e) => {
                    last_err = e;
                    if attempt == 0 && total_start.elapsed() + Duration::from_millis(200) < budget {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    } else { break; }
                }
            }
        }
        let Some(ms) = delay_opt else { proxy.record_delay(test_url, 0); return Err(last_err); };
        proxy.record_delay(test_url, ms);
        Ok(ms)
    }

    pub fn restart_health_checks(&self, groups: &[ProxyGroupConfig]) {
        let next = CancellationToken::new();
        { let mut g = self.health_check_cancel.write(); g.cancel(); *g = next.clone(); }
        let Ok(handle) = tokio::runtime::Handle::try_current() else { return };
        let weak = self.self_weak.read().clone();
        for g in groups {
            if !matches!(g.group_type.trim().to_ascii_lowercase().as_str(), "url-test" | "fallback") { continue; }
            let Some(secs) = g.interval.filter(|&v| v > 0).map(|v| v.max(5)) else { continue };
            let (name, url, wt, ct) = (g.name.clone(), g.url.clone().unwrap_or_else(|| "http://www.gstatic.com/generate_204".into()), weak.clone(), next.clone());
            handle.spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(secs));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await;
                loop {
                    tokio::select! { biased; _ = ct.cancelled() => break, _ = ticker.tick() => {} }
                    let Some(tun) = wt.upgrade() else { break };
                    for m in tun.get_proxy(&name).and_then(|grp| grp.members()).unwrap_or_default() {
                        if ct.is_cancelled() { break; }
                        let _ = tun.probe_proxy_delay(&m, &url, 5000).await;
                    }
                }
            });
        }
    }

    fn resolve_dns_detour_outbound(&self, net: Network, proxy_name: &str, host: &str, port: u16) -> Result<(Arc<dyn OutboundHandler>, Metadata)> {
        let eff = if self.get_mode() == TunnelMode::Direct && proxy_name.eq_ignore_ascii_case("GLOBAL") { "DIRECT" } else { proxy_name };
        let ob = self.get_proxy(eff).ok_or_else(|| anyhow!("DNS detour proxy '{eff}' not found"))?;
        Ok((ob, Metadata::from_target(net, "DNSDetour", None, parse_target_host_port(host, port))))
    }
}

impl Drop for Tunnel { fn drop(&mut self) { self.health_check_cancel.get_mut().cancel(); } }

#[async_trait]
impl DnsDetourDialer for Tunnel {
    fn resolve_dns_detour(&self, network: Network, host: &str, port: u16) -> Option<String> {
        match self.get_mode() {
            TunnelMode::Direct => None,
            TunnelMode::Global => Some("GLOBAL".into()),
            TunnelMode::Rule => {
                let clean = host.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.');
                let mut meta = Metadata::from_target(network, "DNS", None, parse_target_host_port(clean, port));
                if meta.dst_ip.is_none() {
                    meta.dst_ip = self.dns.lookup_cached_ips_any(clean).into_iter().find(|&ip| !self.dns.fakeip.is_fake_ip(ip));
                }
                let (rp, rules) = (self.rule_providers.load(), self.rules.load());
                let (target, _, _) = rules.match_rule_sync(&meta, (*rp).as_ref().map(|s| s.0.as_ref()));
                if target.eq_ignore_ascii_case("DIRECT") || target.eq_ignore_ascii_case("PASS")
                    || target.eq_ignore_ascii_case("COMPATIBLE")
                { None } else { Some(target.to_string()) }
            }
        }
    }
    async fn dial_dns_tcp(&self, proxy_name: &str, host: &str, port: u16) -> Result<BoxedStream> {
        let (ob, meta) = self.resolve_dns_detour_outbound(Network::Tcp, proxy_name, host, port)?;
        Ok(ob.dial_tcp(&meta).await?.stream)
    }
    async fn dial_dns_udp(&self, proxy_name: &str, host: &str, port: u16) -> Result<Arc<dyn PacketRelay>> {
        let (ob, meta) = self.resolve_dns_detour_outbound(Network::Udp, proxy_name, host, port)?;
        Ok(ob.dial_udp(&meta).await?.conn)
    }
}
