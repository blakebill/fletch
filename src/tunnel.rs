use crate::common::process_win::find_process_for_socket;
use crate::common::stream::{
    relay_bidirectional, BoxedStream, ConnCounters, PrefixedStream, TrackedStream, TrafficCounters,
};
use crate::common::{Metadata, Network, TargetAddr};
use crate::config::{ProxyGroupConfig, RawConfig};
use crate::dns::resolver::DnsDetourDialer;
use crate::dns::DnsResolver;
use crate::geodata::GeoDatabase;
use crate::log_store::{LogHub, LogLevel};
use crate::proxy::group::smart::SmartGroup;
use crate::proxy::group::{
    enter_sync_group_depth, run_with_group_depth, DynamicProviderLookup, FallbackGroup,
    LoadBalanceGroup, MemberSource, RelayGroup, SelectorGroup, UrlTestGroup,
};
use crate::proxy::outbound::build_outbound;
use crate::proxy::outbound::direct::{DirectOutbound, RejectOutbound};
use crate::proxy::{DialedTcp, DialedUdp, OutboundHandler, PacketRelay, ProxyInfoJson};
use crate::rules::{RuleEngine, RuleSetLookup, RuleSummary};
use crate::sniffer::Sniffer;
use crate::transport::tls::{connect_tls, TlsOptions};
use anyhow::{anyhow, bail, Result};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use dashmap::DashMap;
use parking_lot::RwLock;
use regex::Regex;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

#[async_trait]
pub trait InboundRebinder: Send + Sync {
    async fn rebind(
        &self,
        allow_lan: bool,
        bind_address: String,
        ipv6: bool,
        ports: Vec<u16>,
    ) -> Result<()>;
}

struct LazyNamedFallback {
    name: String,
    registry: Arc<RwLock<HashMap<String, Arc<dyn OutboundHandler>>>>,
    default_fallback: Arc<dyn OutboundHandler>,
}

impl LazyNamedFallback {
    fn resolve(&self) -> Arc<dyn OutboundHandler> {
        self.registry
            .read()
            .get(&self.name)
            .cloned()
            .unwrap_or_else(|| self.default_fallback.clone())
    }
}

#[async_trait]
impl OutboundHandler for LazyNamedFallback {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "FallbackRef"
    }

    fn support_udp(&self) -> bool {
        let Some(_g) = enter_sync_group_depth() else {
            return false;
        };
        self.resolve().support_udp()
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async { self.resolve().dial_tcp(meta).await }).await
    }

    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        run_with_group_depth(&self.name, async { self.resolve().dial_udp(meta).await }).await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelMode {
    Rule,
    Global,
    Direct,
}

impl TunnelMode {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "global" => Self::Global,
            "direct" => Self::Direct,
            _ => Self::Rule,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionMetadataJson {
    pub host: String,
    #[serde(rename = "destinationIP")]
    pub destination_ip: String,
    #[serde(rename = "destinationPort")]
    pub destination_port: String,
    pub network: String,
    #[serde(rename = "type")]
    pub inbound_type: String,
    #[serde(rename = "sourceIP")]
    pub source_ip: String,
    #[serde(rename = "sourcePort")]
    pub source_port: String,
    pub process: String,
    #[serde(rename = "processPath")]
    pub process_path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionItemJson {
    pub id: String,
    pub start: String,
    pub upload: u64,
    pub download: u64,
    pub rule: String,
    #[serde(rename = "rulePayload")]
    pub rule_payload: String,
    pub chains: Vec<String>,
    pub metadata: ConnectionMetadataJson,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionsSnapshotJson {
    #[serde(rename = "uploadTotal")]
    pub upload_total: u64,
    #[serde(rename = "downloadTotal")]
    pub download_total: u64,
    pub connections: Vec<ConnectionItemJson>,
}

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

pub struct ActiveConnection {
    pub id: u64,
    started_at: SystemTime,
    pub stats: Arc<ConnCounters>,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    host: String,
    dst_ip: Option<IpAddr>,
    dst_port: u16,
    network: Network,
    inbound_type: String,
    src_addr: Option<SocketAddr>,
    process_name: Option<String>,
    process_path: Option<String>,
}

impl ActiveConnection {
    pub fn to_json(&self) -> ConnectionItemJson {
        let (source_ip, source_port) = self
            .src_addr
            .map(|sa| (sa.ip().to_string(), sa.port().to_string()))
            .unwrap_or_default();
        let destination_ip = self.dst_ip.map(|ip| ip.to_string()).unwrap_or_default();
        let start = chrono::DateTime::<chrono::Utc>::from(self.started_at).to_rfc3339();
        ConnectionItemJson {
            id: self.id.to_string(),
            start,
            upload: self.stats.upload.load(Ordering::Relaxed),
            download: self.stats.download.load(Ordering::Relaxed),
            rule: self.rule.clone(),
            rule_payload: self.rule_payload.clone(),
            chains: self.chains.clone(),
            metadata: ConnectionMetadataJson {
                host: self.host.clone(),
                destination_ip,
                destination_port: self.dst_port.to_string(),
                network: self.network.as_str().to_string(),
                inbound_type: self.inbound_type.clone(),
                source_ip,
                source_port,
                process: self.process_name.clone().unwrap_or_default(),
                process_path: self.process_path.clone().unwrap_or_default(),
            },
        }
    }
}

pub struct ConnectionManager {
    pub traffic: Arc<TrafficCounters>,
    conns: DashMap<u64, Arc<ActiveConnection>>,
}

impl ConnectionManager {
    pub fn new() -> Self {
        Self {
            traffic: Arc::new(TrafficCounters::default()),
            conns: DashMap::new(),
        }
    }

    pub fn register(
        &self,
        meta: &Metadata,
        rule: String,
        rule_payload: String,
        chains: Vec<String>,
    ) -> Arc<ActiveConnection> {
        let id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
        let conn = Arc::new(ActiveConnection {
            id,
            started_at: SystemTime::now(),
            stats: Arc::new(ConnCounters::new()),
            rule,
            rule_payload,
            chains,
            host: meta.effective_host().to_string(),
            dst_ip: meta.dst_ip,
            dst_port: meta.dst_port,
            network: meta.network,
            inbound_type: meta.inbound_type.clone(),
            src_addr: meta.src_addr,
            process_name: meta.process_name.clone(),
            process_path: meta.process_path.clone(),
        });
        self.conns.insert(id, conn.clone());
        conn
    }

    pub fn unregister(&self, id: u64) {
        self.conns.remove(&id);
    }

    pub fn close_one(&self, id: &str) -> bool {
        let Ok(num_id) = id.parse::<u64>() else {
            return false;
        };
        if let Some((_, conn)) = self.conns.remove(&num_id) {
            conn.stats.cancel.cancel();
            true
        } else {
            false
        }
    }

    pub fn close_all(&self) {
        let keys: Vec<u64> = self.conns.iter().map(|e| *e.key()).collect();
        for k in keys {
            if let Some((_, conn)) = self.conns.remove(&k) {
                conn.stats.cancel.cancel();
            }
        }
    }

    pub fn snapshot(&self) -> ConnectionsSnapshotJson {
        let (upload_total, download_total) = self.traffic.totals();
        let connections = self.conns.iter().map(|e| e.value().to_json()).collect();
        ConnectionsSnapshotJson {
            upload_total,
            download_total,
            connections,
        }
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
    pub rule_providers: Arc<RwLock<Option<Arc<dyn RuleSetLookup>>>>,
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
}

fn collect_local_inbound_ports(cfg: &RawConfig) -> HashSet<u16> {
    let mut ports = HashSet::new();
    for p in [cfg.mixed_port, cfg.port, cfg.socks_port] {
        if p > 0 {
            ports.insert(p);
        }
    }
    if let Some((_, port_s)) = cfg.external_controller.trim().rsplit_once(':') {
        if let Ok(p) = port_s.parse::<u16>() {
            if p > 0 {
                ports.insert(p);
            }
        }
    }
    ports
}

fn build_proxies_and_groups(
    cfg: &RawConfig,
    dns: &Arc<DnsResolver>,
    proxies_map: &Arc<RwLock<HashMap<String, Arc<dyn OutboundHandler>>>>,
    dynamic_providers: &Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    local_inbound_ports: &Arc<RwLock<HashSet<u16>>>,
) {
    let direct: Arc<dyn OutboundHandler> = DirectOutbound::with_local_ports(
        "DIRECT",
        dns.clone(),
        cfg.tcp_concurrent,
        local_inbound_ports.clone(),
    );
    let reject = RejectOutbound::new("REJECT");
    let reject_drop = RejectOutbound::new("REJECT-DROP");
    {
        let mut reg = proxies_map.write();
        reg.clear();
        reg.insert("DIRECT".to_string(), direct.clone());
        reg.insert("REJECT".to_string(), reject.clone());
        reg.insert("REJECT-DROP".to_string(), reject_drop);
        reg.insert("PASS".to_string(), direct.clone());
        reg.insert("COMPATIBLE".to_string(), direct.clone());
    }

    let mut static_proxy_names = Vec::new();
    for p in &cfg.proxies {
        match build_outbound(p, dns.clone(), cfg.tcp_concurrent) {
            Ok(handler) => {
                static_proxy_names.push(p.name.clone());
                proxies_map.write().insert(p.name.clone(), handler);
            }
            Err(err) => {
                crate::klog_warn!("skipping proxy '{}': {err:#}", p.name);
            }
        }
    }

    // Build proxy-groups (members and forward-referenced empty-fallback resolve dynamically through `proxies_map`)
    let mut has_global = false;
    for g in &cfg.proxy_groups {
        if g.name == "GLOBAL" {
            has_global = true;
        }
        let filter_re = g
            .filter
            .as_deref()
            .filter(|s| !s.is_empty())
            .and_then(|pat| Regex::new(pat).ok());
        let exclude_re = g
            .exclude_filter
            .as_deref()
            .filter(|s| !s.is_empty())
            .and_then(|pat| Regex::new(pat).ok());
        let include_all = g.include_all.unwrap_or(false);
        let source = MemberSource::new(
            g.proxies.clone(),
            g.use_providers.clone(),
            include_all || g.include_all_proxies.unwrap_or(false),
            include_all || g.include_all_providers.unwrap_or(false),
            static_proxy_names.clone(),
            filter_re,
            exclude_re,
            g.exclude_type.as_deref(),
            proxies_map.clone(),
            dynamic_providers.clone(),
        );

        let empty_fb: Arc<dyn OutboundHandler> = match g
            .empty_fallback
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(fb_name) => {
                if let Some(existing) = proxies_map.read().get(fb_name).cloned() {
                    existing
                } else {
                    Arc::new(LazyNamedFallback {
                        name: fb_name.to_string(),
                        registry: proxies_map.clone(),
                        default_fallback: direct.clone(),
                    })
                }
            }
            None => direct.clone(),
        };

        let disable_udp = g.disable_udp.unwrap_or(false);
        let hidden = g.hidden.unwrap_or(false);
        let icon = g.icon.clone();
        let test_url = g
            .url
            .clone()
            .unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_string());

        let group: Arc<dyn OutboundHandler> =
            match g.group_type.trim().to_ascii_lowercase().as_str() {
                "smart" => SmartGroup::new(
                    g.name.clone(),
                    g.mode.clone().unwrap_or_else(|| "balanced".to_string()),
                    test_url,
                    disable_udp,
                    hidden,
                    icon,
                    source,
                    empty_fb,
                ),
                "url-test" => UrlTestGroup::new(
                    g.name.clone(),
                    test_url,
                    g.tolerance.unwrap_or(150),
                    disable_udp,
                    hidden,
                    icon,
                    source,
                    empty_fb,
                ),
                "fallback" => FallbackGroup::with_url(
                    g.name.clone(),
                    test_url,
                    disable_udp,
                    hidden,
                    icon,
                    source,
                    empty_fb,
                ),
                "relay" => RelayGroup::new(
                    g.name.clone(),
                    hidden,
                    icon,
                    source,
                    empty_fb,
                ),
                "load-balance" => LoadBalanceGroup::new(
                    g.name.clone(),
                    g.strategy
                        .clone()
                        .unwrap_or_else(|| "consistent-hashing".to_string()),
                    disable_udp,
                    hidden,
                    icon,
                    source,
                    empty_fb,
                ),
                _ => SelectorGroup::new(
                    g.name.clone(),
                    disable_udp,
                    hidden,
                    icon,
                    source,
                    empty_fb,
                ),
            };

        proxies_map.write().insert(g.name.clone(), group);
    }

    if !has_global {
        let mut global_members: Vec<String> = cfg
            .proxy_groups
            .iter()
            .map(|g| g.name.clone())
            .collect();
        global_members.extend(static_proxy_names.iter().cloned());
        global_members.push("DIRECT".to_string());
        let source = MemberSource::new(
            global_members,
            Vec::new(),
            false,
            true,
            static_proxy_names,
            None,
            None,
            None,
            proxies_map.clone(),
            dynamic_providers.clone(),
        );
        let global = SelectorGroup::new(
            "GLOBAL".to_string(),
            false,
            false,
            None,
            source,
            direct,
        );
        proxies_map.write().insert("GLOBAL".to_string(), global);
    }
}

fn needs_more_sniff_bytes(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    if buf[0] == 0x16 {
        // TLS Handshake record
        if buf.len() < 9 {
            return buf.len() < 2 || buf[1] == 0x03;
        }
        if buf[1] != 0x03 || buf[5] != 0x01 {
            return false;
        }
        let ch_body_len =
            ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
        let total_ch_len = 4usize.saturating_add(ch_body_len);
        if total_ch_len > 16_384 {
            return false;
        }
        let mut off = 0usize;
        let mut avail_hs = 0usize;
        while off + 5 <= buf.len() && buf[off] == 0x16 && buf[off + 1] == 0x03 {
            let rec_len = u16::from_be_bytes([buf[off + 3], buf[off + 4]]) as usize;
            off += 5;
            let take = rec_len.min(buf.len().saturating_sub(off));
            avail_hs = avail_hs.saturating_add(take);
            off += take;
            if take < rec_len {
                break;
            }
        }
        return avail_hs < total_ch_len;
    }

    const HTTP_PREFIXES: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    let looks_http = HTTP_PREFIXES.iter().any(|p| {
        let cmp_len = buf.len().min(p.len());
        &buf[..cmp_len] == &p[..cmp_len]
    });
    if looks_http {
        let has_end = buf.windows(4).any(|w| w == b"\r\n\r\n")
            || buf.windows(2).any(|w| w == b"\n\n");
        return !has_end;
    }
    false
}

impl Tunnel {
    pub fn from_config(mut cfg: RawConfig, workdir: &Path) -> Result<Arc<Self>> {
        crate::init_crypto_provider();
        crate::common::stream::set_tcp_keepalive_config(
            cfg.keep_alive_idle,
            cfg.keep_alive_interval,
        );
        let initial_tun_mtu = crate::config::normalize_tun_mtu(cfg.tun.mtu);
        cfg.tun.mtu = initial_tun_mtu;
        let geo = Arc::new(GeoDatabase::open(workdir));
        let dns = DnsResolver::new(&cfg.dns, &cfg.hosts, geo.clone(), cfg.profile.store_fake_ip);
        let sniffer = ArcSwap::from_pointee(Sniffer::from_config(&cfg.sniffer));
        let rules = ArcSwap::from_pointee(RuleEngine::compile(&cfg.rules, geo.clone()));
        // Release raw YAML rule strings immediately; RuleEngine owns compact indexed storage.
        cfg.rules = Vec::new();
        let mode = TunnelMode::parse(&cfg.mode);

        let proxies_map: Arc<RwLock<HashMap<String, Arc<dyn OutboundHandler>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let dynamic_providers: Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>> =
            Arc::new(RwLock::new(None));

        let find_process = !cfg.find_process_mode.eq_ignore_ascii_case("off");
        let unified_delay = cfg.unified_delay;
        let local_inbound_ports = Arc::new(RwLock::new(collect_local_inbound_ports(&cfg)));
        let groups_snapshot = cfg.proxy_groups.clone();

        build_proxies_and_groups(
            &cfg,
            &dns,
            &proxies_map,
            &dynamic_providers,
            &local_inbound_ports,
        );

        let initial_tun_stack = if cfg.tun.stack.trim().is_empty() {
            "gvisor".to_string()
        } else {
            cfg.tun.stack.trim().to_ascii_lowercase()
        };
        let tunnel = Arc::new(Self {
            config: RwLock::new(cfg),
            mode: RwLock::new(mode),
            geo,
            dns,
            sniffer,
            rules,
            proxies: proxies_map,
            dynamic_providers,
            rule_providers: Arc::new(RwLock::new(None)),
            connections: Arc::new(ConnectionManager::new()),
            find_process: AtomicBool::new(find_process),
            unified_delay: AtomicBool::new(unified_delay),
            tun_active: AtomicBool::new(false),
            tun_mtu: Arc::new(AtomicU32::new(initial_tun_mtu)),
            tun_stack: RwLock::new(initial_tun_stack),
            tun_iface_ctl: RwLock::new(None),
            tun_wakers: RwLock::new(Vec::new()),
            local_inbound_ports,
            config_path: RwLock::new(None),
            inbound_rebinder: RwLock::new(None),
            health_check_cancel: RwLock::new(CancellationToken::new()),
            self_weak: RwLock::new(Weak::new()),
        });
        *tunnel.self_weak.write() = Arc::downgrade(&tunnel);
        tunnel
            .dns
            .set_detour_dialer(Arc::downgrade(&tunnel) as Weak<dyn DnsDetourDialer>);
        tunnel.restart_health_checks(&groups_snapshot);
        Ok(tunnel)
    }

    pub fn local_inbound_ports(&self) -> Arc<RwLock<HashSet<u16>>> {
        self.local_inbound_ports.clone()
    }

    pub fn set_config_path(&self, path: PathBuf) {
        *self.config_path.write() = Some(path);
    }

    pub fn config_path(&self) -> Option<PathBuf> {
        self.config_path.read().clone()
    }

    pub fn set_inbound_rebinder(&self, rebinder: Arc<dyn InboundRebinder>) {
        *self.inbound_rebinder.write() = Some(rebinder);
    }

    pub async fn apply_inbound_rebind(&self) -> Result<()> {
        let rebinder = self.inbound_rebinder.read().clone();
        let Some(rebinder) = rebinder else {
            return Ok(());
        };
        let (allow_lan, bind_address, ipv6, ports) = {
            let cfg = self.config.read();
            let mut ports = Vec::new();
            for p in [cfg.mixed_port, cfg.port, cfg.socks_port] {
                if p > 0 && !ports.contains(&p) {
                    ports.push(p);
                }
            }
            (cfg.allow_lan, cfg.bind_address.clone(), cfg.ipv6, ports)
        };
        rebinder.rebind(allow_lan, bind_address, ipv6, ports).await
    }

    /// Hot-reloads runtime configuration (DNS, sniffer, rules, proxies, groups, mode, log-level,
    /// TUN MTU/stack, and inbound listeners) in place.
    pub async fn reload_config(&self, mut cfg: RawConfig) -> Result<()> {
        let next_mtu = crate::config::normalize_tun_mtu(cfg.tun.mtu);
        cfg.tun.mtu = next_mtu;

        let next_sniffer = Arc::new(Sniffer::from_config(&cfg.sniffer));
        let next_rules = Arc::new(RuleEngine::compile(&cfg.rules, self.geo.clone()));
        cfg.rules = Vec::new();
        let next_mode = TunnelMode::parse(&cfg.mode);
        let next_log_level = LogLevel::parse(&cfg.log_level);
        let next_find_process = !cfg.find_process_mode.eq_ignore_ascii_case("off");
        let next_unified_delay = cfg.unified_delay;
        let next_ports = collect_local_inbound_ports(&cfg);
        let next_tun_stack = if cfg.tun.stack.trim().is_empty() {
            "gvisor".to_string()
        } else {
            cfg.tun.stack.trim().to_ascii_lowercase()
        };

        let need_rebind = {
            let prev = self.config.read();
            prev.allow_lan != cfg.allow_lan
                || prev.bind_address != cfg.bind_address
                || prev.ipv6 != cfg.ipv6
                || prev.mixed_port != cfg.mixed_port
                || prev.port != cfg.port
                || prev.socks_port != cfg.socks_port
        };

        let groups_snapshot = cfg.proxy_groups.clone();
        *self.local_inbound_ports.write() = next_ports;
        self.dns.reload_from_config(&cfg.dns, &cfg.hosts);
        self.sniffer.store(next_sniffer);
        self.rules.store(next_rules);
        build_proxies_and_groups(
            &cfg,
            &self.dns,
            &self.proxies,
            &self.dynamic_providers,
            &self.local_inbound_ports,
        );
        self.sync_all_groups();

        self.find_process
            .store(next_find_process, Ordering::Relaxed);
        self.unified_delay
            .store(next_unified_delay, Ordering::Relaxed);
        crate::common::stream::set_tcp_keepalive_config(
            cfg.keep_alive_idle,
            cfg.keep_alive_interval,
        );
        LogHub::global().set_level(next_log_level);

        {
            let mut cfg_guard = self.config.write();
            *cfg_guard = cfg;
            *self.mode.write() = next_mode;
            *self.tun_stack.write() = next_tun_stack;
        }
        self.set_tun_mtu(next_mtu);
        self.restart_health_checks(&groups_snapshot);

        if need_rebind {
            self.apply_inbound_rebind().await?;
        }
        Ok(())
    }

    pub fn get_tun_stack(&self) -> String {
        self.tun_stack.read().clone()
    }

    pub fn set_tun_stack(&self, stack: impl Into<String>) {
        let s = stack.into();
        let mut cfg = self.config.write();
        cfg.tun.stack = s.clone();
        *self.tun_stack.write() = s;
    }

    pub fn register_tun_interface(&self, luid: u64, ipv6: bool) {
        *self.tun_iface_ctl.write() = Some((luid, ipv6));
    }

    pub fn unregister_tun_interface(&self) {
        *self.tun_iface_ctl.write() = None;
    }

    pub fn set_tun_stack_waker(&self, waker: Option<tokio::sync::mpsc::UnboundedSender<()>>) {
        let mut guard = self.tun_wakers.write();
        guard.clear();
        if let Some(w) = waker {
            guard.push(w);
        }
    }

    pub fn add_tun_stack_waker(&self, waker: tokio::sync::mpsc::UnboundedSender<()>) {
        self.tun_wakers.write().push(waker);
    }

    pub fn clear_tun_stack_wakers(&self) {
        self.tun_wakers.write().clear();
    }

    pub fn get_tun_mtu(&self) -> u32 {
        self.tun_mtu.load(Ordering::Relaxed)
    }

    /// Live-updates both the userspace `smoltcp` virtual device MTU and the active Windows Wintun
    /// interface `NlMtu` (IPv4 + IPv6 when enabled) without tearing down the TUN adapter or sessions.
    pub fn set_tun_mtu(&self, raw_mtu: u32) -> u32 {
        let mtu = crate::config::normalize_tun_mtu(raw_mtu);
        let prev = {
            let mut cfg = self.config.write();
            cfg.tun.mtu = mtu;
            self.tun_mtu.swap(mtu, Ordering::AcqRel)
        };
        if let Some((luid, ipv6)) = *self.tun_iface_ctl.read() {
            crate::inbound::tun::win_route::update_interface_mtu(luid, mtu, ipv6);
        }
        if prev != mtu {
            for w in self.tun_wakers.read().iter() {
                let _ = w.send(());
            }
            crate::klog_info!("[TUN] Updated TUN MTU: {prev} -> {mtu}");
        }
        mtu
    }

    pub fn set_providers(
        &self,
        proxy_prov: Arc<dyn DynamicProviderLookup>,
        rule_prov: Arc<dyn RuleSetLookup>,
    ) {
        *self.dynamic_providers.write() = Some(proxy_prov);
        *self.rule_providers.write() = Some(rule_prov.clone());
        self.dns.set_rule_sets(Some(rule_prov));
        self.sync_all_groups();
    }

    pub fn sync_all_groups(&self) {
        let handlers: Vec<Arc<dyn OutboundHandler>> =
            self.proxies.read().values().cloned().collect();
        for h in handlers {
            h.sync_dynamic_members();
        }
    }

    pub fn set_mode(&self, mode: TunnelMode) {
        let mut cfg = self.config.write();
        cfg.mode = mode.as_str().to_string();
        *self.mode.write() = mode;
    }

    pub fn get_mode(&self) -> TunnelMode {
        *self.mode.read()
    }

    pub fn get_proxy(&self, name: &str) -> Option<Arc<dyn OutboundHandler>> {
        if let Some(p) = self.proxies.read().get(name).cloned() {
            return Some(p);
        }
        if let Some(prov) = self.dynamic_providers.read().as_ref() {
            for p in prov.all_provider_proxies() {
                if p.name() == name {
                    return Some(p);
                }
            }
        }
        None
    }

    pub fn all_proxies_json(&self) -> HashMap<String, ProxyInfoJson> {
        let mut map = HashMap::new();
        // Snapshot Arcs before calling `info_json()` so we never hold `self.proxies.read()`
        // across `MemberSource::resolve()` -> `registry.read()`.
        let entries: Vec<(String, Arc<dyn OutboundHandler>)> = self
            .proxies
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (k, v) in entries {
            map.insert(k, v.info_json());
        }
        if let Some(prov) = self.dynamic_providers.read().as_ref() {
            for p in prov.all_provider_proxies() {
                map.entry(p.name().to_string())
                    .or_insert_with(|| p.info_json());
            }
        }
        map
    }

    pub fn rules_summary(&self) -> Vec<RuleSummary> {
        self.rules.load().summaries()
    }

    pub async fn resolve_route(&self, meta: &mut Metadata) -> (Arc<dyn OutboundHandler>, String, String) {
        let (target_name, rule_type, rule_payload) = match self.get_mode() {
            TunnelMode::Direct => ("DIRECT".to_string(), "DIRECT".to_string(), String::new()),
            TunnelMode::Global => ("GLOBAL".to_string(), "GLOBAL".to_string(), String::new()),
            TunnelMode::Rule => {
                let rp = self.rule_providers.read().clone();
                let rules = self.rules.load_full();
                rules.match_rule(meta, &self.dns, rp.as_deref()).await
            }
        };

        let outbound = self
            .get_proxy(&target_name)
            .or_else(|| self.get_proxy("DIRECT"))
            .expect("DIRECT outbound always present");
        (outbound, rule_type, rule_payload)
    }

    fn enrich_metadata(&self, meta: &mut Metadata) {
        if meta.dst_ip.is_none() && !meta.dst_host.is_empty() {
            let trimmed = meta
                .dst_host
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']');
            if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
                meta.dst_ip = Some(ip);
                meta.dst_host.clear();
            }
        }
        if let Some(ip) = meta.dst_ip {
            if let Some(host) = self.dns.fakeip.lookup(ip) {
                meta.dst_host = host;
                meta.is_fake_ip = true;
                // Clear synthetic Fake-IP so IP-CIDR/GEOIP rules (e.g. 198.18.0.0/16 DIRECT no-resolve)
                // never match the Fake-IP, and non-no-resolve IP rules (e.g. GEOIP,CN) resolve real DNS.
                meta.dst_ip = None;
            }
        }
        if self.find_process.load(Ordering::Relaxed) && meta.process_name.is_none() {
            if let Some(src) = meta.src_addr {
                if let Some(pinfo) = find_process_for_socket(meta.network, src) {
                    meta.process_name = Some(pinfo.name);
                    meta.process_path = Some(pinfo.path);
                }
            }
        }
    }

    pub fn is_self_loop_ip(ports: &HashSet<u16>, ip: IpAddr, port: u16) -> bool {
        if !ports.contains(&port) {
            return false;
        }
        let canonical = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        canonical.is_loopback() || canonical.is_unspecified()
    }

    pub fn is_self_loop_target(&self, meta: &Metadata) -> bool {
        let ports = self.local_inbound_ports.read();
        if !ports.contains(&meta.dst_port) {
            return false;
        }
        if let Some(ip) = meta.dst_ip {
            if Self::is_self_loop_ip(&ports, ip, meta.dst_port) {
                return true;
            }
        }
        let h = meta
            .effective_host()
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.');
        if let Ok(ip) = h.parse::<IpAddr>() {
            if Self::is_self_loop_ip(&ports, ip, meta.dst_port) {
                return true;
            }
        }
        h.eq_ignore_ascii_case("localhost") || h.eq_ignore_ascii_case("ip6-localhost")
    }

    fn format_meta_src(meta: &Metadata) -> String {
        meta.src_addr
            .map(|sa| sa.to_string())
            .unwrap_or_else(|| meta.inbound_type.clone())
    }

    fn format_meta_dst(meta: &Metadata) -> String {
        let host = meta.effective_host();
        if !host.is_empty() {
            format!("{host}:{}", meta.dst_port)
        } else if let Some(ip) = meta.dst_ip {
            format!("{ip}:{}", meta.dst_port)
        } else {
            format!(":{}", meta.dst_port)
        }
    }

    fn format_rule_desc(rule_type: &str, rule_payload: &str) -> String {
        if rule_payload.is_empty() {
            rule_type.to_string()
        } else {
            format!("{rule_type}({rule_payload})")
        }
    }

    fn format_chain_desc(chain: &[String], fallback: &str) -> String {
        if chain.is_empty() {
            return fallback.to_string();
        }
        let mut out = String::new();
        for (i, seg) in chain.iter().rev().enumerate() {
            if i > 0 {
                out.push_str(" --> ");
            }
            out.push_str(seg);
        }
        out
    }

    pub async fn handle_tcp_stream(&self, mut client: BoxedStream, mut meta: Metadata) -> Result<()> {
        self.enrich_metadata(&mut meta);
        if self.is_self_loop_target(&meta) {
            crate::klog_debug!(
                "[TCP] blocked loopback self-dial to local Fletch port {}",
                meta.dst_port
            );
            bail!("blocked loopback self-dial to local Fletch port {}", meta.dst_port);
        }

        let sniffer = self.sniffer.load_full();
        // Protocol sniffing on client-first ports (HTTP/TLS) when host is missing or force-dns-mapping is enabled
        let is_in_fake_range = meta.is_fake_ip
            || meta
                .dst_ip
                .map(|ip| self.dns.fakeip.is_fake_ip(ip))
                .unwrap_or(false);
        let skip_ip = !is_in_fake_range
            && meta
                .dst_ip
                .map(|ip| sniffer.should_skip_ip(ip))
                .unwrap_or(false);
        let is_pure_ip = meta.dst_host.is_empty() && !is_in_fake_range;
        let allowed_by_pure_ip = !is_pure_ip || sniffer.parse_pure_ip;
        let should_sniff = !skip_ip
            && allowed_by_pure_ip
            && sniffer.should_sniff_tcp_port(meta.dst_port)
            && (meta.dst_host.is_empty()
                || meta.is_fake_ip
                || is_in_fake_range
                || sniffer.force_dns_mapping);
        if should_sniff {
            const MAX_SNIFF_BYTES: usize = 8192;
            let mut peek_buf = Vec::with_capacity(2048);
            let mut chunk = [0u8; 2048];
            let deadline = tokio::time::Instant::now() + Duration::from_millis(80);
            loop {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() || peek_buf.len() >= MAX_SNIFF_BYTES {
                    break;
                }
                let max_read = (MAX_SNIFF_BYTES - peek_buf.len()).min(chunk.len());
                match tokio::time::timeout(rem, client.read(&mut chunk[..max_read])).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => {
                        peek_buf.extend_from_slice(&chunk[..n]);
                        if let Some((host, override_dst)) =
                            sniffer.sniff_tcp(meta.dst_port, &peek_buf)
                        {
                            crate::klog_debug!(
                                "[Sniff] TCP {}:{} -> {}",
                                meta.destination_ip_string(),
                                meta.dst_port,
                                host
                            );
                            meta.sniffed_host = Some(host.clone());
                            if override_dst || (is_in_fake_range && meta.dst_host.is_empty()) {
                                meta.dst_host = host;
                            }
                            break;
                        }
                        if !needs_more_sniff_bytes(&peek_buf) {
                            break;
                        }
                    }
                }
            }
            if !peek_buf.is_empty() {
                client = Box::new(PrefixedStream::new(peek_buf, client));
            }
        }

        // Handle stale Fake-IP from a previous session cache: if sniffing recovered a real domain,
        // mark as fake_ip and clear dst_ip so IP rules never match 198.18.x.x; otherwise reject immediately.
        if is_in_fake_range {
            if !meta.dst_host.is_empty() {
                meta.is_fake_ip = true;
                meta.dst_ip = None;
            } else {
                crate::klog_debug!(
                    "[TCP] dropped stale unmapped Fake-IP connection to {:?}:{}",
                    meta.dst_ip,
                    meta.dst_port
                );
                bail!("dropping stale unmapped Fake-IP TCP connection to {:?}", meta.dst_ip);
            }
        }

        let (outbound, rule_type, rule_payload) = self.resolve_route(&mut meta).await;
        let ob_name = outbound.name();
        let is_reject = ob_name.eq_ignore_ascii_case("REJECT")
            || ob_name.eq_ignore_ascii_case("REJECT-DROP");
        let dialed = match outbound.dial_tcp(&meta).await {
            Ok(d) => d,
            Err(err) => {
                if is_reject {
                    crate::klog_info!(
                        "[TCP] {} --> {} match {} using {}",
                        Self::format_meta_src(&meta),
                        Self::format_meta_dst(&meta),
                        Self::format_rule_desc(&rule_type, &rule_payload),
                        ob_name
                    );
                } else {
                    crate::klog_warn!(
                        "[TCP] dial {} match {} via {} failed: {err:#}",
                        Self::format_meta_dst(&meta),
                        Self::format_rule_desc(&rule_type, &rule_payload),
                        ob_name
                    );
                }
                return Err(err);
            }
        };
        crate::klog_info!(
            "[TCP] {} --> {} match {} using {}",
            Self::format_meta_src(&meta),
            Self::format_meta_dst(&meta),
            Self::format_rule_desc(&rule_type, &rule_payload),
            Self::format_chain_desc(&dialed.chain, ob_name)
        );
        let active = self
            .connections
            .register(&meta, rule_type, rule_payload, dialed.chain);
        let tracked = TrackedStream::new(
            dialed.stream,
            active.stats.clone(),
            self.connections.traffic.clone(),
        );

        let res = relay_bidirectional(client, tracked, active.stats.cancel.clone()).await;
        self.connections.unregister(active.id);
        res.map(|_| ()).map_err(Into::into)
    }

    pub fn prepare_udp_meta(&self, meta: &mut Metadata, first_pkt: Option<&[u8]>) -> Result<()> {
        self.enrich_metadata(meta);
        if self.is_self_loop_target(meta) {
            crate::klog_debug!(
                "[UDP] blocked loopback self-dial to local Fletch port {}",
                meta.dst_port
            );
            bail!(
                "blocked loopback UDP self-dial to local Fletch port {}",
                meta.dst_port
            );
        }
        let sniffer = self.sniffer.load_full();
        let is_in_fake_range = meta.is_fake_ip
            || meta
                .dst_ip
                .map(|ip| self.dns.fakeip.is_fake_ip(ip))
                .unwrap_or(false);
        if let Some(pkt) = first_pkt {
            let skip_ip = !is_in_fake_range
                && meta
                    .dst_ip
                    .map(|ip| sniffer.should_skip_ip(ip))
                    .unwrap_or(false);
            let is_pure_ip = meta.dst_host.is_empty() && !is_in_fake_range;
            let allowed_by_pure_ip = !is_pure_ip || sniffer.parse_pure_ip;
            if !skip_ip && allowed_by_pure_ip && sniffer.should_sniff_quic_port(meta.dst_port) {
                if let Some((host, override_dst)) = sniffer.sniff_quic(meta.dst_port, pkt) {
                    crate::klog_debug!(
                        "[Sniff] QUIC {}:{} -> {}",
                        meta.destination_ip_string(),
                        meta.dst_port,
                        host
                    );
                    meta.sniffed_host = Some(host.clone());
                    if override_dst || (is_in_fake_range && meta.dst_host.is_empty()) {
                        meta.dst_host = host;
                    }
                }
            }
        }
        if is_in_fake_range {
            if !meta.dst_host.is_empty() {
                meta.is_fake_ip = true;
                meta.dst_ip = None;
            } else {
                crate::klog_debug!(
                    "[UDP] dropped stale unmapped Fake-IP session to {:?}:{}",
                    meta.dst_ip,
                    meta.dst_port
                );
                bail!(
                    "dropping stale unmapped Fake-IP UDP connection to {:?}",
                    meta.dst_ip
                );
            }
        }
        Ok(())
    }

    pub async fn dial_udp_for_meta(
        &self,
        meta: &mut Metadata,
        first_pkt: Option<&[u8]>,
    ) -> Result<(DialedUdp, Arc<ActiveConnection>)> {
        self.prepare_udp_meta(meta, first_pkt)?;

        let (outbound, rule_type, rule_payload) = self.resolve_route(meta).await;
        let ob_name = outbound.name();
        let is_reject = ob_name.eq_ignore_ascii_case("REJECT")
            || ob_name.eq_ignore_ascii_case("REJECT-DROP");
        let dialed = match outbound.dial_udp(meta).await {
            Ok(d) => d,
            Err(err) => {
                if is_reject {
                    crate::klog_info!(
                        "[UDP] {} --> {} match {} using {}",
                        Self::format_meta_src(meta),
                        Self::format_meta_dst(meta),
                        Self::format_rule_desc(&rule_type, &rule_payload),
                        ob_name
                    );
                } else {
                    crate::klog_warn!(
                        "[UDP] dial {} match {} via {} failed: {err:#}",
                        Self::format_meta_dst(meta),
                        Self::format_rule_desc(&rule_type, &rule_payload),
                        ob_name
                    );
                }
                return Err(err);
            }
        };
        crate::klog_info!(
            "[UDP] {} --> {} match {} using {}",
            Self::format_meta_src(meta),
            Self::format_meta_dst(meta),
            Self::format_rule_desc(&rule_type, &rule_payload),
            Self::format_chain_desc(&dialed.chain, ob_name)
        );
        let active = self
            .connections
            .register(meta, rule_type, rule_payload, dialed.chain.clone());
        Ok((dialed, active))
    }

    /// Executes an HTTP/HTTPS latency probe through `proxy_name` for `/proxies/{name}/delay`.
    pub async fn probe_proxy_delay(
        &self,
        proxy_name: &str,
        test_url: &str,
        timeout_ms: u64,
    ) -> Result<u16> {
        let proxy = self
            .get_proxy(proxy_name)
            .ok_or_else(|| anyhow!("proxy '{proxy_name}' not found"))?;
        let parsed = url::Url::parse(test_url)
            .map_err(|e| anyhow!("invalid delay test URL '{test_url}': {e}"))?;
        let scheme = parsed.scheme();
        let is_https = if scheme.eq_ignore_ascii_case("https") {
            true
        } else if scheme.eq_ignore_ascii_case("http") {
            false
        } else {
            bail!("unsupported delay test URL scheme '{scheme}' (expected http or https)");
        };
        let raw_host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("delay test URL missing host"))?
            .to_string();
        let bare_host = raw_host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        if bare_host.is_empty() {
            bail!("delay test URL has empty host");
        }
        let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
        let mut path = parsed.path().to_string();
        if path.is_empty() {
            path = "/".to_string();
        }
        if let Some(q) = parsed.query() {
            path.push('?');
            path.push_str(q);
        }

        let target = if let Ok(ip) = bare_host.parse::<IpAddr>() {
            TargetAddr::Ip(SocketAddr::new(ip, port))
        } else {
            TargetAddr::Domain(bare_host.clone(), port)
        };
        let meta = Metadata::from_target(Network::Tcp, "DelayProbe", None, target);
        let budget = Duration::from_millis(timeout_ms.clamp(500, 60_000));

        let host_header = if (is_https && port == 443) || (!is_https && port == 80) {
            raw_host.clone()
        } else {
            format!("{raw_host}:{port}")
        };
        let unified_delay = self.unified_delay.load(Ordering::Relaxed);
        let total_start = Instant::now();
        let mut last_err = anyhow!("delay probe failed");
        let mut delay_ms_opt = None;
        for attempt in 0..2 {
            let rem = budget.saturating_sub(total_start.elapsed());
            if rem.is_zero() {
                break;
            }
            let attempt_start = Instant::now();
            let attempt_res = tokio::time::timeout(rem, async {
                let dialed = proxy.dial_tcp(&meta).await?;
                let mut stream: BoxedStream = if is_https {
                    let tls_opts = TlsOptions {
                        sni: bare_host.clone(),
                        alpn: vec!["http/1.1".to_string()],
                        skip_cert_verify: false,
                    };
                    Box::new(connect_tls(dialed.stream, &tls_opts, rem).await?)
                } else {
                    dialed.stream
                };

                let req_start = if unified_delay {
                    Instant::now()
                } else {
                    attempt_start
                };
                let req = format!(
                    "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: Fletch/{}\r\nConnection: close\r\n\r\n",
                    crate::cli::FLETCH_VERSION
                );
                stream.write_all(req.as_bytes()).await?;
                stream.flush().await?;

                let mut resp_buf = Vec::with_capacity(256);
                let mut tmp = [0u8; 256];
                let line_end = loop {
                    let n = stream.read(&mut tmp).await?;
                    if n == 0 {
                        if resp_buf.is_empty() {
                            bail!("EOF before HTTP probe response");
                        }
                        break resp_buf.len();
                    }
                    resp_buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = resp_buf.windows(2).position(|w| w == b"\r\n") {
                        break pos;
                    }
                    if let Some(pos) = resp_buf.iter().position(|&b| b == b'\n') {
                        break pos;
                    }
                    if resp_buf.len() >= 1024 {
                        bail!("HTTP probe status line exceeded 1024 bytes");
                    }
                };
                let status_line = std::str::from_utf8(&resp_buf[..line_end]).unwrap_or("").trim();
                if !status_line.starts_with("HTTP/") {
                    bail!("unexpected non-HTTP probe response: '{status_line}'");
                }
                let code: u16 = status_line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| anyhow!("malformed HTTP probe status line: '{status_line}'"))?;
                if !(100..400).contains(&code) {
                    bail!("HTTP probe returned error status {code}");
                }
                let elapsed = req_start.elapsed().as_millis().clamp(1, u16::MAX as u128) as u16;
                Ok::<u16, anyhow::Error>(elapsed)
            })
            .await
            .map_err(|_| anyhow!("delay probe timed out after {timeout_ms}ms"))
            .and_then(|r| r);

            match attempt_res {
                Ok(ms) => {
                    delay_ms_opt = Some(ms);
                    break;
                }
                Err(e) => {
                    last_err = e;
                    if attempt == 0 && total_start.elapsed() + Duration::from_millis(200) < budget {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    } else {
                        break;
                    }
                }
            }
        }
        let Some(delay_ms) = delay_ms_opt else {
            // Record 0ms failure so dead nodes are marked `alive = false` instead of retaining stale delays.
            proxy.record_delay(test_url, 0);
            return Err(last_err);
        };

        proxy.record_delay(test_url, delay_ms);
        Ok(delay_ms)
    }

    pub fn restart_health_checks(&self, groups: &[ProxyGroupConfig]) {
        let next_cancel = CancellationToken::new();
        {
            let mut guard = self.health_check_cancel.write();
            guard.cancel();
            *guard = next_cancel.clone();
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let weak = self.self_weak.read().clone();
        for g in groups {
            let gtype = g.group_type.trim().to_ascii_lowercase();
            if !matches!(gtype.as_str(), "url-test" | "fallback") {
                continue;
            }
            let Some(interval_raw) = g.interval.filter(|&v| v > 0) else {
                continue;
            };
            let interval_secs = interval_raw.max(5);
            let group_name = g.name.clone();
            let test_url = g
                .url
                .clone()
                .unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_string());
            let weak_t = weak.clone();
            let cancel_t = next_cancel.clone();
            handle.spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await;
                loop {
                    tokio::select! {
                        biased;
                        _ = cancel_t.cancelled() => break,
                        _ = ticker.tick() => {}
                    }
                    let Some(tunnel) = weak_t.upgrade() else {
                        break;
                    };
                    let members = tunnel
                        .get_proxy(&group_name)
                        .and_then(|grp| grp.members())
                        .unwrap_or_default();
                    for member_name in members {
                        if cancel_t.is_cancelled() {
                            break;
                        }
                        let _ = tunnel.probe_proxy_delay(&member_name, &test_url, 5000).await;
                    }
                }
            });
        }
    }

    pub fn cancel_health_checks(&self) {
        self.health_check_cancel.read().cancel();
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.health_check_cancel.get_mut().cancel();
    }
}

#[async_trait]
impl DnsDetourDialer for Tunnel {
    fn resolve_dns_detour(&self, network: Network, host: &str, port: u16) -> Option<String> {
        match self.get_mode() {
            TunnelMode::Direct => None,
            TunnelMode::Global => Some("GLOBAL".to_string()),
            TunnelMode::Rule => {
                let clean = host
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .trim_end_matches('.');
                let meta = if let Ok(ip) = clean.parse::<IpAddr>() {
                    Metadata::from_target(
                        network,
                        "DNS",
                        None,
                        TargetAddr::Ip(SocketAddr::new(ip, port)),
                    )
                } else {
                    let mut m = Metadata::from_target(
                        network,
                        "DNS",
                        None,
                        TargetAddr::Domain(clean.to_string(), port),
                    );
                    if let Some(ip) = self
                        .dns
                        .lookup_cached_ips_any(clean)
                        .into_iter()
                        .find(|&ip| !self.dns.fakeip.is_fake_ip(ip))
                    {
                        m.dst_ip = Some(ip);
                    }
                    m
                };
                let rp = self.rule_providers.read().clone();
                let rules = self.rules.load_full();
                let (target, _, _) = rules.match_rule_sync(&meta, rp.as_deref());
                if target.eq_ignore_ascii_case("DIRECT")
                    || target.eq_ignore_ascii_case("PASS")
                    || target.eq_ignore_ascii_case("COMPATIBLE")
                {
                    None
                } else {
                    Some(target.to_string())
                }
            }
        }
    }

    async fn dial_dns_tcp(&self, proxy_name: &str, host: &str, port: u16) -> Result<BoxedStream> {
        let effective_name = if self.get_mode() == TunnelMode::Direct
            && proxy_name.eq_ignore_ascii_case("GLOBAL")
        {
            "DIRECT"
        } else {
            proxy_name
        };
        let outbound = self
            .get_proxy(effective_name)
            .ok_or_else(|| anyhow!("DNS detour proxy '{effective_name}' not found"))?;
        let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
        let target = if let Ok(ip) = clean.parse::<IpAddr>() {
            TargetAddr::Ip(SocketAddr::new(ip, port))
        } else {
            TargetAddr::Domain(clean.to_string(), port)
        };
        let meta = Metadata::from_target(Network::Tcp, "DNSDetour", None, target);
        Ok(outbound.dial_tcp(&meta).await?.stream)
    }

    async fn dial_dns_udp(
        &self,
        proxy_name: &str,
        host: &str,
        port: u16,
    ) -> Result<Arc<dyn PacketRelay>> {
        let effective_name = if self.get_mode() == TunnelMode::Direct
            && proxy_name.eq_ignore_ascii_case("GLOBAL")
        {
            "DIRECT"
        } else {
            proxy_name
        };
        let outbound = self
            .get_proxy(effective_name)
            .ok_or_else(|| anyhow!("DNS detour proxy '{effective_name}' not found"))?;
        let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
        let target = if let Ok(ip) = clean.parse::<IpAddr>() {
            TargetAddr::Ip(SocketAddr::new(ip, port))
        } else {
            TargetAddr::Domain(clean.to_string(), port)
        };
        let meta = Metadata::from_target(Network::Udp, "DNSDetour", None, target);
        Ok(outbound.dial_udp(&meta).await?.conn)
    }
}
