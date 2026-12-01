use crate::common::process_win::find_process_for_socket;
use crate::common::stream::{
    relay_bidirectional, BoxedStream, ConnCounters, PrefixedStream, TrackedStream, TrafficCounters,
};
use crate::common::{Metadata, Network, TargetAddr};
use crate::config::RawConfig;
use crate::dns::DnsResolver;
use crate::geodata::GeoDatabase;
use crate::proxy::group::smart::SmartGroup;
use crate::proxy::group::{
    DynamicProviderLookup, FallbackGroup, LoadBalanceGroup, MemberSource, SelectorGroup,
    UrlTestGroup,
};
use crate::proxy::outbound::build_outbound;
use crate::proxy::outbound::direct::{DirectOutbound, RejectOutbound};
use crate::proxy::{DialedUdp, OutboundHandler, ProxyInfoJson};
use crate::rules::{RuleEngine, RuleSetLookup, RuleSummary};
use crate::sniffer::Sniffer;
use crate::transport::tls::{connect_tls, TlsOptions};
use anyhow::{anyhow, bail, Result};
use dashmap::DashMap;
use parking_lot::RwLock;
use regex::Regex;
use serde::Serialize;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    pub sniffer: Arc<Sniffer>,
    pub rules: Arc<RuleEngine>,
    pub proxies: Arc<RwLock<HashMap<String, Arc<dyn OutboundHandler>>>>,
    pub dynamic_providers: Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    pub rule_providers: Arc<RwLock<Option<Arc<dyn RuleSetLookup>>>>,
    pub connections: Arc<ConnectionManager>,
    pub find_process: bool,
    pub unified_delay: bool,
    pub tun_active: AtomicBool,
    pub tun_mtu: Arc<AtomicU32>,
    tun_stack: RwLock<String>,
    tun_iface_ctl: RwLock<Option<(u64, bool)>>,
    tun_wakers: RwLock<Vec<tokio::sync::mpsc::UnboundedSender<()>>>,
    local_inbound_ports: std::collections::HashSet<u16>,
}

impl Tunnel {
    pub fn from_config(mut cfg: RawConfig, workdir: &Path) -> Result<Arc<Self>> {
        crate::init_crypto_provider();
        let initial_tun_mtu = crate::config::normalize_tun_mtu(cfg.tun.mtu);
        cfg.tun.mtu = initial_tun_mtu;
        let geo = Arc::new(GeoDatabase::open(workdir));
        let dns = DnsResolver::new(&cfg.dns, &cfg.hosts, geo.clone(), cfg.profile.store_fake_ip);
        let sniffer = Arc::new(Sniffer::from_config(&cfg.sniffer));
        let rules = Arc::new(RuleEngine::compile(&cfg.rules, geo.clone()));
        // Release raw YAML rule strings immediately; RuleEngine owns compact indexed storage.
        cfg.rules = Vec::new();
        let mode = TunnelMode::parse(&cfg.mode);

        let proxies_map: Arc<RwLock<HashMap<String, Arc<dyn OutboundHandler>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let dynamic_providers: Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>> =
            Arc::new(RwLock::new(None));

        let direct = DirectOutbound::new("DIRECT", dns.clone(), cfg.tcp_concurrent);
        let reject = RejectOutbound::new("REJECT");
        let reject_drop = RejectOutbound::new("REJECT-DROP");
        {
            let mut reg = proxies_map.write();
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

        // Build proxy-groups (members resolve dynamically through shared `proxies_map` registry)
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

            let empty_fb: Arc<dyn OutboundHandler> = g
                .empty_fallback
                .as_deref()
                .and_then(|name| proxies_map.read().get(name).cloned())
                .unwrap_or_else(|| direct.clone());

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
                    "fallback" => FallbackGroup::new(
                        g.name.clone(),
                        disable_udp,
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

        let find_process = !cfg.find_process_mode.eq_ignore_ascii_case("off");
        let unified_delay = cfg.unified_delay;
        let mut local_inbound_ports = std::collections::HashSet::new();
        for p in [cfg.mixed_port, cfg.port, cfg.socks_port] {
            if p > 0 {
                local_inbound_ports.insert(p);
            }
        }
        if let Some((_, port_s)) = cfg.external_controller.trim().rsplit_once(':') {
            if let Ok(p) = port_s.parse::<u16>() {
                if p > 0 {
                    local_inbound_ports.insert(p);
                }
            }
        }

        let initial_tun_stack = if cfg.tun.stack.trim().is_empty() {
            "gvisor".to_string()
        } else {
            cfg.tun.stack.trim().to_ascii_lowercase()
        };
        Ok(Arc::new(Self {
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
            find_process,
            unified_delay,
            tun_active: AtomicBool::new(false),
            tun_mtu: Arc::new(AtomicU32::new(initial_tun_mtu)),
            tun_stack: RwLock::new(initial_tun_stack),
            tun_iface_ctl: RwLock::new(None),
            tun_wakers: RwLock::new(Vec::new()),
            local_inbound_ports,
        }))
    }

    pub fn get_tun_stack(&self) -> String {
        self.tun_stack.read().clone()
    }

    pub fn set_tun_stack(&self, stack: impl Into<String>) {
        let s = stack.into();
        *self.tun_stack.write() = s.clone();
        self.config.write().tun.stack = s;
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
        let prev = self.tun_mtu.swap(mtu, Ordering::AcqRel);
        self.config.write().tun.mtu = mtu;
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
        *self.rule_providers.write() = Some(rule_prov);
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
        *self.mode.write() = mode;
        self.config.write().mode = mode.as_str().to_string();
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
        self.rules.summaries()
    }

    pub async fn resolve_route(&self, meta: &mut Metadata) -> (Arc<dyn OutboundHandler>, String, String) {
        let (target_name, rule_type, rule_payload) = match self.get_mode() {
            TunnelMode::Direct => ("DIRECT".to_string(), "DIRECT".to_string(), String::new()),
            TunnelMode::Global => ("GLOBAL".to_string(), "GLOBAL".to_string(), String::new()),
            TunnelMode::Rule => {
                let rp = self.rule_providers.read().clone();
                self.rules
                    .match_rule(meta, &self.dns, rp.as_deref())
                    .await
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
        if self.find_process && meta.process_name.is_none() {
            if let Some(src) = meta.src_addr {
                if let Some(pinfo) = find_process_for_socket(meta.network, src) {
                    meta.process_name = Some(pinfo.name);
                    meta.process_path = Some(pinfo.path);
                }
            }
        }
    }

    fn is_self_loop_target(&self, meta: &Metadata) -> bool {
        if !self.local_inbound_ports.contains(&meta.dst_port) {
            return false;
        }
        if let Some(ip) = meta.dst_ip {
            if ip.is_loopback() {
                return true;
            }
        }
        let h = meta.effective_host().trim().trim_end_matches('.');
        h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "::1"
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

        // Protocol sniffing on client-first ports (HTTP/TLS) when host is missing or force-dns-mapping is enabled
        let is_in_fake_range = meta.is_fake_ip
            || meta
                .dst_ip
                .map(|ip| self.dns.fakeip.is_fake_ip(ip))
                .unwrap_or(false);
        let skip_ip = !is_in_fake_range
            && meta
                .dst_ip
                .map(|ip| self.sniffer.should_skip_ip(ip))
                .unwrap_or(false);
        let should_sniff = !skip_ip
            && self.sniffer.should_sniff_tcp_port(meta.dst_port)
            && (meta.dst_host.is_empty()
                || meta.is_fake_ip
                || is_in_fake_range
                || self.sniffer.force_dns_mapping);
        if should_sniff {
            let mut peek_buf = vec![0u8; 2048];
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(80), client.read(&mut peek_buf)).await
            {
                if n > 0 {
                    peek_buf.truncate(n);
                    if let Some((host, override_dst)) =
                        self.sniffer.sniff_tcp(meta.dst_port, &peek_buf)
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
                    }
                    client = Box::new(PrefixedStream::new(peek_buf, client));
                }
            }
        }

        // Handle stale Fake-IP from previous session/Mihomo cache: if sniffing recovered a real domain,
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

    pub async fn dial_udp_for_meta(&self, meta: &mut Metadata, first_pkt: Option<&[u8]>) -> Result<(DialedUdp, Arc<ActiveConnection>)> {
        self.enrich_metadata(meta);
        if self.is_self_loop_target(meta) {
            crate::klog_debug!(
                "[UDP] blocked loopback self-dial to local Fletch port {}",
                meta.dst_port
            );
            bail!("blocked loopback UDP self-dial to local Fletch port {}", meta.dst_port);
        }
        let is_in_fake_range = meta.is_fake_ip
            || meta
                .dst_ip
                .map(|ip| self.dns.fakeip.is_fake_ip(ip))
                .unwrap_or(false);
        if let Some(pkt) = first_pkt {
            let skip_ip = !is_in_fake_range
                && meta
                    .dst_ip
                    .map(|ip| self.sniffer.should_skip_ip(ip))
                    .unwrap_or(false);
            if !skip_ip && self.sniffer.should_sniff_quic_port(meta.dst_port) {
                if let Some((host, override_dst)) = self.sniffer.sniff_quic(meta.dst_port, pkt) {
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
                bail!("dropping stale unmapped Fake-IP UDP connection to {:?}", meta.dst_ip);
            }
        }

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
        let is_https = parsed.scheme().eq_ignore_ascii_case("https");
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("delay test URL missing host"))?
            .to_string();
        let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
        let mut path = parsed.path().to_string();
        if path.is_empty() {
            path = "/".to_string();
        }
        if let Some(q) = parsed.query() {
            path.push('?');
            path.push_str(q);
        }

        let target = if let Ok(ip) = host.parse() {
            TargetAddr::Ip(SocketAddr::new(ip, port))
        } else {
            TargetAddr::Domain(host.clone(), port)
        };
        let meta = Metadata::from_target(Network::Tcp, "DelayProbe", None, target);
        let budget = Duration::from_millis(timeout_ms.clamp(500, 60_000));

        let host_header = if (is_https && port == 443) || (!is_https && port == 80) {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let total_start = Instant::now();
        let mut last_err = anyhow!("delay probe failed");
        let mut delay_ms_opt = None;
        for attempt in 0..2 {
            let rem = budget.saturating_sub(total_start.elapsed());
            if rem.is_zero() {
                break;
            }
            let attempt_res = tokio::time::timeout(rem, async {
                let dialed = proxy.dial_tcp(&meta).await?;
                let mut stream: BoxedStream = if is_https {
                    let tls_opts = TlsOptions {
                        sni: host.clone(),
                        alpn: vec!["http/1.1".to_string()],
                        skip_cert_verify: false,
                    };
                    Box::new(connect_tls(dialed.stream, &tls_opts, rem).await?)
                } else {
                    dialed.stream
                };

                let req_start = if self.unified_delay {
                    Instant::now()
                } else {
                    total_start
                };
                let req = format!(
                    "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: Fletch/{}\r\nConnection: close\r\n\r\n",
                    crate::cli::FLETCH_VERSION
                );
                stream.write_all(req.as_bytes()).await?;
                stream.flush().await?;

                let mut resp_buf = [0u8; 256];
                let n = stream.read(&mut resp_buf).await?;
                if n == 0 {
                    bail!("EOF before HTTP probe response");
                }
                let head = std::str::from_utf8(&resp_buf[..n]).unwrap_or("");
                if !head.starts_with("HTTP/") {
                    bail!("unexpected non-HTTP probe response");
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
        let delay_ms = delay_ms_opt.ok_or(last_err)?;

        proxy.record_delay(test_url, delay_ms);
        Ok(delay_ms)
    }
}
