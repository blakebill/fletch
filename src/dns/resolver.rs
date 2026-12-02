use crate::common::stream::BoxedStream;
use crate::common::{Metadata, Network, TargetAddr};
use crate::config::{DnsConfig, StringOrVec};
use crate::dns::fakeip::{wildcard_domain_match, FakeIpPool};
use crate::geodata::GeoDatabase;
use crate::proxy::PacketRelay;
use crate::rules::RuleSetLookup;
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::{ACCEPT, CONTENT_TYPE};
use hyper::{Method, Request};
use hyper_util::rt::{TokioExecutor, TokioIo};
use ipnet::IpNet;
use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use rustls::pki_types::ServerName;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

tokio::task_local! {
    static IN_DNS_DETOUR: bool;
}

#[inline]
fn in_dns_detour() -> bool {
    IN_DNS_DETOUR.try_with(|v| *v).unwrap_or(false)
}

/// Weakly-held callback used by `DnsResolver` to dial `#Proxy` DNS upstream detours without
/// introducing a strong reference cycle between `Tunnel` and `DnsResolver`.
#[async_trait]
pub trait DnsDetourDialer: Send + Sync {
    fn resolve_dns_detour(&self, network: Network, host: &str, port: u16) -> Option<String> {
        let _ = (network, host, port);
        None
    }
    async fn dial_dns_tcp(&self, proxy_name: &str, host: &str, port: u16) -> Result<BoxedStream>;
    async fn dial_dns_udp(
        &self,
        proxy_name: &str,
        host: &str,
        port: u16,
    ) -> Result<Arc<dyn PacketRelay>>;
}

/// Global physical egress interface indices (populated when Windows TUN is active)
/// so DNS bootstrap and outbound sockets bypass TUN and never loop.
pub static EGRESS_IPV4_IF_INDEX: AtomicU32 = AtomicU32::new(0);
pub static EGRESS_IPV6_IF_INDEX: AtomicU32 = AtomicU32::new(0);
/// Explicit TUN route-active flags so direct physical dials / system DNS never loop into TUN
/// even when the host has no physical IPv6 (or offline IPv4) interface (`EGRESS_*_IF_INDEX == 0`).
pub static TUN_IPV4_ACTIVE: AtomicBool = AtomicBool::new(false);
pub static TUN_IPV6_ACTIVE: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone)]
pub enum UpstreamKind {
    System,
    Udp(String, u16),
    Tcp(String, u16),
    Tls { host: String, port: u16, sni: String },
    Doh { url: String, host: String, port: u16, path: String },
}

#[derive(Debug, Clone)]
pub struct DnsServerSpec {
    pub raw: String,
    pub kind: UpstreamKind,
    pub detour: Option<String>,
}

impl DnsServerSpec {
    pub fn upstream_endpoint(&self) -> Option<(Network, &str, u16)> {
        match &self.kind {
            UpstreamKind::System => None,
            UpstreamKind::Udp(h, p) => Some((Network::Udp, h.as_str(), *p)),
            UpstreamKind::Tcp(h, p) => Some((Network::Tcp, h.as_str(), *p)),
            UpstreamKind::Tls { host, port, .. } => Some((Network::Tcp, host.as_str(), *port)),
            UpstreamKind::Doh { host, port, .. } => Some((Network::Tcp, host.as_str(), *port)),
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let (addr_part, frag_part) = match trimmed.split_once('#') {
            Some((a, f)) => (a.trim(), Some(f.trim())),
            None => (trimmed, None),
        };
        let detour = frag_part.and_then(|f| {
            let first = f.split('&').next().unwrap_or("").trim();
            if first.is_empty() || first.contains('=') {
                None
            } else {
                Some(first.to_string())
            }
        });

        if addr_part.eq_ignore_ascii_case("system") || addr_part.starts_with("dhcp://") {
            return Some(Self {
                raw: trimmed.to_string(),
                kind: UpstreamKind::System,
                detour,
            });
        }

        if addr_part.starts_with("https://") {
            let parsed = url::Url::parse(addr_part).ok()?;
            let host = parsed
                .host_str()?
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            let port = parsed.port().unwrap_or(443);
            let after_scheme = &addr_part["https://".len()..];
            let has_explicit_path = after_scheme.contains('/');
            let mut path = parsed.path().to_string();
            if !has_explicit_path || path.is_empty() {
                path = "/dns-query".to_string();
            }
            if let Some(q) = parsed.query() {
                path.push('?');
                path.push_str(q);
            }
            return Some(Self {
                raw: trimmed.to_string(),
                kind: UpstreamKind::Doh {
                    url: addr_part.to_string(),
                    host,
                    port,
                    path,
                },
                detour,
            });
        }

        if let Some(rest) = addr_part.strip_prefix("tls://") {
            let (host, port) = split_host_port_default(rest, 853)?;
            return Some(Self {
                raw: trimmed.to_string(),
                kind: UpstreamKind::Tls {
                    sni: host.clone(),
                    host,
                    port,
                },
                detour,
            });
        }

        if let Some(rest) = addr_part.strip_prefix("tcp://") {
            let (host, port) = split_host_port_default(rest, 53)?;
            return Some(Self {
                raw: trimmed.to_string(),
                kind: UpstreamKind::Tcp(host, port),
                detour,
            });
        }

        let clean = addr_part.strip_prefix("udp://").unwrap_or(addr_part);
        let (host, port) = split_host_port_default(clean, 53)?;
        Some(Self {
            raw: trimmed.to_string(),
            kind: UpstreamKind::Udp(host, port),
            detour,
        })
    }
}

fn split_host_port_default(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = rest[..close].to_string();
        let after = &rest[close + 1..];
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Some((host, port));
    }
    if s.parse::<Ipv6Addr>().is_ok() {
        return Some((s.to_string(), default_port));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return Some((h.to_string(), port));
        }
    }
    Some((s.to_string(), default_port))
}

const MAX_DNS_RECORDS: usize = 500;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsQueryRecord {
    pub id: u64,
    pub time: String,
    pub domain: String,
    pub qtype: String,
    pub source: String,
    pub answers: Vec<String>,
    pub upstream: String,
    pub latency_ms: u64,
    pub cached: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsRecordsSnapshot {
    pub fake_ip_enabled: bool,
    pub cache_count: usize,
    pub fake_ip_count: usize,
    pub total_queries: u64,
    pub cache_hits: u64,
    pub fake_ip_hits: u64,
    pub error_count: u64,
    pub records: Vec<DnsQueryRecord>,
}

#[derive(Default)]
struct DnsHistoryState {
    next_id: u64,
    total_queries: u64,
    cache_hits: u64,
    fake_ip_hits: u64,
    error_count: u64,
    records: VecDeque<DnsQueryRecord>,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    rcode: ResponseCode,
    expires_at: Instant,
    stale_until: Instant,
}

enum ProxyCacheLookup {
    Fresh(Vec<IpAddr>),
    Stale(Vec<IpAddr>),
    NxDomain,
    Miss,
}

#[derive(Debug, Clone, Default)]
struct UpstreamHealth {
    consecutive_failures: u32,
    cooldown_until: Option<Instant>,
    ewma_rtt_ms: Option<u32>,
}

struct PooledDohH2 {
    sender: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    created_at: Instant,
    last_used: Instant,
}

const DOH_POOL_MAX_AGE: Duration = Duration::from_secs(90);
const DOH_POOL_MAX_IDLE: Duration = Duration::from_secs(30);
const DOH_POOL_MAX_ENTRIES: usize = 32;
const DNS_RACE_STAGGER: Duration = Duration::from_millis(180);
const DNS_RACE_MAX_IN_FLIGHT: usize = 3;

#[derive(Debug, Clone)]
struct FlightOutcome {
    ips: Vec<IpAddr>,
    upstream: String,
    rcode: ResponseCode,
    ttl: u32,
}

type FlightResult = std::result::Result<FlightOutcome, String>;

struct FlightGuard<'a> {
    map: &'a Mutex<HashMap<String, tokio::sync::watch::Receiver<Option<FlightResult>>>>,
    key: String,
    tx: Option<tokio::sync::watch::Sender<Option<FlightResult>>>,
}

impl<'a> FlightGuard<'a> {
    fn complete(mut self, result: FlightResult) {
        self.map.lock().remove(&self.key);
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(result));
        }
    }
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        if self.tx.is_some() {
            self.map.lock().remove(&self.key);
        }
    }
}

enum FlightSlot<'a> {
    Leader(FlightGuard<'a>),
    Follower(tokio::sync::watch::Receiver<Option<FlightResult>>),
}

async fn wait_for_flight(
    mut rx: tokio::sync::watch::Receiver<Option<FlightResult>>,
) -> Option<FlightResult> {
    if let Some(res) = rx.borrow().clone() {
        return Some(res);
    }
    while rx.changed().await.is_ok() {
        if let Some(res) = rx.borrow_and_update().clone() {
            return Some(res);
        }
    }
    rx.borrow().clone()
}

#[derive(Debug, Clone)]
struct PolicyEntry {
    matchers: Vec<String>,
    servers: Vec<DnsServerSpec>,
}

struct DnsMutableConfig {
    ipv6: bool,
    respect_rules: bool,
    hosts: HashMap<String, Vec<IpAddr>>,
    wildcard_hosts: Vec<(String, Vec<IpAddr>)>,
    host_aliases: HashMap<String, String>,
    wildcard_host_aliases: Vec<(String, String)>,
    default_nameservers: Vec<DnsServerSpec>,
    proxy_server_nameservers: Vec<DnsServerSpec>,
    proxy_server_policies: Vec<PolicyEntry>,
    direct_nameservers: Vec<DnsServerSpec>,
    direct_nameserver_follow_policy: bool,
    nameservers: Vec<DnsServerSpec>,
    fallbacks: Vec<DnsServerSpec>,
    policies: Vec<PolicyEntry>,
    fallback_geoip: bool,
    fallback_geoip_code: String,
    fallback_cidrs: Vec<IpNet>,
    fallback_domains: Vec<String>,
}

fn is_wildcard_host_pattern(pat: &str) -> bool {
    pat.contains('*') || pat.contains('?') || pat.starts_with("+.") || pat.starts_with('.')
}

fn wildcard_host_sort_key(pat: &str) -> (u8, std::cmp::Reverse<usize>, String) {
    let tier = if pat.contains("**")
        || ((pat.starts_with("+.") || pat.starts_with('.'))
            && (pat.contains('*') || pat.contains('?')))
    {
        2u8
    } else if pat.starts_with("+.") || pat.starts_with('.') {
        1u8
    } else {
        0u8
    };
    let literal_len = pat
        .chars()
        .filter(|&c| c != '*' && c != '?' && c != '+')
        .count();
    (tier, std::cmp::Reverse(literal_len), pat.to_string())
}

fn load_system_hosts_into(hosts: &mut HashMap<String, Vec<IpAddr>>) {
    #[cfg(windows)]
    let path = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join(r"System32\drivers\etc\hosts");
    #[cfg(not(windows))]
    let path = PathBuf::from("/etc/hosts");

    let Ok(raw) = std::fs::read_to_string(&path) else {
        return;
    };
    for line in raw.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let mut parts = code.split_whitespace();
        let Some(ip_str) = parts.next() else {
            continue;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        for name in parts {
            let norm = name.trim().trim_end_matches('.').to_ascii_lowercase();
            if norm.is_empty() || is_wildcard_host_pattern(&norm) {
                continue;
            }
            let entry = hosts.entry(norm).or_default();
            if !entry.contains(&ip) {
                entry.push(ip);
            }
        }
    }
}

fn build_mutable_config(
    cfg: &DnsConfig,
    raw_hosts: &HashMap<String, StringOrVec>,
) -> Arc<DnsMutableConfig> {
    let mut hosts = HashMap::new();
    let mut wildcard_hosts: Vec<(String, Vec<IpAddr>)> = Vec::new();
    let mut host_aliases = HashMap::new();
    let mut wildcard_host_aliases: Vec<(String, String)> = Vec::new();

    if cfg.use_hosts {
        if cfg.use_system_hosts {
            load_system_hosts_into(&mut hosts);
        }
        for (k, v) in raw_hosts {
            let k_norm = k.trim().trim_end_matches('.').to_ascii_lowercase();
            if k_norm.is_empty() {
                continue;
            }
            let raw_vals = v.as_vec();
            let ips: Vec<IpAddr> = raw_vals
                .iter()
                .filter_map(|s| s.trim().parse::<IpAddr>().ok())
                .collect();
            if !ips.is_empty() {
                if is_wildcard_host_pattern(&k_norm) {
                    wildcard_hosts.push((k_norm, ips));
                } else {
                    hosts.insert(k_norm, ips);
                }
            } else if let Some(target) = raw_vals
                .iter()
                .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                .find(|t| !t.is_empty() && t != &k_norm && !t.contains(char::is_whitespace))
            {
                if is_wildcard_host_pattern(&k_norm) {
                    wildcard_host_aliases.push((k_norm, target));
                } else {
                    host_aliases.insert(k_norm, target);
                }
            }
        }
    }
    wildcard_hosts.sort_by(|a, b| wildcard_host_sort_key(&a.0).cmp(&wildcard_host_sort_key(&b.0)));
    wildcard_host_aliases
        .sort_by(|a, b| wildcard_host_sort_key(&a.0).cmp(&wildcard_host_sort_key(&b.0)));

    let parse_list = |list: &[String]| -> Vec<DnsServerSpec> {
        list.iter().filter_map(|s| DnsServerSpec::parse(s)).collect()
    };

    let mut default_nameservers = parse_list(&cfg.default_nameserver);
    if default_nameservers.is_empty() {
        default_nameservers = parse_list(&["223.5.5.5".to_string(), "119.29.29.29".to_string()]);
    }
    let proxy_server_nameservers = {
        let l = parse_list(&cfg.proxy_server_nameserver);
        if l.is_empty() {
            default_nameservers.clone()
        } else {
            l
        }
    };
    let nameservers = {
        let l = parse_list(&cfg.nameserver);
        if l.is_empty() {
            default_nameservers.clone()
        } else {
            l
        }
    };
    let direct_nameservers = {
        let l = parse_list(&cfg.direct_nameserver);
        if l.is_empty() {
            nameservers.clone()
        } else {
            l
        }
    };
    let fallbacks = parse_list(&cfg.fallback);

    let parse_policies = |raw: &HashMap<String, StringOrVec>| -> Vec<PolicyEntry> {
        let mut out = Vec::new();
        for (k, v) in raw {
            let servers = parse_list(&v.as_vec());
            if servers.is_empty() {
                continue;
            }
            let matchers: Vec<String> = k
                .split(',')
                .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            if !matchers.is_empty() {
                out.push(PolicyEntry { matchers, servers });
            }
        }
        // Prefer exact hostnames over wildcard suffixes over geosite/rule-set matchers so
        // bootstrap pins (e.g. private-doh.vendor.example) always beat broader +.vendor.example rules.
        out.sort_by_key(|p| {
            let tier = p
                .matchers
                .iter()
                .map(|m| {
                    if m.starts_with("geosite:") || m.starts_with("rule-set:") {
                        2u8
                    } else if is_wildcard_host_pattern(m) {
                        1u8
                    } else {
                        0u8
                    }
                })
                .min()
                .unwrap_or(2);
            let max_len = p.matchers.iter().map(|m| m.len()).max().unwrap_or(0);
            (tier, std::cmp::Reverse(max_len))
        });
        out
    };
    let policies = parse_policies(&cfg.nameserver_policy);
    let proxy_server_policies = parse_policies(&cfg.proxy_server_nameserver_policy);
    let fallback_cidrs = cfg
        .fallback_filter
        .ipcidr
        .iter()
        .filter_map(|s| s.trim().parse::<IpNet>().ok())
        .collect();

    Arc::new(DnsMutableConfig {
        ipv6: cfg.ipv6,
        respect_rules: cfg.respect_rules,
        hosts,
        wildcard_hosts,
        host_aliases,
        wildcard_host_aliases,
        default_nameservers,
        proxy_server_nameservers,
        proxy_server_policies,
        direct_nameservers,
        direct_nameserver_follow_policy: cfg.direct_nameserver_follow_policy,
        nameservers,
        fallbacks,
        policies,
        fallback_geoip: cfg.fallback_filter.geoip,
        fallback_geoip_code: if cfg.fallback_filter.geoip_code.is_empty() {
            "CN".to_string()
        } else {
            cfg.fallback_filter.geoip_code.clone()
        },
        fallback_cidrs,
        fallback_domains: cfg
            .fallback_filter
            .domain
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect(),
    })
}

pub struct DnsResolver {
    pub ipv6: bool,
    cfg: RwLock<Arc<DnsMutableConfig>>,
    geo: Arc<GeoDatabase>,
    pub fakeip: Arc<FakeIpPool>,
    rule_sets: RwLock<Option<Arc<dyn RuleSetLookup>>>,
    detour_dialer: RwLock<Option<Weak<dyn DnsDetourDialer>>>,
    self_weak: RwLock<Weak<Self>>,
    cache: Mutex<LruCache<String, CacheEntry>>,
    upstream_health: Mutex<HashMap<String, UpstreamHealth>>,
    inflight: Mutex<HashMap<String, tokio::sync::watch::Receiver<Option<FlightResult>>>>,
    doh_h2_pool: Mutex<HashMap<String, PooledDohH2>>,
    history: Mutex<DnsHistoryState>,
    tls_config: Arc<rustls::ClientConfig>,
    doh_tls_config: Arc<rustls::ClientConfig>,
}

impl DnsResolver {
    pub fn new(
        cfg: &DnsConfig,
        raw_hosts: &HashMap<String, StringOrVec>,
        geo: Arc<GeoDatabase>,
        store_fake_ip: bool,
    ) -> Arc<Self> {
        crate::init_crypto_provider();
        let tls_config = crate::transport::tls::build_rustls_client_config(
            &crate::transport::tls::TlsOptions {
                sni: String::new(),
                alpn: Vec::new(),
                skip_cert_verify: false,
            },
        );
        let doh_tls_config = crate::transport::tls::build_rustls_client_config(
            &crate::transport::tls::TlsOptions {
                sni: String::new(),
                alpn: vec!["h2".to_string(), "http/1.1".to_string()],
                skip_cert_verify: false,
            },
        );

        let mutable_cfg = build_mutable_config(cfg, raw_hosts);

        let fake_enabled = cfg.enable && cfg.enhanced_mode.eq_ignore_ascii_case("fake-ip");
        let fake_store = if store_fake_ip {
            Some(geo.workdir().join("fake-ip-cache.json"))
        } else {
            None
        };
        let fakeip = Arc::new(FakeIpPool::new(
            fake_enabled,
            &cfg.fake_ip_range,
            if cfg.ipv6 && !cfg.fake_ip_range6.is_empty() {
                Some(cfg.fake_ip_range6.as_str())
            } else {
                None
            },
            &cfg.fake_ip_filter_mode,
            cfg.fake_ip_filter.clone(),
            geo.clone(),
            fake_store,
        ));

        let resolver = Arc::new(Self {
            ipv6: cfg.ipv6,
            cfg: RwLock::new(mutable_cfg),
            geo,
            fakeip,
            rule_sets: RwLock::new(None),
            detour_dialer: RwLock::new(None),
            self_weak: RwLock::new(Weak::new()),
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap())),
            upstream_health: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
            doh_h2_pool: Mutex::new(HashMap::new()),
            history: Mutex::new(DnsHistoryState::default()),
            tls_config,
            doh_tls_config,
        });
        *resolver.self_weak.write() = Arc::downgrade(&resolver);
        resolver
    }

    pub fn reload_from_config(&self, cfg: &DnsConfig, raw_hosts: &HashMap<String, StringOrVec>) {
        let next = build_mutable_config(cfg, raw_hosts);
        *self.cfg.write() = next;
        self.flush_cache();
    }

    #[inline]
    pub fn is_ipv6(&self) -> bool {
        self.cfg.read().ipv6
    }

    pub fn set_rule_sets(&self, rule_sets: Option<Arc<dyn RuleSetLookup>>) {
        self.fakeip.set_rule_sets(rule_sets.clone());
        *self.rule_sets.write() = rule_sets;
    }

    pub fn set_detour_dialer(&self, dialer: Weak<dyn DnsDetourDialer>) {
        *self.detour_dialer.write() = Some(dialer);
    }

    fn detour_dialer(&self) -> Option<Arc<dyn DnsDetourDialer>> {
        self.detour_dialer.read().as_ref().and_then(Weak::upgrade)
    }

    pub fn lookup_cached_ips_any(&self, host: &str) -> Vec<IpAddr> {
        let mut out = Vec::new();
        if let Some(ips) = self.lookup_hosts(host) {
            for ip in ips {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() {
            return out;
        }
        let now = Instant::now();
        let mut cache = self.cache.lock();
        for key in [h.clone(), format!("direct:{h}"), format!("proxy:{h}")] {
            if let Some(entry) = cache.get(&key) {
                if entry.expires_at > now {
                    for &ip in &entry.ips {
                        if !out.contains(&ip) {
                            out.push(ip);
                        }
                    }
                }
            }
        }
        out
    }

    pub fn flush_cache(&self) {
        self.cache.lock().clear();
        self.upstream_health.lock().clear();
        self.doh_h2_pool.lock().clear();
    }

    fn acquire_flight(&self, key: &str) -> FlightSlot<'_> {
        let mut map = self.inflight.lock();
        if let Some(rx) = map.get(key) {
            return FlightSlot::Follower(rx.clone());
        }
        let (tx, rx) = tokio::sync::watch::channel(None);
        map.insert(key.to_string(), rx);
        FlightSlot::Leader(FlightGuard {
            map: &self.inflight,
            key: key.to_string(),
            tx: Some(tx),
        })
    }

    fn order_servers(&self, servers: &[DnsServerSpec]) -> Vec<DnsServerSpec> {
        if servers.len() <= 1 {
            return servers.to_vec();
        }
        let now = Instant::now();
        let health = self.upstream_health.lock();
        let mut keyed: Vec<(bool, u32, usize)> = servers
            .iter()
            .enumerate()
            .map(|(idx, srv)| {
                let (in_cooldown, score_ms) = if let Some(h) = health.get(&srv.raw) {
                    let cd = h.cooldown_until.is_some_and(|t| t > now);
                    let base = h.ewma_rtt_ms.unwrap_or(150);
                    let score = base.saturating_add(h.consecutive_failures.saturating_mul(500));
                    (cd, score)
                } else {
                    (false, 150)
                };
                (in_cooldown, score_ms, idx)
            })
            .collect();
        drop(health);
        keyed.sort_unstable_by_key(|&(cd, score, idx)| (cd, score, idx));
        keyed
            .into_iter()
            .map(|(_, _, idx)| servers[idx].clone())
            .collect()
    }

    fn record_upstream_success(&self, raw: &str, rtt_ms: u32) {
        let clamped = rtt_ms.clamp(1, 10_000);
        let mut health = self.upstream_health.lock();
        if health.len() >= 128 && !health.contains_key(raw) {
            let now = Instant::now();
            health.retain(|_, h| h.cooldown_until.is_some_and(|t| t > now));
        }
        let entry = health.entry(raw.to_string()).or_default();
        entry.consecutive_failures = 0;
        entry.cooldown_until = None;
        entry.ewma_rtt_ms = Some(match entry.ewma_rtt_ms {
            Some(prev) => ((prev as u64 * 3 + clamped as u64) / 4).clamp(1, 10_000) as u32,
            None => clamped,
        });
    }

    fn record_upstream_failure(&self, raw: &str) {
        let mut health = self.upstream_health.lock();
        if health.len() >= 128 && !health.contains_key(raw) {
            let now = Instant::now();
            health.retain(|_, h| h.cooldown_until.is_some_and(|t| t > now));
        }
        let entry = health.entry(raw.to_string()).or_default();
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        let shift = entry.consecutive_failures.min(3).saturating_sub(1);
        let backoff_secs = (10u64 << shift).min(60);
        entry.cooldown_until = Some(Instant::now() + Duration::from_secs(backoff_secs));
        entry.ewma_rtt_ms = Some(entry.ewma_rtt_ms.unwrap_or(1500).max(1500));
    }

    fn note_upstream_slow(&self, raw: &str) {
        let mut health = self.upstream_health.lock();
        let entry = health.entry(raw.to_string()).or_default();
        entry.ewma_rtt_ms = Some(entry.ewma_rtt_ms.unwrap_or(400).max(400));
    }

    fn take_pooled_doh_h2(
        &self,
        key: &str,
    ) -> Option<hyper::client::conn::http2::SendRequest<Full<Bytes>>> {
        let now = Instant::now();
        let mut pool = self.doh_h2_pool.lock();
        if let Some(entry) = pool.get_mut(key) {
            if entry.sender.is_closed()
                || now.saturating_duration_since(entry.created_at) > DOH_POOL_MAX_AGE
                || now.saturating_duration_since(entry.last_used) > DOH_POOL_MAX_IDLE
            {
                pool.remove(key);
                return None;
            }
            entry.last_used = now;
            return Some(entry.sender.clone());
        }
        None
    }

    fn put_pooled_doh_h2(
        &self,
        key: String,
        sender: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    ) {
        if sender.is_closed() {
            return;
        }
        let now = Instant::now();
        let mut pool = self.doh_h2_pool.lock();
        pool.retain(|_, e| {
            !e.sender.is_closed()
                && now.saturating_duration_since(e.created_at) <= DOH_POOL_MAX_AGE
                && now.saturating_duration_since(e.last_used) <= DOH_POOL_MAX_IDLE
        });
        if pool.len() >= DOH_POOL_MAX_ENTRIES && !pool.contains_key(&key) {
            if let Some(oldest_key) = pool
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone())
            {
                pool.remove(&oldest_key);
            }
        }
        pool.insert(
            key,
            PooledDohH2 {
                sender,
                created_at: now,
                last_used: now,
            },
        );
    }

    fn evict_pooled_doh_h2(&self, key: &str) {
        self.doh_h2_pool.lock().remove(key);
    }

    pub fn clear_records(&self) {
        self.history.lock().records.clear();
    }

    pub fn records_snapshot(&self) -> DnsRecordsSnapshot {
        let cache_count = self.cache.lock().len();
        let fake_ip_count = self.fakeip.len();
        let h = self.history.lock();
        DnsRecordsSnapshot {
            fake_ip_enabled: self.fakeip.is_enabled(),
            cache_count,
            fake_ip_count,
            total_queries: h.total_queries,
            cache_hits: h.cache_hits,
            fake_ip_hits: h.fake_ip_hits,
            error_count: h.error_count,
            records: h.records.iter().rev().cloned().collect(),
        }
    }

    fn record_query(
        &self,
        domain: &str,
        qtype: &str,
        source: &str,
        answers: Vec<String>,
        upstream: &str,
        latency_ms: u64,
        cached: bool,
    ) {
        let mut h = self.history.lock();
        h.next_id = h.next_id.wrapping_add(1);
        h.total_queries = h.total_queries.saturating_add(1);
        if cached {
            h.cache_hits = h.cache_hits.saturating_add(1);
        }
        if source == "fake-ip" {
            h.fake_ip_hits = h.fake_ip_hits.saturating_add(1);
        }
        if source == "error" {
            h.error_count = h.error_count.saturating_add(1);
        }
        let rec = DnsQueryRecord {
            id: h.next_id,
            time: chrono::Utc::now().to_rfc3339(),
            domain: domain.to_string(),
            qtype: qtype.to_string(),
            source: source.to_string(),
            answers,
            upstream: upstream.to_string(),
            latency_ms,
            cached,
        };
        if h.records.len() >= MAX_DNS_RECORDS {
            h.records.pop_front();
        }
        h.records.push_back(rec);
    }

    fn format_servers_label(servers: &[DnsServerSpec]) -> String {
        match servers.first() {
            Some(first) if servers.len() > 1 => format!("{} (+{})", first.raw, servers.len() - 1),
            Some(first) => first.raw.clone(),
            None => "system".to_string(),
        }
    }

    fn snapshot_cfg(&self) -> Arc<DnsMutableConfig> {
        self.cfg.read().clone()
    }

    fn lookup_hosts_direct_in(cfg: &DnsMutableConfig, d: &str) -> Option<Vec<IpAddr>> {
        if let Some(ips) = cfg.hosts.get(d) {
            return Some(ips.clone());
        }
        for (pat, ips) in &cfg.wildcard_hosts {
            if wildcard_domain_match(pat, d) {
                return Some(ips.clone());
            }
        }
        None
    }

    fn resolve_host_alias_in(cfg: &DnsMutableConfig, domain: &str) -> String {
        let mut cur = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if (cfg.host_aliases.is_empty() && cfg.wildcard_host_aliases.is_empty()) || cur.is_empty() {
            return cur;
        }
        let mut visited: Vec<String> = Vec::with_capacity(6);
        for _ in 0..6 {
            let next = if let Some(exact) = cfg.host_aliases.get(&cur) {
                Some(exact.as_str())
            } else {
                cfg.wildcard_host_aliases.iter().find_map(|(pat, target)| {
                    if wildcard_domain_match(pat, &cur) {
                        Some(target.as_str())
                    } else {
                        None
                    }
                })
            };
            let Some(next_domain) = next else {
                break;
            };
            if next_domain == cur || visited.iter().any(|v| v == next_domain) {
                break;
            }
            visited.push(cur);
            cur = next_domain.to_string();
        }
        cur
    }

    pub fn resolve_host_alias(&self, domain: &str) -> String {
        let cfg = self.snapshot_cfg();
        Self::resolve_host_alias_in(&cfg, domain)
    }

    pub fn lookup_hosts(&self, domain: &str) -> Option<Vec<IpAddr>> {
        let cfg = self.snapshot_cfg();
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(ips) = Self::lookup_hosts_direct_in(&cfg, &d) {
            return Some(ips);
        }
        let canonical = Self::resolve_host_alias_in(&cfg, &d);
        if canonical != d {
            return Self::lookup_hosts_direct_in(&cfg, &canonical);
        }
        None
    }

    fn server_host_equals(srv: &DnsServerSpec, h1: &str, h2: &str) -> bool {
        let srv_host = match &srv.kind {
            UpstreamKind::Udp(h, _)
            | UpstreamKind::Tcp(h, _)
            | UpstreamKind::Tls { host: h, .. }
            | UpstreamKind::Doh { host: h, .. } => h.as_str(),
            UpstreamKind::System => return false,
        };
        let norm = srv_host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.');
        norm.eq_ignore_ascii_case(h1) || norm.eq_ignore_ascii_case(h2)
    }

    /// Resolves proxy server hostnames strictly via `hosts` (with alias chains),
    /// `proxy-server-nameserver-policy`, explicit domain `nameserver-policy`, and
    /// `proxy-server-nameserver` / `default-nameserver` over physical sockets so proxy dialing
    /// can never deadlock.
    pub async fn resolve_proxy_server(&self, host: &str) -> Result<Vec<IpAddr>> {
        let clean_ip = host.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = clean_ip.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if let Some(ips) = self.lookup_hosts(host) {
            self.record_query(
                host,
                "HOST",
                "hosts",
                ips.iter().map(ToString::to_string).collect(),
                "hosts",
                0,
                false,
            );
            return Ok(ips);
        }
        let host_lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let cache_key = format!("proxy:{host_lower}");
        match self.peek_proxy_cached_entry(&cache_key) {
            ProxyCacheLookup::Fresh(ips) => {
                self.record_query(
                    host,
                    "HOST",
                    "cache",
                    ips.iter().map(ToString::to_string).collect(),
                    "proxy-server-cache",
                    0,
                    true,
                );
                return Ok(ips);
            }
            ProxyCacheLookup::Stale(ips) => {
                self.record_query(
                    host,
                    "HOST",
                    "cache",
                    ips.iter().map(ToString::to_string).collect(),
                    "proxy-server-stale",
                    0,
                    true,
                );
                if let Some(this) = self.self_weak.read().upgrade() {
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        let host_owned = host.to_string();
                        let host_lower_owned = host_lower.clone();
                        handle.spawn(async move {
                            let _ = this
                                .resolve_proxy_server_uncached(&host_owned, &host_lower_owned, false)
                                .await;
                        });
                    }
                }
                return Ok(ips);
            }
            ProxyCacheLookup::NxDomain => {
                bail!("cached NXDomain for proxy server {host}");
            }
            ProxyCacheLookup::Miss => {}
        }

        self.resolve_proxy_server_uncached(host, &host_lower, true)
            .await
    }

    async fn resolve_proxy_server_uncached(
        &self,
        host: &str,
        host_lower: &str,
        record_history: bool,
    ) -> Result<Vec<IpAddr>> {
        let cache_key = format!("proxy:{host_lower}");
        for _attempt in 0..2 {
            match self.acquire_flight(&cache_key) {
                FlightSlot::Follower(rx) => {
                    if let Some(res) = wait_for_flight(rx).await {
                        return match res {
                            Ok(outcome) => {
                                if record_history {
                                    self.record_query(
                                        host,
                                        "HOST",
                                        "cache",
                                        outcome.ips.iter().map(ToString::to_string).collect(),
                                        "proxy-server-coalesced",
                                        0,
                                        true,
                                    );
                                }
                                Ok(outcome.ips)
                            }
                            Err(msg) => Err(anyhow!(msg)),
                        };
                    }
                    continue;
                }
                FlightSlot::Leader(guard) => {
                    if let Some((ips, rcode, _)) = self.get_cached_entry(&cache_key) {
                        if !ips.is_empty() {
                            if record_history {
                                self.record_query(
                                    host,
                                    "HOST",
                                    "cache",
                                    ips.iter().map(ToString::to_string).collect(),
                                    "proxy-server-cache",
                                    0,
                                    true,
                                );
                            }
                            guard.complete(Ok(FlightOutcome {
                                ips: ips.clone(),
                                upstream: "proxy-server-cache".to_string(),
                                rcode,
                                ttl: 60,
                            }));
                            return Ok(ips);
                        }
                        if rcode == ResponseCode::NXDomain {
                            let msg = format!("cached NXDomain for proxy server {host}");
                            guard.complete(Err(msg.clone()));
                            bail!(msg);
                        }
                    }

                    let cfg = self.snapshot_cfg();
                    let started = Instant::now();
                    let query_host = Self::resolve_host_alias_in(&cfg, host_lower);

                    let filter_self = |list: &[DnsServerSpec]| -> Vec<DnsServerSpec> {
                        list.iter()
                            .filter(|s| !Self::server_host_equals(s, host_lower, &query_host))
                            .cloned()
                            .collect()
                    };

                    let (chosen_servers, matched_src): (Vec<DnsServerSpec>, &'static str) =
                        if let Some(p) = self
                            .match_policy_in(&cfg.proxy_server_policies, host_lower, true)
                            .or_else(|| {
                                (query_host != host_lower)
                                    .then(|| {
                                        self.match_policy_in(
                                            &cfg.proxy_server_policies,
                                            &query_host,
                                            true,
                                        )
                                    })
                                    .flatten()
                            })
                            .map(filter_self)
                            .filter(|v| !v.is_empty())
                        {
                            (p, "proxy-policy")
                        } else if let Some(p) = self
                            .match_policy_in(&cfg.policies, host_lower, false)
                            .or_else(|| {
                                (query_host != host_lower)
                                    .then(|| self.match_policy_in(&cfg.policies, &query_host, false))
                                    .flatten()
                            })
                            .map(filter_self)
                            .filter(|v| !v.is_empty())
                        {
                            (p, "policy")
                        } else {
                            let fallback = filter_self(&cfg.proxy_server_nameservers);
                            if fallback.is_empty() {
                                (cfg.default_nameservers.clone(), "default")
                            } else {
                                (fallback, "proxy-server")
                            }
                        };

                    let qres = self
                        .query_server_group(&cfg, &query_host, &chosen_servers, true)
                        .await;
                    let (ips, ttl_opt) = match qres {
                        Ok((v, _, ttl)) => (v, ttl),
                        Err(_) => (Vec::new(), None),
                    };
                    let (final_ips, source, upstream, ttl_for_cache) = if ips.is_empty() {
                        match system_lookup(&query_host, cfg.ipv6).await {
                            Ok(v) => (v, "system", "system".to_string(), Some(120)),
                            Err(err) => {
                                if record_history {
                                    self.record_query(
                                        host,
                                        "HOST",
                                        "error",
                                        vec![],
                                        &Self::format_servers_label(&chosen_servers),
                                        started.elapsed().as_millis() as u64,
                                        false,
                                    );
                                }
                                let msg = format!("{err:#}");
                                guard.complete(Err(msg));
                                return Err(err);
                            }
                        }
                    } else {
                        (
                            ips,
                            matched_src,
                            Self::format_servers_label(&chosen_servers),
                            ttl_opt,
                        )
                    };
                    if record_history {
                        self.record_query(
                            host,
                            "HOST",
                            source,
                            final_ips.iter().map(ToString::to_string).collect(),
                            &upstream,
                            started.elapsed().as_millis() as u64,
                            false,
                        );
                    }
                    self.put_cached_with_ttl(
                        cache_key,
                        final_ips.clone(),
                        ResponseCode::NoError,
                        ttl_for_cache,
                    );
                    guard.complete(Ok(FlightOutcome {
                        ips: final_ips.clone(),
                        upstream,
                        rcode: ResponseCode::NoError,
                        ttl: ttl_for_cache.unwrap_or(60),
                    }));
                    return Ok(final_ips);
                }
            }
        }
        bail!("proxy server DNS lookup interrupted for {host}")
    }

    /// Resolves direct outbound destinations using `direct-nameserver` / policy / system.
    pub async fn resolve_direct(&self, host: &str) -> Result<Vec<IpAddr>> {
        let clean_ip = host.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = clean_ip.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if let Some(ips) = self.lookup_hosts(host) {
            self.record_query(
                host,
                "HOST",
                "hosts",
                ips.iter().map(ToString::to_string).collect(),
                "hosts",
                0,
                false,
            );
            return Ok(ips);
        }
        let host_lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let cache_key = format!("direct:{host_lower}");
        if let Some((ips, rcode, _)) = self.get_cached_entry(&cache_key) {
            if !ips.is_empty() {
                self.record_query(
                    host,
                    "HOST",
                    "cache",
                    ips.iter().map(ToString::to_string).collect(),
                    "direct-cache",
                    0,
                    true,
                );
                return Ok(ips);
            }
            if rcode == ResponseCode::NXDomain {
                bail!("cached NXDomain for direct host {host}");
            }
        }
        for _attempt in 0..2 {
            match self.acquire_flight(&cache_key) {
                FlightSlot::Follower(rx) => {
                    if let Some(res) = wait_for_flight(rx).await {
                        return match res {
                            Ok(outcome) => {
                                self.record_query(
                                    host,
                                    "HOST",
                                    "cache",
                                    outcome.ips.iter().map(ToString::to_string).collect(),
                                    "direct-coalesced",
                                    0,
                                    true,
                                );
                                Ok(outcome.ips)
                            }
                            Err(msg) => Err(anyhow!(msg)),
                        };
                    }
                    continue;
                }
                FlightSlot::Leader(guard) => {
                    if let Some((ips, rcode, _)) = self.get_cached_entry(&cache_key) {
                        if !ips.is_empty() {
                            self.record_query(
                                host,
                                "HOST",
                                "cache",
                                ips.iter().map(ToString::to_string).collect(),
                                "direct-cache",
                                0,
                                true,
                            );
                            guard.complete(Ok(FlightOutcome {
                                ips: ips.clone(),
                                upstream: "direct-cache".to_string(),
                                rcode,
                                ttl: 60,
                            }));
                            return Ok(ips);
                        }
                        if rcode == ResponseCode::NXDomain {
                            let msg = format!("cached NXDomain for direct host {host}");
                            guard.complete(Err(msg.clone()));
                            bail!(msg);
                        }
                    }

                    let cfg = self.snapshot_cfg();
                    let started = Instant::now();
                    let query_host = Self::resolve_host_alias_in(&cfg, &host_lower);
                    let (direct_servers, direct_src) = if cfg.direct_nameserver_follow_policy {
                        if let Some(policy) = self
                            .match_policy_in(&cfg.policies, &host_lower, true)
                            .or_else(|| {
                                (query_host != host_lower)
                                    .then(|| self.match_policy_in(&cfg.policies, &query_host, true))
                                    .flatten()
                            })
                        {
                            (policy, "policy")
                        } else {
                            (cfg.direct_nameservers.as_slice(), "direct")
                        }
                    } else {
                        (cfg.direct_nameservers.as_slice(), "direct")
                    };
                    let (ips, source, upstream, ttl_for_cache) = match self
                        .query_server_group(&cfg, &query_host, direct_servers, false)
                        .await
                    {
                        Ok((v, _, ttl)) if !v.is_empty() => (
                            v,
                            direct_src,
                            Self::format_servers_label(direct_servers),
                            ttl,
                        ),
                        _ => match system_lookup(&query_host, cfg.ipv6).await {
                            Ok(v) => (v, "system", "system".to_string(), Some(120)),
                            Err(err) => {
                                self.record_query(
                                    host,
                                    "HOST",
                                    "error",
                                    vec![],
                                    &Self::format_servers_label(direct_servers),
                                    started.elapsed().as_millis() as u64,
                                    false,
                                );
                                let msg = format!("{err:#}");
                                guard.complete(Err(msg));
                                return Err(err);
                            }
                        },
                    };
                    self.record_query(
                        host,
                        "HOST",
                        source,
                        ips.iter().map(ToString::to_string).collect(),
                        &upstream,
                        started.elapsed().as_millis() as u64,
                        false,
                    );
                    self.put_cached_with_ttl(
                        cache_key,
                        ips.clone(),
                        ResponseCode::NoError,
                        ttl_for_cache,
                    );
                    guard.complete(Ok(FlightOutcome {
                        ips: ips.clone(),
                        upstream,
                        rcode: ResponseCode::NoError,
                        ttl: ttl_for_cache.unwrap_or(60),
                    }));
                    return Ok(ips);
                }
            }
        }
        bail!("direct DNS lookup interrupted for {host}")
    }

    /// Full split-DNS resolution (hosts -> nameserver-policy -> nameserver + fallback-filter).
    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        let h = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if let Ok(ip) = h.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let cfg = self.snapshot_cfg();
        let started = Instant::now();
        match self.resolve_with_meta(&cfg, &h).await {
            Ok((ips, source, upstream, cached, rcode, _ttl)) => {
                if ips.is_empty() {
                    self.record_query(
                        &h,
                        "HOST",
                        source,
                        vec![],
                        &upstream,
                        if cached { 0 } else { started.elapsed().as_millis() as u64 },
                        cached,
                    );
                    bail!("dns returned no IP answers for {h} ({rcode})");
                }
                self.record_query(
                    &h,
                    "HOST",
                    source,
                    ips.iter().map(ToString::to_string).collect(),
                    &upstream,
                    if cached { 0 } else { started.elapsed().as_millis() as u64 },
                    cached,
                );
                Ok(ips)
            }
            Err(err) => {
                self.record_query(
                    &h,
                    "HOST",
                    "error",
                    vec![],
                    &Self::format_servers_label(&cfg.nameservers),
                    started.elapsed().as_millis() as u64,
                    false,
                );
                Err(err)
            }
        }
    }

    async fn resolve_with_meta(
        &self,
        cfg: &DnsMutableConfig,
        h: &str,
    ) -> Result<(Vec<IpAddr>, &'static str, String, bool, ResponseCode, u32)> {
        if let Some(ips) = Self::lookup_hosts_direct_in(cfg, h).or_else(|| {
            let alias = Self::resolve_host_alias_in(cfg, h);
            (alias != h)
                .then(|| Self::lookup_hosts_direct_in(cfg, &alias))
                .flatten()
        }) {
            return Ok((ips, "hosts", "hosts".to_string(), false, ResponseCode::NoError, 60));
        }
        if let Some((ips, rcode, rem_ttl)) = self.get_cached_entry(h) {
            return Ok((ips, "cache", "cache".to_string(), true, rcode, rem_ttl));
        }

        let flight_key = format!("std:{h}");
        for _attempt in 0..2 {
            match self.acquire_flight(&flight_key) {
                FlightSlot::Follower(rx) => {
                    if let Some(res) = wait_for_flight(rx).await {
                        return match res {
                            Ok(o) => Ok((o.ips, "cache", o.upstream, true, o.rcode, o.ttl)),
                            Err(msg) => Err(anyhow!(msg)),
                        };
                    }
                    continue;
                }
                FlightSlot::Leader(guard) => {
                    if let Some((ips, rcode, rem_ttl)) = self.get_cached_entry(h) {
                        guard.complete(Ok(FlightOutcome {
                            ips: ips.clone(),
                            upstream: "cache".to_string(),
                            rcode,
                            ttl: rem_ttl,
                        }));
                        return Ok((ips, "cache", "cache".to_string(), true, rcode, rem_ttl));
                    }
                    let res = self.resolve_with_meta_uncached(cfg, h).await;
                    match &res {
                        Ok((ips, _source, upstream, _cached, rcode, ttl)) => {
                            guard.complete(Ok(FlightOutcome {
                                ips: ips.clone(),
                                upstream: upstream.clone(),
                                rcode: *rcode,
                                ttl: *ttl,
                            }));
                        }
                        Err(e) => {
                            guard.complete(Err(format!("{e:#}")));
                        }
                    }
                    return res;
                }
            }
        }
        bail!("DNS resolution interrupted for {h}")
    }

    async fn resolve_with_meta_uncached(
        &self,
        cfg: &DnsMutableConfig,
        h: &str,
    ) -> Result<(Vec<IpAddr>, &'static str, String, bool, ResponseCode, u32)> {
        let query_host = Self::resolve_host_alias_in(cfg, h);

        // Check nameserver-policy first
        if let Some(policy_servers) = self
            .match_policy_in(&cfg.policies, h, true)
            .or_else(|| {
                (query_host != h)
                    .then(|| self.match_policy_in(&cfg.policies, &query_host, true))
                    .flatten()
            })
        {
            if let Ok((ips, rcode, ttl)) = self
                .query_server_group(cfg, &query_host, policy_servers, false)
                .await
            {
                if !ips.is_empty() {
                    self.put_cached_with_ttl(h.to_string(), ips.clone(), rcode, ttl);
                    return Ok((
                        ips,
                        "policy",
                        Self::format_servers_label(policy_servers),
                        false,
                        rcode,
                        ttl.unwrap_or(60),
                    ));
                }
                if rcode == ResponseCode::NXDomain || rcode == ResponseCode::NoError {
                    if rcode == ResponseCode::NXDomain {
                        self.put_cached_with_ttl(h.to_string(), Vec::new(), rcode, Some(10));
                    }
                    return Ok((
                        Vec::new(),
                        "policy",
                        Self::format_servers_label(policy_servers),
                        false,
                        rcode,
                        ttl.unwrap_or(10),
                    ));
                }
            }
        }

        let mut primary_empty_rcode: Option<ResponseCode> = None;
        let primary = self
            .query_server_group(cfg, &query_host, &cfg.nameservers, false)
            .await;
        if let Ok((ips, rcode, ttl)) = primary {
            if !ips.is_empty() {
                if cfg.fallbacks.is_empty() || !self.should_use_fallback(cfg, &query_host, &ips) {
                    self.put_cached_with_ttl(h.to_string(), ips.clone(), rcode, ttl);
                    return Ok((
                        ips,
                        "nameserver",
                        Self::format_servers_label(&cfg.nameservers),
                        false,
                        rcode,
                        ttl.unwrap_or(60),
                    ));
                }
                if let Ok((fb_ips, fb_rcode, fb_ttl)) = self
                    .query_server_group(cfg, &query_host, &cfg.fallbacks, false)
                    .await
                {
                    if !fb_ips.is_empty() {
                        self.put_cached_with_ttl(h.to_string(), fb_ips.clone(), fb_rcode, fb_ttl);
                        return Ok((
                            fb_ips,
                            "fallback",
                            Self::format_servers_label(&cfg.fallbacks),
                            false,
                            fb_rcode,
                            fb_ttl.unwrap_or(60),
                        ));
                    }
                }
                self.put_cached_with_ttl(h.to_string(), ips.clone(), rcode, ttl.or(Some(60)));
                return Ok((
                    ips,
                    "nameserver",
                    Self::format_servers_label(&cfg.nameservers),
                    false,
                    rcode,
                    ttl.unwrap_or(60),
                ));
            }
            if rcode == ResponseCode::NXDomain || rcode == ResponseCode::NoError {
                if cfg.fallbacks.is_empty() {
                    if rcode == ResponseCode::NXDomain {
                        self.put_cached_with_ttl(h.to_string(), Vec::new(), rcode, Some(10));
                    }
                    return Ok((
                        Vec::new(),
                        "nameserver",
                        Self::format_servers_label(&cfg.nameservers),
                        false,
                        rcode,
                        ttl.unwrap_or(10),
                    ));
                }
                primary_empty_rcode = Some(rcode);
            }
        }

        if !cfg.fallbacks.is_empty() {
            if let Ok((fb_ips, fb_rcode, fb_ttl)) = self
                .query_server_group(cfg, &query_host, &cfg.fallbacks, false)
                .await
            {
                if !fb_ips.is_empty() {
                    self.put_cached_with_ttl(h.to_string(), fb_ips.clone(), fb_rcode, fb_ttl);
                    return Ok((
                        fb_ips,
                        "fallback",
                        Self::format_servers_label(&cfg.fallbacks),
                        false,
                        fb_rcode,
                        fb_ttl.unwrap_or(60),
                    ));
                }
                if fb_rcode == ResponseCode::NXDomain || fb_rcode == ResponseCode::NoError {
                    if fb_rcode == ResponseCode::NXDomain {
                        self.put_cached_with_ttl(h.to_string(), Vec::new(), fb_rcode, Some(10));
                    }
                    return Ok((
                        Vec::new(),
                        "fallback",
                        Self::format_servers_label(&cfg.fallbacks),
                        false,
                        fb_rcode,
                        fb_ttl.unwrap_or(10),
                    ));
                }
            }
        }

        // Preserve authoritative NXDomain / NODATA from primary if fallbacks failed
        if let Some(rcode) = primary_empty_rcode {
            if rcode == ResponseCode::NXDomain {
                self.put_cached_with_ttl(h.to_string(), Vec::new(), rcode, Some(10));
            }
            return Ok((
                Vec::new(),
                "nameserver",
                Self::format_servers_label(&cfg.nameservers),
                false,
                rcode,
                10,
            ));
        }

        let sys = system_lookup(&query_host, cfg.ipv6).await?;
        self.put_cached_with_ttl(h.to_string(), sys.clone(), ResponseCode::NoError, Some(60));
        Ok((sys, "system", "system".to_string(), false, ResponseCode::NoError, 60))
    }

    /// Handles a raw RFC 1035 DNS wire query (used by Phase 2 TUN `dns-hijack` and standalone DNS listener).
    pub async fn handle_dns_packet(&self, wire_req: &[u8]) -> Result<Vec<u8>> {
        let started = Instant::now();
        let req = Message::from_vec(wire_req)?;
        if req.message_type() != MessageType::Query {
            bail!("ignoring incoming DNS response packet (QR=1)");
        }
        let cfg = self.snapshot_cfg();
        let mut resp = Message::new();
        resp.set_id(req.id());
        resp.set_message_type(MessageType::Response);
        resp.set_op_code(OpCode::Query);
        resp.set_recursion_desired(req.recursion_desired());
        resp.set_recursion_available(true);

        let Some(q) = req.queries().first().cloned() else {
            resp.set_response_code(ResponseCode::FormErr);
            return Ok(resp.to_vec()?);
        };
        resp.add_query(q.clone());

        let qname = q.name().to_utf8();
        let domain = qname.trim_end_matches('.');
        let qtype = q.query_type();
        let qtype_str = qtype.to_string();

        // Respect static `hosts:` entries BEFORE Fake-IP allocation so user-configured hosts
        // mappings are never shadowed by synthetic 198.18.x.x Fake-IPs.
        let hosts_hit = self.lookup_hosts(domain);
        if let Some(ref host_ips) = hosts_hit {
            if matches!(qtype, RecordType::A | RecordType::AAAA) {
                let mut matched_answers = Vec::new();
                for &ip in host_ips {
                    match (qtype, ip) {
                        (RecordType::A, IpAddr::V4(v4)) => {
                            matched_answers.push(v4.to_string());
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::A(A(v4)),
                            ));
                        }
                        (RecordType::AAAA, IpAddr::V6(v6)) => {
                            matched_answers.push(v6.to_string());
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::AAAA(AAAA(v6)),
                            ));
                        }
                        _ => {}
                    }
                }
                self.record_query(
                    domain,
                    &qtype_str,
                    "hosts",
                    matched_answers,
                    "hosts",
                    0,
                    false,
                );
                resp.set_response_code(ResponseCode::NoError);
                return Ok(resp.to_vec()?);
            }
        }

        // Check Fake-IP pool for A / AAAA when Fake-IP is active (and not overridden by `hosts:`)
        if hosts_hit.is_none()
            && self.fakeip.is_enabled()
            && matches!(qtype, RecordType::A | RecordType::AAAA)
        {
            if self.fakeip.should_fake(domain) {
                match qtype {
                    RecordType::A => {
                        let fake = self.fakeip.allocate_v4(domain);
                        crate::klog_debug!("[DNS] Fake-IP {domain} -> {fake}");
                        self.record_query(
                            domain,
                            &qtype_str,
                            "fake-ip",
                            vec![fake.to_string()],
                            "fake-ip",
                            0,
                            false,
                        );
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            1,
                            RData::A(A(fake)),
                        ));
                        return Ok(resp.to_vec()?);
                    }
                    RecordType::AAAA => {
                        let mut ans = Vec::new();
                        if let Some(fake6) = self.fakeip.allocate_v6(domain) {
                            crate::klog_debug!("[DNS] Fake-IP {domain} -> {fake6}");
                            ans.push(fake6.to_string());
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                1,
                                RData::AAAA(AAAA(fake6)),
                            ));
                        }
                        self.record_query(domain, &qtype_str, "fake-ip", ans, "fake-ip", 0, false);
                        return Ok(resp.to_vec()?);
                    }
                    _ => {}
                }
            }
        }

        // Suppress HTTPS/SVCB records for Fake-IP domains so browsers don't bypass Fake-IP via ECH/IP hints
        if hosts_hit.is_none()
            && self.fakeip.is_enabled()
            && matches!(qtype, RecordType::HTTPS | RecordType::SVCB)
            && self.fakeip.should_fake(domain)
        {
            self.record_query(domain, &qtype_str, "suppressed", vec![], "fake-ip", 0, false);
            resp.set_response_code(ResponseCode::NoError);
            return Ok(resp.to_vec()?);
        }

        match qtype {
            RecordType::A | RecordType::AAAA => {
                let h = domain.trim().to_ascii_lowercase();
                match self.resolve_with_meta(&cfg, &h).await {
                    Ok((ips, source, upstream, cached, rcode, ttl)) => {
                        crate::klog_debug!("[DNS] {domain} ({qtype}) -> {ips:?} ({rcode})");
                        let ans_ttl = ttl.clamp(1, 3600);
                        let mut matched_answers = Vec::new();
                        for ip in ips {
                            match (qtype, ip) {
                                (RecordType::A, IpAddr::V4(v4)) => {
                                    matched_answers.push(v4.to_string());
                                    resp.add_answer(Record::from_rdata(
                                        q.name().clone(),
                                        ans_ttl,
                                        RData::A(A(v4)),
                                    ));
                                }
                                (RecordType::AAAA, IpAddr::V6(v6)) => {
                                    matched_answers.push(v6.to_string());
                                    resp.add_answer(Record::from_rdata(
                                        q.name().clone(),
                                        ans_ttl,
                                        RData::AAAA(AAAA(v6)),
                                    ));
                                }
                                _ => {}
                            }
                        }
                        self.record_query(
                            domain,
                            &qtype_str,
                            source,
                            matched_answers,
                            &upstream,
                            if cached { 0 } else { started.elapsed().as_millis() as u64 },
                            cached,
                        );
                        resp.set_response_code(rcode);
                    }
                    Err(err) => {
                        crate::klog_warn!("[DNS] resolve {domain} ({qtype}) failed: {err:#}");
                        self.record_query(
                            domain,
                            &qtype_str,
                            "error",
                            vec![],
                            &Self::format_servers_label(&cfg.nameservers),
                            started.elapsed().as_millis() as u64,
                            false,
                        );
                        resp.set_response_code(ResponseCode::ServFail);
                    }
                }
                Ok(resp.to_vec()?)
            }
            _ => {
                // Forward raw DNS query to upstream using a randomized txid, validate response,
                // and rewrite response txid back to the original client query ID.
                let mut fwd_req = wire_req.to_vec();
                let fwd_id = rand::random::<u16>();
                if fwd_req.len() >= 2 {
                    fwd_req[0..2].copy_from_slice(&fwd_id.to_be_bytes());
                }
                let servers = self
                    .match_policy_in(&cfg.policies, &domain.to_ascii_lowercase(), true)
                    .unwrap_or(&cfg.nameservers);
                if let Some((mut raw_resp, parsed, winner_raw)) =
                    self.exchange_wire_group(&cfg, servers, &fwd_req, false).await
                {
                    let ans: Vec<String> = parsed
                        .answers()
                        .iter()
                        .filter_map(|r| r.data().map(|d| d.to_string()))
                        .take(4)
                        .collect();
                    if raw_resp.len() >= 2 {
                        raw_resp[0..2].copy_from_slice(&req.id().to_be_bytes());
                    }
                    self.record_query(
                        domain,
                        &qtype_str,
                        "nameserver",
                        ans,
                        &winner_raw,
                        started.elapsed().as_millis() as u64,
                        false,
                    );
                    return Ok(raw_resp);
                }
                self.record_query(
                    domain,
                    &qtype_str,
                    "error",
                    vec![],
                    &Self::format_servers_label(servers),
                    started.elapsed().as_millis() as u64,
                    false,
                );
                resp.set_response_code(ResponseCode::ServFail);
                Ok(resp.to_vec()?)
            }
        }
    }

    fn match_policy_in<'a>(
        &self,
        list: &'a [PolicyEntry],
        domain: &str,
        allow_geo_and_ruleset: bool,
    ) -> Option<&'a [DnsServerSpec]> {
        for p in list {
            for m in &p.matchers {
                if let Some(gs) = m.strip_prefix("geosite:") {
                    if allow_geo_and_ruleset && self.geo.match_geosite(gs, domain) {
                        return Some(&p.servers);
                    }
                } else if let Some(rs) = m.strip_prefix("rule-set:") {
                    if allow_geo_and_ruleset {
                        if let Some(lookup) = self.rule_sets.read().as_ref() {
                            let meta = Metadata::from_target(
                                Network::Tcp,
                                "DNS",
                                None,
                                TargetAddr::Domain(domain.to_string(), 0),
                            );
                            if lookup.matches_rule_set_pre_dns(rs.trim(), &meta) == Some(true) {
                                return Some(&p.servers);
                            }
                        }
                    }
                } else if !allow_geo_and_ruleset && (m == "*" || m == "+.*" || m == ".*") {
                    continue;
                } else if wildcard_domain_match(m, domain) {
                    return Some(&p.servers);
                }
            }
        }
        None
    }

    fn should_use_fallback(&self, cfg: &DnsMutableConfig, domain: &str, ips: &[IpAddr]) -> bool {
        for pat in &cfg.fallback_domains {
            if wildcard_domain_match(pat, domain) {
                return true;
            }
        }
        for &ip in ips {
            if cfg.fallback_cidrs.iter().any(|c| c.contains(&ip)) {
                return true;
            }
            if cfg.fallback_geoip && !self.geo.match_geoip(&cfg.fallback_geoip_code, ip) {
                return true;
            }
        }
        false
    }

    fn get_cached_entry(&self, key: &str) -> Option<(Vec<IpAddr>, ResponseCode, u32)> {
        let mut cache = self.cache.lock();
        if let Some(entry) = cache.get(key) {
            let now = Instant::now();
            if entry.expires_at > now {
                let rem = entry
                    .expires_at
                    .saturating_duration_since(now)
                    .as_secs()
                    .clamp(1, 3600) as u32;
                return Some((entry.ips.clone(), entry.rcode, rem));
            }
            if entry.stale_until <= now {
                cache.pop(key);
            }
        }
        None
    }

    fn peek_proxy_cached_entry(&self, key: &str) -> ProxyCacheLookup {
        let mut cache = self.cache.lock();
        if let Some(entry) = cache.get(key) {
            let now = Instant::now();
            if entry.expires_at > now {
                if !entry.ips.is_empty() {
                    return ProxyCacheLookup::Fresh(entry.ips.clone());
                }
                if entry.rcode == ResponseCode::NXDomain {
                    return ProxyCacheLookup::NxDomain;
                }
                return ProxyCacheLookup::Miss;
            }
            if entry.stale_until > now && !entry.ips.is_empty() {
                return ProxyCacheLookup::Stale(entry.ips.clone());
            }
            cache.pop(key);
        }
        ProxyCacheLookup::Miss
    }

    fn put_cached_with_ttl(
        &self,
        key: String,
        ips: Vec<IpAddr>,
        rcode: ResponseCode,
        ttl_secs: Option<u32>,
    ) {
        if ttl_secs == Some(0) {
            // Respect RFC 1035 TTL == 0 (never cache)
            return;
        }
        let secs = if ips.is_empty() {
            if rcode == ResponseCode::NXDomain {
                ttl_secs.map(|t| (t as u64).clamp(1, 30)).unwrap_or(10)
            } else {
                return;
            }
        } else {
            ttl_secs.map(|t| (t as u64).clamp(1, 3600)).unwrap_or(120)
        };
        let now = Instant::now();
        let expires_at = now + Duration::from_secs(secs);
        let stale_until = if !ips.is_empty() && rcode == ResponseCode::NoError && secs >= 30 {
            expires_at + Duration::from_secs(300)
        } else {
            expires_at
        };
        self.cache.lock().put(
            key,
            CacheEntry {
                ips,
                rcode,
                expires_at,
                stale_until,
            },
        );
    }

    async fn exchange_wire_group(
        &self,
        cfg: &DnsMutableConfig,
        servers: &[DnsServerSpec],
        wire_req: &[u8],
        is_bootstrap: bool,
    ) -> Option<(Vec<u8>, Message, String)> {
        let ordered = self.order_servers(servers);
        if ordered.is_empty() {
            return None;
        }
        if ordered.len() == 1 {
            let srv = &ordered[0];
            let started = Instant::now();
            match self.exchange_wire_single(cfg, srv, wire_req, is_bootstrap).await {
                Ok(raw_resp) => {
                    if let Ok(parsed) = validate_dns_response_bytes(wire_req, &raw_resp) {
                        self.record_upstream_success(
                            &srv.raw,
                            started.elapsed().as_millis().clamp(1, 10_000) as u32,
                        );
                        return Some((raw_resp, parsed, srv.raw.clone()));
                    }
                    self.record_upstream_failure(&srv.raw);
                }
                Err(_) => self.record_upstream_failure(&srv.raw),
            }
            return None;
        }

        let make_fut = |idx: usize| {
            let srv = &ordered[idx];
            async move {
                let started = Instant::now();
                let res = self
                    .exchange_wire_single(cfg, srv, wire_req, is_bootstrap)
                    .await
                    .and_then(|raw_resp| {
                        let parsed = validate_dns_response_bytes(wire_req, &raw_resp)?;
                        Ok((raw_resp, parsed))
                    });
                (idx, started, res)
            }
        };

        let mut in_flight = FuturesUnordered::new();
        let mut pending_indices = Vec::with_capacity(DNS_RACE_MAX_IN_FLIGHT);
        let mut next_idx = 1usize;
        pending_indices.push(0);
        in_flight.push(make_fut(0));

        let stagger_sleep = tokio::time::sleep(DNS_RACE_STAGGER);
        tokio::pin!(stagger_sleep);

        loop {
            let can_launch_more = next_idx < ordered.len() && in_flight.len() < DNS_RACE_MAX_IN_FLIGHT;
            tokio::select! {
                maybe_done = in_flight.next() => {
                    let Some((idx, started, res)) = maybe_done else {
                        break;
                    };
                    pending_indices.retain(|&p| p != idx);
                    match res {
                        Ok((raw_resp, parsed)) => {
                            self.record_upstream_success(
                                &ordered[idx].raw,
                                started.elapsed().as_millis().clamp(1, 10_000) as u32,
                            );
                            return Some((raw_resp, parsed, ordered[idx].raw.clone()));
                        }
                        Err(_) => {
                            self.record_upstream_failure(&ordered[idx].raw);
                            if next_idx < ordered.len() && in_flight.len() < DNS_RACE_MAX_IN_FLIGHT {
                                let launch_idx = next_idx;
                                next_idx += 1;
                                pending_indices.push(launch_idx);
                                in_flight.push(make_fut(launch_idx));
                                stagger_sleep
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + DNS_RACE_STAGGER);
                            }
                        }
                    }
                }
                _ = &mut stagger_sleep, if can_launch_more => {
                    for &slow_idx in &pending_indices {
                        self.note_upstream_slow(&ordered[slow_idx].raw);
                    }
                    let launch_idx = next_idx;
                    next_idx += 1;
                    pending_indices.push(launch_idx);
                    in_flight.push(make_fut(launch_idx));
                    stagger_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + DNS_RACE_STAGGER);
                }
            }
        }
        None
    }

    async fn query_server_group(
        &self,
        cfg: &DnsMutableConfig,
        host: &str,
        servers: &[DnsServerSpec],
        is_bootstrap: bool,
    ) -> Result<(Vec<IpAddr>, ResponseCode, Option<u32>)> {
        if servers.is_empty() {
            return system_lookup(host, cfg.ipv6)
                .await
                .map(|ips| (ips, ResponseCode::NoError, Some(60)));
        }
        let ordered = self.order_servers(servers);
        if ordered.len() == 1 {
            let srv = &ordered[0];
            let started = Instant::now();
            return match self.query_single_server(cfg, host, srv, is_bootstrap).await {
                Ok(ok) => {
                    self.record_upstream_success(
                        &srv.raw,
                        started.elapsed().as_millis().clamp(1, 10_000) as u32,
                    );
                    Ok(ok)
                }
                Err(e) => {
                    self.record_upstream_failure(&srv.raw);
                    Err(e)
                }
            };
        }

        let make_fut = |idx: usize| {
            let srv = &ordered[idx];
            async move {
                let started = Instant::now();
                let res = self.query_single_server(cfg, host, srv, is_bootstrap).await;
                (idx, started, res)
            }
        };

        let mut last_err = anyhow!("no dns servers succeeded");
        let mut authoritative_empty: Option<(ResponseCode, Option<u32>)> = None;
        let mut in_flight = FuturesUnordered::new();
        let mut pending_indices = Vec::with_capacity(DNS_RACE_MAX_IN_FLIGHT);
        let mut next_idx = 1usize;
        pending_indices.push(0);
        in_flight.push(make_fut(0));

        let stagger_sleep = tokio::time::sleep(DNS_RACE_STAGGER);
        tokio::pin!(stagger_sleep);

        loop {
            let can_launch_more = next_idx < ordered.len() && in_flight.len() < DNS_RACE_MAX_IN_FLIGHT;
            tokio::select! {
                maybe_done = in_flight.next() => {
                    let Some((idx, started, res)) = maybe_done else {
                        break;
                    };
                    pending_indices.retain(|&p| p != idx);
                    match res {
                        Ok((ips, rcode, ttl)) => {
                            self.record_upstream_success(
                                &ordered[idx].raw,
                                started.elapsed().as_millis().clamp(1, 10_000) as u32,
                            );
                            if !ips.is_empty() {
                                return Ok((ips, rcode, ttl));
                            }
                            if authoritative_empty.is_none() || rcode == ResponseCode::NXDomain {
                                authoritative_empty = Some((rcode, ttl));
                            }
                            if in_flight.is_empty() && next_idx < ordered.len() {
                                let launch_idx = next_idx;
                                next_idx += 1;
                                pending_indices.push(launch_idx);
                                in_flight.push(make_fut(launch_idx));
                                stagger_sleep
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + DNS_RACE_STAGGER);
                            }
                        }
                        Err(e) => {
                            self.record_upstream_failure(&ordered[idx].raw);
                            last_err = e;
                            if next_idx < ordered.len() && in_flight.len() < DNS_RACE_MAX_IN_FLIGHT {
                                let launch_idx = next_idx;
                                next_idx += 1;
                                pending_indices.push(launch_idx);
                                in_flight.push(make_fut(launch_idx));
                                stagger_sleep
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + DNS_RACE_STAGGER);
                            }
                        }
                    }
                }
                _ = &mut stagger_sleep, if can_launch_more => {
                    for &slow_idx in &pending_indices {
                        self.note_upstream_slow(&ordered[slow_idx].raw);
                    }
                    let launch_idx = next_idx;
                    next_idx += 1;
                    pending_indices.push(launch_idx);
                    in_flight.push(make_fut(launch_idx));
                    stagger_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + DNS_RACE_STAGGER);
                }
            }
        }

        if let Some((rcode, ttl)) = authoritative_empty {
            return Ok((Vec::new(), rcode, ttl));
        }
        Err(last_err)
    }

    async fn query_type_with_cname(
        &self,
        cfg: &DnsMutableConfig,
        host: &str,
        rtype: RecordType,
        srv: &DnsServerSpec,
        is_bootstrap: bool,
    ) -> Result<(Vec<IpAddr>, ResponseCode, Option<u32>)> {
        let mut cur_host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut visited = vec![cur_host.clone()];
        let mut min_ttl: Option<u32> = None;

        for _depth in 0..=4 {
            let req = build_dns_query(&cur_host, rtype)?;
            let raw = self.exchange_wire_single(cfg, srv, &req, is_bootstrap).await?;
            let msg = validate_dns_response_bytes(&req, &raw)?;
            let rc = msg.response_code();
            let mut ips = Vec::new();
            let resp_ttl = extract_ips_and_min_ttl_for_type(&msg, rtype, &mut ips);
            min_ttl = merge_min_ttl(min_ttl, resp_ttl);

            if !ips.is_empty() {
                return Ok((ips, ResponseCode::NoError, min_ttl));
            }
            if rc == ResponseCode::NoError {
                if let Some((cname_target, cname_ttl)) = extract_terminal_cname(&msg, &cur_host) {
                    min_ttl = merge_min_ttl(min_ttl, cname_ttl);
                    if !visited.iter().any(|v| v == &cname_target) {
                        visited.push(cname_target.clone());
                        cur_host = cname_target;
                        continue;
                    }
                }
            }
            if rc == ResponseCode::NoError || rc == ResponseCode::NXDomain {
                return Ok((Vec::new(), rc, min_ttl));
            }
            bail!("dns server {} returned response code {rc}", srv.raw);
        }

        Ok((Vec::new(), ResponseCode::NoError, min_ttl))
    }

    async fn query_single_server(
        &self,
        cfg: &DnsMutableConfig,
        host: &str,
        srv: &DnsServerSpec,
        is_bootstrap: bool,
    ) -> Result<(Vec<IpAddr>, ResponseCode, Option<u32>)> {
        if matches!(srv.kind, UpstreamKind::System) {
            return system_lookup(host, cfg.ipv6)
                .await
                .map(|ips| (ips, ResponseCode::NoError, Some(60)));
        }

        if cfg.ipv6 {
            let (res_a, res_aaaa) = tokio::join!(
                self.query_type_with_cname(cfg, host, RecordType::A, srv, is_bootstrap),
                self.query_type_with_cname(cfg, host, RecordType::AAAA, srv, is_bootstrap),
            );
            let mut out = Vec::new();
            let mut got_valid_resp = false;
            let mut last_rcode = ResponseCode::ServFail;
            let mut min_ttl: Option<u32> = None;
            let mut last_err: Option<anyhow::Error> = None;

            for res in [res_a, res_aaaa] {
                match res {
                    Ok((ips, rc, ttl)) => {
                        got_valid_resp = true;
                        if last_rcode != ResponseCode::NoError {
                            last_rcode = rc;
                        }
                        if !ips.is_empty() {
                            min_ttl = merge_min_ttl(min_ttl, ttl);
                        }
                        for ip in ips {
                            if !out.contains(&ip) {
                                out.push(ip);
                            }
                        }
                    }
                    Err(e) => {
                        if last_err.is_none() {
                            last_err = Some(e);
                        }
                    }
                }
            }
            if !out.is_empty() {
                return Ok((out, ResponseCode::NoError, min_ttl));
            }
            if got_valid_resp {
                return Ok((Vec::new(), last_rcode, min_ttl));
            }
            return Err(last_err.unwrap_or_else(|| {
                anyhow!("dns server {} returned no valid response for {host}", srv.raw)
            }));
        }

        self.query_type_with_cname(cfg, host, RecordType::A, srv, is_bootstrap)
            .await
    }

    async fn resolve_bootstrap_host(&self, cfg: &DnsMutableConfig, host: &str) -> Result<IpAddr> {
        let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = clean.parse::<IpAddr>() {
            return Ok(ip);
        }
        if let Some(ips) = self.lookup_hosts(clean) {
            if let Some(&ip) = ips.first() {
                return Ok(ip);
            }
        }
        let cache_key = format!("bootstrap:{}", clean.to_ascii_lowercase());
        if let Some((ips, _, _)) = self.get_cached_entry(&cache_key) {
            if let Some(&ip) = ips.first() {
                return Ok(ip);
            }
        }
        let req_a = build_dns_query(clean, RecordType::A)?;
        let req_aaaa = if cfg.ipv6 {
            Some(build_dns_query(clean, RecordType::AAAA)?)
        } else {
            None
        };
        for srv in &cfg.default_nameservers {
            let mut ips = Vec::new();
            let mut min_ttl: Option<u32> = None;
            let mut queries: Vec<&[u8]> = vec![req_a.as_slice()];
            if let Some(ref q6) = req_aaaa {
                queries.push(q6.as_slice());
            }
            for req in queries {
                let raw_opt = match &srv.kind {
                    UpstreamKind::Udp(h, p) => {
                        match h.trim().trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
                            Ok(ip) => exchange_udp(SocketAddr::new(ip, *p), req).await.ok(),
                            Err(_) => None,
                        }
                    }
                    UpstreamKind::Tcp(h, p) => {
                        match h.trim().trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
                            Ok(ip) => exchange_tcp(SocketAddr::new(ip, *p), req).await.ok(),
                            Err(_) => None,
                        }
                    }
                    UpstreamKind::Tls { host: h, port, sni } => {
                        match h.trim().trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
                            Ok(ip) => {
                                exchange_dot(SocketAddr::new(ip, *port), sni, req, self.tls_config.clone())
                                    .await
                                    .ok()
                            }
                            Err(_) => None,
                        }
                    }
                    UpstreamKind::Doh {
                        host: h,
                        port,
                        path,
                        ..
                    } => {
                        match h.trim().trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
                            Ok(ip) => self
                                .exchange_doh_direct(SocketAddr::new(ip, *port), h, path, req)
                                .await
                                .ok(),
                            Err(_) => None,
                        }
                    }
                    UpstreamKind::System => None,
                };
                if let Some(raw) = raw_opt {
                    if let Ok(msg) = validate_dns_response_bytes(req, &raw) {
                        let ttl = extract_ips_and_min_ttl(&msg, &mut ips);
                        min_ttl = merge_min_ttl(min_ttl, ttl);
                    }
                }
            }
            if let Some(&first) = ips.first() {
                self.put_cached_with_ttl(
                    cache_key,
                    ips,
                    ResponseCode::NoError,
                    min_ttl.or(Some(300)),
                );
                return Ok(first);
            }
        }
        let ips = system_lookup(clean, cfg.ipv6).await?;
        let first = *ips
            .first()
            .ok_or_else(|| anyhow!("failed to bootstrap DNS host {clean}"))?;
        self.put_cached_with_ttl(cache_key, ips, ResponseCode::NoError, Some(120));
        Ok(first)
    }

    async fn exchange_doh_direct(
        &self,
        server: SocketAddr,
        host: &str,
        path: &str,
        wire_req: &[u8],
    ) -> Result<Vec<u8>> {
        let host_hdr = format_doh_host_header(host, server.port());
        let pool_key = format!("direct|{server}|{host}");
        if let Some(mut sender) = self.take_pooled_doh_h2(&pool_key) {
            match send_doh_h2_request(&mut sender, &host_hdr, path, wire_req).await {
                Ok(resp) => return Ok(resp),
                Err(_) => self.evict_pooled_doh_h2(&pool_key),
            }
        }
        let tcp = dial_physical_tcp(server, Duration::from_millis(2500)).await?;
        let (resp, h2_sender) = exchange_doh_stream_pooled(
            tcp,
            server.port(),
            host,
            path,
            wire_req,
            self.doh_tls_config.clone(),
        )
        .await?;
        if let Some(sender) = h2_sender {
            self.put_pooled_doh_h2(pool_key, sender);
        }
        Ok(resp)
    }

    async fn exchange_doh_via_detour(
        &self,
        dialer: &dyn DnsDetourDialer,
        detour_name: &str,
        host: &str,
        port: u16,
        path: &str,
        wire_req: &[u8],
    ) -> Result<Vec<u8>> {
        let host_hdr = format_doh_host_header(host, port);
        let pool_key = format!("detour:{detour_name}|{host}:{port}");
        if let Some(mut sender) = self.take_pooled_doh_h2(&pool_key) {
            match send_doh_h2_request(&mut sender, &host_hdr, path, wire_req).await {
                Ok(resp) => return Ok(resp),
                Err(_) => self.evict_pooled_doh_h2(&pool_key),
            }
        }
        let stream = tokio::time::timeout(
            Duration::from_millis(3000),
            dialer.dial_dns_tcp(detour_name, host, port),
        )
        .await
        .map_err(|_| anyhow!("detoured DoH dial timeout via '{detour_name}'"))??;
        let (resp, h2_sender) = exchange_doh_stream_pooled(
            stream,
            port,
            host,
            path,
            wire_req,
            self.doh_tls_config.clone(),
        )
        .await?;
        if let Some(sender) = h2_sender {
            self.put_pooled_doh_h2(pool_key, sender);
        }
        Ok(resp)
    }

    async fn exchange_wire_single(
        &self,
        cfg: &DnsMutableConfig,
        srv: &DnsServerSpec,
        wire_req: &[u8],
        is_bootstrap: bool,
    ) -> Result<Vec<u8>> {
        let effective_bootstrap = is_bootstrap || in_dns_detour();
        if !effective_bootstrap {
            let effective_detour: Option<String> = match srv.detour.as_deref() {
                Some(d) if d.eq_ignore_ascii_case("DIRECT") => None,
                Some(d) => Some(d.to_string()),
                None if cfg.respect_rules => srv
                    .upstream_endpoint()
                    .and_then(|(net, host, port)| {
                        self.detour_dialer()
                            .and_then(|dialer| dialer.resolve_dns_detour(net, host, port))
                    }),
                None => None,
            };
            if let Some(detour_name) = effective_detour {
                if let Some(dialer) = self.detour_dialer() {
                    return self
                        .exchange_wire_via_detour(&*dialer, &detour_name, srv, wire_req)
                        .await;
                }
            }
        }

        match &srv.kind {
            UpstreamKind::System => bail!("system resolver cannot exchange raw wire packet"),
            UpstreamKind::Udp(host, port) => {
                let ip = self.resolve_bootstrap_host(cfg, host).await?;
                exchange_udp(SocketAddr::new(ip, *port), wire_req).await
            }
            UpstreamKind::Tcp(host, port) => {
                let ip = self.resolve_bootstrap_host(cfg, host).await?;
                exchange_tcp(SocketAddr::new(ip, *port), wire_req).await
            }
            UpstreamKind::Tls { host, port, sni } => {
                let ip = self.resolve_bootstrap_host(cfg, host).await?;
                exchange_dot(SocketAddr::new(ip, *port), sni, wire_req, self.tls_config.clone())
                    .await
            }
            UpstreamKind::Doh {
                host,
                port,
                path,
                ..
            } => {
                let ip = self.resolve_bootstrap_host(cfg, host).await?;
                self.exchange_doh_direct(SocketAddr::new(ip, *port), host, path, wire_req)
                    .await
            }
        }
    }

    async fn exchange_wire_via_detour(
        &self,
        dialer: &dyn DnsDetourDialer,
        detour_name: &str,
        srv: &DnsServerSpec,
        wire_req: &[u8],
    ) -> Result<Vec<u8>> {
        IN_DNS_DETOUR
            .scope(true, async move {
                match &srv.kind {
                    UpstreamKind::System => bail!("system resolver cannot use proxy detour"),
                    UpstreamKind::Udp(host, port) => {
                        if let Ok(Ok(relay)) = tokio::time::timeout(
                            Duration::from_millis(3000),
                            dialer.dial_dns_udp(detour_name, host, *port),
                        )
                        .await
                        {
                            let target = if let Ok(ip) = host
                                .trim()
                                .trim_start_matches('[')
                                .trim_end_matches(']')
                                .parse::<IpAddr>()
                            {
                                TargetAddr::Ip(SocketAddr::new(ip, *port))
                            } else {
                                TargetAddr::Domain(host.clone(), *port)
                            };
                            let mut buf = vec![0u8; 4096];
                            relay.send_to(wire_req, &target).await?;
                            let deadline = Instant::now() + Duration::from_secs(3);
                            while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
                                if rem.is_zero() {
                                    break;
                                }
                                match tokio::time::timeout(rem, relay.recv_from(&mut buf)).await {
                                    Ok(Ok((n, _))) => {
                                        if validate_dns_response_bytes(wire_req, &buf[..n]).is_ok()
                                        {
                                            buf.truncate(n);
                                            return Ok(buf);
                                        }
                                    }
                                    Ok(Err(e)) => return Err(e),
                                    Err(_) => break,
                                }
                            }
                            bail!("detoured UDP DNS timeout via '{detour_name}'");
                        }
                        let stream = tokio::time::timeout(
                            Duration::from_millis(3000),
                            dialer.dial_dns_tcp(detour_name, host, *port),
                        )
                        .await
                        .map_err(|_| anyhow!("detoured TCP DNS dial timeout via '{detour_name}'"))??;
                        exchange_tcp_stream(stream, wire_req).await
                    }
                    UpstreamKind::Tcp(host, port) => {
                        let stream = tokio::time::timeout(
                            Duration::from_millis(3000),
                            dialer.dial_dns_tcp(detour_name, host, *port),
                        )
                        .await
                        .map_err(|_| anyhow!("detoured TCP DNS dial timeout via '{detour_name}'"))??;
                        exchange_tcp_stream(stream, wire_req).await
                    }
                    UpstreamKind::Tls { host, port, sni } => {
                        let stream = tokio::time::timeout(
                            Duration::from_millis(3000),
                            dialer.dial_dns_tcp(detour_name, host, *port),
                        )
                        .await
                        .map_err(|_| anyhow!("detoured DoT dial timeout via '{detour_name}'"))??;
                        exchange_dot_stream(stream, sni, wire_req, self.tls_config.clone()).await
                    }
                    UpstreamKind::Doh {
                        host,
                        port,
                        path,
                        ..
                    } => {
                        self.exchange_doh_via_detour(dialer, detour_name, host, *port, path, wire_req)
                            .await
                    }
                }
            })
            .await
    }
}

fn merge_min_ttl(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, y) => x.or(y),
    }
}

fn build_dns_query(host: &str, rtype: RecordType) -> Result<Vec<u8>> {
    let mut msg = Message::new();
    msg.set_id(rand::random::<u16>());
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);
    let fqdn = if host.ends_with('.') {
        host.to_string()
    } else {
        format!("{host}.")
    };
    let name = Name::from_str(&fqdn)?;
    msg.add_query(Query::query(name, rtype));
    Ok(msg.to_vec()?)
}

fn validate_dns_response_bytes(wire_req: &[u8], wire_resp: &[u8]) -> Result<Message> {
    let resp = Message::from_vec(wire_resp)?;
    if resp.message_type() != MessageType::Response {
        bail!("DNS upstream packet has QR=0 (not a response)");
    }
    if let Ok(req) = Message::from_vec(wire_req) {
        if resp.id() != req.id() {
            bail!(
                "DNS response ID mismatch (expected {}, got {})",
                req.id(),
                resp.id()
            );
        }
        if let Some(rq) = req.queries().first() {
            if let Some(aq) = resp.queries().first() {
                if aq.query_type() != rq.query_type() {
                    bail!(
                        "DNS response qtype mismatch (expected {:?}, got {:?})",
                        rq.query_type(),
                        aq.query_type()
                    );
                }
                let rname = rq.name().to_utf8();
                let aname = aq.name().to_utf8();
                if !rname
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(aname.trim_end_matches('.'))
                {
                    bail!("DNS response qname mismatch (expected {rname}, got {aname})");
                }
            } else if resp.response_code() == ResponseCode::NoError && !resp.answers().is_empty() {
                bail!("DNS response omitted question section");
            }
        }
    }
    Ok(resp)
}

fn extract_ips_and_min_ttl(msg: &Message, out: &mut Vec<IpAddr>) -> Option<u32> {
    let mut min_ttl: Option<u32> = None;
    for rec in msg.answers() {
        if let Some(rdata) = rec.data() {
            match rdata {
                RData::A(a) => {
                    min_ttl = merge_min_ttl(min_ttl, Some(rec.ttl()));
                    let ip = IpAddr::V4(a.0);
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
                RData::AAAA(aaaa) => {
                    min_ttl = merge_min_ttl(min_ttl, Some(rec.ttl()));
                    let ip = IpAddr::V6(aaaa.0);
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
                _ => {}
            }
        }
    }
    min_ttl
}

fn extract_ips_and_min_ttl_for_type(
    msg: &Message,
    rtype: RecordType,
    out: &mut Vec<IpAddr>,
) -> Option<u32> {
    let mut min_ttl: Option<u32> = None;
    for rec in msg.answers() {
        if let Some(rdata) = rec.data() {
            match (rtype, rdata) {
                (RecordType::A, RData::A(a)) => {
                    min_ttl = merge_min_ttl(min_ttl, Some(rec.ttl()));
                    let ip = IpAddr::V4(a.0);
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
                (RecordType::AAAA, RData::AAAA(aaaa)) => {
                    min_ttl = merge_min_ttl(min_ttl, Some(rec.ttl()));
                    let ip = IpAddr::V6(aaaa.0);
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
                _ => {}
            }
        }
    }
    min_ttl
}

fn extract_terminal_cname(msg: &Message, query_host: &str) -> Option<(String, Option<u32>)> {
    let mut cur = query_host.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut visited = vec![cur.clone()];
    let mut min_ttl: Option<u32> = None;
    let mut found_any = false;

    for _ in 0..8 {
        let mut next: Option<(String, u32)> = None;
        for rec in msg.answers() {
            if let Some(RData::CNAME(cname)) = rec.data() {
                let owner = rec.name().to_utf8();
                let owner_norm = owner.trim_end_matches('.').to_ascii_lowercase();
                if owner_norm == cur {
                    let tgt = cname.0.to_utf8();
                    let tgt_norm = tgt.trim_end_matches('.').to_ascii_lowercase();
                    if !tgt_norm.is_empty() && !visited.iter().any(|v| v == &tgt_norm) {
                        next = Some((tgt_norm, rec.ttl()));
                        break;
                    }
                }
            }
        }
        if let Some((target, ttl)) = next {
            found_any = true;
            min_ttl = merge_min_ttl(min_ttl, Some(ttl));
            visited.push(target.clone());
            cur = target;
        } else {
            break;
        }
    }

    if found_any {
        Some((cur, min_ttl))
    } else {
        None
    }
}

async fn system_lookup(host: &str, ipv6: bool) -> Result<Vec<IpAddr>> {
    // Prevent DNS self-loop when Windows TUN is active and system DNS points to our TUN dns-hijack IP.
    if TUN_IPV4_ACTIVE.load(Ordering::Relaxed)
        || TUN_IPV6_ACTIVE.load(Ordering::Relaxed)
        || EGRESS_IPV4_IF_INDEX.load(Ordering::Relaxed) != 0
        || EGRESS_IPV6_IF_INDEX.load(Ordering::Relaxed) != 0
    {
        bail!("skipping system DNS fallback while TUN is active for {host}");
    }
    let addrs = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::net::lookup_host((host, 0u16)),
    )
    .await
    .map_err(|_| anyhow!("system DNS timeout for {host}"))??;
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for sa in addrs {
        match sa.ip() {
            IpAddr::V4(a) if !v4.contains(&IpAddr::V4(a)) => v4.push(IpAddr::V4(a)),
            IpAddr::V6(a) if ipv6 && !v6.contains(&IpAddr::V6(a)) => v6.push(IpAddr::V6(a)),
            _ => {}
        }
    }
    v4.extend(v6);
    if v4.is_empty() {
        bail!("system lookup returned no addresses for {host}");
    }
    Ok(v4)
}

pub fn bind_egress_socket_options(sock: &socket2::Socket, is_v6: bool) {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_MULTICAST_IF, IPV6_UNICAST_IF,
            IP_MULTICAST_IF, IP_UNICAST_IF,
        };
        let raw = sock.as_raw_socket() as usize;
        if !is_v6 {
            let idx = EGRESS_IPV4_IF_INDEX.load(Ordering::Relaxed);
            if idx != 0 {
                // Windows IP_UNICAST_IF and IP_MULTICAST_IF (0.0.0.idx form) require network byte order (big-endian)
                let be = idx.to_be();
                unsafe {
                    setsockopt(
                        raw,
                        IPPROTO_IP,
                        IP_UNICAST_IF,
                        (&be as *const u32) as *const u8,
                        std::mem::size_of::<u32>() as i32,
                    );
                    setsockopt(
                        raw,
                        IPPROTO_IP,
                        IP_MULTICAST_IF,
                        (&be as *const u32) as *const u8,
                        std::mem::size_of::<u32>() as i32,
                    );
                }
            }
        } else {
            let idx = EGRESS_IPV6_IF_INDEX.load(Ordering::Relaxed);
            if idx != 0 {
                // Windows IPV6_UNICAST_IF and IPV6_MULTICAST_IF require host byte order
                unsafe {
                    setsockopt(
                        raw,
                        IPPROTO_IPV6,
                        IPV6_UNICAST_IF,
                        (&idx as *const u32) as *const u8,
                        std::mem::size_of::<u32>() as i32,
                    );
                    setsockopt(
                        raw,
                        IPPROTO_IPV6,
                        IPV6_MULTICAST_IF,
                        (&idx as *const u32) as *const u8,
                        std::mem::size_of::<u32>() as i32,
                    );
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (sock, is_v6);
    }
}

pub async fn dial_physical_tcp(target: SocketAddr, timeout: Duration) -> Result<TcpStream> {
    let is_loopback = target.ip().is_loopback();
    if !is_loopback {
        if target.is_ipv6() {
            if TUN_IPV6_ACTIVE.load(Ordering::Relaxed)
                && EGRESS_IPV6_IF_INDEX.load(Ordering::Relaxed) == 0
            {
                bail!("no physical IPv6 egress interface available while TUN IPv6 is active (refusing loop to {target})");
            }
        } else if TUN_IPV4_ACTIVE.load(Ordering::Relaxed)
            && EGRESS_IPV4_IF_INDEX.load(Ordering::Relaxed) == 0
        {
            bail!("no physical IPv4 egress interface available while TUN IPv4 is active (refusing loop to {target})");
        }
    }
    let domain = if target.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    crate::common::stream::tune_tcp_socket(&sock);
    if !is_loopback {
        bind_egress_socket_options(&sock, target.is_ipv6());
    }
    let bind_addr: SocketAddr = match (target.is_ipv6(), is_loopback) {
        (true, true) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        (true, false) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        (false, true) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        (false, false) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    };
    sock.bind(&bind_addr.into())?;
    let tokio_sock = tokio::net::TcpSocket::from_std_stream(sock.into());
    let stream = tokio::time::timeout(timeout, tokio_sock.connect(target))
        .await
        .map_err(|_| anyhow!("TCP connect timeout to {target}"))??;
    crate::common::stream::tune_tcp_stream(&stream);
    Ok(stream)
}

pub fn create_std_udp_socket_for_ip(
    is_v6: bool,
    is_loopback: bool,
) -> Result<std::net::UdpSocket> {
    if !is_loopback {
        if is_v6 {
            if TUN_IPV6_ACTIVE.load(Ordering::Relaxed)
                && EGRESS_IPV6_IF_INDEX.load(Ordering::Relaxed) == 0
            {
                bail!("no physical IPv6 egress interface available while TUN IPv6 is active");
            }
        } else if TUN_IPV4_ACTIVE.load(Ordering::Relaxed)
            && EGRESS_IPV4_IF_INDEX.load(Ordering::Relaxed) == 0
        {
            bail!("no physical IPv4 egress interface available while TUN IPv4 is active");
        }
    }
    let domain = if is_v6 {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        crate::dns::disable_udp_connreset_raw(sock.as_raw_socket() as usize);
    }
    if !is_loopback {
        bind_egress_socket_options(&sock, is_v6);
    }
    let bind_addr: SocketAddr = match (is_v6, is_loopback) {
        (true, true) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        (true, false) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        (false, true) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        (false, false) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    };
    sock.bind(&bind_addr.into())?;
    Ok(sock.into())
}

pub fn create_udp_socket_for_ip(is_v6: bool, is_loopback: bool) -> Result<UdpSocket> {
    let std_udp = create_std_udp_socket_for_ip(is_v6, is_loopback)?;
    Ok(UdpSocket::from_std(std_udp)?)
}

pub fn create_physical_udp_socket(is_v6: bool) -> Result<UdpSocket> {
    create_udp_socket_for_ip(is_v6, false)
}

async fn exchange_udp(server: SocketAddr, wire_req: &[u8]) -> Result<Vec<u8>> {
    let sock = create_udp_socket_for_ip(server.is_ipv6(), server.ip().is_loopback())?;
    let mut buf = vec![0u8; 4096];
    for wait_ms in [250u64, 750u64, 1500u64] {
        sock.send_to(wire_req, server).await?;
        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) => {
                    if from != server {
                        continue;
                    }
                    if validate_dns_response_bytes(wire_req, &buf[..n]).is_err() {
                        continue;
                    }
                    buf.truncate(n);
                    return Ok(buf);
                }
                Ok(Err(e))
                    if e.kind() == std::io::ErrorKind::ConnectionReset
                        || matches!(e.raw_os_error(), Some(10040) | Some(10054)) =>
                {
                    continue;
                }
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => break,
            }
        }
    }
    Err(anyhow!("UDP DNS timeout to {server}"))
}

async fn exchange_tcp_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    wire_req: &[u8],
) -> Result<Vec<u8>> {
    if wire_req.len() > u16::MAX as usize {
        bail!("TCP DNS query exceeds 65535 bytes");
    }
    let mut framed = Vec::with_capacity(2 + wire_req.len());
    framed.extend_from_slice(&(wire_req.len() as u16).to_be_bytes());
    framed.extend_from_slice(wire_req);
    tokio::time::timeout(Duration::from_secs(3), async {
        stream.write_all(&framed).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| anyhow!("TCP DNS write timeout"))??;
    let len = tokio::time::timeout(Duration::from_secs(3), stream.read_u16())
        .await
        .map_err(|_| anyhow!("TCP DNS read timeout"))?? as usize;
    let mut buf = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow!("TCP DNS body timeout"))??;
    validate_dns_response_bytes(wire_req, &buf)?;
    Ok(buf)
}

async fn exchange_tcp(server: SocketAddr, wire_req: &[u8]) -> Result<Vec<u8>> {
    let stream = dial_physical_tcp(server, Duration::from_millis(2500)).await?;
    exchange_tcp_stream(stream, wire_req).await
}

async fn exchange_dot_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    sni: &str,
    wire_req: &[u8],
    tls_cfg: Arc<rustls::ClientConfig>,
) -> Result<Vec<u8>> {
    if wire_req.len() > u16::MAX as usize {
        bail!("DoT query exceeds 65535 bytes");
    }
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(sni.to_string())
        .map_err(|_| anyhow!("invalid DoT SNI: {sni}"))?;
    let mut tls = tokio::time::timeout(Duration::from_secs(3), connector.connect(server_name, stream))
        .await
        .map_err(|_| anyhow!("DoT handshake timeout"))??;
    let mut framed = Vec::with_capacity(2 + wire_req.len());
    framed.extend_from_slice(&(wire_req.len() as u16).to_be_bytes());
    framed.extend_from_slice(wire_req);
    tokio::time::timeout(Duration::from_secs(3), async {
        tls.write_all(&framed).await?;
        tls.flush().await
    })
    .await
    .map_err(|_| anyhow!("DoT write timeout"))??;
    let len = tokio::time::timeout(Duration::from_secs(3), tls.read_u16())
        .await
        .map_err(|_| anyhow!("DoT read timeout"))?? as usize;
    let mut buf = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(3), tls.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow!("DoT body timeout"))??;
    validate_dns_response_bytes(wire_req, &buf)?;
    Ok(buf)
}

async fn exchange_dot(
    server: SocketAddr,
    sni: &str,
    wire_req: &[u8],
    tls_cfg: Arc<rustls::ClientConfig>,
) -> Result<Vec<u8>> {
    let tcp = dial_physical_tcp(server, Duration::from_millis(2500)).await?;
    exchange_dot_stream(tcp, sni, wire_req, tls_cfg).await
}

fn format_doh_host_header(host: &str, port: u16) -> String {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    let bracketed = if bare.parse::<Ipv6Addr>().is_ok() {
        format!("[{bare}]")
    } else {
        bare.to_string()
    };
    if port == 443 {
        bracketed
    } else {
        format!("{bracketed}:{port}")
    }
}

async fn read_doh_response(
    resp: hyper::Response<hyper::body::Incoming>,
    wire_req: &[u8],
) -> Result<Vec<u8>> {
    if !resp.status().is_success() {
        bail!("DoH server returned status {}", resp.status());
    }
    if let Some(ct) = resp.headers().get(CONTENT_TYPE) {
        let ct_str = ct.to_str().unwrap_or("");
        let media = ct_str.split(';').next().unwrap_or("").trim();
        if !media.is_empty() && !media.eq_ignore_ascii_case("application/dns-message") {
            bail!("DoH server returned unexpected Content-Type '{ct_str}'");
        }
    }
    let body = tokio::time::timeout(
        Duration::from_secs(3),
        Limited::new(resp.into_body(), 64 * 1024).collect(),
    )
    .await
    .map_err(|_| anyhow!("DoH body timeout"))?
    .map_err(|e| anyhow!("DoH body read error: {e}"))?
    .to_bytes();
    validate_dns_response_bytes(wire_req, &body)?;
    Ok(body.to_vec())
}

async fn send_doh_h2_request(
    sender: &mut hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    host_hdr: &str,
    path: &str,
    wire_req: &[u8],
) -> Result<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(2), sender.ready())
        .await
        .map_err(|_| anyhow!("DoH HTTP/2 ready timeout"))??;
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{host_hdr}{path}"))
        .header(CONTENT_TYPE, "application/dns-message")
        .header(ACCEPT, "application/dns-message")
        .body(Full::new(Bytes::copy_from_slice(wire_req)))?;
    let resp = tokio::time::timeout(Duration::from_secs(3), sender.send_request(req))
        .await
        .map_err(|_| anyhow!("DoH HTTP/2 timeout"))??;
    read_doh_response(resp, wire_req).await
}

async fn exchange_doh_stream_pooled<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    port: u16,
    host: &str,
    path: &str,
    wire_req: &[u8],
    tls_cfg: Arc<rustls::ClientConfig>,
) -> Result<(
    Vec<u8>,
    Option<hyper::client::conn::http2::SendRequest<Full<Bytes>>>,
)> {
    let connector = TlsConnector::from(tls_cfg);
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    let server_name = ServerName::try_from(bare.to_string())
        .map_err(|_| anyhow!("invalid DoH host: {host}"))?;
    let tls = tokio::time::timeout(Duration::from_secs(3), connector.connect(server_name, stream))
        .await
        .map_err(|_| anyhow!("DoH TLS timeout"))??;

    let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
    let host_hdr = format_doh_host_header(bare, port);

    let io = TokioIo::new(tls);
    if is_h2 {
        let (mut sender, conn) = tokio::time::timeout(
            Duration::from_secs(3),
            hyper::client::conn::http2::handshake(TokioExecutor::new(), io),
        )
        .await
        .map_err(|_| anyhow!("DoH HTTP/2 handshake timeout"))??;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let body = send_doh_h2_request(&mut sender, &host_hdr, path, wire_req).await?;
        let pooled = (!sender.is_closed()).then_some(sender);
        Ok((body, pooled))
    } else {
        let (mut sender, conn) = tokio::time::timeout(
            Duration::from_secs(3),
            hyper::client::conn::http1::handshake(io),
        )
        .await
        .map_err(|_| anyhow!("DoH HTTP/1.1 handshake timeout"))??;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("host", &host_hdr)
            .header(CONTENT_TYPE, "application/dns-message")
            .header(ACCEPT, "application/dns-message")
            .body(Full::new(Bytes::copy_from_slice(wire_req)))?;
        let resp = tokio::time::timeout(Duration::from_secs(3), sender.send_request(req))
            .await
            .map_err(|_| anyhow!("DoH HTTP/1.1 timeout"))??;
        let body = read_doh_response(resp, wire_req).await?;
        Ok((body, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn make_a_response(req_bytes: &[u8], ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
        let req = Message::from_vec(req_bytes).expect("valid dns query");
        let q = req.queries()[0].clone();
        let mut resp = Message::new();
        resp.set_id(req.id());
        resp.set_message_type(MessageType::Response);
        resp.set_op_code(OpCode::Query);
        resp.set_recursion_desired(true);
        resp.set_recursion_available(true);
        resp.add_query(q.clone());
        resp.add_answer(Record::from_rdata(q.name().clone(), ttl, RData::A(A(ip))));
        resp.to_vec().expect("encode dns response")
    }

    async fn spawn_udp_dns_server(
        ip: Ipv4Addr,
        delay: Duration,
        hits: Arc<AtomicUsize>,
    ) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let req = buf[..n].to_vec();
                hits.fetch_add(1, Ordering::SeqCst);
                let sock_reply = sock.local_addr().unwrap();
                let _ = sock_reply;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let resp = make_a_response(&req, ip, 60);
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        addr
    }

    fn make_test_resolver(cfg: &DnsConfig, doh_tls_override: Option<Arc<rustls::ClientConfig>>) -> Arc<DnsResolver> {
        let tmp = tempfile::tempdir().unwrap();
        let geo = Arc::new(GeoDatabase::open(tmp.path()));
        let mut resolver = DnsResolver::new(cfg, &HashMap::new(), geo, false);
        if let Some(custom_tls) = doh_tls_override {
            *resolver.self_weak.write() = Weak::new();
            let inner = Arc::get_mut(&mut resolver).expect("unique Arc in test");
            inner.doh_tls_config = custom_tls;
            *resolver.self_weak.write() = Arc::downgrade(&resolver);
        }
        resolver
    }

    struct MockRespectRulesDialer {
        tcp_target: SocketAddr,
        detour_calls: AtomicUsize,
        resolver_weak: RwLock<Weak<DnsResolver>>,
        trigger_nested_resolve: bool,
    }

    #[async_trait]
    impl DnsDetourDialer for MockRespectRulesDialer {
        fn resolve_dns_detour(&self, _network: Network, host: &str, port: u16) -> Option<String> {
            if host == "1.1.1.1" || port == 1 {
                Some("PROXY".to_string())
            } else {
                None
            }
        }

        async fn dial_dns_tcp(&self, _proxy_name: &str, _host: &str, _port: u16) -> Result<BoxedStream> {
            self.detour_calls.fetch_add(1, Ordering::SeqCst);
            if self.trigger_nested_resolve {
                assert!(in_dns_detour(), "detour dial must execute inside IN_DNS_DETOUR guard");
                let res_opt = self.resolver_weak.read().upgrade();
                if let Some(res) = res_opt {
                    // Nested query on 1.1.1.1 must NOT re-enter dial_dns_tcp because IN_DNS_DETOUR is active.
                    let cfg = res.snapshot_cfg();
                    let srv = DnsServerSpec::parse("tcp://127.0.0.1:1").unwrap();
                    let req = build_dns_query("nested.example", RecordType::A).unwrap();
                    let _ = res.exchange_wire_single(&cfg, &srv, &req, false).await;
                }
            }
            let stream = TcpStream::connect(self.tcp_target).await?;
            Ok(Box::new(stream))
        }

        async fn dial_dns_udp(
            &self,
            _proxy_name: &str,
            _host: &str,
            _port: u16,
        ) -> Result<Arc<dyn PacketRelay>> {
            bail!("use tcp fallback in mock")
        }
    }

    #[tokio::test]
    async fn respect_rules_routes_via_detour_and_prevents_recursion() {
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp_listener.accept().await {
                tokio::spawn(async move {
                    if let Ok(len) = stream.read_u16().await {
                        let mut req = vec![0u8; len as usize];
                        if stream.read_exact(&mut req).await.is_ok() {
                            let resp = make_a_response(&req, Ipv4Addr::new(93, 184, 216, 34), 60);
                            let mut framed = Vec::with_capacity(2 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            let _ = stream.write_all(&framed).await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            let mut drain = [0u8; 8];
                            let _ = tokio::time::timeout(
                                Duration::from_millis(50),
                                stream.read(&mut drain),
                            )
                            .await;
                        }
                    }
                });
            }
        });

        let direct_hits = Arc::new(AtomicUsize::new(0));
        let direct_udp = spawn_udp_dns_server(Ipv4Addr::new(114, 114, 114, 114), Duration::ZERO, direct_hits.clone()).await;

        let mut cfg = DnsConfig::default();
        cfg.enable = true;
        cfg.respect_rules = true;
        cfg.nameserver = vec![format!("udp://{direct_udp}")];
        cfg.nameserver_policy.insert(
            "overseas.example".to_string(),
            StringOrVec::One("tcp://1.1.1.1:53".to_string()),
        );
        let resolver = make_test_resolver(&cfg, None);
        let dialer = Arc::new(MockRespectRulesDialer {
            tcp_target: tcp_addr,
            detour_calls: AtomicUsize::new(0),
            resolver_weak: RwLock::new(Arc::downgrade(&resolver)),
            trigger_nested_resolve: true,
        });
        resolver.set_detour_dialer(Arc::downgrade(&dialer) as Weak<dyn DnsDetourDialer>);

        let overseas_ips = resolver.resolve("overseas.example").await.unwrap();
        assert_eq!(overseas_ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
        assert_eq!(dialer.detour_calls.load(Ordering::SeqCst), 1);

        let direct_ips = resolver.resolve("local.example").await.unwrap();
        assert_eq!(direct_ips, vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]);
        assert_eq!(dialer.detour_calls.load(Ordering::SeqCst), 1);
        assert_eq!(direct_hits.load(Ordering::SeqCst), 1);
    }

    async fn spawn_tcp_dns_server(
        ip: Ipv4Addr,
        delay: Duration,
        hits: Arc<AtomicUsize>,
    ) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let hits_c = hits.clone();
                tokio::spawn(async move {
                    if let Ok(len) = stream.read_u16().await {
                        let mut req = vec![0u8; len as usize];
                        if stream.read_exact(&mut req).await.is_ok() {
                            hits_c.fetch_add(1, Ordering::SeqCst);
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            let resp = make_a_response(&req, ip, 60);
                            let mut framed = Vec::with_capacity(2 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            let _ = stream.write_all(&framed).await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            let mut drain = [0u8; 8];
                            let _ = tokio::time::timeout(
                                Duration::from_millis(50),
                                stream.read(&mut drain),
                            )
                            .await;
                        }
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn staggered_racing_beats_stalled_primary_and_promotes_fast_backup() {
        let slow_hits = Arc::new(AtomicUsize::new(0));
        let fast_hits = Arc::new(AtomicUsize::new(0));
        let slow_addr = spawn_tcp_dns_server(Ipv4Addr::new(1, 2, 3, 4), Duration::from_secs(3), slow_hits.clone()).await;
        let fast_addr = spawn_tcp_dns_server(Ipv4Addr::new(93, 184, 216, 34), Duration::from_millis(10), fast_hits.clone()).await;

        let mut cfg = DnsConfig::default();
        cfg.enable = true;
        cfg.nameserver = vec![format!("tcp://{slow_addr}"), format!("tcp://{fast_addr}")];
        let resolver = make_test_resolver(&cfg, None);

        let t1 = Instant::now();
        let ips1 = resolver.resolve("race-first.example").await.unwrap();
        let d1 = t1.elapsed();
        assert_eq!(ips1, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
        assert!(d1 < Duration::from_millis(900), "first staggered race took {d1:?}");

        let t2 = Instant::now();
        let ips2 = resolver.resolve("race-second.example").await.unwrap();
        let d2 = t2.elapsed();
        assert_eq!(ips2, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
        assert!(d2 < Duration::from_millis(160), "promoted fast backup took {d2:?}");
    }

    #[tokio::test]
    async fn singleflight_deduplicates_concurrent_queries() {
        let hits = Arc::new(AtomicUsize::new(0));
        let udp_addr = spawn_udp_dns_server(Ipv4Addr::new(203, 0, 113, 7), Duration::from_millis(50), hits.clone()).await;

        let mut cfg = DnsConfig::default();
        cfg.enable = true;
        cfg.nameserver = vec![format!("udp://{udp_addr}")];
        let resolver = make_test_resolver(&cfg, None);

        let futs = (0..8).map(|_| resolver.resolve("coalesce.example"));
        let results = futures_util::future::join_all(futs).await;
        for r in results {
            assert_eq!(r.unwrap(), vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]);
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1, "8 concurrent lookups must coalesce into 1 upstream query");
    }

    #[tokio::test]
    async fn doh_h2_connection_reused_across_queries() {
        crate::init_crypto_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
        );

        let mut server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));

        let client_tls = crate::transport::tls::build_rustls_client_config(
            &crate::transport::tls::TlsOptions {
                sni: String::new(),
                alpn: vec!["h2".to_string(), "http/1.1".to_string()],
                skip_cert_verify: true,
            },
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let accept_clone = accept_count.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                accept_clone.fetch_add(1, Ordering::SeqCst);
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acc.accept(tcp).await {
                        let io = TokioIo::new(tls);
                        let svc = hyper::service::service_fn(|req: Request<hyper::body::Incoming>| async move {
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let resp_wire = make_a_response(&body, Ipv4Addr::new(198, 51, 100, 42), 60);
                            Ok::<_, hyper::Error>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header(CONTENT_TYPE, "application/dns-message")
                                    .body(Full::new(Bytes::from(resp_wire)))
                                    .unwrap(),
                            )
                        });
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    }
                });
            }
        });

        let mut cfg = DnsConfig::default();
        cfg.enable = true;
        cfg.nameserver = vec![format!("https://127.0.0.1:{}/dns-query", addr.port())];
        let resolver = make_test_resolver(&cfg, Some(client_tls));

        for i in 0..4 {
            let ips = resolver.resolve(&format!("h2-reuse-{i}.example")).await.unwrap();
            assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))]);
        }
        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            1,
            "4 sequential DoH queries should reuse a single TLS + HTTP/2 connection"
        );
    }
}
