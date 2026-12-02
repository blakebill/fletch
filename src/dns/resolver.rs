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

/// Weakly-held callback used by `DnsResolver` to dial `#Proxy` DNS upstream detours without
/// introducing a strong reference cycle between `Tunnel` and `DnsResolver`.
#[async_trait]
pub trait DnsDetourDialer: Send + Sync {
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
}

#[derive(Debug, Clone)]
struct PolicyEntry {
    matchers: Vec<String>,
    servers: Vec<DnsServerSpec>,
}

struct DnsMutableConfig {
    ipv6: bool,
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
    cache: Mutex<LruCache<String, CacheEntry>>,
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

        Arc::new(Self {
            ipv6: cfg.ipv6,
            cfg: RwLock::new(mutable_cfg),
            geo,
            fakeip,
            rule_sets: RwLock::new(None),
            detour_dialer: RwLock::new(None),
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap())),
            history: Mutex::new(DnsHistoryState::default()),
            tls_config,
            doh_tls_config,
        })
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
        let cfg = self.snapshot_cfg();
        let started = Instant::now();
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
        if let Some((ips, rcode, _)) = self.get_cached_entry(&cache_key) {
            if !ips.is_empty() {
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
            if rcode == ResponseCode::NXDomain {
                bail!("cached NXDomain for proxy server {host}");
            }
        }
        let query_host = Self::resolve_host_alias_in(&cfg, &host_lower);

        let filter_self = |list: &[DnsServerSpec]| -> Vec<DnsServerSpec> {
            list.iter()
                .filter(|s| !Self::server_host_equals(s, &host_lower, &query_host))
                .cloned()
                .collect()
        };

        let (chosen_servers, matched_src): (Vec<DnsServerSpec>, &'static str) =
            if let Some(p) = self
                .match_policy_in(&cfg.proxy_server_policies, &host_lower, true)
                .or_else(|| {
                    (query_host != host_lower)
                        .then(|| self.match_policy_in(&cfg.proxy_server_policies, &query_host, true))
                        .flatten()
                })
                .map(filter_self)
                .filter(|v| !v.is_empty())
            {
                (p, "proxy-policy")
            } else if let Some(p) = self
                .match_policy_in(&cfg.policies, &host_lower, false)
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
                    self.record_query(
                        host,
                        "HOST",
                        "error",
                        vec![],
                        &Self::format_servers_label(&chosen_servers),
                        started.elapsed().as_millis() as u64,
                        false,
                    );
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
        self.record_query(
            host,
            "HOST",
            source,
            final_ips.iter().map(ToString::to_string).collect(),
            &upstream,
            started.elapsed().as_millis() as u64,
            false,
        );
        self.put_cached_with_ttl(
            cache_key,
            final_ips.clone(),
            ResponseCode::NoError,
            ttl_for_cache,
        );
        Ok(final_ips)
    }

    /// Resolves direct outbound destinations using `direct-nameserver` / policy / system.
    pub async fn resolve_direct(&self, host: &str) -> Result<Vec<IpAddr>> {
        let clean_ip = host.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = clean_ip.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let cfg = self.snapshot_cfg();
        let started = Instant::now();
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
        Ok(ips)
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
                for srv in servers {
                    if let Ok(mut raw_resp) = self.exchange_wire_single(&cfg, srv, &fwd_req, false).await {
                        if let Ok(parsed) = validate_dns_response_bytes(&fwd_req, &raw_resp) {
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
                                &srv.raw,
                                started.elapsed().as_millis() as u64,
                                false,
                            );
                            return Ok(raw_resp);
                        }
                    }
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
            cache.pop(key);
        }
        None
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
        self.cache.lock().put(
            key,
            CacheEntry {
                ips,
                rcode,
                expires_at: Instant::now() + Duration::from_secs(secs),
            },
        );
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
        let mut last_err = anyhow!("no dns servers succeeded");
        let mut authoritative_empty: Option<(ResponseCode, Option<u32>)> = None;
        for srv in servers {
            match self.query_single_server(cfg, host, srv, is_bootstrap).await {
                Ok((ips, rcode, ttl)) if !ips.is_empty() => return Ok((ips, rcode, ttl)),
                Ok((_, rcode, ttl)) => {
                    if authoritative_empty.is_none() || rcode == ResponseCode::NXDomain {
                        authoritative_empty = Some((rcode, ttl));
                    }
                }
                Err(e) => last_err = e,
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
                            Ok(ip) => exchange_doh(
                                SocketAddr::new(ip, *port),
                                h,
                                path,
                                req,
                                self.doh_tls_config.clone(),
                            )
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

    async fn exchange_wire_single(
        &self,
        cfg: &DnsMutableConfig,
        srv: &DnsServerSpec,
        wire_req: &[u8],
        is_bootstrap: bool,
    ) -> Result<Vec<u8>> {
        if !is_bootstrap {
            if let Some(ref detour_name) = srv.detour {
                if !detour_name.eq_ignore_ascii_case("DIRECT") {
                    if let Some(dialer) = self.detour_dialer() {
                        return self
                            .exchange_wire_via_detour(&*dialer, detour_name, srv, wire_req)
                            .await;
                    }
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
                exchange_doh(
                    SocketAddr::new(ip, *port),
                    host,
                    path,
                    wire_req,
                    self.doh_tls_config.clone(),
                )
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
        match &srv.kind {
            UpstreamKind::System => bail!("system resolver cannot use proxy detour"),
            UpstreamKind::Udp(host, port) => {
                if let Ok(relay) = dialer.dial_dns_udp(detour_name, host, *port).await {
                    let target = if let Ok(ip) = host.trim().trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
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
                                if validate_dns_response_bytes(wire_req, &buf[..n]).is_ok() {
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
                let stream = dialer.dial_dns_tcp(detour_name, host, *port).await?;
                exchange_tcp_stream(stream, wire_req).await
            }
            UpstreamKind::Tcp(host, port) => {
                let stream = dialer.dial_dns_tcp(detour_name, host, *port).await?;
                exchange_tcp_stream(stream, wire_req).await
            }
            UpstreamKind::Tls { host, port, sni } => {
                let stream = dialer.dial_dns_tcp(detour_name, host, *port).await?;
                exchange_dot_stream(stream, sni, wire_req, self.tls_config.clone()).await
            }
            UpstreamKind::Doh {
                host,
                port,
                path,
                ..
            } => {
                let stream = dialer.dial_dns_tcp(detour_name, host, *port).await?;
                exchange_doh_stream(
                    stream,
                    *port,
                    host,
                    path,
                    wire_req,
                    self.doh_tls_config.clone(),
                )
                .await
            }
        }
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
    for wait_ms in [1200u64, 1800u64] {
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
    let stream = dial_physical_tcp(server, Duration::from_secs(3)).await?;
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
    let mut tls = tokio::time::timeout(Duration::from_secs(4), connector.connect(server_name, stream))
        .await
        .map_err(|_| anyhow!("DoT handshake timeout"))??;
    let mut framed = Vec::with_capacity(2 + wire_req.len());
    framed.extend_from_slice(&(wire_req.len() as u16).to_be_bytes());
    framed.extend_from_slice(wire_req);
    tokio::time::timeout(Duration::from_secs(4), async {
        tls.write_all(&framed).await?;
        tls.flush().await
    })
    .await
    .map_err(|_| anyhow!("DoT write timeout"))??;
    let len = tokio::time::timeout(Duration::from_secs(4), tls.read_u16())
        .await
        .map_err(|_| anyhow!("DoT read timeout"))?? as usize;
    let mut buf = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(4), tls.read_exact(&mut buf))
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
    let tcp = dial_physical_tcp(server, Duration::from_secs(4)).await?;
    exchange_dot_stream(tcp, sni, wire_req, tls_cfg).await
}

async fn exchange_doh_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    port: u16,
    host: &str,
    path: &str,
    wire_req: &[u8],
    tls_cfg: Arc<rustls::ClientConfig>,
) -> Result<Vec<u8>> {
    let connector = TlsConnector::from(tls_cfg);
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    let server_name = ServerName::try_from(bare.to_string())
        .map_err(|_| anyhow!("invalid DoH host: {host}"))?;
    let tls = tokio::time::timeout(Duration::from_secs(4), connector.connect(server_name, stream))
        .await
        .map_err(|_| anyhow!("DoH TLS timeout"))??;

    let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
    let host_hdr = {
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
    };

    let io = TokioIo::new(tls);
    let resp = if is_h2 {
        let (mut sender, conn) = tokio::time::timeout(
            Duration::from_secs(4),
            hyper::client::conn::http2::handshake(TokioExecutor::new(), io),
        )
        .await
        .map_err(|_| anyhow!("DoH HTTP/2 handshake timeout"))??;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("https://{host_hdr}{path}"))
            .header(CONTENT_TYPE, "application/dns-message")
            .header(ACCEPT, "application/dns-message")
            .body(Full::new(Bytes::copy_from_slice(wire_req)))?;
        tokio::time::timeout(Duration::from_secs(4), sender.send_request(req))
            .await
            .map_err(|_| anyhow!("DoH HTTP/2 timeout"))??
    } else {
        let (mut sender, conn) = tokio::time::timeout(
            Duration::from_secs(4),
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
        tokio::time::timeout(Duration::from_secs(4), sender.send_request(req))
            .await
            .map_err(|_| anyhow!("DoH HTTP/1.1 timeout"))??
    };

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
        Duration::from_secs(4),
        Limited::new(resp.into_body(), 64 * 1024).collect(),
    )
    .await
    .map_err(|_| anyhow!("DoH body timeout"))?
    .map_err(|e| anyhow!("DoH body read error: {e}"))?
    .to_bytes();
    validate_dns_response_bytes(wire_req, &body)?;
    Ok(body.to_vec())
}

async fn exchange_doh(
    server: SocketAddr,
    host: &str,
    path: &str,
    wire_req: &[u8],
    tls_cfg: Arc<rustls::ClientConfig>,
) -> Result<Vec<u8>> {
    let tcp = dial_physical_tcp(server, Duration::from_secs(4)).await?;
    exchange_doh_stream(tcp, server.port(), host, path, wire_req, tls_cfg).await
}
