use crate::common::{stream::BoxedStream, Metadata, Network, TargetAddr};
use crate::{config::{DnsConfig, StringOrVec}, dns::fakeip::{wildcard_domain_match, FakeIpPool}};
use crate::{geodata::GeoDatabase, proxy::PacketRelay, rules::RuleSetLookup};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{rdata::{A, AAAA}, Name, RData, Record, RecordType};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{header::{ACCEPT, CONTENT_TYPE}, Method, Request};
use hyper_util::rt::{TokioExecutor, TokioIo};
use ipnet::IpNet;
use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use rustls::pki_types::ServerName;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering}, Arc, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{borrow::Cow, future::Future, num::NonZeroUsize, path::PathBuf, str::FromStr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::{net::{TcpStream, UdpSocket}, time::timeout};
use tokio_rustls::TlsConnector;

trait DnsStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> DnsStream for T {}

tokio::task_local! { static IN_DNS_DETOUR: bool; }
#[inline] pub fn in_dns_detour() -> bool { IN_DNS_DETOUR.try_with(|v| *v).unwrap_or(false) }

#[async_trait]
pub trait DnsDetourDialer: Send + Sync {
    fn resolve_dns_detour(&self, network: Network, host: &str, port: u16) -> Option<String> {
        let _ = (network, host, port); None
    }
    async fn dial_dns_tcp(&self, proxy_name: &str, host: &str, port: u16) -> Result<BoxedStream>;
    async fn dial_dns_udp(&self, proxy_name: &str, host: &str, port: u16) -> Result<Arc<dyn PacketRelay>>;
}

pub static EGRESS_IPV4_IF_INDEX: AtomicU32 = AtomicU32::new(0);
pub static EGRESS_IPV6_IF_INDEX: AtomicU32 = AtomicU32::new(0);
pub static TUN_IPV4_ACTIVE: AtomicBool = AtomicBool::new(false);
pub static TUN_IPV6_ACTIVE: AtomicBool = AtomicBool::new(false);
/// Bumped whenever the physical egress changes so pooled sockets/sessions bound to the old interface are dropped.
pub static EGRESS_GENERATION: AtomicU64 = AtomicU64::new(1);
#[inline] pub fn current_egress_generation() -> u64 { EGRESS_GENERATION.load(Ordering::Acquire) }
#[inline] pub fn bump_egress_generation() { EGRESS_GENERATION.fetch_add(1, Ordering::AcqRel); }

#[derive(Debug, Clone)]
pub enum UpstreamKind {
    System, Udp(String, u16), Tcp(String, u16),
    Tls { host: String, port: u16, sni: String },
    Doh { url: String, host: String, port: u16, path: String },
}
#[derive(Debug, Clone)]
pub struct DnsServerSpec { pub raw: String, pub kind: UpstreamKind, pub detour: Option<String> }
impl DnsServerSpec {
    pub fn upstream_endpoint(&self) -> Option<(Network, &str, u16)> {
        match &self.kind {
            UpstreamKind::System => None,
            UpstreamKind::Udp(h, p) => Some((Network::Udp, h.as_str(), *p)),
            UpstreamKind::Tcp(h, p) | UpstreamKind::Tls { host: h, port: p, .. }
            | UpstreamKind::Doh { host: h, port: p, .. } => Some((Network::Tcp, h.as_str(), *p)),
        }
    }
    pub fn parse(raw: &str) -> Option<Self> {
        let t = raw.trim();
        if t.is_empty() { return None; }
        let (addr, frag) = t.split_once('#').map_or((t, None), |(a, f)| (a.trim(), Some(f.trim())));
        let detour = frag.and_then(|f| {
            let s = f.split('&').next().unwrap_or("").trim();
            (!s.is_empty() && !s.contains('=')).then(|| s.to_string())
        });
        let kind = if addr.eq_ignore_ascii_case("system") || addr.starts_with("dhcp://") {
            UpstreamKind::System
        } else if addr.starts_with("https://") {
            let u = url::Url::parse(addr).ok()?;
            let (host, port) = (strip_brackets(u.host_str()?).to_string(), u.port().unwrap_or(443));
            let mut path: String = if addr[8..].contains('/') && !u.path().is_empty() { u.path().into() }
            else { "/dns-query".into() };
            if let Some(q) = u.query() { path.push('?'); path.push_str(q); }
            UpstreamKind::Doh { url: addr.into(), host, port, path }
        } else if let Some(r) = addr.strip_prefix("tls://") {
            let (host, port) = split_host_port_default(r, 853)?;
            UpstreamKind::Tls { sni: host.clone(), host, port }
        } else if let Some(r) = addr.strip_prefix("tcp://") {
            let (h, p) = split_host_port_default(r, 53)?; UpstreamKind::Tcp(h, p)
        } else {
            let (h, p) = split_host_port_default(addr.strip_prefix("udp://").unwrap_or(addr), 53)?;
            UpstreamKind::Udp(h, p)
        };
        Some(Self { raw: t.into(), kind, detour })
    }
}
#[inline] fn strip_brackets(s: &str) -> &str { s.trim().trim_start_matches('[').trim_end_matches(']') }
#[inline] fn norm_domain(s: &str) -> String { s.trim().trim_end_matches('.').to_ascii_lowercase() }
fn split_host_port_default(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let s = raw.trim();
    if s.is_empty() { return None; }
    if let Some(r) = s.strip_prefix('[') {
        let i = r.find(']')?;
        let p = r[i + 1..].strip_prefix(':').and_then(|v| v.parse().ok()).unwrap_or(default_port);
        return Some((r[..i].into(), p));
    }
    if s.parse::<Ipv6Addr>().is_ok() { return Some((s.into(), default_port)); }
    if let Some((h, p)) = s.rsplit_once(':').and_then(|(h, p)| p.parse().ok().map(|p| (h, p))) {
        return Some((h.into(), p));
    }
    Some((s.into(), default_port))
}
const MAX_DNS_RECORDS: usize = 500;
const DOH_POOL_MAX_ENTRIES: usize = 32;
const DNS_RACE_MAX_IN_FLIGHT: usize = 3;
const DOH_POOL_MAX_AGE: Duration = Duration::from_secs(90);
const DOH_POOL_MAX_IDLE: Duration = Duration::from_secs(30);
const DNS_RACE_STAGGER: Duration = Duration::from_millis(180);
#[derive(Debug, Clone, Serialize)] #[serde(rename_all = "camelCase")]
pub struct DnsQueryRecord {
    pub id: u64, pub time: String, pub domain: String, pub qtype: String,
    pub source: String, pub answers: Vec<String>, pub upstream: String,
    pub latency_ms: u64, pub cached: bool,
}
#[derive(Debug, Clone, Serialize)] #[serde(rename_all = "camelCase")]
pub struct DnsRecordsSnapshot {
    pub fake_ip_enabled: bool, pub cache_count: usize, pub fake_ip_count: usize,
    pub total_queries: u64, pub cache_hits: u64, pub fake_ip_hits: u64,
    pub error_count: u64, pub records: Vec<DnsQueryRecord>,
}
enum CompactAnswers { Empty, One(IpAddr), Ips(Vec<IpAddr>), Strs(Vec<String>) }
impl CompactAnswers {
    fn from_ips(ips: &[IpAddr], qt: u16) -> Self {
        if qt == 0 {
            return match ips { [] => Self::Empty, [ip] => Self::One(*ip), m => Self::Ips(m.to_vec()) };
        }
        let (mut first, mut vec): (Option<IpAddr>, Option<Vec<IpAddr>>) = (None, None);
        for &ip in ips {
            if !matches!((qt, ip), (1, IpAddr::V4(_)) | (28, IpAddr::V6(_))) { continue; }
            if let Some(ref mut v) = vec { v.push(ip); }
            else if let Some(p) = first { vec = Some(vec![p, ip]); } else { first = Some(ip); }
        }
        vec.map(Self::Ips).or_else(|| first.map(Self::One)).unwrap_or(Self::Empty)
    }
    fn to_strings(&self) -> Vec<String> {
        match self {
            Self::Empty => Vec::new(), Self::One(ip) => vec![ip.to_string()],
            Self::Ips(ips) => ips.iter().map(ToString::to_string).collect(), Self::Strs(s) => s.clone(),
        }
    }
}
struct CompactDnsRecord {
    id: u64, unix_ms: i64, domain: String, qtype: u16, source: &'static str,
    answers: CompactAnswers, upstream: Cow<'static, str>, latency_ms: u32, cached: bool,
}
#[derive(Default)]
struct DnsHistoryState {
    next_id: u64, total_queries: u64, cache_hits: u64, fake_ip_hits: u64, error_count: u64,
    records: VecDeque<CompactDnsRecord>,
}
#[derive(Debug, Clone)]
struct CacheEntry { ips: Vec<IpAddr>, rcode: ResponseCode, expires_at: Instant, stale_until: Instant }
#[derive(Debug, Clone, Default)]
struct UpstreamHealth { consecutive_failures: u32, cooldown_until: Option<Instant>, ewma_rtt_ms: Option<u32> }
type DohH2Sender = hyper::client::conn::http2::SendRequest<Full<Bytes>>;
struct PooledDohH2 { sender: DohH2Sender, created_at: Instant, last_used: Instant, egress_gen: u64 }
impl PooledDohH2 {
    fn is_fresh(&self, now: Instant, gen: u64) -> bool {
        !self.sender.is_closed() && self.egress_gen == gen
            && now.saturating_duration_since(self.created_at) <= DOH_POOL_MAX_AGE
            && now.saturating_duration_since(self.last_used) <= DOH_POOL_MAX_IDLE
    }
}
#[derive(Debug, Clone)]
struct FlightOutcome {
    ips: Vec<IpAddr>, source: &'static str, upstream: String, rcode: ResponseCode, ttl: u32,
}
type FlightResult = std::result::Result<FlightOutcome, String>;
type FlightRx = tokio::sync::watch::Receiver<Option<FlightResult>>;
type InflightMap = Mutex<HashMap<String, FlightRx>>;
struct FlightGuard<'a> {
    map: &'a InflightMap, key: String, tx: Option<tokio::sync::watch::Sender<Option<FlightResult>>>,
}
impl FlightGuard<'_> {
    fn complete(mut self, result: FlightResult) {
        self.map.lock().remove(&self.key);
        if let Some(tx) = self.tx.take() { let _ = tx.send(Some(result)); }
    }
}
impl Drop for FlightGuard<'_> {
    fn drop(&mut self) { if self.tx.is_some() { self.map.lock().remove(&self.key); } }
}
enum FlightSlot<'a> { Leader(FlightGuard<'a>), Follower(FlightRx) }
enum FlightHit { Computed, Cached, Coalesced }
enum RaceAccept<T> { Win(T), Continue }
async fn wait_for_flight(mut rx: FlightRx) -> Option<FlightResult> {
    if let Some(r) = rx.borrow().clone() { return Some(r); }
    while rx.changed().await.is_ok() { if let Some(r) = rx.borrow_and_update().clone() { return Some(r); } }
    rx.borrow().clone()
}
#[derive(Debug, Clone)]
struct PolicyEntry { matchers: Vec<String>, servers: Vec<DnsServerSpec> }
struct DnsMutableConfig {
    ipv6: bool, respect_rules: bool, direct_nameserver_follow_policy: bool, fallback_geoip: bool,
    hosts: HashMap<String, Vec<IpAddr>>, wildcard_hosts: Vec<(String, Vec<IpAddr>)>,
    host_aliases: HashMap<String, String>, wildcard_host_aliases: Vec<(String, String)>,
    default_nameservers: Vec<DnsServerSpec>, proxy_server_nameservers: Vec<DnsServerSpec>,
    proxy_server_policies: Vec<PolicyEntry>, direct_nameservers: Vec<DnsServerSpec>,
    nameservers: Vec<DnsServerSpec>, fallbacks: Vec<DnsServerSpec>, policies: Vec<PolicyEntry>,
    fallback_geoip_code: String, fallback_cidrs: Vec<IpNet>, fallback_domains: Vec<String>,
}
fn is_wildcard_host_pattern(pat: &str) -> bool {
    pat.contains('*') || pat.contains('?') || pat.starts_with("+.") || pat.starts_with('.')
}
fn wildcard_host_sort_key(pat: &str) -> (u8, std::cmp::Reverse<usize>, String) {
    let sub = pat.starts_with("+.") || pat.starts_with('.');
    let tier = if pat.contains("**") || (sub && (pat.contains('*') || pat.contains('?'))) { 2 }
    else if sub { 1 } else { 0 };
    (tier, std::cmp::Reverse(pat.chars().filter(|c| !matches!(c, '*' | '?' | '+')).count()), pat.into())
}
fn load_system_hosts_into(hosts: &mut HashMap<String, Vec<IpAddr>>) {
    #[cfg(windows)]
    let path = std::env::var_os("SystemRoot").map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows")).join(r"System32\drivers\etc\hosts");
    #[cfg(not(windows))]
    let path = PathBuf::from("/etc/hosts");
    let Ok(raw) = std::fs::read_to_string(&path) else { return; };
    for line in raw.lines() {
        let mut parts = line.split('#').next().unwrap_or("").split_whitespace();
        let Some(Ok(ip)) = parts.next().map(str::parse::<IpAddr>) else { continue; };
        for n in parts.map(norm_domain).filter(|n| !n.is_empty() && !is_wildcard_host_pattern(n)) {
            let e = hosts.entry(n).or_default(); if !e.contains(&ip) { e.push(ip); }
        }
    }
}
fn build_mutable_config(cfg: &DnsConfig, raw_hosts: &HashMap<String, StringOrVec>) -> Arc<DnsMutableConfig> {
    let (mut hosts, mut wildcard_hosts) = (HashMap::new(), Vec::new());
    let (mut host_aliases, mut wildcard_host_aliases) = (HashMap::new(), Vec::new());
    if cfg.use_hosts {
        if cfg.use_system_hosts { load_system_hosts_into(&mut hosts); }
        for (k, v) in raw_hosts {
            let kn = norm_domain(k);
            if kn.is_empty() { continue; }
            let vals = v.as_vec();
            let ips: Vec<IpAddr> = vals.iter().filter_map(|s| s.trim().parse().ok()).collect();
            if !ips.is_empty() {
                if is_wildcard_host_pattern(&kn) { wildcard_hosts.push((kn, ips)); }
                else { hosts.insert(kn, ips); }
            } else if let Some(tgt) = vals.iter().map(|s| norm_domain(s))
                .find(|t| !t.is_empty() && t != &kn && !t.contains(char::is_whitespace))
            {
                if is_wildcard_host_pattern(&kn) { wildcard_host_aliases.push((kn, tgt)); }
                else { host_aliases.insert(kn, tgt); }
            }
        }
    }
    wildcard_hosts.sort_by_cached_key(|(k, _)| wildcard_host_sort_key(k));
    wildcard_host_aliases.sort_by_cached_key(|(k, _)| wildcard_host_sort_key(k));
    let parse_l = |l: &[String]| l.iter().filter_map(|s| DnsServerSpec::parse(s)).collect::<Vec<_>>();
    let mut default_nameservers = parse_l(&cfg.default_nameserver);
    if default_nameservers.is_empty() {
        default_nameservers = ["223.5.5.5", "119.29.29.29"].into_iter()
            .filter_map(DnsServerSpec::parse).collect();
    }
    let or_fb = |s: &[String], fb: &[DnsServerSpec]| {
        let l = parse_l(s); if l.is_empty() { fb.to_vec() } else { l }
    };
    let nameservers = or_fb(&cfg.nameserver, &default_nameservers);
    let parse_pol = |raw: &HashMap<String, StringOrVec>| -> Vec<PolicyEntry> {
        let mut out: Vec<PolicyEntry> = raw.iter().filter_map(|(k, v)| {
            let (servers, matchers): (_, Vec<_>) =
                (parse_l(&v.as_vec()), k.split(',').map(norm_domain).filter(|s| !s.is_empty()).collect());
            (!servers.is_empty() && !matchers.is_empty()).then_some(PolicyEntry { matchers, servers })
        }).collect();
        out.sort_by_key(|p| {
            let tier = p.matchers.iter().map(|m| {
                if m.starts_with("geosite:") || m.starts_with("rule-set:") { 2u8 }
                else if is_wildcard_host_pattern(m) { 1u8 } else { 0u8 }
            }).min().unwrap_or(2);
            (tier, std::cmp::Reverse(p.matchers.iter().map(String::len).max().unwrap_or(0)))
        });
        out
    };
    let ff = &cfg.fallback_filter;
    Arc::new(DnsMutableConfig {
        ipv6: cfg.ipv6, respect_rules: cfg.respect_rules,
        direct_nameserver_follow_policy: cfg.direct_nameserver_follow_policy, fallback_geoip: ff.geoip,
        hosts, wildcard_hosts, host_aliases, wildcard_host_aliases,
        proxy_server_nameservers: or_fb(&cfg.proxy_server_nameserver, &default_nameservers),
        direct_nameservers: or_fb(&cfg.direct_nameserver, &nameservers),
        default_nameservers, nameservers, fallbacks: parse_l(&cfg.fallback),
        proxy_server_policies: parse_pol(&cfg.proxy_server_nameserver_policy),
        policies: parse_pol(&cfg.nameserver_policy),
        fallback_geoip_code: if ff.geoip_code.is_empty() { "CN".into() } else { ff.geoip_code.clone() },
        fallback_cidrs: ff.ipcidr.iter().filter_map(|s| s.trim().parse().ok()).collect(),
        fallback_domains: ff.domain.iter().map(|s| s.trim().to_ascii_lowercase()).collect(),
    })
}
pub struct DnsResolver {
    pub ipv6: bool, pub fakeip: Arc<FakeIpPool>,
    has_hosts: AtomicBool, ipv6_on: AtomicBool,
    cfg: RwLock<Arc<DnsMutableConfig>>, geo: Arc<GeoDatabase>,
    rule_sets: RwLock<Option<Arc<dyn RuleSetLookup>>>,
    detour_dialer: RwLock<Option<Weak<dyn DnsDetourDialer>>>, self_weak: RwLock<Weak<Self>>,
    cache: Mutex<LruCache<String, CacheEntry>>, upstream_health: Mutex<HashMap<String, UpstreamHealth>>,
    inflight: InflightMap, doh_h2_pool: Mutex<HashMap<String, PooledDohH2>>,
    history: Mutex<DnsHistoryState>,
    tls_config: Arc<rustls::ClientConfig>, doh_tls_config: Arc<rustls::ClientConfig>,
}
fn apply_fakeip_config(pool: &FakeIpPool, cfg: &DnsConfig, store: Option<PathBuf>) {
    let v6_r = (cfg.ipv6 && !cfg.fake_ip_range6.is_empty()).then_some(cfg.fake_ip_range6.as_str());
    let on = cfg.enable && cfg.enhanced_mode.eq_ignore_ascii_case("fake-ip");
    pool.reload(on, &cfg.fake_ip_range, v6_r, &cfg.fake_ip_filter_mode, cfg.fake_ip_filter.clone(), store);
}
impl DnsResolver {
    pub fn new(
        cfg: &DnsConfig, raw_hosts: &HashMap<String, StringOrVec>, geo: Arc<GeoDatabase>, store_fake_ip: bool,
    ) -> Arc<Self> { Self::new_with_doh_tls(cfg, raw_hosts, geo, store_fake_ip, None) }
    pub fn new_with_doh_tls(
        cfg: &DnsConfig, hosts: &HashMap<String, StringOrVec>, geo: Arc<GeoDatabase>,
        store_fake_ip: bool, doh_tls: Option<Arc<rustls::ClientConfig>>,
    ) -> Arc<Self> {
        use crate::transport::tls::{build_rustls_client_config, TlsOptions};
        crate::init_crypto_provider();
        let mk = |alpn| {
            build_rustls_client_config(&TlsOptions { sni: String::new(), alpn, skip_cert_verify: false })
        };
        let (tls_config, doh_tls_config) =
            (mk(Vec::new()), doh_tls.unwrap_or_else(|| mk(vec!["h2".into(), "http/1.1".into()])));
        let fakeip = Arc::new(FakeIpPool::new(false, &cfg.fake_ip_range, None, "", Vec::new(), geo.clone(), None));
        apply_fakeip_config(&fakeip, cfg, store_fake_ip.then(|| geo.workdir().join("fake-ip-cache.json")));
        let mcfg = build_mutable_config(cfg, hosts);
        let has_hosts = AtomicBool::new(!mcfg.hosts.is_empty() || !mcfg.wildcard_hosts.is_empty());
        let ipv6_on = AtomicBool::new(mcfg.ipv6);
        let r = Arc::new(Self {
            ipv6: cfg.ipv6, fakeip, has_hosts, ipv6_on, cfg: RwLock::new(mcfg), geo,
            rule_sets: RwLock::new(None), detour_dialer: RwLock::new(None),
            self_weak: RwLock::new(Weak::new()),
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap())),
            upstream_health: Mutex::new(HashMap::new()), inflight: Mutex::new(HashMap::new()),
            doh_h2_pool: Mutex::new(HashMap::new()), history: Mutex::new(DnsHistoryState::default()),
            tls_config, doh_tls_config,
        });
        *r.self_weak.write() = Arc::downgrade(&r); r
    }
    pub fn reload_from_config(&self, cfg: &DnsConfig, raw_hosts: &HashMap<String, StringOrVec>, store_fake_ip: bool) {
        apply_fakeip_config(&self.fakeip, cfg, store_fake_ip.then(|| self.geo.workdir().join("fake-ip-cache.json")));
        let mcfg = build_mutable_config(cfg, raw_hosts);
        self.has_hosts.store(!mcfg.hosts.is_empty() || !mcfg.wildcard_hosts.is_empty(), Ordering::Release);
        self.ipv6_on.store(mcfg.ipv6, Ordering::Release);
        *self.cfg.write() = mcfg; self.flush_cache();
    }
    #[inline] pub fn is_ipv6(&self) -> bool { self.ipv6_on.load(Ordering::Acquire) }
    pub fn set_rule_sets(&self, rs: Option<Arc<dyn RuleSetLookup>>) {
        self.fakeip.set_rule_sets(rs.clone()); *self.rule_sets.write() = rs;
    }
    pub fn set_detour_dialer(&self, d: Weak<dyn DnsDetourDialer>) { *self.detour_dialer.write() = Some(d); }
    fn detour_dialer(&self) -> Option<Arc<dyn DnsDetourDialer>> {
        self.detour_dialer.read().as_ref().and_then(Weak::upgrade)
    }
    pub fn lookup_cached_ips_any(&self, host: &str) -> Vec<IpAddr> {
        let mut out = self.lookup_hosts(host).unwrap_or_default();
        let h = norm_domain(host);
        if h.is_empty() { return out; }
        let (now, mut cache) = (Instant::now(), self.cache.lock());
        for key in [h.clone(), format!("direct:{h}"), format!("proxy:{h}")] {
            if let Some(e) = cache.get(&key).filter(|e| e.expires_at > now) {
                for &ip in &e.ips { if !out.contains(&ip) { out.push(ip); } }
            }
        }
        out
    }
    pub fn flush_cache(&self) {
        self.cache.lock().clear(); self.upstream_health.lock().clear(); self.doh_h2_pool.lock().clear();
    }
    fn acquire_flight(&self, key: &str) -> FlightSlot<'_> {
        let mut map = self.inflight.lock();
        if let Some(rx) = map.get(key) { return FlightSlot::Follower(rx.clone()); }
        let (tx, rx) = tokio::sync::watch::channel(None); map.insert(key.into(), rx);
        FlightSlot::Leader(FlightGuard { map: &self.inflight, key: key.into(), tx: Some(tx) })
    }
    fn order_servers(&self, servers: &[DnsServerSpec]) -> Vec<DnsServerSpec> {
        if servers.len() <= 1 { return servers.to_vec(); }
        let (now, health) = (Instant::now(), self.upstream_health.lock());
        let mut keyed: Vec<(bool, u32, usize)> = servers.iter().enumerate().map(|(i, s)| {
            let (cd, sc) = health.get(&s.raw).map_or((false, 150), |h| (
                h.cooldown_until.is_some_and(|t| t > now),
                h.ewma_rtt_ms.unwrap_or(150).saturating_add(h.consecutive_failures.saturating_mul(500)),
            ));
            (cd, sc, i)
        }).collect();
        drop(health); keyed.sort_unstable();
        keyed.into_iter().map(|(_, _, i)| servers[i].clone()).collect()
    }
    fn update_health(&self, raw: &str, f: impl FnOnce(&mut UpstreamHealth)) {
        let mut h = self.upstream_health.lock();
        if h.len() >= 128 && !h.contains_key(raw) {
            let now = Instant::now(); h.retain(|_, v| v.cooldown_until.is_some_and(|t| t > now));
        }
        f(h.entry(raw.into()).or_default());
    }
    fn record_upstream_success(&self, raw: &str, rtt_ms: u32) {
        let c = rtt_ms.clamp(1, 10_000);
        self.update_health(raw, |e| {
            e.consecutive_failures = 0; e.cooldown_until = None;
            e.ewma_rtt_ms = Some(e.ewma_rtt_ms.map_or(c, |p| ((p as u64 * 3 + c as u64) / 4) as u32));
        });
    }
    fn record_upstream_failure(&self, raw: &str) {
        self.update_health(raw, |e| {
            e.consecutive_failures = e.consecutive_failures.saturating_add(1);
            let s = (10u64 << e.consecutive_failures.min(3).saturating_sub(1)).min(60);
            e.cooldown_until = Some(Instant::now() + Duration::from_secs(s));
            e.ewma_rtt_ms = Some(e.ewma_rtt_ms.unwrap_or(1500).max(1500));
        });
    }
    fn note_upstream_slow(&self, raw: &str) {
        self.update_health(raw, |e| e.ewma_rtt_ms = Some(e.ewma_rtt_ms.unwrap_or(400).max(400)));
    }
    fn take_pooled_doh_h2(&self, key: &str) -> Option<DohH2Sender> {
        let (now, gen, mut pool) = (Instant::now(), current_egress_generation(), self.doh_h2_pool.lock());
        let e = pool.get_mut(key)?;
        if !e.is_fresh(now, gen) { pool.remove(key); return None; }
        e.last_used = now; Some(e.sender.clone())
    }
    fn put_pooled_doh_h2(&self, key: String, sender: DohH2Sender, egress_gen: u64) {
        if sender.is_closed() || egress_gen != current_egress_generation() { return; }
        let (now, mut pool) = (Instant::now(), self.doh_h2_pool.lock());
        pool.retain(|_, e| e.is_fresh(now, egress_gen));
        if pool.len() >= DOH_POOL_MAX_ENTRIES && !pool.contains_key(&key) {
            if let Some(old) = pool.iter().min_by_key(|(_, e)| e.last_used).map(|(k, _)| k.clone()) {
                pool.remove(&old);
            }
        }
        pool.insert(key, PooledDohH2 { sender, created_at: now, last_used: now, egress_gen });
    }
    pub fn clear_records(&self) { self.history.lock().records.clear(); }
    pub fn records_snapshot(&self) -> DnsRecordsSnapshot {
        let (cache_count, fake_ip_count) = (self.cache.lock().len(), self.fakeip.len());
        let h = self.history.lock();
        let records = h.records.iter().rev().map(|r| DnsQueryRecord {
            id: r.id, domain: r.domain.clone(), qtype: format_qtype(r.qtype),
            time: chrono::DateTime::from_timestamp_millis(r.unix_ms)
                .unwrap_or(chrono::DateTime::UNIX_EPOCH).to_rfc3339(),
            source: r.source.into(), answers: r.answers.to_strings(),
            upstream: r.upstream.to_string(), latency_ms: r.latency_ms as u64, cached: r.cached,
        }).collect();
        DnsRecordsSnapshot {
            fake_ip_enabled: self.fakeip.is_enabled(), cache_count, fake_ip_count,
            total_queries: h.total_queries, cache_hits: h.cache_hits,
            fake_ip_hits: h.fake_ip_hits, error_count: h.error_count, records,
        }
    }
    fn record_query(
        &self, domain: &str, qtype: u16, source: &'static str, answers: CompactAnswers,
        upstream: Cow<'static, str>, latency_ms: u64, cached: bool,
    ) {
        let unix_ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64);
        let mut h = self.history.lock();
        h.next_id = h.next_id.wrapping_add(1); h.total_queries = h.total_queries.saturating_add(1);
        if cached { h.cache_hits = h.cache_hits.saturating_add(1); }
        if source == "fake-ip" { h.fake_ip_hits = h.fake_ip_hits.saturating_add(1); }
        if source == "error" { h.error_count = h.error_count.saturating_add(1); }
        let mut dom = if h.records.len() >= MAX_DNS_RECORDS {
            let mut s = h.records.pop_front().unwrap().domain;
            s.clear(); s
        } else {
            String::with_capacity(domain.len().max(64))
        };
        dom.push_str(domain);
        let id = h.next_id;
        h.records.push_back(CompactDnsRecord {
            id, unix_ms, domain: dom, qtype, source, answers, upstream,
            latency_ms: latency_ms.min(u32::MAX as u64) as u32, cached,
        });
    }
    fn record_ips(
        &self, dom: &str, qt: u16, src: &'static str, ips: &[IpAddr],
        up: Cow<'static, str>, lat: u64, cached: bool,
    ) { self.record_query(dom, qt, src, CompactAnswers::from_ips(ips, qt), up, lat, cached); }
    fn record_err(&self, dom: &str, qt: u16, servers: &[DnsServerSpec], started: Instant) {
        let up = Cow::Owned(Self::format_servers_label(servers));
        let lat = started.elapsed().as_millis() as u64;
        self.record_query(dom, qt, "error", CompactAnswers::Empty, up, lat, false);
    }
    fn format_servers_label(servers: &[DnsServerSpec]) -> String {
        match servers.first() {
            Some(f) if servers.len() > 1 => format!("{} (+{})", f.raw, servers.len() - 1),
            Some(f) => f.raw.clone(), None => "system".into(),
        }
    }
    fn lookup_hosts_direct_in<'a>(cfg: &'a DnsMutableConfig, d: &str) -> Option<&'a [IpAddr]> {
        (!cfg.hosts.is_empty()).then(|| cfg.hosts.get(d).map(Vec::as_slice)).flatten().or_else(|| {
            cfg.wildcard_hosts.iter().find_map(|(p, i)| wildcard_domain_match(p, d).then_some(i.as_slice()))
        })
    }
    fn resolve_host_alias_in(cfg: &DnsMutableConfig, domain: &str) -> String {
        let mut cur = norm_domain(domain);
        if cur.is_empty() || (cfg.host_aliases.is_empty() && cfg.wildcard_host_aliases.is_empty()) {
            return cur;
        }
        let mut seen: Vec<String> = Vec::with_capacity(6);
        for _ in 0..6 {
            let next = cfg.host_aliases.get(&cur).map(String::as_str).or_else(|| {
                cfg.wildcard_host_aliases.iter()
                    .find_map(|(p, t)| wildcard_domain_match(p, &cur).then_some(t.as_str()))
            });
            let Some(nd) = next.filter(|&n| n != cur && !seen.iter().any(|v| v == n)) else { break; };
            seen.push(cur); cur = nd.into();
        }
        cur
    }
    fn lookup_hosts_in(cfg: &DnsMutableConfig, d: &str) -> Option<Vec<IpAddr>> {
        if cfg.hosts.is_empty() && cfg.wildcard_hosts.is_empty() { return None; }
        if let Some(ips) = Self::lookup_hosts_direct_in(cfg, d) { return Some(ips.to_vec()); }
        if cfg.host_aliases.is_empty() && cfg.wildcard_host_aliases.is_empty() { return None; }
        let c = Self::resolve_host_alias_in(cfg, d);
        (c != d).then(|| Self::lookup_hosts_direct_in(cfg, &c).map(<[IpAddr]>::to_vec)).flatten()
    }
    pub fn resolve_host_alias(&self, d: &str) -> String { Self::resolve_host_alias_in(&self.cfg.read(), d) }
    pub fn lookup_hosts(&self, d: &str) -> Option<Vec<IpAddr>> {
        Self::lookup_hosts_in(&self.cfg.read(), &norm_domain(d))
    }
    fn server_host_equals(srv: &DnsServerSpec, h1: &str, h2: &str) -> bool {
        srv.upstream_endpoint().is_some_and(|(_, h, _)| {
            let n = strip_brackets(h).trim_end_matches('.');
            n.eq_ignore_ascii_case(h1) || n.eq_ignore_ascii_case(h2)
        })
    }
    fn match_policy_alias<'a>(
        &self, list: &'a [PolicyEntry], host: &str, alias: &str, allow_geo: bool,
    ) -> Option<&'a [DnsServerSpec]> {
        self.match_policy_in(list, host, allow_geo)
            .or_else(|| (alias != host).then(|| self.match_policy_in(list, alias, allow_geo)).flatten())
    }
    fn try_resolve_static(&self, host: &str) -> Option<Vec<IpAddr>> {
        if let Ok(ip) = strip_brackets(host).parse::<IpAddr>() { return Some(vec![ip]); }
        let ips = self.lookup_hosts(host)?;
        self.record_ips(host, 0, "hosts", &ips, Cow::Borrowed("hosts"), 0, false); Some(ips)
    }
    fn check_cached(
        &self, key: &str, cached_up: &'static str, allow_empty: bool,
    ) -> Result<Option<FlightOutcome>> {
        let Some((ips, rcode, ttl)) = self.get_cached_entry(key) else { return Ok(None); };
        if allow_empty || !ips.is_empty() {
            return Ok(Some(FlightOutcome { ips, source: "cache", upstream: cached_up.into(), rcode, ttl }));
        }
        if rcode == ResponseCode::NXDomain { bail!("cached NXDomain for {key}"); }
        Ok(None)
    }
    async fn resolve_cached_flight<F, Fut>(
        &self, fk: &str, ck: &str, up: &'static str, allow_empty: bool, compute: F,
    ) -> Result<(FlightOutcome, FlightHit)>
    where F: FnOnce() -> Fut, Fut: Future<Output = Result<FlightOutcome>> {
        if let Some(o) = self.check_cached(ck, up, allow_empty)? { return Ok((o, FlightHit::Cached)); }
        let mut compute = Some(compute);
        for _ in 0..2 {
            match self.acquire_flight(fk) {
                FlightSlot::Follower(rx) => if let Some(r) = wait_for_flight(rx).await {
                    return r.map(|o| (o, FlightHit::Coalesced)).map_err(|m| anyhow!(m));
                },
                FlightSlot::Leader(guard) => {
                    match self.check_cached(ck, up, allow_empty) {
                        Ok(Some(o)) => { guard.complete(Ok(o.clone())); return Ok((o, FlightHit::Cached)); }
                        Err(e) => { guard.complete(Err(format!("{e:#}"))); return Err(e); }
                        Ok(None) => {}
                    }
                    let res = (compute.take().unwrap())().await;
                    guard.complete(res.as_ref().map(Clone::clone).map_err(|e| format!("{e:#}")));
                    return res.map(|o| (o, FlightHit::Computed));
                }
            }
        }
        bail!("DNS lookup interrupted for {ck}")
    }
    async fn resolve_host_flight(
        &self, host: &str, hl: &str, key: String, cache_lbl: &'static str, coalesced_lbl: &'static str,
        is_bootstrap: bool, record_history: bool,
        pick: impl FnOnce(&DnsMutableConfig, &str) -> (Vec<DnsServerSpec>, &'static str),
    ) -> Result<Vec<IpAddr>> {
        let (out, hit) = self.resolve_cached_flight(&key, &key, cache_lbl, false, || async {
            let (cfg, started) = (self.cfg.read().clone(), Instant::now());
            let qh = Self::resolve_host_alias_in(&cfg, hl);
            let (servers, src) = pick(&cfg, &qh);
            let qres = match self.query_server_group(&cfg, &qh, &servers, is_bootstrap).await {
                Ok((v, _, t)) if !v.is_empty() => Ok((v, src, Self::format_servers_label(&servers), t)),
                _ => system_lookup(&qh, cfg.ipv6).await.map(|v| (v, "system", "system".into(), Some(120))),
            };
            match qres {
                Ok((ips, source, up, ttl)) => {
                    if record_history {
                        let lat = started.elapsed().as_millis() as u64;
                        self.record_ips(host, 0, source, &ips, Cow::Owned(up.clone()), lat, false);
                    }
                    let rcode = ResponseCode::NoError;
                    self.put_cached_with_ttl(key.clone(), ips.clone(), rcode, ttl);
                    Ok(FlightOutcome { ips, source, upstream: up, rcode, ttl: ttl.unwrap_or(60) })
                }
                Err(e) => { if record_history { self.record_err(host, 0, &servers, started); } Err(e) }
            }
        }).await?;
        if record_history && !matches!(hit, FlightHit::Computed) {
            let lbl = if matches!(hit, FlightHit::Coalesced) { coalesced_lbl } else { cache_lbl };
            self.record_ips(host, 0, "cache", &out.ips, Cow::Borrowed(lbl), 0, true);
        }
        Ok(out.ips)
    }
    pub async fn resolve_proxy_server(&self, host: &str) -> Result<Vec<IpAddr>> {
        if let Some(ips) = self.try_resolve_static(host) { return Ok(ips); }
        let hl = norm_domain(host);
        if let Some((ips, _, _, true)) = self.lookup_cache_raw(&format!("proxy:{hl}")) {
            if !ips.is_empty() {
                self.record_ips(host, 0, "cache", &ips, Cow::Borrowed("proxy-server-stale"), 0, true);
                if let (Some(this), Ok(rt)) =
                    (self.self_weak.read().upgrade(), tokio::runtime::Handle::try_current())
                {
                    let (ho, hlo) = (host.to_string(), hl.clone());
                    rt.spawn(async move { let _ = this.resolve_proxy_uncached(&ho, &hlo, false).await; });
                }
                return Ok(ips);
            }
        }
        self.resolve_proxy_uncached(host, &hl, true).await
    }
    async fn resolve_proxy_uncached(&self, host: &str, hl: &str, rec: bool) -> Result<Vec<IpAddr>> {
        self.resolve_host_flight(
            host, hl, format!("proxy:{hl}"), "proxy-server-cache", "proxy-server-coalesced", true, rec,
            |cfg, qh| {
                let no_self = |l: &[DnsServerSpec]| -> Vec<_> {
                    l.iter().filter(|s| !Self::server_host_equals(s, hl, qh)).cloned().collect()
                };
                if let Some(p) = self.match_policy_alias(&cfg.proxy_server_policies, hl, qh, true)
                    .map(no_self).filter(|v| !v.is_empty()) { (p, "proxy-policy") }
                else if let Some(p) = self.match_policy_alias(&cfg.policies, hl, qh, false)
                    .map(no_self).filter(|v| !v.is_empty()) { (p, "policy") }
                else {
                    let fb = no_self(&cfg.proxy_server_nameservers);
                    if fb.is_empty() { (cfg.default_nameservers.clone(), "default") }
                    else { (fb, "proxy-server") }
                }
            },
        ).await
    }
    pub async fn resolve_direct(&self, host: &str) -> Result<Vec<IpAddr>> {
        if let Some(ips) = self.try_resolve_static(host) { return Ok(ips); }
        let hl = norm_domain(host);
        self.resolve_host_flight(
            host, &hl, format!("direct:{hl}"), "direct-cache", "direct-coalesced", false, true,
            |cfg, q| {
                if cfg.direct_nameserver_follow_policy {
                    if let Some(p) = self.match_policy_alias(&cfg.policies, &hl, q, true) {
                        return (p.to_vec(), "policy");
                    }
                }
                (cfg.direct_nameservers.clone(), "direct")
            },
        ).await
    }
    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        let h = norm_domain(strip_brackets(host));
        if let Ok(ip) = h.parse::<IpAddr>() { return Ok(vec![ip]); }
        let (cfg, started) = (self.cfg.read().clone(), Instant::now());
        match self.resolve_with_meta(&cfg, &h).await {
            Ok((ips, src, up, cached, rc, _)) => {
                let lat = if cached { 0 } else { started.elapsed().as_millis() as u64 };
                self.record_ips(&h, 0, src, &ips, Cow::Owned(up), lat, cached);
                if ips.is_empty() { bail!("dns returned no IP answers for {h} ({rc})"); }
                Ok(ips)
            }
            Err(e) => { self.record_err(&h, 0, &cfg.nameservers, started); Err(e) }
        }
    }
    async fn resolve_with_meta(
        &self, cfg: &DnsMutableConfig, h: &str,
    ) -> Result<(Vec<IpAddr>, &'static str, String, bool, ResponseCode, u32)> {
        if let Some(ips) = Self::lookup_hosts_in(cfg, h) {
            return Ok((ips, "hosts", "hosts".into(), false, ResponseCode::NoError, 60));
        }
        let (o, hit) = self
            .resolve_cached_flight(&format!("std:{h}"), h, "cache", true, || self.resolve_uncached(cfg, h))
            .await?;
        let (src, cached) = match hit { FlightHit::Computed => (o.source, false), _ => ("cache", true) };
        Ok((o.ips, src, o.upstream, cached, o.rcode, o.ttl))
    }
    fn finish(
        &self, h: &str, ips: Vec<IpAddr>, source: &'static str, servers: &[DnsServerSpec],
        rcode: ResponseCode, ttl: Option<u32>,
    ) -> FlightOutcome {
        let def = if ips.is_empty() { 10 } else { 60 };
        if !ips.is_empty() { self.put_cached_with_ttl(h.into(), ips.clone(), rcode, ttl); }
        else if rcode == ResponseCode::NXDomain {
            self.put_cached_with_ttl(h.into(), Vec::new(), rcode, Some(10));
        }
        let upstream = Self::format_servers_label(servers);
        FlightOutcome { ips, source, upstream, rcode, ttl: ttl.unwrap_or(def) }
    }
    async fn resolve_uncached(&self, cfg: &DnsMutableConfig, h: &str) -> Result<FlightOutcome> {
        let qh = Self::resolve_host_alias_in(cfg, h);
        let is_auth = |rc| matches!(rc, ResponseCode::NoError | ResponseCode::NXDomain);
        if let Some(pol) = self.match_policy_alias(&cfg.policies, h, &qh, true) {
            if let Ok((ips, rc, ttl)) = self.query_server_group(cfg, &qh, pol, false).await {
                if !ips.is_empty() || is_auth(rc) { return Ok(self.finish(h, ips, "policy", pol, rc, ttl)); }
            }
        }
        let prim = self.query_server_group(cfg, &qh, &cfg.nameservers, false).await.ok();
        if let Some((ips, rc, ttl)) = prim.as_ref().filter(|(v, _, _)| !v.is_empty()) {
            if !cfg.fallbacks.is_empty() && self.should_use_fallback(cfg, &qh, ips) {
                if let Ok((fb, frc, ft)) = self.query_server_group(cfg, &qh, &cfg.fallbacks, false).await {
                    if !fb.is_empty() { return Ok(self.finish(h, fb, "fallback", &cfg.fallbacks, frc, ft)); }
                }
            }
            return Ok(self.finish(h, ips.clone(), "nameserver", &cfg.nameservers, *rc, *ttl));
        }
        if !cfg.fallbacks.is_empty() {
            if let Ok((fb, frc, ft)) = self.query_server_group(cfg, &qh, &cfg.fallbacks, false).await {
                if !fb.is_empty() || is_auth(frc) {
                    return Ok(self.finish(h, fb, "fallback", &cfg.fallbacks, frc, ft));
                }
            }
        }
        if let Some((_, rc, ttl)) = prim.filter(|(_, rc, _)| is_auth(*rc)) {
            let t = if cfg.fallbacks.is_empty() { ttl } else { Some(10) };
            return Ok(self.finish(h, Vec::new(), "nameserver", &cfg.nameservers, rc, t));
        }
        let sys = system_lookup(&qh, cfg.ipv6).await?;
        let rcode = ResponseCode::NoError;
        self.put_cached_with_ttl(h.into(), sys.clone(), rcode, Some(60));
        Ok(FlightOutcome { ips: sys, source: "system", upstream: "system".into(), rcode, ttl: 60 })
    }
    fn fakeip_answer(&self, domain: &str, qt: u16, ipv6_on: bool) -> (Option<IpAddr>, &'static str, u32) {
        match qt {
            1 => (Some(IpAddr::V4(self.fakeip.allocate_v4(domain))), "fake-ip", 1),
            28 => (ipv6_on.then(|| self.fakeip.allocate_v6(domain)).flatten().map(IpAddr::V6), "fake-ip", 1),
            _ => (None, "suppressed", 0),
        }
    }
    pub fn try_handle_dns_wire_fast(&self, wire_req: &[u8], out: &mut [u8]) -> Option<usize> {
        let mut nb = [0u8; 256];
        let (qe, rd, qt, qn) = parse_wire_q1(wire_req, &mut nb)?;
        let ipv6_on = self.ipv6_on.load(Ordering::Relaxed);
        if self.has_hosts.load(Ordering::Acquire) {
            if let Some(hips) = Self::lookup_hosts_in(&self.cfg.read(), qn) {
                if !matches!(qt, 1 | 28) { return None; }
                let n = write_fast_resp(wire_req, qe, rd, 0, qt, 60, &hips, out)?;
                self.record_ips(qn, qt, "hosts", &hips, Cow::Borrowed("hosts"), 0, false); return Some(n);
            }
        }
        if self.fakeip.should_fake(qn) {
            let (ip_opt, src, ttl) = self.fakeip_answer(qn, qt, ipv6_on);
            let slice = ip_opt.as_ref().map_or(&[][..], std::slice::from_ref);
            let n = write_fast_resp(wire_req, qe, rd, 0, qt, ttl, slice, out)?;
            let ans = ip_opt.map_or(CompactAnswers::Empty, CompactAnswers::One);
            self.record_query(qn, qt, src, ans, Cow::Borrowed("fake-ip"), 0, false); return Some(n);
        }
        if matches!(qt, 64 | 65) { return None; }
        let (ips, rcode, ttl) = self.get_cached_entry(qn)?;
        let rc = fast_rcode_u8(rcode)?;
        let n = write_fast_resp(wire_req, qe, rd, rc, qt, ttl.clamp(1, 3600), &ips, out)?;
        self.record_ips(qn, qt, "cache", &ips, Cow::Borrowed("cache"), 0, true); Some(n)
    }
    pub async fn handle_dns_packet(&self, wire_req: &[u8]) -> Result<Vec<u8>> {
        let mut fast = [0u8; 512];
        if let Some(n) = self.try_handle_dns_wire_fast(wire_req, &mut fast) { return Ok(fast[..n].to_vec()); }
        let (started, req) = (Instant::now(), Message::from_vec(wire_req)?);
        if req.message_type() != MessageType::Query { bail!("ignoring incoming DNS response (QR=1)"); }
        let cfg = self.cfg.read().clone();
        let Some(q) = req.queries().first().cloned() else {
            return reply_msg(&req, None, ResponseCode::FormErr, 0, &[]);
        };
        let (qname, qtype) = (q.name().to_utf8(), q.query_type());
        let (domain, qt_u16) = (qname.trim_end_matches('.'), u16::from(qtype));
        let hosts_hit = Self::lookup_hosts_in(&cfg, &norm_domain(domain));
        if let Some(ref hips) = hosts_hit {
            if matches!(qtype, RecordType::A | RecordType::AAAA) {
                self.record_ips(domain, qt_u16, "hosts", hips, Cow::Borrowed("hosts"), 0, false);
                return reply_msg(&req, Some(&q), ResponseCode::NoError, 60, hips);
            }
        } else if self.fakeip.should_fake(domain) && matches!(qt_u16, 1 | 28 | 64 | 65) {
            let (ip_opt, src, _) = self.fakeip_answer(domain, qt_u16, cfg.ipv6);
            let ans = ip_opt.map_or(CompactAnswers::Empty, CompactAnswers::One);
            self.record_query(domain, qt_u16, src, ans, Cow::Borrowed("fake-ip"), 0, false);
            return reply_msg(&req, Some(&q), ResponseCode::NoError, 1, ip_opt.as_ref().map_or(&[], std::slice::from_ref));
        }
        if matches!(qtype, RecordType::A | RecordType::AAAA) {
            return match self.resolve_with_meta(&cfg, &domain.trim().to_ascii_lowercase()).await {
                Ok((ips, src, up, cached, rc, ttl)) => {
                    let lat = if cached { 0 } else { started.elapsed().as_millis() as u64 };
                    self.record_ips(domain, qt_u16, src, &ips, Cow::Owned(up), lat, cached);
                    let ttl_c = ttl.clamp(1, 3600);
                    let mut nb = [0u8; 256];
                    if let (Some((qe, rd, qt, _)), Some(rc_b)) = (parse_wire_q1(wire_req, &mut nb), fast_rcode_u8(rc)) {
                        if let Some(n) = write_fast_resp(wire_req, qe, rd, rc_b, qt, ttl_c, &ips, &mut fast) {
                            return Ok(fast[..n].to_vec());
                        }
                    }
                    reply_msg(&req, Some(&q), rc, ttl_c, &ips)
                }
                Err(e) => {
                    crate::klog_warn!("[DNS] resolve {domain} ({qtype}) failed: {e:#}");
                    self.record_err(domain, qt_u16, &cfg.nameservers, started);
                    reply_msg(&req, Some(&q), ResponseCode::ServFail, 0, &[])
                }
            };
        }
        let mut fwd = wire_req.to_vec();
        if fwd.len() >= 2 { fwd[0..2].copy_from_slice(&rand::random::<u16>().to_be_bytes()); }
        let servers = self.match_policy_in(&cfg.policies, &domain.to_ascii_lowercase(), true)
            .unwrap_or(&cfg.nameservers);
        if let Some((mut raw, parsed, win)) = self.exchange_wire_group(&cfg, servers, &fwd, false).await {
            let ans = parsed.answers().iter()
                .filter_map(Record::data).map(ToString::to_string).take(4).collect();
            if raw.len() >= 2 { raw[0..2].copy_from_slice(&req.id().to_be_bytes()); }
            let (ca, lat) = (CompactAnswers::Strs(ans), started.elapsed().as_millis() as u64);
            self.record_query(domain, qt_u16, "nameserver", ca, Cow::Owned(win), lat, false);
            return Ok(raw);
        }
        self.record_err(domain, qt_u16, servers, started);
        reply_msg(&req, Some(&q), ResponseCode::ServFail, 0, &[])
    }
    fn match_policy_in<'a>(
        &self, list: &'a [PolicyEntry], d: &str, allow_geo: bool,
    ) -> Option<&'a [DnsServerSpec]> {
        for p in list {
            for m in &p.matchers {
                if let Some(gs) = m.strip_prefix("geosite:") {
                    if allow_geo && self.geo.match_geosite(gs, d) { return Some(&p.servers); }
                } else if let Some(rs) = m.strip_prefix("rule-set:") {
                    if allow_geo && self.rule_sets.read().as_ref().is_some_and(|lk| {
                        let td = TargetAddr::Domain(d.into(), 0);
                        let md = Metadata::from_target(Network::Tcp, "DNS", None, td);
                        lk.matches_rule_set_pre_dns(rs.trim(), &md) == Some(true)
                    }) { return Some(&p.servers); }
                } else if !allow_geo && matches!(m.as_str(), "*" | "+.*" | ".*") { continue; }
                else if wildcard_domain_match(m, d) { return Some(&p.servers); }
            }
        }
        None
    }
    fn should_use_fallback(&self, cfg: &DnsMutableConfig, domain: &str, ips: &[IpAddr]) -> bool {
        cfg.fallback_domains.iter().any(|p| wildcard_domain_match(p, domain)) || ips.iter().any(|&ip| {
            cfg.fallback_cidrs.iter().any(|c| c.contains(&ip))
                || (cfg.fallback_geoip && !self.geo.match_geoip(&cfg.fallback_geoip_code, ip))
        })
    }
    fn lookup_cache_raw(&self, key: &str) -> Option<(Vec<IpAddr>, ResponseCode, u32, bool)> {
        let (mut cache, now) = (self.cache.lock(), Instant::now());
        let e = cache.get(key)?;
        if e.expires_at > now {
            let rem = e.expires_at.saturating_duration_since(now).as_secs().clamp(1, 3600) as u32;
            return Some((e.ips.clone(), e.rcode, rem, false));
        }
        if e.stale_until > now { return Some((e.ips.clone(), e.rcode, 0, true)); }
        cache.pop(key); None
    }
    fn get_cached_entry(&self, key: &str) -> Option<(Vec<IpAddr>, ResponseCode, u32)> {
        self.lookup_cache_raw(key).filter(|x| !x.3).map(|(i, r, t, _)| (i, r, t))
    }
    fn put_cached_with_ttl(&self, key: String, ips: Vec<IpAddr>, rcode: ResponseCode, ttl_secs: Option<u32>) {
        if ttl_secs == Some(0) { return; }
        let secs = if ips.is_empty() {
            if rcode != ResponseCode::NXDomain { return; }
            ttl_secs.map_or(10, |t| (t as u64).clamp(1, 30))
        } else { ttl_secs.map_or(120, |t| (t as u64).clamp(1, 3600)) };
        let expires_at = Instant::now() + Duration::from_secs(secs);
        let stale_until = if !ips.is_empty() && rcode == ResponseCode::NoError && secs >= 30 {
            expires_at + Duration::from_secs(300)
        } else { expires_at };
        self.cache.lock().put(key, CacheEntry { ips, rcode, expires_at, stale_until });
    }
    async fn race_server_group<T, F, Fut, A>(
        &self, servers: &[DnsServerSpec], make_query: F, mut on_ok: A,
    ) -> Result<(T, String)>
    where F: Fn(DnsServerSpec) -> Fut, Fut: Future<Output = Result<T>>, A: FnMut(T) -> RaceAccept<T> {
        let ord = self.order_servers(servers);
        if ord.is_empty() { bail!("no dns servers configured"); }
        let (mut infl, mut pend) = (FuturesUnordered::new(), Vec::with_capacity(DNS_RACE_MAX_IN_FLIGHT));
        let (mut next_idx, mut last_err) = (0usize, anyhow!("no dns servers succeeded"));
        let stagger = tokio::time::sleep(DNS_RACE_STAGGER); tokio::pin!(stagger);
        async fn timed<T, F: Future<Output = Result<T>>>(idx: usize, f: F) -> (usize, Instant, Result<T>) {
            let t = Instant::now(); (idx, t, f.await)
        }
        macro_rules! launch { ($reset:expr) => {{
            let idx = next_idx; next_idx += 1; pend.push(idx);
            infl.push(timed(idx, make_query(ord[idx].clone())));
            if $reset { stagger.as_mut().reset(tokio::time::Instant::now() + DNS_RACE_STAGGER); }
        }}; }
        launch!(false);
        loop {
            let can_launch = next_idx < ord.len() && infl.len() < DNS_RACE_MAX_IN_FLIGHT;
            tokio::select! {
                done = infl.next() => {
                    let Some((idx, started, res)) = done else { break; };
                    pend.retain(|&p| p != idx);
                    match res {
                        Ok(val) => {
                            let ms = started.elapsed().as_millis().clamp(1, 10_000) as u32;
                            self.record_upstream_success(&ord[idx].raw, ms);
                            if let RaceAccept::Win(w) = on_ok(val) { return Ok((w, ord[idx].raw.clone())); }
                            if infl.is_empty() && next_idx < ord.len() { launch!(true); }
                        }
                        Err(e) => {
                            self.record_upstream_failure(&ord[idx].raw); last_err = e;
                            if next_idx < ord.len() { launch!(true); }
                        }
                    }
                }
                _ = &mut stagger, if can_launch => {
                    for &s in &pend { self.note_upstream_slow(&ord[s].raw); }
                    launch!(true);
                }
            }
        }
        Err(last_err)
    }
    async fn exchange_wire_group(
        &self, cfg: &DnsMutableConfig, servers: &[DnsServerSpec], wire_req: &[u8], is_bootstrap: bool,
    ) -> Option<(Vec<u8>, Message, String)> {
        let ((raw, parsed), win) = self.race_server_group(servers, |srv| async move {
            let raw = self.exchange_wire_single(cfg, &srv, wire_req, is_bootstrap).await?;
            let parsed = validate_dns_response_bytes(wire_req, &raw)?;
            Ok((raw, parsed))
        }, RaceAccept::Win).await.ok()?;
        Some((raw, parsed, win))
    }
    async fn query_server_group(
        &self, cfg: &DnsMutableConfig, host: &str, servers: &[DnsServerSpec], is_bootstrap: bool,
    ) -> Result<(Vec<IpAddr>, ResponseCode, Option<u32>)> {
        if servers.is_empty() {
            return system_lookup(host, cfg.ipv6).await.map(|ips| (ips, ResponseCode::NoError, Some(60)));
        }
        let mut empty: Option<(ResponseCode, Option<u32>)> = None;
        let res = self.race_server_group(
            servers, |srv| async move { self.query_single_server(cfg, host, &srv, is_bootstrap).await },
            |(ips, rc, ttl)| if !ips.is_empty() { RaceAccept::Win((ips, rc, ttl)) } else {
                if empty.is_none() || rc == ResponseCode::NXDomain { empty = Some((rc, ttl)); }
                RaceAccept::Continue
            },
        ).await;
        res.map(|(w, _)| w).or_else(|e| empty.map_or(Err(e), |(rc, t)| Ok((Vec::new(), rc, t))))
    }
    async fn query_type_with_cname(
        &self, cfg: &DnsMutableConfig, host: &str, rtype: RecordType, srv: &DnsServerSpec, is_bootstrap: bool,
    ) -> Result<(Vec<IpAddr>, ResponseCode, Option<u32>)> {
        let mut cur = norm_domain(host);
        let (mut visited, mut ttl) = (vec![cur.clone()], None);
        for _ in 0..=4 {
            let req = build_dns_query(&cur, rtype)?;
            let raw = self.exchange_wire_single(cfg, srv, &req, is_bootstrap).await?;
            let msg = validate_dns_response_bytes(&req, &raw)?;
            let (rc, mut ips) = (msg.response_code(), Vec::new());
            ttl = merge_min_ttl(ttl, extract_ips_and_min_ttl(&msg, Some(rtype), &mut ips));
            if !ips.is_empty() { return Ok((ips, ResponseCode::NoError, ttl)); }
            if rc == ResponseCode::NoError {
                if let Some((tgt, cttl)) = extract_terminal_cname(&msg, &cur) {
                    ttl = merge_min_ttl(ttl, cttl);
                    if !visited.iter().any(|v| v == &tgt) { visited.push(tgt.clone()); cur = tgt; continue; }
                }
            }
            if matches!(rc, ResponseCode::NoError | ResponseCode::NXDomain) { return Ok((vec![], rc, ttl)); }
            bail!("dns server {} returned response code {rc}", srv.raw);
        }
        Ok((Vec::new(), ResponseCode::NoError, ttl))
    }
    async fn query_single_server(
        &self, cfg: &DnsMutableConfig, host: &str, srv: &DnsServerSpec, is_bootstrap: bool,
    ) -> Result<(Vec<IpAddr>, ResponseCode, Option<u32>)> {
        if matches!(srv.kind, UpstreamKind::System) {
            return system_lookup(host, cfg.ipv6).await.map(|ips| (ips, ResponseCode::NoError, Some(60)));
        }
        if !cfg.ipv6 { return self.query_type_with_cname(cfg, host, RecordType::A, srv, is_bootstrap).await; }
        let (ra, r6) = tokio::join!(
            self.query_type_with_cname(cfg, host, RecordType::A, srv, is_bootstrap),
            self.query_type_with_cname(cfg, host, RecordType::AAAA, srv, is_bootstrap),
        );
        let (mut out, mut ok, mut rc, mut ttl, mut err) = (vec![], false, ResponseCode::ServFail, None, None);
        for r in [ra, r6] {
            match r {
                Ok((ips, c, t)) => {
                    ok = true; if rc != ResponseCode::NoError { rc = c; }
                    if !ips.is_empty() { ttl = merge_min_ttl(ttl, t); }
                    for ip in ips { if !out.contains(&ip) { out.push(ip); } }
                }
                Err(e) => if err.is_none() { err = Some(e); },
            }
        }
        if !out.is_empty() { Ok((out, ResponseCode::NoError, ttl)) }
        else if ok { Ok((Vec::new(), rc, ttl)) }
        else { Err(err.unwrap_or_else(|| anyhow!("dns server {} returned no valid response", srv.raw))) }
    }
    async fn exchange_stream_kind<S: DnsStream, F: FnOnce() -> Fut, Fut: Future<Output = Result<S>>>(
        &self, srv: &DnsServerSpec, req: &[u8], doh_key: String, dial: F,
    ) -> Result<Vec<u8>> {
        use UpstreamKind as UK;
        match &srv.kind {
            UK::Udp(..) | UK::Tcp(..) => exchange_framed_stream(dial().await?, req, "TCP DNS").await,
            UK::Tls { sni, .. } => exchange_dot(dial().await?, sni, req, self.tls_config.clone()).await,
            UK::Doh { host: h, port: p, path, .. } => {
                self.exchange_doh_pooled(doh_key, h, *p, path, req, dial).await
            }
            UK::System => bail!("system resolver cannot exchange raw wire packet"),
        }
    }
    async fn exchange_wire_direct_ip(&self, srv: &DnsServerSpec, ip: IpAddr, req: &[u8]) -> Result<Vec<u8>> {
        let Some((_, h, p)) = srv.upstream_endpoint() else { bail!("system resolver has no wire endpoint"); };
        let sa = SocketAddr::new(ip, p);
        if matches!(srv.kind, UpstreamKind::Udp(..)) { return exchange_udp(sa, req).await; }
        self.exchange_stream_kind(srv, req, format!("direct|{sa}|{h}"),
            || dial_physical_tcp(sa, Duration::from_millis(2500))).await
    }
    async fn resolve_bootstrap_host(&self, cfg: &DnsMutableConfig, host: &str) -> Result<IpAddr> {
        let clean = strip_brackets(host);
        if let Ok(ip) = clean.parse::<IpAddr>() { return Ok(ip); }
        if let Some(ip) = self.lookup_hosts(clean).and_then(|v| v.first().copied()) { return Ok(ip); }
        let key = format!("bootstrap:{}", clean.to_ascii_lowercase());
        if let Some(ip) = self.get_cached_entry(&key).and_then(|c| c.0.first().copied()) { return Ok(ip); }
        let req_a = build_dns_query(clean, RecordType::A)?;
        let req_6 = if cfg.ipv6 { Some(build_dns_query(clean, RecordType::AAAA)?) } else { None };
        for srv in &cfg.default_nameservers {
            let Some(sip) = srv.upstream_endpoint().and_then(|(_, h, _)| strip_brackets(h).parse().ok())
            else { continue; };
            let (mut ips, mut min_ttl) = (Vec::new(), None);
            for req in [Some(req_a.as_slice()), req_6.as_deref()].into_iter().flatten() {
                if let Ok(raw) = self.exchange_wire_direct_ip(srv, sip, req).await {
                    if let Ok(msg) = validate_dns_response_bytes(req, &raw) {
                        min_ttl = merge_min_ttl(min_ttl, extract_ips_and_min_ttl(&msg, None, &mut ips));
                    }
                }
            }
            if let Some(&first) = ips.first() {
                self.put_cached_with_ttl(key, ips, ResponseCode::NoError, min_ttl.or(Some(300)));
                return Ok(first);
            }
        }
        let ips = system_lookup(clean, cfg.ipv6).await?;
        let first = *ips.first().ok_or_else(|| anyhow!("failed to bootstrap DNS host {clean}"))?;
        self.put_cached_with_ttl(key, ips, ResponseCode::NoError, Some(120)); Ok(first)
    }
    async fn exchange_doh_pooled<S: DnsStream, F: FnOnce() -> Fut, Fut: Future<Output = Result<S>>>(
        &self, pool_key: String, host: &str, port: u16, path: &str, wire_req: &[u8], dial: F,
    ) -> Result<Vec<u8>> {
        let host_hdr = format_doh_host_header(host, port);
        if let Some(mut sender) = self.take_pooled_doh_h2(&pool_key) {
            match send_doh_h2_request(&mut sender, &host_hdr, path, wire_req).await {
                Ok(resp) => return Ok(resp), Err(_) => { self.doh_h2_pool.lock().remove(&pool_key); }
            }
        }
        let (tls, gen) = (self.doh_tls_config.clone(), current_egress_generation());
        let (resp, h2) = exchange_doh_stream_pooled(dial().await?, port, host, path, wire_req, tls).await?;
        if let Some(s) = h2 { self.put_pooled_doh_h2(pool_key, s, gen); }
        Ok(resp)
    }
    pub async fn exchange_wire_for_test(&self, server_url: &str, domain: &str) -> Result<Vec<u8>> {
        let cfg = self.cfg.read().clone();
        let srv = DnsServerSpec::parse(server_url).ok_or_else(|| anyhow!("invalid test server: {server_url}"))?;
        let req = build_dns_query(domain, RecordType::A)?;
        self.exchange_wire_single(&cfg, &srv, &req, false).await
    }
    async fn exchange_wire_single(
        &self, cfg: &DnsMutableConfig, srv: &DnsServerSpec, wire_req: &[u8], is_bootstrap: bool,
    ) -> Result<Vec<u8>> {
        if !(is_bootstrap || in_dns_detour()) {
            let detour = match srv.detour.as_deref() {
                Some(d) if d.eq_ignore_ascii_case("DIRECT") => None, Some(d) => Some(d.to_string()),
                None if cfg.respect_rules => srv.upstream_endpoint().and_then(|(net, h, p)| {
                    self.detour_dialer().and_then(|d| d.resolve_dns_detour(net, h, p))
                }),
                None => None,
            };
            if let (Some(name), Some(dialer)) = (detour, self.detour_dialer()) {
                return self.exchange_wire_via_detour(&*dialer, &name, srv, wire_req).await;
            }
        }
        let Some((_, h, _)) = srv.upstream_endpoint() else { bail!("system resolver has no wire endpoint"); };
        let ip = self.resolve_bootstrap_host(cfg, h).await?;
        self.exchange_wire_direct_ip(srv, ip, wire_req).await
    }
    async fn exchange_wire_via_detour(
        &self, dialer: &dyn DnsDetourDialer, detour: &str, srv: &DnsServerSpec, wire_req: &[u8],
    ) -> Result<Vec<u8>> {
        IN_DNS_DETOUR.scope(true, async move {
            let Some((_, h, p)) = srv.upstream_endpoint() else { bail!("system resolver has no detour"); };
            if matches!(srv.kind, UpstreamKind::Udp(..)) {
                let uf = dialer.dial_dns_udp(detour, h, p);
                if let Ok(relay) = timed(3000, "detoured UDP dial", uf).await {
                    let tgt = strip_brackets(h).parse::<IpAddr>().map_or_else(
                        |_| TargetAddr::Domain(h.into(), p), |ip| TargetAddr::Ip(SocketAddr::new(ip, p)),
                    );
                    let mut buf = vec![0u8; 4096];
                    relay.send_to(wire_req, &tgt).await?;
                    if recv_dns_until(UdpRecvSrc::Detour(&*relay), wire_req, &mut buf, 3000).await? { return Ok(buf); }
                    bail!("detoured UDP DNS timeout via '{detour}'");
                }
            }
            self.exchange_stream_kind(srv, wire_req, format!("detour:{detour}|{h}:{p}"),
                || timed(3000, "detoured DNS dial", dialer.dial_dns_tcp(detour, h, p))).await
        }).await
    }
}

async fn timed<T, E: Into<anyhow::Error>>(
    ms: u64, lbl: &str, f: impl Future<Output = std::result::Result<T, E>>,
) -> Result<T> {
    timeout(Duration::from_millis(ms), f).await.map_err(|_| anyhow!("{lbl} timeout"))?.map_err(Into::into)
}
fn format_qtype(qt: u16) -> String {
    match qt {
        0 => "HOST".into(), 1 => "A".into(), 28 => "AAAA".into(),
        64 => "SVCB".into(), 65 => "HTTPS".into(), o => RecordType::from(o).to_string(),
    }
}
#[inline] fn fast_rcode_u8(rc: ResponseCode) -> Option<u8> {
    match rc { ResponseCode::NoError => Some(0), ResponseCode::NXDomain => Some(3), _ => None }
}
fn parse_wire_q1<'b>(wire_req: &[u8], nb: &'b mut [u8; 256]) -> Option<(usize, u16, u16, &'b str)> {
    if wire_req.len() < 17 { return None; }
    let be = |o: usize| u16::from_be_bytes([wire_req[o], wire_req[o + 1]]);
    let flags = be(2);
    if (flags & 0xF800) != 0 || be(4) != 1 || be(6) != 0 || be(8) != 0 || be(10) > 1 { return None; }
    let (mut nlen, mut pos) = (0usize, 12usize);
    loop {
        let len = *wire_req.get(pos)? as usize; pos += 1;
        if len == 0 { break; }
        if (len & 0xC0) != 0 || len > 63 || pos + len > wire_req.len() { return None; }
        if nlen > 0 { if nlen >= 253 { return None; } nb[nlen] = b'.'; nlen += 1; }
        if nlen + len > 253 { return None; }
        for &b in &wire_req[pos..pos + len] {
            if b == b'.' { return None; } nb[nlen] = b.to_ascii_lowercase(); nlen += 1;
        }
        pos += len;
    }
    if nlen == 0 || pos + 4 > wire_req.len() { return None; }
    let (qt, qc) = (be(pos), be(pos + 2));
    if qc != 1 || !matches!(qt, 1 | 28 | 64 | 65) { return None; }
    Some((pos + 4, flags & 0x0100, qt, std::str::from_utf8(&nb[..nlen]).ok()?))
}
fn reply_msg(req: &Message, q: Option<&Query>, rc: ResponseCode, ttl: u32, ips: &[IpAddr]) -> Result<Vec<u8>> {
    let mut resp = Message::new();
    resp.set_id(req.id()).set_message_type(MessageType::Response).set_op_code(OpCode::Query)
        .set_recursion_desired(req.recursion_desired()).set_recursion_available(true)
        .set_response_code(rc);
    if let Some(q) = q {
        resp.add_query(q.clone());
        for &ip in ips {
            let rdata = match (q.query_type(), ip) {
                (RecordType::A, IpAddr::V4(v4)) => RData::A(A(v4)),
                (RecordType::AAAA, IpAddr::V6(v6)) => RData::AAAA(AAAA(v6)),
                _ => continue,
            };
            resp.add_answer(Record::from_rdata(q.name().clone(), ttl, rdata));
        }
    }
    Ok(resp.to_vec()?)
}
#[allow(clippy::too_many_arguments)]
fn write_fast_resp(
    req: &[u8], q_end: usize, rd: u16, rcode: u8, qtype: u16, ttl: u32, ips: &[IpAddr], out: &mut [u8],
) -> Option<usize> {
    if out.len() < q_end { return None; }
    out[0..2].copy_from_slice(&req[0..2]);
    out[2..4].copy_from_slice(&(0x8080u16 | rd | (rcode as u16 & 0x000F)).to_be_bytes());
    out[4..6].copy_from_slice(&1u16.to_be_bytes()); out[8..12].fill(0);
    out[12..q_end].copy_from_slice(&req[12..q_end]);
    let (mut off, mut ancount, t, qt) = (q_end, 0u16, ttl.to_be_bytes(), qtype.to_be_bytes());
    for &ip in ips {
        let (v4b, v6b);
        let rd: &[u8] = match (qtype, ip) {
            (1, IpAddr::V4(a)) => { v4b = a.octets(); &v4b }
            (28, IpAddr::V6(a)) => { v6b = a.octets(); &v6b }
            _ => continue,
        };
        if off + 12 + rd.len() > out.len() { return None; }
        ancount = ancount.checked_add(1)?;
        let hdr = [0xC0, 0x0C, qt[0], qt[1], 0, 1, t[0], t[1], t[2], t[3], 0, rd.len() as u8];
        out[off..off + 12].copy_from_slice(&hdr);
        out[off + 12..off + 12 + rd.len()].copy_from_slice(rd);
        off += 12 + rd.len();
    }
    out[6..8].copy_from_slice(&ancount.to_be_bytes()); Some(off)
}
#[inline] fn merge_min_ttl(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) { (Some(x), Some(y)) => Some(x.min(y)), (x, y) => x.or(y) }
}
fn build_dns_query(host: &str, rtype: RecordType) -> Result<Vec<u8>> {
    let mut msg = Message::new();
    msg.set_id(rand::random::<u16>()).set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query).set_recursion_desired(true);
    let fqdn = if host.ends_with('.') { host.to_string() } else { format!("{host}.") };
    msg.add_query(Query::query(Name::from_str(&fqdn)?, rtype)); Ok(msg.to_vec()?)
}
fn validate_dns_response_bytes(wire_req: &[u8], wire_resp: &[u8]) -> Result<Message> {
    let resp = Message::from_vec(wire_resp)?;
    if resp.message_type() != MessageType::Response { bail!("DNS upstream packet has QR=0"); }
    if let Ok(req) = Message::from_vec(wire_req) {
        if resp.id() != req.id() { bail!("DNS response ID mismatch ({} != {})", req.id(), resp.id()); }
        if let Some(rq) = req.queries().first() {
            if let Some(aq) = resp.queries().first() {
                if aq.query_type() != rq.query_type() { bail!("DNS response qtype mismatch"); }
                let (rn, an) = (rq.name().to_utf8(), aq.name().to_utf8());
                if !rn.trim_end_matches('.').eq_ignore_ascii_case(an.trim_end_matches('.')) {
                    bail!("DNS response qname mismatch");
                }
            } else if resp.response_code() == ResponseCode::NoError && !resp.answers().is_empty() {
                bail!("DNS response omitted question section");
            }
        }
    }
    Ok(resp)
}
fn extract_ips_and_min_ttl(msg: &Message, filter: Option<RecordType>, out: &mut Vec<IpAddr>) -> Option<u32> {
    let mut min_ttl = None;
    for rec in msg.answers() {
        let ip = match (filter, rec.data()) {
            (None | Some(RecordType::A), Some(RData::A(a))) => IpAddr::V4(a.0),
            (None | Some(RecordType::AAAA), Some(RData::AAAA(aaaa))) => IpAddr::V6(aaaa.0),
            _ => continue,
        };
        min_ttl = merge_min_ttl(min_ttl, Some(rec.ttl()));
        if !out.contains(&ip) { out.push(ip); }
    }
    min_ttl
}
fn extract_terminal_cname(msg: &Message, query_host: &str) -> Option<(String, Option<u32>)> {
    let mut cur = norm_domain(query_host);
    let (mut seen, mut min_ttl, mut found) = (vec![cur.clone()], None, false);
    for _ in 0..8 {
        let next = msg.answers().iter().find_map(|rec| {
            let Some(RData::CNAME(cn)) = rec.data() else { return None; };
            if norm_domain(&rec.name().to_utf8()) != cur { return None; }
            let tgt = norm_domain(&cn.0.to_utf8());
            (!tgt.is_empty() && !seen.iter().any(|v| v == &tgt)).then_some((tgt, rec.ttl()))
        });
        let Some((tgt, ttl)) = next else { break; };
        found = true; min_ttl = merge_min_ttl(min_ttl, Some(ttl)); seen.push(tgt.clone()); cur = tgt;
    }
    found.then_some((cur, min_ttl))
}
async fn system_lookup(host: &str, ipv6: bool) -> Result<Vec<IpAddr>> {
    if TUN_IPV4_ACTIVE.load(Ordering::Relaxed) || TUN_IPV6_ACTIVE.load(Ordering::Relaxed)
        || EGRESS_IPV4_IF_INDEX.load(Ordering::Relaxed) != 0
        || EGRESS_IPV6_IF_INDEX.load(Ordering::Relaxed) != 0
    { bail!("skipping system DNS fallback while TUN is active for {host}"); }
    let addrs = timed(4000, "system DNS", tokio::net::lookup_host((host, 0u16))).await?;
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for sa in addrs {
        match sa.ip() {
            ip @ IpAddr::V4(_) if !v4.contains(&ip) => v4.push(ip),
            ip @ IpAddr::V6(_) if ipv6 && !v6.contains(&ip) => v6.push(ip), _ => {}
        }
    }
    v4.extend(v6);
    if v4.is_empty() { bail!("system lookup returned no addresses for {host}"); }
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
        let (idx, lvl, uo, mo, val) = if !is_v6 {
            let i = EGRESS_IPV4_IF_INDEX.load(Ordering::Relaxed);
            (i, IPPROTO_IP, IP_UNICAST_IF, IP_MULTICAST_IF, i.to_be())
        } else {
            let i = EGRESS_IPV6_IF_INDEX.load(Ordering::Relaxed);
            (i, IPPROTO_IPV6, IPV6_UNICAST_IF, IPV6_MULTICAST_IF, i)
        };
        if idx != 0 {
            let (raw, ptr) = (sock.as_raw_socket() as usize, (&val as *const u32) as *const u8);
            unsafe { setsockopt(raw, lvl, uo, ptr, 4); setsockopt(raw, lvl, mo, ptr, 4); }
        }
    }
    #[cfg(not(windows))]
    { let _ = (sock, is_v6); }
}
fn bind_physical_socket(is_v6: bool, is_lo: bool, is_tcp: bool) -> Result<socket2::Socket> {
    if !is_lo {
        let (tun_on, egress) = if is_v6 {
            (TUN_IPV6_ACTIVE.load(Ordering::Relaxed), EGRESS_IPV6_IF_INDEX.load(Ordering::Relaxed))
        } else {
            (TUN_IPV4_ACTIVE.load(Ordering::Relaxed), EGRESS_IPV4_IF_INDEX.load(Ordering::Relaxed))
        };
        if tun_on && egress == 0 { bail!("no physical egress interface while TUN is active"); }
    }
    let dom = if is_v6 { socket2::Domain::IPV6 } else { socket2::Domain::IPV4 };
    let (ty, pr) = if is_tcp { (socket2::Type::STREAM, socket2::Protocol::TCP) }
    else { (socket2::Type::DGRAM, socket2::Protocol::UDP) };
    let sock = socket2::Socket::new(dom, ty, Some(pr))?;
    sock.set_nonblocking(true)?;
    if is_tcp { crate::common::stream::tune_tcp_socket(&sock); }
    #[cfg(windows)]
    if !is_tcp {
        use std::os::windows::io::AsRawSocket;
        crate::dns::disable_udp_connreset_raw(sock.as_raw_socket() as usize);
    }
    if !is_lo { bind_egress_socket_options(&sock, is_v6); }
    let ip = match (is_v6, is_lo) {
        (true, true) => IpAddr::V6(Ipv6Addr::LOCALHOST), (true, false) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        (false, true) => IpAddr::V4(Ipv4Addr::LOCALHOST), (false, false) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    sock.bind(&SocketAddr::new(ip, 0).into())?; Ok(sock)
}
pub async fn dial_physical_tcp(target: SocketAddr, timeout: Duration) -> Result<TcpStream> {
    let sock = bind_physical_socket(target.is_ipv6(), target.ip().is_loopback(), true)?;
    let ts = tokio::net::TcpSocket::from_std_stream(sock.into());
    let s = tokio::time::timeout(timeout, ts.connect(target))
        .await.map_err(|_| anyhow!("TCP connect timeout to {target}"))??;
    crate::common::stream::tune_tcp_stream(&s); Ok(s)
}
pub fn create_std_udp_socket_for_ip(is_v6: bool, is_loopback: bool) -> Result<std::net::UdpSocket> {
    Ok(bind_physical_socket(is_v6, is_loopback, false)?.into())
}
pub fn create_udp_socket_for_ip(is_v6: bool, is_loopback: bool) -> Result<UdpSocket> {
    Ok(UdpSocket::from_std(create_std_udp_socket_for_ip(is_v6, is_loopback)?)?)
}
pub fn create_physical_udp_socket(is_v6: bool) -> Result<UdpSocket> { create_udp_socket_for_ip(is_v6, false) }
enum UdpRecvSrc<'a> { Direct(&'a UdpSocket, SocketAddr), Detour(&'a dyn PacketRelay) }
async fn recv_dns_until(src: UdpRecvSrc<'_>, wire_req: &[u8], buf: &mut Vec<u8>, wait_ms: u64) -> Result<bool> {
    let dl = Instant::now() + Duration::from_millis(wait_ms);
    while let Some(rem) = dl.checked_duration_since(Instant::now()).filter(|r| !r.is_zero()) {
        let res = timeout(rem, async {
            match src {
                UdpRecvSrc::Direct(s, srv) => match s.recv_from(buf).await {
                    Ok((n, f)) => Ok((f == srv).then_some(n)),
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset
                        || matches!(e.raw_os_error(), Some(10040 | 10054)) => Ok(None),
                    Err(e) => Err(e.into()),
                },
                UdpRecvSrc::Detour(r) => r.recv_from(buf).await.map(|(n, _)| Some(n)),
            }
        }).await;
        match res {
            Ok(Ok(Some(n))) if validate_dns_response_bytes(wire_req, &buf[..n]).is_ok() => { buf.truncate(n); return Ok(true); }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => break,
        }
    }
    Ok(false)
}
async fn exchange_udp(server: SocketAddr, wire_req: &[u8]) -> Result<Vec<u8>> {
    let sock = create_udp_socket_for_ip(server.is_ipv6(), server.ip().is_loopback())?;
    let mut buf = vec![0u8; 4096];
    for wait_ms in [250u64, 750, 1500] {
        sock.send_to(wire_req, server).await?;
        if recv_dns_until(UdpRecvSrc::Direct(&sock, server), wire_req, &mut buf, wait_ms).await? { return Ok(buf); }
    }
    Err(anyhow!("UDP DNS timeout to {server}"))
}
async fn exchange_framed_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S, wire_req: &[u8], label: &str,
) -> Result<Vec<u8>> {
    if wire_req.len() > u16::MAX as usize { bail!("{label} query exceeds 65535 bytes"); }
    let mut framed = Vec::with_capacity(2 + wire_req.len());
    framed.extend_from_slice(&(wire_req.len() as u16).to_be_bytes());
    framed.extend_from_slice(wire_req);
    timed(3000, label, async { stream.write_all(&framed).await?; stream.flush().await }).await?;
    let len = timed(3000, label, stream.read_u16()).await? as usize;
    let mut buf = vec![0u8; len];
    timed(3000, label, stream.read_exact(&mut buf)).await?;
    validate_dns_response_bytes(wire_req, &buf)?; Ok(buf)
}
async fn exchange_dot<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S, sni: &str, wire_req: &[u8], tls_cfg: Arc<rustls::ClientConfig>,
) -> Result<Vec<u8>> {
    let sn = ServerName::try_from(sni.to_string()).map_err(|_| anyhow!("invalid DoT SNI: {sni}"))?;
    let tls = timed(3000, "DoT handshake", TlsConnector::from(tls_cfg).connect(sn, stream)).await?;
    exchange_framed_stream(tls, wire_req, "DoT").await
}
fn format_doh_host_header(host: &str, port: u16) -> String {
    let bare = strip_brackets(host);
    let b = if bare.parse::<Ipv6Addr>().is_ok() { format!("[{bare}]") } else { bare.into() };
    if port == 443 { b } else { format!("{b}:{port}") }
}
fn build_doh_req(uri: String, host_hdr: Option<&str>, wire_req: &[u8]) -> Result<Request<Full<Bytes>>> {
    let mut b = Request::builder().method(Method::POST).uri(uri)
        .header(CONTENT_TYPE, "application/dns-message").header(ACCEPT, "application/dns-message");
    if let Some(h) = host_hdr { b = b.header("host", h); }
    Ok(b.body(Full::new(Bytes::copy_from_slice(wire_req)))?)
}
async fn read_doh_resp(resp: hyper::Response<hyper::body::Incoming>, wire_req: &[u8]) -> Result<Vec<u8>> {
    if !resp.status().is_success() { bail!("DoH server returned status {}", resp.status()); }
    if let Some(s) = resp.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
        let m = s.split(';').next().unwrap_or("").trim();
        if !m.is_empty() && !m.eq_ignore_ascii_case("application/dns-message") {
            bail!("DoH server returned unexpected Content-Type '{s}'");
        }
    }
    let lim = Limited::new(resp.into_body(), 64 * 1024).collect();
    let body = timeout(Duration::from_secs(3), lim).await
        .map_err(|_| anyhow!("DoH body timeout"))?.map_err(|e| anyhow!("DoH body read error: {e}"))?
        .to_bytes();
    validate_dns_response_bytes(wire_req, &body)?; Ok(body.to_vec())
}
async fn send_doh_h2_request(
    sender: &mut DohH2Sender, host_hdr: &str, path: &str, wire_req: &[u8],
) -> Result<Vec<u8>> {
    timed(2000, "DoH HTTP/2 ready", sender.ready()).await?;
    let req = build_doh_req(format!("https://{host_hdr}{path}"), None, wire_req)?;
    read_doh_resp(timed(3000, "DoH HTTP/2", sender.send_request(req)).await?, wire_req).await
}
async fn exchange_doh_stream_pooled<S: DnsStream>(
    stream: S, port: u16, host: &str, path: &str, wire_req: &[u8], tls_cfg: Arc<rustls::ClientConfig>,
) -> Result<(Vec<u8>, Option<DohH2Sender>)> {
    let bare = strip_brackets(host);
    let sn = ServerName::try_from(bare.to_string()).map_err(|_| anyhow!("invalid DoH host: {host}"))?;
    let tls = timed(3000, "DoH TLS", TlsConnector::from(tls_cfg).connect(sn, stream)).await?;
    let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
    let (host_hdr, io) = (format_doh_host_header(bare, port), TokioIo::new(tls));
    if is_h2 {
        let h2 = hyper::client::conn::http2::handshake(TokioExecutor::new(), io);
        let (mut s, c) = timed(3000, "DoH HTTP/2 handshake", h2).await?;
        tokio::spawn(async move { let _ = c.await; });
        let body = send_doh_h2_request(&mut s, &host_hdr, path, wire_req).await?;
        Ok((body, (!s.is_closed()).then_some(s)))
    } else {
        let h1 = hyper::client::conn::http1::handshake(io);
        let (mut s, c) = timed(3000, "DoH HTTP/1.1 handshake", h1).await?;
        tokio::spawn(async move { let _ = c.await; });
        let req = build_doh_req(path.into(), Some(&host_hdr), wire_req)?;
        Ok((read_doh_resp(timed(3000, "DoH HTTP/1.1", s.send_request(req)).await?, wire_req).await?, None))
    }
}
