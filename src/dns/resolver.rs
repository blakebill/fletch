use crate::config::{DnsConfig, StringOrVec};
use crate::dns::fakeip::{wildcard_domain_match, FakeIpPool};
use crate::geodata::GeoDatabase;
use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::{ACCEPT, CONTENT_TYPE};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use ipnet::IpNet;
use lru::LruCache;
use parking_lot::Mutex;
use rustls::pki_types::ServerName;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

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
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct PolicyEntry {
    matchers: Vec<String>,
    servers: Vec<DnsServerSpec>,
}

pub struct DnsResolver {
    pub ipv6: bool,
    hosts: HashMap<String, Vec<IpAddr>>,
    default_nameservers: Vec<DnsServerSpec>,
    proxy_server_nameservers: Vec<DnsServerSpec>,
    direct_nameservers: Vec<DnsServerSpec>,
    direct_nameserver_follow_policy: bool,
    nameservers: Vec<DnsServerSpec>,
    fallbacks: Vec<DnsServerSpec>,
    policies: Vec<PolicyEntry>,
    fallback_geoip: bool,
    fallback_geoip_code: String,
    fallback_cidrs: Vec<IpNet>,
    fallback_domains: Vec<String>,
    geo: Arc<GeoDatabase>,
    pub fakeip: Arc<FakeIpPool>,
    cache: Mutex<LruCache<String, CacheEntry>>,
    history: Mutex<DnsHistoryState>,
    tls_config: Arc<rustls::ClientConfig>,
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

        let mut hosts = HashMap::new();
        if cfg.use_hosts {
            for (k, v) in raw_hosts {
                let ips: Vec<IpAddr> = v
                    .as_vec()
                    .into_iter()
                    .filter_map(|s| s.trim().parse::<IpAddr>().ok())
                    .collect();
                if !ips.is_empty() {
                    hosts.insert(k.trim().to_ascii_lowercase(), ips);
                }
            }
        }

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

        let mut policies = Vec::new();
        for (k, v) in &cfg.nameserver_policy {
            let servers = parse_list(&v.as_vec());
            if servers.is_empty() {
                continue;
            }
            let matchers: Vec<String> = k
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            if !matchers.is_empty() {
                policies.push(PolicyEntry { matchers, servers });
            }
        }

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

        let fallback_cidrs = cfg
            .fallback_filter
            .ipcidr
            .iter()
            .filter_map(|s| s.trim().parse::<IpNet>().ok())
            .collect();

        Arc::new(Self {
            ipv6: cfg.ipv6,
            hosts,
            default_nameservers,
            proxy_server_nameservers,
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
            geo,
            fakeip,
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap())),
            history: Mutex::new(DnsHistoryState::default()),
            tls_config,
        })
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

    pub fn lookup_hosts(&self, domain: &str) -> Option<Vec<IpAddr>> {
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(ips) = self.hosts.get(&d) {
            return Some(ips.clone());
        }
        for (pat, ips) in &self.hosts {
            if pat.contains('*') || pat.starts_with("+.") || pat.starts_with('.') {
                if wildcard_domain_match(pat, &d) {
                    return Some(ips.clone());
                }
            }
        }
        None
    }

    /// Resolves proxy server hostnames strictly via `proxy-server-nameserver` / `default-nameserver`
    /// over physical sockets so proxy dialing can never deadlock.
    pub async fn resolve_proxy_server(&self, host: &str) -> Result<Vec<IpAddr>> {
        if let Ok(ip) = host.trim().parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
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
        let cache_key = format!("proxy:{}", host.to_ascii_lowercase());
        if let Some(ips) = self.get_cached(&cache_key) {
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
        let ips = self
            .query_server_group(host, &self.proxy_server_nameservers, true)
            .await
            .map(|(v, _)| v)
            .unwrap_or_default();
        let (final_ips, source, upstream) = if ips.is_empty() {
            match system_lookup(host, self.ipv6).await {
                Ok(v) => (v, "system", "system".to_string()),
                Err(err) => {
                    self.record_query(
                        host,
                        "HOST",
                        "error",
                        vec![],
                        &Self::format_servers_label(&self.proxy_server_nameservers),
                        started.elapsed().as_millis() as u64,
                        false,
                    );
                    return Err(err);
                }
            }
        } else {
            (
                ips,
                "proxy-server",
                Self::format_servers_label(&self.proxy_server_nameservers),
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
        self.put_cached(cache_key, final_ips.clone(), 120);
        Ok(final_ips)
    }

    /// Resolves direct outbound destinations using `direct-nameserver` / policy / system.
    pub async fn resolve_direct(&self, host: &str) -> Result<Vec<IpAddr>> {
        if let Ok(ip) = host.trim().parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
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
        let cache_key = format!("direct:{}", host.to_ascii_lowercase());
        if let Some(ips) = self.get_cached(&cache_key) {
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
        let (direct_servers, direct_src) = if self.direct_nameserver_follow_policy {
            if let Some(policy) = self.match_policy(host) {
                (policy, "policy")
            } else {
                (self.direct_nameservers.as_slice(), "direct")
            }
        } else {
            (self.direct_nameservers.as_slice(), "direct")
        };
        let (ips, source, upstream) = match self
            .query_server_group(host, direct_servers, false)
            .await
        {
            Ok((v, _)) if !v.is_empty() => (
                v,
                direct_src,
                Self::format_servers_label(direct_servers),
            ),
            _ => match system_lookup(host, self.ipv6).await {
                Ok(v) => (v, "system", "system".to_string()),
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
        self.put_cached(cache_key, ips.clone(), 120);
        Ok(ips)
    }

    /// Full split-DNS resolution (hosts -> nameserver-policy -> nameserver + fallback-filter).
    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Ok(ip) = h.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let started = Instant::now();
        match self.resolve_with_meta(&h).await {
            Ok((ips, source, upstream, cached, rcode)) => {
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
                    &Self::format_servers_label(&self.nameservers),
                    started.elapsed().as_millis() as u64,
                    false,
                );
                Err(err)
            }
        }
    }

    async fn resolve_with_meta(
        &self,
        h: &str,
    ) -> Result<(Vec<IpAddr>, &'static str, String, bool, ResponseCode)> {
        if let Some(ips) = self.lookup_hosts(h) {
            return Ok((ips, "hosts", "hosts".to_string(), false, ResponseCode::NoError));
        }
        if let Some(ips) = self.get_cached(h) {
            return Ok((ips, "cache", "cache".to_string(), true, ResponseCode::NoError));
        }

        // Check nameserver-policy first
        if let Some(policy_servers) = self.match_policy(h) {
            if let Ok((ips, rcode)) = self.query_server_group(h, policy_servers, false).await {
                if !ips.is_empty() {
                    self.put_cached(h.to_string(), ips.clone(), 120);
                    return Ok((
                        ips,
                        "policy",
                        Self::format_servers_label(policy_servers),
                        false,
                        rcode,
                    ));
                }
                if rcode == ResponseCode::NXDomain || rcode == ResponseCode::NoError {
                    return Ok((
                        Vec::new(),
                        "policy",
                        Self::format_servers_label(policy_servers),
                        false,
                        rcode,
                    ));
                }
            }
        }

        let primary = self.query_server_group(h, &self.nameservers, false).await;
        if let Ok((ips, rcode)) = primary {
            if !ips.is_empty() {
                if self.fallbacks.is_empty() || !self.should_use_fallback(h, &ips) {
                    self.put_cached(h.to_string(), ips.clone(), 120);
                    return Ok((
                        ips,
                        "nameserver",
                        Self::format_servers_label(&self.nameservers),
                        false,
                        rcode,
                    ));
                }
                if let Ok((fb_ips, fb_rcode)) =
                    self.query_server_group(h, &self.fallbacks, false).await
                {
                    if !fb_ips.is_empty() {
                        self.put_cached(h.to_string(), fb_ips.clone(), 120);
                        return Ok((
                            fb_ips,
                            "fallback",
                            Self::format_servers_label(&self.fallbacks),
                            false,
                            fb_rcode,
                        ));
                    }
                }
                self.put_cached(h.to_string(), ips.clone(), 60);
                return Ok((
                    ips,
                    "nameserver",
                    Self::format_servers_label(&self.nameservers),
                    false,
                    rcode,
                ));
            }
            if self.fallbacks.is_empty()
                && (rcode == ResponseCode::NXDomain || rcode == ResponseCode::NoError)
            {
                return Ok((
                    Vec::new(),
                    "nameserver",
                    Self::format_servers_label(&self.nameservers),
                    false,
                    rcode,
                ));
            }
        }

        if !self.fallbacks.is_empty() {
            if let Ok((fb_ips, fb_rcode)) =
                self.query_server_group(h, &self.fallbacks, false).await
            {
                if !fb_ips.is_empty() {
                    self.put_cached(h.to_string(), fb_ips.clone(), 120);
                    return Ok((
                        fb_ips,
                        "fallback",
                        Self::format_servers_label(&self.fallbacks),
                        false,
                        fb_rcode,
                    ));
                }
                if fb_rcode == ResponseCode::NXDomain || fb_rcode == ResponseCode::NoError {
                    return Ok((
                        Vec::new(),
                        "fallback",
                        Self::format_servers_label(&self.fallbacks),
                        false,
                        fb_rcode,
                    ));
                }
            }
        }

        let sys = system_lookup(h, self.ipv6).await?;
        self.put_cached(h.to_string(), sys.clone(), 60);
        Ok((sys, "system", "system".to_string(), false, ResponseCode::NoError))
    }

    /// Handles a raw RFC 1035 DNS wire query (used by Phase 2 TUN `dns-hijack` for UDP/TCP port 53).
    pub async fn handle_dns_packet(&self, wire_req: &[u8]) -> Result<Vec<u8>> {
        let started = Instant::now();
        let req = Message::from_vec(wire_req)?;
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
                match self.resolve_with_meta(&h).await {
                    Ok((ips, source, upstream, cached, rcode)) => {
                        crate::klog_debug!("[DNS] {domain} ({qtype}) -> {ips:?} ({rcode})");
                        let mut matched_answers = Vec::new();
                        for ip in ips {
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
                            &Self::format_servers_label(&self.nameservers),
                            started.elapsed().as_millis() as u64,
                            false,
                        );
                        resp.set_response_code(ResponseCode::ServFail);
                    }
                }
                Ok(resp.to_vec()?)
            }
            _ => {
                // Forward raw DNS query to primary upstream
                let servers = self
                    .match_policy(domain)
                    .unwrap_or(&self.nameservers);
                for srv in servers {
                    if let Ok(raw_resp) = self.exchange_wire_single(srv, wire_req, false).await {
                        let ans: Vec<String> = Message::from_vec(&raw_resp)
                            .ok()
                            .map(|m| {
                                m.answers()
                                    .iter()
                                    .filter_map(|r| r.data().map(|d| d.to_string()))
                                    .take(4)
                                    .collect()
                            })
                            .unwrap_or_default();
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

    fn match_policy(&self, domain: &str) -> Option<&[DnsServerSpec]> {
        for p in &self.policies {
            for m in &p.matchers {
                if let Some(gs) = m.strip_prefix("geosite:") {
                    if self.geo.match_geosite(gs, domain) {
                        return Some(&p.servers);
                    }
                } else if !m.starts_with("rule-set:") && wildcard_domain_match(m, domain) {
                    return Some(&p.servers);
                }
            }
        }
        None
    }

    fn should_use_fallback(&self, domain: &str, ips: &[IpAddr]) -> bool {
        for pat in &self.fallback_domains {
            if wildcard_domain_match(pat, domain) {
                return true;
            }
        }
        for &ip in ips {
            if self.fallback_cidrs.iter().any(|c| c.contains(&ip)) {
                return true;
            }
            if self.fallback_geoip && !self.geo.match_geoip(&self.fallback_geoip_code, ip) {
                return true;
            }
        }
        false
    }

    fn get_cached(&self, key: &str) -> Option<Vec<IpAddr>> {
        let mut cache = self.cache.lock();
        if let Some(entry) = cache.get(key) {
            if entry.expires_at > Instant::now() {
                return Some(entry.ips.clone());
            }
            cache.pop(key);
        }
        None
    }

    fn put_cached(&self, key: String, ips: Vec<IpAddr>, ttl_secs: u64) {
        if ips.is_empty() {
            return;
        }
        self.cache.lock().put(
            key,
            CacheEntry {
                ips,
                expires_at: Instant::now() + Duration::from_secs(ttl_secs.clamp(5, 600)),
            },
        );
    }

    async fn query_server_group(
        &self,
        host: &str,
        servers: &[DnsServerSpec],
        is_bootstrap: bool,
    ) -> Result<(Vec<IpAddr>, ResponseCode)> {
        if servers.is_empty() {
            return system_lookup(host, self.ipv6)
                .await
                .map(|ips| (ips, ResponseCode::NoError));
        }
        let mut last_err = anyhow!("no dns servers succeeded");
        let mut authoritative_empty: Option<ResponseCode> = None;
        for srv in servers {
            match self.query_single_server(host, srv, is_bootstrap).await {
                Ok((ips, rcode)) if !ips.is_empty() => return Ok((ips, rcode)),
                Ok((_, rcode)) => {
                    if authoritative_empty.is_none() || rcode == ResponseCode::NXDomain {
                        authoritative_empty = Some(rcode);
                    }
                }
                Err(e) => last_err = e,
            }
        }
        if let Some(rcode) = authoritative_empty {
            return Ok((Vec::new(), rcode));
        }
        Err(last_err)
    }

    async fn query_single_server(
        &self,
        host: &str,
        srv: &DnsServerSpec,
        is_bootstrap: bool,
    ) -> Result<(Vec<IpAddr>, ResponseCode)> {
        if matches!(srv.kind, UpstreamKind::System) {
            return system_lookup(host, self.ipv6)
                .await
                .map(|ips| (ips, ResponseCode::NoError));
        }
        let mut out = Vec::new();
        let mut got_valid_resp = false;
        let mut last_rcode = ResponseCode::ServFail;
        let mut last_err: Option<anyhow::Error> = None;

        let req_a = build_dns_query(host, RecordType::A)?;
        match self.exchange_wire_single(srv, &req_a, is_bootstrap).await {
            Ok(raw) => {
                if let Ok(msg) = Message::from_vec(&raw) {
                    let rc = msg.response_code();
                    if rc == ResponseCode::NoError || rc == ResponseCode::NXDomain {
                        got_valid_resp = true;
                        last_rcode = rc;
                    }
                    extract_ips_from_message(&msg, &mut out);
                }
            }
            Err(e) => last_err = Some(e),
        }
        if self.ipv6 {
            let req_aaaa = build_dns_query(host, RecordType::AAAA)?;
            match self.exchange_wire_single(srv, &req_aaaa, is_bootstrap).await {
                Ok(raw) => {
                    if let Ok(msg) = Message::from_vec(&raw) {
                        let rc = msg.response_code();
                        if rc == ResponseCode::NoError || rc == ResponseCode::NXDomain {
                            got_valid_resp = true;
                            if last_rcode != ResponseCode::NoError {
                                last_rcode = rc;
                            }
                        }
                        extract_ips_from_message(&msg, &mut out);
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
            return Ok((out, ResponseCode::NoError));
        }
        if got_valid_resp {
            return Ok((Vec::new(), last_rcode));
        }
        Err(last_err.unwrap_or_else(|| anyhow!("dns server {} returned no valid response for {host}", srv.raw)))
    }

    async fn resolve_bootstrap_host(&self, host: &str) -> Result<IpAddr> {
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
        if let Some(ips) = self.get_cached(&cache_key) {
            if let Some(&ip) = ips.first() {
                return Ok(ip);
            }
        }
        let req = build_dns_query(clean, RecordType::A)?;
        for srv in &self.default_nameservers {
            let raw_opt = match &srv.kind {
                UpstreamKind::Udp(h, p) => match h.parse::<IpAddr>() {
                    Ok(ip) => exchange_udp(SocketAddr::new(ip, *p), &req).await.ok(),
                    Err(_) => None,
                },
                UpstreamKind::Tcp(h, p) => match h.parse::<IpAddr>() {
                    Ok(ip) => exchange_tcp(SocketAddr::new(ip, *p), &req).await.ok(),
                    Err(_) => None,
                },
                UpstreamKind::Tls { host: h, port, sni } => match h.parse::<IpAddr>() {
                    Ok(ip) => {
                        exchange_dot(SocketAddr::new(ip, *port), sni, &req, self.tls_config.clone())
                            .await
                            .ok()
                    }
                    Err(_) => None,
                },
                UpstreamKind::Doh {
                    host: h,
                    port,
                    path,
                    ..
                } => match h.parse::<IpAddr>() {
                    Ok(ip) => exchange_doh(
                        SocketAddr::new(ip, *port),
                        h,
                        path,
                        &req,
                        self.tls_config.clone(),
                    )
                    .await
                    .ok(),
                    Err(_) => None,
                },
                UpstreamKind::System => None,
            };
            if let Some(raw) = raw_opt {
                let mut ips = Vec::new();
                extract_ips(&raw, &mut ips);
                if let Some(&first) = ips.first() {
                    self.put_cached(cache_key, ips, 300);
                    return Ok(first);
                }
            }
        }
        let ips = system_lookup(clean, false).await?;
        let first = *ips
            .first()
            .ok_or_else(|| anyhow!("failed to bootstrap DNS host {clean}"))?;
        self.put_cached(cache_key, ips, 120);
        Ok(first)
    }

    async fn exchange_wire_single(
        &self,
        srv: &DnsServerSpec,
        wire_req: &[u8],
        _is_bootstrap: bool,
    ) -> Result<Vec<u8>> {
        match &srv.kind {
            UpstreamKind::System => bail!("system resolver cannot exchange raw wire packet"),
            UpstreamKind::Udp(host, port) => {
                let ip = self.resolve_bootstrap_host(host).await?;
                exchange_udp(SocketAddr::new(ip, *port), wire_req).await
            }
            UpstreamKind::Tcp(host, port) => {
                let ip = self.resolve_bootstrap_host(host).await?;
                exchange_tcp(SocketAddr::new(ip, *port), wire_req).await
            }
            UpstreamKind::Tls { host, port, sni } => {
                let ip = self.resolve_bootstrap_host(host).await?;
                exchange_dot(SocketAddr::new(ip, *port), sni, wire_req, self.tls_config.clone())
                    .await
            }
            UpstreamKind::Doh {
                host,
                port,
                path,
                ..
            } => {
                let ip = self.resolve_bootstrap_host(host).await?;
                exchange_doh(
                    SocketAddr::new(ip, *port),
                    host,
                    path,
                    wire_req,
                    self.tls_config.clone(),
                )
                .await
            }
        }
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

fn extract_ips_from_message(msg: &Message, out: &mut Vec<IpAddr>) {
    for rec in msg.answers() {
        if let Some(rdata) = rec.data() {
            match rdata {
                RData::A(a) => {
                    let ip = IpAddr::V4(a.0);
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
                RData::AAAA(aaaa) => {
                    let ip = IpAddr::V6(aaaa.0);
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
                _ => {}
            }
        }
    }
}

fn extract_ips(wire: &[u8], out: &mut Vec<IpAddr>) {
    if let Ok(msg) = Message::from_vec(wire) {
        extract_ips_from_message(&msg, out);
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
                    if wire_req.len() >= 2 && (n < 2 || buf[0..2] != wire_req[0..2]) {
                        continue;
                    }
                    buf.truncate(n);
                    return Ok(buf);
                }
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => break,
            }
        }
    }
    Err(anyhow!("UDP DNS timeout to {server}"))
}

async fn exchange_tcp(server: SocketAddr, wire_req: &[u8]) -> Result<Vec<u8>> {
    let mut stream = dial_physical_tcp(server, Duration::from_secs(3)).await?;
    stream.write_u16(wire_req.len() as u16).await?;
    stream.write_all(wire_req).await?;
    let len = tokio::time::timeout(Duration::from_secs(3), stream.read_u16())
        .await
        .map_err(|_| anyhow!("TCP DNS read timeout"))?? as usize;
    let mut buf = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow!("TCP DNS body timeout"))??;
    Ok(buf)
}

async fn exchange_dot(
    server: SocketAddr,
    sni: &str,
    wire_req: &[u8],
    tls_cfg: Arc<rustls::ClientConfig>,
) -> Result<Vec<u8>> {
    let tcp = dial_physical_tcp(server, Duration::from_secs(4)).await?;
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(sni.to_string())
        .map_err(|_| anyhow!("invalid DoT SNI: {sni}"))?;
    let mut tls = tokio::time::timeout(Duration::from_secs(4), connector.connect(server_name, tcp))
        .await
        .map_err(|_| anyhow!("DoT handshake timeout"))??;
    tls.write_u16(wire_req.len() as u16).await?;
    tls.write_all(wire_req).await?;
    tls.flush().await?;
    let len = tokio::time::timeout(Duration::from_secs(4), tls.read_u16())
        .await
        .map_err(|_| anyhow!("DoT read timeout"))?? as usize;
    let mut buf = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(4), tls.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow!("DoT body timeout"))??;
    Ok(buf)
}

async fn exchange_doh(
    server: SocketAddr,
    host: &str,
    path: &str,
    wire_req: &[u8],
    tls_cfg: Arc<rustls::ClientConfig>,
) -> Result<Vec<u8>> {
    let tcp = dial_physical_tcp(server, Duration::from_secs(4)).await?;
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!("invalid DoH host: {host}"))?;
    let tls = tokio::time::timeout(Duration::from_secs(4), connector.connect(server_name, tcp))
        .await
        .map_err(|_| anyhow!("DoH TLS timeout"))??;

    let io = TokioIo::new(tls);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let host_hdr = {
        let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
        let bracketed = if bare.parse::<Ipv6Addr>().is_ok() {
            format!("[{bare}]")
        } else {
            bare.to_string()
        };
        if server.port() == 443 {
            bracketed
        } else {
            format!("{bracketed}:{}", server.port())
        }
    };
    let req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("host", &host_hdr)
        .header(CONTENT_TYPE, "application/dns-message")
        .header(ACCEPT, "application/dns-message")
        .body(Full::new(Bytes::copy_from_slice(wire_req)))?;

    let resp = tokio::time::timeout(Duration::from_secs(4), sender.send_request(req))
        .await
        .map_err(|_| anyhow!("DoH HTTP timeout"))??;
    if !resp.status().is_success() {
        bail!("DoH server returned status {}", resp.status());
    }
    let body = tokio::time::timeout(
        Duration::from_secs(4),
        Limited::new(resp.into_body(), 64 * 1024).collect(),
    )
    .await
    .map_err(|_| anyhow!("DoH body timeout"))?
    .map_err(|e| anyhow!("DoH body read error: {e}"))?
    .to_bytes();
    Ok(body.to_vec())
}
