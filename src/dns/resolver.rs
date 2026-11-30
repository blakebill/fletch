use crate::config::{DnsConfig, StringOrVec};
use crate::dns::fakeip::{wildcard_domain_match, FakeIpPool};
use crate::geodata::GeoDatabase;
use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use http_body_util::{BodyExt, Full};
use hyper::header::{ACCEPT, CONTENT_TYPE};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use ipnet::IpNet;
use lru::LruCache;
use parking_lot::Mutex;
use rustls::pki_types::ServerName;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

/// Global physical egress interface indices (populated when Windows TUN is active)
/// so DNS bootstrap and outbound sockets bypass TUN and never loop.
pub static EGRESS_IPV4_IF_INDEX: AtomicU32 = AtomicU32::new(0);
pub static EGRESS_IPV6_IF_INDEX: AtomicU32 = AtomicU32::new(0);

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
            let host = parsed.host_str()?.to_string();
            let port = parsed.port().unwrap_or(443);
            let mut path = parsed.path().to_string();
            if path.is_empty() {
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
        let direct_nameservers = {
            let l = parse_list(&cfg.direct_nameserver);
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
            tls_config,
        })
    }

    pub fn flush_cache(&self) {
        self.cache.lock().clear();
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
        if let Some(ips) = self.lookup_hosts(host) {
            return Ok(ips);
        }
        let cache_key = format!("proxy:{}", host.to_ascii_lowercase());
        if let Some(ips) = self.get_cached(&cache_key) {
            return Ok(ips);
        }
        let ips = self
            .query_server_group(host, &self.proxy_server_nameservers, true)
            .await
            .or_else(|_| Err(anyhow!("proxy server dns failed")))
            .or_else(|_| Ok::<Vec<IpAddr>, anyhow::Error>(Vec::new()))?;
        let final_ips = if ips.is_empty() {
            system_lookup(host, self.ipv6).await?
        } else {
            ips
        };
        self.put_cached(cache_key, final_ips.clone(), 120);
        Ok(final_ips)
    }

    /// Resolves direct outbound destinations using `direct-nameserver` / policy / system.
    pub async fn resolve_direct(&self, host: &str) -> Result<Vec<IpAddr>> {
        if let Ok(ip) = host.trim().parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if let Some(ips) = self.lookup_hosts(host) {
            return Ok(ips);
        }
        let cache_key = format!("direct:{}", host.to_ascii_lowercase());
        if let Some(ips) = self.get_cached(&cache_key) {
            return Ok(ips);
        }
        let ips = match self
            .query_server_group(host, &self.direct_nameservers, false)
            .await
        {
            Ok(v) if !v.is_empty() => v,
            _ => system_lookup(host, self.ipv6).await?,
        };
        self.put_cached(cache_key, ips.clone(), 120);
        Ok(ips)
    }

    /// Full split-DNS resolution (hosts -> nameserver-policy -> nameserver + fallback-filter).
    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Ok(ip) = h.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if let Some(ips) = self.lookup_hosts(&h) {
            return Ok(ips);
        }
        if let Some(ips) = self.get_cached(&h) {
            return Ok(ips);
        }

        // Check nameserver-policy first
        if let Some(policy_servers) = self.match_policy(&h) {
            if let Ok(ips) = self.query_server_group(&h, policy_servers, false).await {
                if !ips.is_empty() {
                    self.put_cached(h, ips.clone(), 120);
                    return Ok(ips);
                }
            }
        }

        let primary = self.query_server_group(&h, &self.nameservers, false).await;
        if let Ok(ips) = primary {
            if !ips.is_empty() {
                if self.fallbacks.is_empty() || !self.should_use_fallback(&h, &ips) {
                    self.put_cached(h, ips.clone(), 120);
                    return Ok(ips);
                }
                if let Ok(fb_ips) = self.query_server_group(&h, &self.fallbacks, false).await {
                    if !fb_ips.is_empty() {
                        self.put_cached(h, fb_ips.clone(), 120);
                        return Ok(fb_ips);
                    }
                }
                self.put_cached(h, ips.clone(), 60);
                return Ok(ips);
            }
        }

        if !self.fallbacks.is_empty() {
            if let Ok(fb_ips) = self.query_server_group(&h, &self.fallbacks, false).await {
                if !fb_ips.is_empty() {
                    self.put_cached(h, fb_ips.clone(), 120);
                    return Ok(fb_ips);
                }
            }
        }

        let sys = system_lookup(&h, self.ipv6).await?;
        self.put_cached(h, sys.clone(), 60);
        Ok(sys)
    }

    /// Handles a raw RFC 1035 DNS wire query (used by Phase 2 TUN `dns-hijack` for UDP/TCP port 53).
    pub async fn handle_dns_packet(&self, wire_req: &[u8]) -> Result<Vec<u8>> {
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

        // Check Fake-IP pool first for A / AAAA when Fake-IP is active
        if self.fakeip.is_enabled() && matches!(qtype, RecordType::A | RecordType::AAAA) {
            if self.fakeip.should_fake(domain) {
                match qtype {
                    RecordType::A => {
                        let fake = self.fakeip.allocate_v4(domain);
                        crate::klog_debug!("[DNS] Fake-IP {domain} -> {fake}");
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            1,
                            RData::A(A(fake)),
                        ));
                        return Ok(resp.to_vec()?);
                    }
                    RecordType::AAAA => {
                        if let Some(fake6) = self.fakeip.allocate_v6(domain) {
                            crate::klog_debug!("[DNS] Fake-IP {domain} -> {fake6}");
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                1,
                                RData::AAAA(AAAA(fake6)),
                            ));
                        }
                        return Ok(resp.to_vec()?);
                    }
                    _ => {}
                }
            }
        }

        // Suppress HTTPS/SVCB records for Fake-IP domains so browsers don't bypass Fake-IP via ECH/IP hints
        if self.fakeip.is_enabled()
            && matches!(qtype, RecordType::HTTPS | RecordType::SVCB)
            && self.fakeip.should_fake(domain)
        {
            resp.set_response_code(ResponseCode::NoError);
            return Ok(resp.to_vec()?);
        }

        match qtype {
            RecordType::A | RecordType::AAAA => {
                match self.resolve(domain).await {
                    Ok(ips) => {
                        crate::klog_debug!("[DNS] {domain} ({qtype}) -> {ips:?}");
                        for ip in ips {
                            match (qtype, ip) {
                                (RecordType::A, IpAddr::V4(v4)) => {
                                    resp.add_answer(Record::from_rdata(
                                        q.name().clone(),
                                        60,
                                        RData::A(A(v4)),
                                    ));
                                }
                                (RecordType::AAAA, IpAddr::V6(v6)) => {
                                    resp.add_answer(Record::from_rdata(
                                        q.name().clone(),
                                        60,
                                        RData::AAAA(AAAA(v6)),
                                    ));
                                }
                                _ => {}
                            }
                        }
                        resp.set_response_code(ResponseCode::NoError);
                    }
                    Err(err) => {
                        crate::klog_warn!("[DNS] resolve {domain} ({qtype}) failed: {err:#}");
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
                        return Ok(raw_resp);
                    }
                }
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
    ) -> Result<Vec<IpAddr>> {
        if servers.is_empty() {
            return system_lookup(host, self.ipv6).await;
        }
        let mut last_err = anyhow!("no dns servers succeeded");
        for srv in servers {
            match self.query_single_server(host, srv, is_bootstrap).await {
                Ok(ips) if !ips.is_empty() => return Ok(ips),
                Ok(_) => {}
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    async fn query_single_server(
        &self,
        host: &str,
        srv: &DnsServerSpec,
        is_bootstrap: bool,
    ) -> Result<Vec<IpAddr>> {
        if matches!(srv.kind, UpstreamKind::System) {
            return system_lookup(host, self.ipv6).await;
        }
        let mut out = Vec::new();
        let req_a = build_dns_query(host, RecordType::A)?;
        if let Ok(raw) = self.exchange_wire_single(srv, &req_a, is_bootstrap).await {
            extract_ips(&raw, &mut out);
        }
        if self.ipv6 {
            let req_aaaa = build_dns_query(host, RecordType::AAAA)?;
            if let Ok(raw) = self.exchange_wire_single(srv, &req_aaaa, is_bootstrap).await {
                extract_ips(&raw, &mut out);
            }
        }
        if out.is_empty() {
            bail!("dns server {} returned empty answers for {host}", srv.raw);
        }
        Ok(out)
    }

    async fn resolve_bootstrap_host(&self, host: &str) -> Result<IpAddr> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(ip);
        }
        if let Some(ips) = self.lookup_hosts(host) {
            if let Some(&ip) = ips.first() {
                return Ok(ip);
            }
        }
        for srv in &self.default_nameservers {
            if let UpstreamKind::Udp(h, p) = &srv.kind {
                if let Ok(ip) = h.parse::<IpAddr>() {
                    let req = build_dns_query(host, RecordType::A)?;
                    if let Ok(raw) = exchange_udp(SocketAddr::new(ip, *p), &req).await {
                        let mut ips = Vec::new();
                        extract_ips(&raw, &mut ips);
                        if let Some(first) = ips.into_iter().next() {
                            return Ok(first);
                        }
                    }
                }
            }
        }
        let ips = system_lookup(host, false).await?;
        ips.into_iter()
            .next()
            .ok_or_else(|| anyhow!("failed to bootstrap DNS host {host}"))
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

fn extract_ips(wire: &[u8], out: &mut Vec<IpAddr>) {
    if let Ok(msg) = Message::from_vec(wire) {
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
}

async fn system_lookup(host: &str, ipv6: bool) -> Result<Vec<IpAddr>> {
    // Prevent DNS self-loop when Windows TUN is active and system DNS points to our TUN dns-hijack IP.
    if EGRESS_IPV4_IF_INDEX.load(Ordering::Relaxed) != 0 {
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
    let domain = if target.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_nodelay(true);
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
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

pub fn create_udp_socket_for_ip(is_v6: bool, is_loopback: bool) -> Result<UdpSocket> {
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
    let std_udp: std::net::UdpSocket = sock.into();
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
        if let Ok(res) =
            tokio::time::timeout(Duration::from_millis(wait_ms), sock.recv_from(&mut buf)).await
        {
            let (n, _) = res?;
            buf.truncate(n);
            return Ok(buf);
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

    let req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("host", host)
        .header(CONTENT_TYPE, "application/dns-message")
        .header(ACCEPT, "application/dns-message")
        .body(Full::new(Bytes::copy_from_slice(wire_req)))?;

    let resp = tokio::time::timeout(Duration::from_secs(4), sender.send_request(req))
        .await
        .map_err(|_| anyhow!("DoH HTTP timeout"))??;
    if !resp.status().is_success() {
        bail!("DoH server returned status {}", resp.status());
    }
    let body = resp.into_body().collect().await?.to_bytes();
    Ok(body.to_vec())
}
