use crate::common::{
    is_transient_udp_err,
    stream::{self as cs, BoxedStream},
    Metadata, Network, TargetAddr,
};
use crate::{
    config::{DnsConfig, StringOrVec},
    geodata::{CachedGeoIpBinding, CachedGeoSiteBinding, GeoDatabase},
    proxy::PacketRelay,
};
use crate::{
    dns::fakeip::{rhash_step, wildcard_domain_match, FakeIpPool, H_SEED},
    rules::{HostLower, RuleSetLookup},
};
use hickory_proto::op::{
    Message, MessageType, OpCode, Query,
    ResponseCode::{self as RC, *},
};
use hickory_proto::rr::{
    rdata::{A, AAAA},
    Name, RData, Record, RecordType as RT,
};
use hyper::{
    client::conn::{http1, http2},
    header::{ACCEPT, CONTENT_TYPE},
    Method, Request,
};
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use std::sync::{
    atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering::*},
    Arc, Weak,
};
use std::{borrow::Cow, cmp::Reverse, collections::HashMap, future::Future, mem::MaybeUninit};
use std::{
    net::{
        IpAddr::{self, V4, V6},
        Ipv4Addr, Ipv6Addr, SocketAddr,
    },
    num::NonZeroUsize,
};
use std::{
    path::PathBuf,
    str::FromStr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};
use {
    anyhow::{anyhow, bail, Result},
    arc_swap::ArcSwap,
    async_trait::async_trait,
    bytes::Bytes,
    ipnet::IpNet,
};
use {
    futures_util::stream::{FuturesUnordered, StreamExt},
    lru::LruCache,
    serde::Serialize,
};
use {
    http_body_util::{BodyExt, Full, Limited},
    hyper_util::rt::{TokioExecutor, TokioIo},
};
use {
    parking_lot::{Mutex, RwLock},
    rustls::pki_types::ServerName,
    tokio_rustls::TlsConnector,
};
use {
    socket2::{Domain, Protocol, Socket, Type},
    tokio::{runtime::Handle, sync::watch, time::timeout},
};
trait DnsStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> DnsStream for T {}
tokio::task_local! { static IN_DNS_DETOUR: bool; }
#[inline]
pub fn in_dns_detour() -> bool {
    IN_DNS_DETOUR.try_with(|v| *v).unwrap_or(false)
}
#[async_trait]
pub trait DnsDetourDialer: Send + Sync {
    fn resolve_dns_detour(&self, _net: Network, _host: &str, _port: u16) -> Option<String> {
        None
    }
    async fn dial_dns_tcp(&self, proxy_name: &str, host: &str, port: u16) -> Result<BoxedStream>;
    async fn dial_dns_udp(
        &self,
        proxy: &str,
        host: &str,
        port: u16,
    ) -> Result<Arc<dyn PacketRelay>>;
}
pub static EGRESS_IPV4_IF_INDEX: AtomicU32 = AtomicU32::new(0);
pub static EGRESS_IPV6_IF_INDEX: AtomicU32 = AtomicU32::new(0);
pub static TUN_IPV4_ACTIVE: AtomicBool = AtomicBool::new(false);
pub static TUN_IPV6_ACTIVE: AtomicBool = AtomicBool::new(false);
pub static EGRESS_GENERATION: AtomicU64 = AtomicU64::new(1);
#[inline]
pub fn current_egress_generation() -> u64 {
    EGRESS_GENERATION.load(Acquire)
}
#[inline]
pub fn bump_egress_generation() {
    EGRESS_GENERATION.fetch_add(1, AcqRel);
}
#[derive(Debug, Clone)]
pub enum UpstreamKind {
    System,
    Udp(String, u16),
    Tcp(String, u16),
    Tls {
        host: String,
        port: u16,
        sni: String,
    },
    Doh {
        url: String,
        host: String,
        port: u16,
        path: String,
    },
}
use UpstreamKind as UK;
type Spec = DnsServerSpec;
#[derive(Debug, Clone)]
pub struct DnsServerSpec {
    pub raw: String,
    pub kind: UpstreamKind,
    pub detour: Option<String>,
}
impl Spec {
    pub fn upstream_endpoint(&self) -> Option<(Network, &str, u16)> {
        match &self.kind {
            UK::System => None,
            UK::Udp(h, p) => Some((Network::Udp, h, *p)),
            UK::Tcp(h, p)
            | UK::Tls {
                host: h, port: p, ..
            }
            | UK::Doh {
                host: h, port: p, ..
            } => Some((Network::Tcp, h, *p)),
        }
    }
    pub fn parse(raw: &str) -> Option<Self> {
        let t = raw.trim();
        if t.is_empty() {
            return None;
        }
        let (a, f) = t
            .split_once('#')
            .map_or((t, None), |(a, f)| (a.trim(), Some(f.trim())));
        let detour = f
            .and_then(|s| s.split('&').next())
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains('='))
            .map(Into::into);
        let (sc, r) = a
            .split_once("://")
            .unwrap_or(if a.eq_ignore_ascii_case("system") {
                ("dhcp", "")
            } else {
                ("udp", a)
            });
        let kind = match sc.to_ascii_lowercase().as_str() {
            "dhcp" => UK::System,
            "https" => {
                let u = url::Url::parse(a).ok()?;
                let mut path: String = match u.path() {
                    "" | "/" => "/dns-query",
                    p => p,
                }
                .into();
                if let Some(q) = u.query() {
                    path.push('?');
                    path.push_str(q);
                }
                UK::Doh {
                    url: a.into(),
                    host: strip_b(u.host_str()?).into(),
                    port: u.port().unwrap_or(443),
                    path,
                }
            }
            "tls" => {
                let (h, p) = split_hp(r, 853)?;
                UK::Tls {
                    sni: h.clone(),
                    host: h,
                    port: p,
                }
            }
            "tcp" => {
                let (h, p) = split_hp(r, 53)?;
                UK::Tcp(h, p)
            }
            "udp" => {
                let (h, p) = split_hp(r, 53)?;
                UK::Udp(h, p)
            }
            _ => return None,
        };
        Some(Self {
            raw: t.into(),
            kind,
            detour,
        })
    }
}
#[inline]
fn strip_b(s: &str) -> &str {
    s.trim().trim_start_matches('[').trim_end_matches(']')
}
#[inline]
fn norm_dom(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}
#[inline]
fn ms_since(t: Instant) -> u64 {
    t.elapsed().as_millis() as u64
}
#[inline]
fn auth_rc(rc: RC) -> bool {
    matches!(rc, NoError | NXDomain)
}
#[inline]
fn strip_ci<'a>(s: &'a str, p: &str) -> Option<&'a str> {
    s.get(..p.len())
        .is_some_and(|x| x.eq_ignore_ascii_case(p))
        .then(|| s[p.len()..].trim())
}
fn split_hp(raw: &str, def: u16) -> Option<(String, u16)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(r) = s.strip_prefix('[') {
        let i = r.find(']')?;
        let p = r[i + 1..]
            .strip_prefix(':')
            .and_then(|v| v.parse().ok())
            .unwrap_or(def);
        return Some((r[..i].into(), p));
    }
    Some(
        (if s.parse::<Ipv6Addr>().is_ok() {
            None
        } else {
            s.rsplit_once(':')
        })
        .and_then(|(h, p)| Some((h.into(), p.parse().ok()?)))
        .unwrap_or((s.into(), def)),
    )
}
const MAX_REC: usize = 500;
const DOH_MAX: usize = 32;
const RACE_MAX: usize = 3;
const DOH_CT: &str = "application/dns-message";
const RACE_STAG: Duration = Duration::from_millis(180);
const DOH_AGE: Duration = Duration::from_secs(90);
const DOH_IDLE: Duration = Duration::from_secs(30);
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
enum Ans {
    Empty,
    One(IpAddr),
    Ips(Vec<IpAddr>),
    Strs(Vec<String>),
}
impl Ans {
    fn from_ips(ips: &[IpAddr], qt: u16) -> Self {
        let mut it = ips
            .iter()
            .copied()
            .filter(|ip| qt == 0 || matches!((qt, ip), (1, V4(_)) | (28, V6(_))));
        match (it.next(), it.next()) {
            (None, _) => Self::Empty,
            (Some(a), None) => Self::One(a),
            (Some(a), Some(b)) => Self::Ips([a, b].into_iter().chain(it).collect()),
        }
    }
}
struct Rec {
    id: u64,
    unix_ms: i64,
    dom_buf: [u8; 64],
    dom_len: u8,
    dom_heap: Option<Box<str>>,
    qtype: u16,
    source: &'static str,
    answers: Ans,
    up: Cow<'static, str>,
    lat_ms: u32,
    cached: bool,
}
#[derive(Default)]
struct History {
    next_id: u64,
    total: u64,
    cache_hits: u64,
    fake_hits: u64,
    errors: u64,
    ring: Vec<Rec>,
    head: usize,
    len: usize,
}
#[derive(Clone)]
struct CacheEnt {
    ips: Arc<[IpAddr]>,
    rc: RC,
    exp: Instant,
    stale: Instant,
    cfg_gen: u64,
}
#[derive(Clone, Default)]
struct UpHealth {
    fails: u32,
    cd: Option<Instant>,
    ewma: Option<u32>,
}
type DohH2 = http2::SendRequest<Full<Bytes>>;
type DohGen = (u64, u64, u64);
struct PooledDoh {
    s: DohH2,
    exp: Instant,
    idle: Instant,
    g: DohGen,
}
#[derive(Clone)]
struct FOut {
    ips: Arc<[IpAddr]>,
    src: &'static str,
    up: String,
    rc: RC,
    ttl: u32,
}
type FRes = std::result::Result<FOut, String>;
type FMap = Mutex<HashMap<String, watch::Receiver<Option<FRes>>>>;
struct Fg<'a>(&'a FMap, String, Option<watch::Sender<Option<FRes>>>);
impl Fg<'_> {
    fn done(&mut self, r: FRes) {
        if let Some(tx) = self.2.take() {
            self.0.lock().remove(&self.1);
            let _ = tx.send(Some(r));
        }
    }
}
impl Drop for Fg<'_> {
    fn drop(&mut self) {
        if self.2.is_some() {
            self.0.lock().remove(&self.1);
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sc {
    Std,
    Dir,
    Proxy,
    Boot(u8),
}
type CnameVia = Option<(&'static str, String)>;
type QOut = (Vec<IpAddr>, RC, Option<u32>, CnameVia);
enum Mat {
    Geo(String, CachedGeoSiteBinding),
    Rule(String),
    Dom(String),
}
struct Pol {
    ms: Vec<Mat>,
    servers: Vec<Spec>,
}
enum Hv {
    Ips(Vec<IpAddr>),
    Alias(String),
}
#[derive(Default)]
#[doc(hidden)]
pub struct DnsConfigView {
    pub(crate) gen: u64,
    pub(crate) ipv6: bool,
    pub(crate) has_hosts: bool,
    respect_rules: bool,
    direct_follow: bool,
    fb_geoip: bool,
    exp_proxy_ns: bool,
    hosts: HashMap<String, Hv>,
    whosts: Vec<(String, Hv)>,
    def_ns: Vec<Spec>,
    proxy_ns: Vec<Spec>,
    proxy_pol: Vec<Pol>,
    direct_ns: Vec<Spec>,
    ns: Vec<Spec>,
    fb: Vec<Spec>,
    pol: Vec<Pol>,
    fb_code: String,
    fb_geoip_priv: bool,
    fb_geoip_bind: CachedGeoIpBinding,
    fb_cidrs: Vec<IpNet>,
    fb_doms: Vec<String>,
    fakeip_state: arc_swap::ArcSwap<crate::dns::fakeip::FakeIpGenState>,
}
impl DnsConfigView {
    #[inline]
    pub(crate) fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.fakeip_state.load().is_fake_ip(ip)
    }
    #[inline]
    pub(crate) fn lookup_fake_ip(&self, ip: IpAddr) -> Option<String> {
        self.fakeip_state.load().lookup(ip)
    }
}
type Cfg = DnsConfigView;
fn is_wc(p: &str) -> bool {
    p.contains(['*', '?']) || p.starts_with("+.") || p.starts_with('.')
}
fn wc_key(p: &str) -> (u8, Reverse<usize>, String) {
    let sub = p.starts_with("+.") || p.starts_with('.');
    let t = if p.contains("**") || (sub && p.contains(['*', '?'])) {
        2
    } else {
        sub as u8
    };
    (
        t,
        Reverse(p.chars().filter(|c| !matches!(c, '*' | '?' | '+')).count()),
        p.into(),
    )
}
fn host_chain_norm<'a>(c: &'a Cfg, dom_norm: &str) -> (Option<String>, Option<&'a [IpAddr]>) {
    if dom_norm.is_empty() || !c.has_hosts {
        return (None, None);
    }
    let lookup = |key: &str| {
        c.hosts.get(key).or_else(|| {
            c.whosts
                .iter()
                .find(|(p, _)| wildcard_domain_match(p, key))
                .map(|(_, v)| v)
        })
    };
    let mut cur = match lookup(dom_norm) {
        Some(Hv::Ips(ips)) => return (None, Some(ips)),
        Some(Hv::Alias(n)) if n != dom_norm => n.clone(),
        _ => return (None, None),
    };
    let mut seen: Vec<String> = Vec::with_capacity(6);
    seen.push(dom_norm.into());
    for hops in 1..=6 {
        match lookup(&cur) {
            Some(Hv::Ips(ips)) => return (Some(cur), Some(ips)),
            Some(Hv::Alias(n)) if hops < 6 && n != &cur && !seen.contains(n) => {
                seen.push(cur);
                cur = n.clone();
            }
            _ => return (Some(cur), None),
        }
    }
    (Some(cur), None)
}
fn build_cfg(
    cfg: &DnsConfig,
    raw_hosts: &HashMap<String, StringOrVec>,
    geo: &GeoDatabase,
    gen: u64,
) -> Arc<Cfg> {
    let (mut hosts, mut whosts) = (HashMap::new(), Vec::new());
    if cfg.use_hosts && cfg.use_system_hosts {
        #[cfg(windows)]
        let p = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| r"C:\Windows".into())
            .join(r"System32\drivers\etc\hosts");
        #[cfg(not(windows))]
        let p = PathBuf::from("/etc/hosts");
        for l in std::fs::read_to_string(&p).unwrap_or_default().lines() {
            let mut ps = l.split('#').next().unwrap_or("").split_whitespace();
            let Some(Ok(ip)) = ps.next().map(str::parse::<IpAddr>) else {
                continue;
            };
            for n in ps.map(norm_dom).filter(|n| !n.is_empty() && !is_wc(n)) {
                if let Hv::Ips(v) = hosts.entry(n).or_insert_with(|| Hv::Ips(vec![])) {
                    if !v.contains(&ip) {
                        v.push(ip);
                    }
                }
            }
        }
    }
    if cfg.use_hosts {
        for (k, v) in raw_hosts {
            let kn = norm_dom(k);
            if kn.is_empty() {
                continue;
            }
            let vs = v.as_vec();
            let ips: Vec<_> = vs.iter().filter_map(|s| s.trim().parse().ok()).collect();
            let (val, ov) = if !ips.is_empty() {
                (Hv::Ips(ips), true)
            } else if let Some(t) = vs
                .iter()
                .map(|s| norm_dom(s))
                .find(|t| !t.is_empty() && t != &kn && !t.contains(char::is_whitespace))
            {
                (Hv::Alias(t), false)
            } else {
                continue;
            };
            if is_wc(&kn) {
                whosts.push((kn, val));
            } else if ov {
                hosts.insert(kn, val);
            } else {
                hosts.entry(kn).or_insert(val);
            }
        }
    }
    whosts.sort_by_cached_key(|(k, v)| (wc_key(k), matches!(v, Hv::Alias(_))));
    let pl = |l: &[String]| l.iter().filter_map(|s| Spec::parse(s)).collect::<Vec<_>>();
    let or_fb = |s: &[String], f: &[Spec]| {
        let l = pl(s);
        if l.is_empty() {
            f.to_vec()
        } else {
            l
        }
    };
    let def_ns = or_fb(
        &cfg.default_nameserver,
        &[
            Spec::parse("223.5.5.5").unwrap(),
            Spec::parse("119.29.29.29").unwrap(),
        ],
    );
    let (ns, exp, ff) = (
        or_fb(&cfg.nameserver, &def_ns),
        pl(&cfg.proxy_server_nameserver),
        &cfg.fallback_filter,
    );
    let pp = |raw: &HashMap<String, StringOrVec>| -> Vec<Pol> {
        let mut out: Vec<_> = raw
            .iter()
            .filter_map(|(k, v)| {
                let (servers, mut pref, mut ms) = (pl(&v.as_vec()), None, Vec::new());
                for p in k.trim().split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let (rs, r) = if let Some(r) = strip_ci(p, "rule-set:") {
                        (Some(true), r)
                    } else if let Some(r) = strip_ci(p, "geosite:") {
                        (Some(false), r)
                    } else if !is_wc(p) && pref.is_some() {
                        (pref, p)
                    } else {
                        (None, p)
                    };
                    pref = rs;
                    match rs {
                        Some(true) => {
                            if !r.is_empty() {
                                ms.push(Mat::Rule(r.into()));
                            }
                        }
                        Some(false) => {
                            if !r.is_empty() {
                                let g = r.to_ascii_lowercase();
                                let b = CachedGeoSiteBinding::new(g.contains('@'));
                                geo.bind_geosite_into(&g, &b);
                                ms.push(Mat::Geo(g, b));
                            }
                        }
                        None => {
                            let d = norm_dom(r);
                            if !d.is_empty() {
                                ms.push(Mat::Dom(d));
                            }
                        }
                    }
                }
                (!servers.is_empty() && !ms.is_empty()).then_some(Pol { ms, servers })
            })
            .collect();
        out.sort_by_key(|p| {
            (
                p.ms.iter()
                    .map(|m| match m {
                        Mat::Dom(d) => is_wc(d) as u8,
                        _ => 2,
                    })
                    .min()
                    .unwrap_or(2),
                Reverse(
                    p.ms.iter()
                        .map(|m| match m {
                            Mat::Dom(d) => d.len(),
                            Mat::Geo(s, _) => s.len() + 8,
                            Mat::Rule(s) => s.len() + 9,
                        })
                        .max()
                        .unwrap_or(0),
                ),
            )
        });
        out
    };
    let exp_proxy_ns = !exp.is_empty();
    let fb_code = if ff.geoip_code.is_empty() {
        "CN".into()
    } else {
        ff.geoip_code.clone()
    };
    let fb_geoip_priv = fb_code.eq_ignore_ascii_case("PRIVATE");
    let fb_geoip_bind = CachedGeoIpBinding::default();
    if ff.geoip && !fb_geoip_priv {
        geo.bind_geoip_into(&fb_code, &fb_geoip_bind);
    }
    let fake_on = cfg.enable && cfg.enhanced_mode.eq_ignore_ascii_case("fake-ip");
    let fake_v6 =
        (cfg.ipv6 && !cfg.fake_ip_range6.is_empty()).then_some(cfg.fake_ip_range6.as_str());
    let fakeip_state = arc_swap::ArcSwap::new(FakeIpPool::build_detached_state(
        fake_on,
        &cfg.fake_ip_range,
        fake_v6,
    ));
    let has_hosts = !hosts.is_empty() || !whosts.is_empty();
    Arc::new(Cfg {
        gen,
        ipv6: cfg.ipv6,
        has_hosts,
        respect_rules: cfg.respect_rules,
        fb_geoip: ff.geoip,
        direct_follow: cfg.direct_nameserver_follow_policy,
        exp_proxy_ns,
        hosts,
        whosts,
        proxy_ns: if exp_proxy_ns { exp } else { def_ns.clone() },
        direct_ns: or_fb(&cfg.direct_nameserver, &ns),
        def_ns,
        ns,
        fb: pl(&cfg.fallback),
        proxy_pol: pp(&cfg.proxy_server_nameserver_policy),
        pol: pp(&cfg.nameserver_policy),
        fb_code,
        fb_geoip_priv,
        fb_geoip_bind,
        fb_cidrs: ff
            .ipcidr
            .iter()
            .filter_map(|s| s.trim().parse().ok())
            .collect(),
        fb_doms: ff
            .domain
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect(),
        fakeip_state,
    })
}
pub struct DnsResolver {
    pub fakeip: Arc<FakeIpPool>,
    next_view_gen: AtomicU64,
    cache_epoch: AtomicU64,
    cached_unix_ms: AtomicI64,
    cfg: ArcSwap<Cfg>,
    geo: Arc<GeoDatabase>,
    rule_sets: RwLock<Option<Arc<dyn RuleSetLookup>>>,
    detour: RwLock<Option<Weak<dyn DnsDetourDialer>>>,
    self_weak: RwLock<Weak<Self>>,
    cache: Mutex<LruCache<String, CacheEnt>>,
    inflight: FMap,
    health: Mutex<HashMap<String, UpHealth>>,
    doh_pool: Mutex<HashMap<String, PooledDoh>>,
    history: Mutex<History>,
    tls_cfg: Arc<rustls::ClientConfig>,
    doh_tls: Arc<rustls::ClientConfig>,
}
impl DnsResolver {
    pub fn new(
        cfg: &DnsConfig,
        hosts: &HashMap<String, StringOrVec>,
        geo: Arc<GeoDatabase>,
        store: bool,
    ) -> Arc<Self> {
        Self::new_with_doh_tls(cfg, hosts, geo, store, None)
    }
    pub fn new_with_doh_tls(
        cfg: &DnsConfig,
        hosts: &HashMap<String, StringOrVec>,
        geo: Arc<GeoDatabase>,
        store: bool,
        doh_tls: Option<Arc<rustls::ClientConfig>>,
    ) -> Arc<Self> {
        use crate::transport::tls::{build_rustls_client_config as mk_tls, TlsOptions};
        fn d<T: Default>() -> T {
            T::default()
        }
        crate::init_crypto_provider();
        let mk = |alpn| {
            mk_tls(&TlsOptions {
                sni: String::new(),
                alpn,
                skip_cert_verify: false,
            })
        };
        let ring = (0..MAX_REC)
            .map(|_| Rec {
                id: 0,
                unix_ms: 0,
                dom_buf: [0; 64],
                dom_len: 0,
                dom_heap: None,
                qtype: 0,
                source: "",
                answers: Ans::Empty,
                up: "".into(),
                lat_ms: 0,
                cached: false,
            })
            .collect();
        let r = Arc::new(Self {
            next_view_gen: AtomicU64::new(0),
            cache_epoch: AtomicU64::new(1),
            fakeip: Arc::new(FakeIpPool::new(
                false,
                &cfg.fake_ip_range,
                None,
                "",
                vec![],
                geo.clone(),
                None,
            )),
            cached_unix_ms: 0.into(),
            cfg: ArcSwap::from_pointee(Cfg::default()),
            geo,
            rule_sets: d(),
            detour: d(),
            self_weak: d(),
            health: d(),
            inflight: d(),
            doh_pool: d(),
            tls_cfg: mk(vec![]),
            doh_tls: doh_tls.unwrap_or_else(|| mk(vec!["h2".into(), "http/1.1".into()])),
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap())),
            history: Mutex::new(History { ring, ..d() }),
        });
        *r.self_weak.write() = Arc::downgrade(&r);
        r.reload_from_config(cfg, hosts, store);
        r
    }
    #[inline]
    pub fn geodata(&self) -> &Arc<GeoDatabase> {
        &self.geo
    }
    #[inline]
    pub(crate) fn current_config_view(&self) -> Arc<DnsConfigView> {
        self.cfg.load_full()
    }
    #[inline]
    pub(crate) fn allocate_view_gen(&self) -> u64 {
        self.next_view_gen.fetch_add(1, AcqRel) + 1
    }
    pub(crate) fn build_config_view(
        &self,
        cfg: &DnsConfig,
        hosts: &HashMap<String, StringOrVec>,
        gen: u64,
    ) -> Arc<DnsConfigView> {
        build_cfg(cfg, hosts, &self.geo, gen)
    }
    pub(crate) fn commit_config_view(&self, cfg: &DnsConfig, view: Arc<DnsConfigView>, st: bool) {
        let v6 =
            (cfg.ipv6 && !cfg.fake_ip_range6.is_empty()).then_some(cfg.fake_ip_range6.as_str());
        let committed_fake = self.fakeip.reload_returning_state(
            cfg.enable && cfg.enhanced_mode.eq_ignore_ascii_case("fake-ip"),
            &cfg.fake_ip_range,
            v6,
            &cfg.fake_ip_filter_mode,
            cfg.fake_ip_filter.clone(),
            st.then(|| self.geo.workdir().join("fake-ip-cache.json")),
        );
        view.fakeip_state.store(committed_fake);
        {
            let mut cache = self.cache.lock();
            self.cfg.store(view);
            self.cache_epoch.fetch_add(1, AcqRel);
            cache.clear();
        }
        self.inflight.lock().clear();
        self.health.lock().clear();
        self.doh_pool.lock().clear();
    }
    pub fn reload_from_config(
        &self,
        cfg: &DnsConfig,
        hosts: &HashMap<String, StringOrVec>,
        st: bool,
    ) {
        let gen = self.allocate_view_gen();
        let view = self.build_config_view(cfg, hosts, gen);
        self.commit_config_view(cfg, view, st);
    }
    #[inline]
    fn current_doh_gen(&self) -> DohGen {
        (
            current_egress_generation(),
            self.cfg.load().gen,
            self.cache_epoch.load(Acquire),
        )
    }
    #[inline]
    pub fn cache_epoch(&self) -> u64 {
        self.cache_epoch.load(Acquire)
    }
    #[inline]
    pub fn is_ipv6(&self) -> bool {
        self.cfg.load().ipv6
    }
    pub fn set_rule_sets(&self, rs: Option<Arc<dyn RuleSetLookup>>) {
        self.fakeip.set_rule_sets(rs.clone());
        *self.rule_sets.write() = rs;
    }
    pub fn set_detour_dialer(&self, d: Weak<dyn DnsDetourDialer>) {
        *self.detour.write() = Some(d);
    }
    pub(crate) fn lookup_cached_ips_any_with_view(
        &self,
        view: &DnsConfigView,
        host: &str,
    ) -> Vec<IpAddr> {
        let h = norm_dom(strip_b(host));
        let mut out = host_chain_norm(view, &h)
            .1
            .map(<[IpAddr]>::to_vec)
            .unwrap_or_default();
        if h.is_empty() {
            return out;
        }
        let (now, mut c) = (Instant::now(), self.cache.lock());
        for k in [h.clone(), format!("direct:{h}"), format!("proxy:{h}")] {
            if let Some(e) = c.get(&k).filter(|e| e.cfg_gen == view.gen && e.exp > now) {
                for &ip in e.ips.iter() {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
        }
        out
    }
    pub fn lookup_cached_ips_any(&self, host: &str) -> Vec<IpAddr> {
        let view = self.current_config_view();
        self.lookup_cached_ips_any_with_view(&view, host)
    }
    pub(crate) fn try_resolve_cached_with_view(
        &self,
        view: &DnsConfigView,
        host: &str,
    ) -> Option<Vec<IpAddr>> {
        let bare = strip_b(host).trim_end_matches('.');
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Some(vec![ip]);
        }
        let h = norm_dom(bare);
        if let Some(ips) = host_chain_norm(view, &h).1 {
            return Some(ips.to_vec());
        }
        (!h.is_empty())
            .then(|| {
                self.get_cached_for_gen(&h, view.gen)
                    .map(|(ips, _, _)| ips.to_vec())
            })
            .flatten()
            .filter(|v| !v.is_empty())
    }
    pub fn try_resolve_cached(&self, host: &str) -> Option<Vec<IpAddr>> {
        let view = self.current_config_view();
        self.try_resolve_cached_with_view(&view, host)
    }
    pub(crate) fn try_resolve_direct_cached_with_view(
        &self,
        view: &DnsConfigView,
        host: &str,
    ) -> Option<Vec<IpAddr>> {
        let bare = strip_b(host).trim_end_matches('.');
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Some(vec![ip]);
        }
        let h = norm_dom(bare);
        if let Some(ips) = host_chain_norm(view, &h).1 {
            return Some(ips.to_vec());
        }
        (!h.is_empty())
            .then(|| {
                self.get_cached_for_gen(&format!("direct:{h}"), view.gen)
                    .map(|(ips, _, _)| ips.to_vec())
            })
            .flatten()
            .filter(|v| !v.is_empty())
    }
    pub fn try_resolve_direct_cached(&self, host: &str) -> Option<Vec<IpAddr>> {
        let view = self.current_config_view();
        self.try_resolve_direct_cached_with_view(&view, host)
    }
    pub fn flush_cache(&self) {
        {
            let mut cache = self.cache.lock();
            self.cache_epoch.fetch_add(1, AcqRel);
            cache.clear();
        }
        self.inflight.lock().clear();
        self.health.lock().clear();
        self.doh_pool.lock().clear();
    }
    fn order_srvs(&self, srvs: &[Spec]) -> Vec<Spec> {
        if srvs.len() <= 1 {
            return srvs.to_vec();
        }
        let (now, hl) = (Instant::now(), self.health.lock());
        let mut k: Vec<_> = srvs
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let v = hl.get(&s.raw).map_or((false, 150), |h| {
                    (
                        h.cd.is_some_and(|t| t > now),
                        h.ewma
                            .unwrap_or(150)
                            .saturating_add(h.fails.saturating_mul(500)),
                    )
                });
                (v.0, v.1, i)
            })
            .collect();
        drop(hl);
        k.sort_unstable();
        k.into_iter().map(|x| srvs[x.2].clone()).collect()
    }
    fn note_health(&self, raw: &str, rtt: Option<u32>, failed: bool) {
        let (now, mut h) = (Instant::now(), self.health.lock());
        let e = if let Some(e) = h.get_mut(raw) {
            e
        } else {
            if h.len() >= 128 {
                h.retain(|_, v| v.cd.is_some_and(|t| t > now));
                if h.len() >= 128 {
                    if let Some(evict) = h
                        .iter()
                        .min_by_key(|(_, v)| (v.cd, v.fails))
                        .map(|(k, _)| k.clone())
                    {
                        h.remove(&evict);
                    }
                }
            }
            h.entry(raw.into()).or_default()
        };
        if let Some(ms) = rtt {
            let c = ms.clamp(1, 10_000);
            e.fails = 0;
            e.cd = None;
            e.ewma = Some(e.ewma.map_or(c, |p| ((p as u64 * 3 + c as u64) / 4) as u32));
        } else {
            let fl = if failed {
                e.fails = e.fails.saturating_add(1);
                e.cd = Some(
                    now + Duration::from_secs((10u64 << e.fails.min(3).saturating_sub(1)).min(60)),
                );
                1500
            } else {
                400
            };
            e.ewma = Some(e.ewma.unwrap_or(fl).max(fl));
        }
    }
    pub fn clear_records(&self) {
        let mut h = self.history.lock();
        h.head = 0;
        h.len = 0;
    }
    pub fn records_snapshot(&self) -> DnsRecordsSnapshot {
        let (cache_count, fake_ip_count, h) = (
            self.cache.lock().len(),
            self.fakeip.len(),
            self.history.lock(),
        );
        let records = (0..h.len)
            .rev()
            .map(|k| {
                let r = &h.ring[(h.head + k) % MAX_REC];
                let dom = r.dom_heap.as_deref().unwrap_or_else(|| unsafe {
                    std::str::from_utf8_unchecked(&r.dom_buf[..r.dom_len as usize])
                });
                let answers = match &r.answers {
                    Ans::Empty => vec![],
                    Ans::One(i) => vec![i.to_string()],
                    Ans::Strs(s) => s.clone(),
                    Ans::Ips(v) => v.iter().map(ToString::to_string).collect(),
                };
                DnsQueryRecord {
                    id: r.id,
                    domain: dom.into(),
                    source: r.source.into(),
                    answers,
                    qtype: match r.qtype {
                        0 => "HOST".into(),
                        1 => "A".into(),
                        28 => "AAAA".into(),
                        64 => "SVCB".into(),
                        65 => "HTTPS".into(),
                        o => RT::from(o).to_string(),
                    },
                    time: chrono::DateTime::from_timestamp_millis(r.unix_ms)
                        .unwrap_or(chrono::DateTime::UNIX_EPOCH)
                        .to_rfc3339(),
                    upstream: r.up.to_string(),
                    latency_ms: r.lat_ms as u64,
                    cached: r.cached,
                }
            })
            .collect();
        DnsRecordsSnapshot {
            fake_ip_enabled: self.fakeip.is_enabled(),
            cache_count,
            fake_ip_count,
            total_queries: h.total,
            cache_hits: h.cache_hits,
            fake_ip_hits: h.fake_hits,
            error_count: h.errors,
            records,
        }
    }
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn rec_q(
        &self,
        dom: &str,
        qt: u16,
        src: &'static str,
        ans: Ans,
        up: impl Into<Cow<'static, str>>,
        lat: u64,
        cached: bool,
    ) {
        let mut h = self.history.lock();
        let id = h.next_id.wrapping_add(1);
        h.next_id = id;
        h.total += 1;
        h.cache_hits += cached as u64;
        h.fake_hits += (src == "fake-ip") as u64;
        h.errors += (src == "error") as u64;
        let unix_ms = if (id & 63) == 1 {
            let m = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as i64);
            self.cached_unix_ms.store(m, Relaxed);
            m
        } else {
            self.cached_unix_ms.load(Relaxed)
        };
        let idx = if h.len < MAX_REC {
            let i = (h.head + h.len) % MAX_REC;
            h.len += 1;
            i
        } else {
            let i = h.head;
            h.head = if i + 1 == MAX_REC { 0 } else { i + 1 };
            i
        };
        let s = &mut h.ring[idx];
        s.id = id;
        s.unix_ms = unix_ms;
        s.qtype = qt;
        s.source = src;
        s.answers = ans;
        s.up = up.into();
        s.cached = cached;
        s.lat_ms = lat.min(u32::MAX as u64) as u32;
        let db = dom.as_bytes();
        if db.len() <= 64 {
            s.dom_buf[..db.len()].copy_from_slice(db);
            s.dom_len = db.len() as u8;
            if s.dom_heap.is_some() {
                s.dom_heap = None;
            }
        } else {
            s.dom_len = 0;
            s.dom_heap = Some(dom.into());
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn rec_ips(
        &self,
        d: &str,
        q: u16,
        s: &'static str,
        i: &[IpAddr],
        u: impl Into<Cow<'static, str>>,
        l: u64,
        c: bool,
    ) {
        self.rec_q(d, q, s, Ans::from_ips(i, q), u, l, c);
    }
    fn rec_err(&self, d: &str, qt: u16, srvs: &[Spec], t: Instant) {
        self.rec_q(
            d,
            qt,
            "error",
            Ans::Empty,
            srv_lbl(srvs),
            ms_since(t),
            false,
        );
    }
    pub fn lookup_hosts(&self, d: &str) -> Option<Vec<IpAddr>> {
        let hl = HostLower::from_raw(d);
        host_chain_norm(&self.cfg.load(), hl.as_str())
            .1
            .map(<[IpAddr]>::to_vec)
    }
    fn match_pol<'a>(
        &self,
        list: &'a [Pol],
        d: &str,
        geo: bool,
        rs_override: Option<&dyn RuleSetLookup>,
    ) -> Option<&'a [Spec]> {
        let mut rs_loaded: Option<Option<Arc<dyn RuleSetLookup>>> = None;
        let mut meta_cached: Option<Metadata> = None;
        list.iter()
            .find(|p| {
                p.ms.iter().any(|m| match m {
                    Mat::Geo(g, b) => geo && self.geo.match_geosite_bound(g, d, b),
                    Mat::Rule(r) => {
                        if !geo {
                            return false;
                        }
                        let meta = meta_cached.get_or_insert_with(|| {
                            Metadata::from_target(
                                Network::Tcp,
                                "DNS",
                                None,
                                TargetAddr::Domain(d.into(), 0),
                            )
                        });
                        if let Some(lk) = rs_override {
                            lk.matches_rule_set_pre_dns(r, meta) == Some(true)
                        } else {
                            rs_loaded
                                .get_or_insert_with(|| self.rule_sets.read().clone())
                                .as_ref()
                                .is_some_and(|lk| {
                                    lk.matches_rule_set_pre_dns(r, meta) == Some(true)
                                })
                        }
                    }
                    Mat::Dom(x) => {
                        (geo || !matches!(x.as_str(), "*" | "+.*" | ".*"))
                            && wildcard_domain_match(x, d)
                    }
                })
            })
            .map(|p| p.servers.as_slice())
    }
    fn pol_alias<'a>(
        &self,
        l: &'a [Pol],
        h: &str,
        a: &str,
        geo: bool,
        rs_override: Option<&dyn RuleSetLookup>,
    ) -> Option<&'a [Spec]> {
        self.match_pol(l, h, geo, rs_override).or_else(|| {
            (a != h)
                .then(|| self.match_pol(l, a, geo, rs_override))
                .flatten()
        })
    }
    fn proxy_pol(
        &self,
        c: &Cfg,
        raw: &str,
        al: &str,
        rs_override: Option<&dyn RuleSetLookup>,
    ) -> Option<(&'static str, Vec<Spec>)> {
        let ns = |l: &[Spec]| {
            l.iter()
                .filter(|s| !srv_eq(s, raw, al))
                .cloned()
                .collect::<Vec<_>>()
        };
        self.pol_alias(&c.proxy_pol, raw, al, true, rs_override)
            .map(ns)
            .filter(|v| !v.is_empty())
            .map(|v| ("proxy-policy", v))
            .or_else(|| {
                (!c.exp_proxy_ns)
                    .then(|| self.pol_alias(&c.pol, raw, al, false, rs_override))
                    .flatten()
                    .map(|l| ns(l).into_iter().filter(is_dir).collect::<Vec<_>>())
                    .filter(|v| !v.is_empty())
                    .map(|v| ("policy", v))
            })
    }
    fn cache_raw_for_gen(&self, k: &str, gen: u64) -> Option<(Arc<[IpAddr]>, RC, u32, bool)> {
        let (mut c, now) = (self.cache.lock(), Instant::now());
        let e = c.get(k)?;
        if e.cfg_gen != gen {
            return None;
        }
        if e.exp > now {
            return Some((
                e.ips.clone(),
                e.rc,
                (e.exp - now).as_secs().clamp(1, 3600) as u32,
                false,
            ));
        }
        if e.stale > now {
            return Some((e.ips.clone(), e.rc, 0, true));
        }
        c.pop(k);
        None
    }
    fn get_cached_for_gen(&self, k: &str, gen: u64) -> Option<(Arc<[IpAddr]>, RC, u32)> {
        self.cache_raw_for_gen(k, gen)
            .filter(|x| !x.3)
            .map(|(i, r, t, _)| (i, r, t))
    }
    fn put_cached(
        &self,
        gen: u64,
        ep: u64,
        k: String,
        ips: Arc<[IpAddr]>,
        rc: RC,
        ttl_s: Option<u32>,
    ) {
        if ttl_s == Some(0) {
            return;
        }
        let secs = if !ips.is_empty() {
            ttl_s.map_or(120, |t| (t as u64).clamp(1, 3600))
        } else if rc == NXDomain {
            ttl_s.map_or(10, |t| (t as u64).clamp(1, 30))
        } else {
            return;
        };
        let exp = Instant::now() + Duration::from_secs(secs);
        let stale = if !ips.is_empty() && rc == NoError && secs >= 30 {
            exp + Duration::from_secs(300)
        } else {
            exp
        };
        let mut cache = self.cache.lock();
        if self.cfg.load().gen != gen || self.cache_epoch.load(Acquire) != ep {
            return;
        }
        cache.put(
            k,
            CacheEnt {
                ips,
                rc,
                exp,
                stale,
                cfg_gen: gen,
            },
        );
    }
    fn pick_scoped(
        &self,
        c: &Cfg,
        hl: &str,
        qh: &str,
        sc: Sc,
        rs_override: Option<&dyn RuleSetLookup>,
    ) -> (Vec<Spec>, &'static str) {
        match sc {
            Sc::Proxy => self
                .proxy_pol(c, hl, qh, rs_override)
                .map(|(s, v)| (v, s))
                .unwrap_or_else(|| {
                    let fb: Vec<_> = c
                        .proxy_ns
                        .iter()
                        .filter(|s| !srv_eq(s, hl, qh))
                        .cloned()
                        .collect();
                    if fb.is_empty() {
                        (c.def_ns.clone(), "default")
                    } else {
                        (fb, "proxy-server")
                    }
                }),
            _ if c.direct_follow => self
                .pol_alias(&c.pol, hl, qh, true, rs_override)
                .map_or_else(
                    || (c.direct_ns.clone(), "direct"),
                    |p| (p.to_vec(), "policy"),
                ),
            _ => (c.direct_ns.clone(), "direct"),
        }
    }
    pub async fn resolve_proxy_server(&self, h: &str) -> Result<Vec<IpAddr>> {
        resolve_pub(self, h, &norm_dom(h), Sc::Proxy).await
    }
    pub async fn resolve_direct(&self, h: &str) -> Result<Vec<IpAddr>> {
        resolve_pub(self, h, &norm_dom(h), Sc::Dir).await
    }
    pub async fn resolve(&self, h: &str) -> Result<Vec<IpAddr>> {
        let d = norm_dom(strip_b(h));
        resolve_pub(self, &d, &d, Sc::Std).await
    }
    pub(crate) async fn resolve_with_view(
        &self,
        view: &DnsConfigView,
        rs: Option<&dyn RuleSetLookup>,
        host: &str,
    ) -> Result<Vec<IpAddr>> {
        let d = norm_dom(strip_b(host));
        resolve_pub_with_view(self, view, rs, &d, &d, Sc::Std).await
    }
    pub(crate) async fn resolve_direct_with_view(
        &self,
        view: &DnsConfigView,
        rs: Option<&dyn RuleSetLookup>,
        host: &str,
    ) -> Result<Vec<IpAddr>> {
        let d = norm_dom(strip_b(host));
        resolve_pub_with_view(self, view, rs, host, &d, Sc::Dir).await
    }
    fn fakeip_ans(&self, qn: &str, qt: u16, v6: bool) -> (Option<IpAddr>, &'static str) {
        match qt {
            1 => (Some(V4(self.fakeip.allocate_v4_norm(qn))), "fake-ip"),
            28 => (
                v6.then(|| self.fakeip.allocate_v6_norm(qn))
                    .flatten()
                    .map(V6),
                "fake-ip",
            ),
            _ => (None, "suppressed"),
        }
    }
    pub fn try_handle_dns_wire_fast(&self, wire_req: &[u8], out: &mut [u8]) -> Option<usize> {
        let mut nb = [MaybeUninit::<u8>::uninit(); 256];
        let (qe, fl, qt, qn, qh, has_colon) = parse_wire_q1(wire_req, &mut nb)?;
        let mut skip_fake = false;
        if qt == 1 {
            if let Some(hit) = self.fakeip.probe_tls_v4(qn, qh) {
                if let Some(ip) = hit {
                    let n = write_fast_single_v4(wire_req, qe, fl, 1, ip, out)?;
                    self.rec_q(qn, 1, "fake-ip", Ans::One(V4(ip)), "fake-ip", 0, false);
                    return Some(n);
                }
                skip_fake = true;
            }
        }
        let cfg = self.cfg.load();
        let (v6, mut aliased) = (cfg.ipv6, None);
        let ep = if !skip_fake && qt == 1 {
            self.fakeip.current_epoch()
        } else {
            0
        };
        if !skip_fake && cfg.has_hosts {
            let (res, hips) = host_chain_norm(&cfg, qn);
            if let Some(ips) = hips {
                if !matches!(qt, 1 | 28) {
                    return None;
                }
                let n = write_fast_resp(wire_req, (qe, fl, 0, qt, 60), ips, out)?;
                self.rec_ips(qn, qt, "hosts", ips, "hosts", 0, false);
                return Some(n);
            }
            aliased = res;
        }
        if !skip_fake {
            let ok = self.fakeip.should_fake_norm(qn, has_colon)
                && aliased
                    .as_deref()
                    .is_none_or(|a| self.fakeip.should_fake(a));
            if ok {
                if qt == 1 {
                    let ip = self.fakeip.allocate_v4_norm(qn);
                    self.fakeip.store_tls_v4(ep, qn, qh, Some(ip));
                    let n = write_fast_single_v4(wire_req, qe, fl, 1, ip, out)?;
                    self.rec_q(qn, 1, "fake-ip", Ans::One(V4(ip)), "fake-ip", 0, false);
                    return Some(n);
                }
                let (ip, src) = self.fakeip_ans(qn, qt, v6);
                let sl = ip.as_slice();
                let n = write_fast_resp(wire_req, (qe, fl, 0, qt, 1), sl, out)?;
                self.rec_ips(qn, qt, src, sl, "fake-ip", 0, false);
                return Some(n);
            }
            if qt == 1 {
                self.fakeip.store_tls_v4(ep, qn, qh, None);
            }
        }
        if qt == 28 && !v6 {
            let n = write_fast_resp(wire_req, (qe, fl, 0, qt, 0), &[], out)?;
            self.rec_q(qn, qt, "suppressed", Ans::Empty, "ipv6-disabled", 0, false);
            return Some(n);
        }
        if matches!(qt, 64 | 65) {
            return None;
        }
        let (ips, rc, ttl) = self.get_cached_for_gen(qn, cfg.gen)?;
        let rcb = match rc {
            NoError => 0,
            NXDomain => 3,
            _ => return None,
        };
        let n = write_fast_resp(wire_req, (qe, fl, rcb, qt, ttl.min(3600)), &ips, out)?;
        self.rec_ips(qn, qt, "cache", &ips, "cache", 0, true);
        Some(n)
    }
    pub async fn handle_dns_packet(&self, req_b: &[u8]) -> Result<Vec<u8>> {
        let mut fast = [0u8; 512];
        if let Some(n) = self.try_handle_dns_wire_fast(req_b, &mut fast) {
            return Ok(fast[..n].into());
        }
        let (t0, req) = (Instant::now(), Message::from_vec(req_b)?);
        if req.message_type() != MessageType::Query {
            bail!("ignoring incoming DNS response (QR=1)");
        }
        let (cfg, Some(q)) = (self.cfg.load_full(), req.queries().first()) else {
            return reply_msg(&req, None, FormErr, 0, &[]);
        };
        let rep = |rc, ttl, ips: &[IpAddr]| reply_msg(&req, Some(q), rc, ttl, ips);
        let (qn, qt) = (q.name().to_utf8(), u16::from(q.query_type()));
        let (dom, nd) = (qn.trim_end_matches('.'), norm_dom(&qn));
        let (a, hips) = host_chain_norm(&cfg, &nd);
        if let Some(ips) = hips {
            if matches!(qt, 1 | 28) {
                self.rec_ips(dom, qt, "hosts", ips, "hosts", 0, false);
                return rep(NoError, 60, ips);
            }
        } else if matches!(qt, 1 | 28 | 64 | 65)
            && self.fakeip.should_fake(dom)
            && a.as_deref().is_none_or(|al| self.fakeip.should_fake(al))
        {
            let (ip, src) = self.fakeip_ans(&nd, qt, cfg.ipv6);
            let sl = ip.as_slice();
            self.rec_ips(dom, qt, src, sl, "fake-ip", 0, false);
            return rep(NoError, 1, sl);
        }
        if qt == 28 && !cfg.ipv6 {
            self.rec_q(dom, qt, "suppressed", Ans::Empty, "ipv6-disabled", 0, false);
            return rep(NoError, 0, &[]);
        }
        if matches!(qt, 1 | 28) {
            return match resolve_scope(self, &cfg, &nd, Sc::Std, None).await {
                Ok((o, hit)) => {
                    let (s, l) = if hit == 0 {
                        (o.src, ms_since(t0))
                    } else {
                        ("cache", 0)
                    };
                    self.rec_ips(dom, qt, s, &o.ips, o.up, l, hit != 0);
                    rep(o.rc, o.ttl.min(3600), &o.ips)
                }
                Err(e) => {
                    crate::klog_warn!("[DNS] resolve {dom} ({}) failed: {e:#}", q.query_type());
                    self.rec_err(dom, qt, &cfg.ns, t0);
                    rep(ServFail, 0, &[])
                }
            };
        }
        let mut fwd = req_b.to_vec();
        fwd[..2].copy_from_slice(&rand::random::<u16>().to_be_bytes());
        let srvs = self.match_pol(&cfg.pol, &nd, true, None).unwrap_or(&cfg.ns);
        if let Ok(((mut raw, msg), win)) = race_group(
            self,
            srvs,
            |srv| {
                let (c, f) = (&cfg, &fwd);
                async move { wire_one(self, c, &srv, f, Sc::Std).await }
            },
            Some,
        )
        .await
        {
            let ans = msg
                .answers()
                .iter()
                .filter_map(Record::data)
                .map(ToString::to_string)
                .take(4);
            raw[..2].copy_from_slice(&req.id().to_be_bytes());
            self.rec_q(
                dom,
                qt,
                "nameserver",
                Ans::Strs(ans.collect()),
                win,
                ms_since(t0),
                false,
            );
            return Ok(raw);
        }
        self.rec_err(dom, qt, srvs, t0);
        rep(ServFail, 0, &[])
    }
}
async fn resolve_scope(
    r: &DnsResolver,
    cfg: &Cfg,
    h: &str,
    sc: Sc,
    rs_override: Option<&dyn RuleSetLookup>,
) -> Result<(FOut, u8)> {
    let epoch0 = r.cache_epoch.load(Acquire);
    let (ck, clbl): (Cow<'_, str>, &'static str) = match sc {
        Sc::Std => (Cow::Borrowed(h), "cache"),
        Sc::Proxy => (Cow::Owned(format!("proxy:{h}")), "proxy-server-cache"),
        _ => (Cow::Owned(format!("direct:{h}")), "direct-cache"),
    };
    let check = || match r.get_cached_for_gen(&ck, cfg.gen) {
        Some((ips, rc, ttl)) if sc == Sc::Std || !ips.is_empty() => Ok(Some(FOut {
            ips,
            src: "cache",
            up: clbl.into(),
            rc,
            ttl,
        })),
        Some((_, NXDomain, _)) => bail!("cached NXDomain for {ck}"),
        _ => Ok(None),
    };
    if let Some(o) = check()? {
        return Ok((o, 1));
    }
    let fk_base = if sc == Sc::Std {
        format!("s:{h}")
    } else {
        ck.as_ref().to_string()
    };
    let fk = format!("{}:{}:{fk_base}", cfg.gen, epoch0);
    for _ in 0..4 {
        let slot = {
            let mut m = r.inflight.lock();
            if let Some(rx) = m.get(&fk) {
                Err(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                m.insert(fk.clone(), rx);
                Ok(Fg(&r.inflight, fk.clone(), Some(tx)))
            }
        };
        let mut g = match slot {
            Ok(g) => g,
            Err(mut rx) => {
                if let Some(v) = rx
                    .wait_for(Option::is_some)
                    .await
                    .ok()
                    .and_then(|v| (*v).clone())
                {
                    return v.map(|o| (o, 2)).map_err(|m| anyhow!(m));
                }
                continue;
            }
        };
        let res = match check() {
            Ok(Some(o)) => Ok((o, 1)),
            Err(e) => Err(e),
            Ok(None) => compute_scope(r, cfg, epoch0, h, &ck, sc, rs_override)
                .await
                .map(|o| (o, 0)),
        };
        g.done(
            res.as_ref()
                .map(|x| x.0.clone())
                .map_err(|e| format!("{e:#}")),
        );
        return res;
    }
    if let Some(o) = check()? {
        return Ok((o, 1));
    }
    compute_scope(r, cfg, epoch0, h, &ck, sc, rs_override)
        .await
        .map(|o| (o, 0))
}
async fn compute_scope(
    r: &DnsResolver,
    c: &Cfg,
    ep: u64,
    h: &str,
    ck: &str,
    sc: Sc,
    rs_override: Option<&dyn RuleSetLookup>,
) -> Result<FOut> {
    let alias = host_chain_norm(c, h).0;
    let qh = alias.as_deref().unwrap_or(h);
    let done = |ips: Vec<IpAddr>, rc, ttl, via: CnameVia, ds, ss: &[Spec]| {
        let (src, up) = via.unwrap_or_else(|| (ds, srv_lbl(ss)));
        let e = ips.is_empty();
        let ips: Arc<[IpAddr]> = Arc::from(ips);
        if !e {
            r.put_cached(c.gen, ep, ck.into(), ips.clone(), rc, ttl);
        } else if rc == NXDomain {
            r.put_cached(c.gen, ep, ck.into(), Arc::from([]), rc, ttl.or(Some(10)));
        }
        Ok(FOut {
            ips,
            src,
            up,
            rc,
            ttl: ttl.unwrap_or(if e { 10 } else { 60 }),
        })
    };
    if sc != Sc::Std {
        let (srvs, src) = r.pick_scoped(c, h, qh, sc, rs_override);
        return match query_group(r, c, qh, &srvs, sc, rs_override).await {
            Ok((v, _, t, via)) if !v.is_empty() => done(v, NoError, t, via, src, &srvs),
            _ => done(
                system_lookup(qh, c.ipv6).await?,
                NoError,
                Some(120),
                None,
                "system",
                &[],
            ),
        };
    }
    if let Some(pol) = r.pol_alias(&c.pol, h, qh, true, rs_override) {
        if let Ok((ips, rc, ttl, via)) = query_group(r, c, qh, pol, sc, rs_override).await {
            if !ips.is_empty() || auth_rc(rc) {
                return done(ips, rc, ttl, via, "policy", pol);
            }
        }
    }
    let prim = query_group(r, c, qh, &c.ns, sc, rs_override).await.ok();
    let need_fb = !c.fb.is_empty()
        && match &prim {
            Some((ips, _, _, None)) if !ips.is_empty() => {
                c.fb_doms.iter().any(|p| wildcard_domain_match(p, qh))
                    || ips.iter().any(|&ip| {
                        c.fb_cidrs.iter().any(|x| x.contains(&ip))
                            || (c.fb_geoip
                                && !r.geo.match_geoip_bound(
                                    &c.fb_code,
                                    c.fb_geoip_priv,
                                    ip,
                                    &c.fb_geoip_bind,
                                ))
                    })
            }
            Some((ips, _, _, Some(_))) if !ips.is_empty() => false,
            _ => true,
        };
    if need_fb {
        if let Ok((fb, frc, ft, fv)) = query_group(r, c, qh, &c.fb, sc, rs_override).await {
            if !fb.is_empty() || (prim.as_ref().is_none_or(|x| x.0.is_empty()) && auth_rc(frc)) {
                return done(fb, frc, ft, fv, "fallback", &c.fb);
            }
        }
    }
    if let Some((ips, rc, ttl, via)) = prim.filter(|(i, r, _, _)| !i.is_empty() || auth_rc(*r)) {
        let t = if !ips.is_empty() || c.fb.is_empty() {
            ttl
        } else {
            ttl.map(|v| v.min(10)).or(Some(10))
        };
        return done(ips, rc, t, via, "nameserver", &c.ns);
    }
    done(
        system_lookup(qh, c.ipv6).await?,
        NoError,
        Some(60),
        None,
        "system",
        &[],
    )
}
async fn resolve_pub_with_view(
    r: &DnsResolver,
    cfg: &Cfg,
    rs_override: Option<&dyn RuleSetLookup>,
    dom: &str,
    hl: &str,
    sc: Sc,
) -> Result<Vec<IpAddr>> {
    if let Ok(ip) = strip_b(dom).parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    if let Some(ips) = host_chain_norm(cfg, hl).1 {
        r.rec_ips(dom, 0, "hosts", ips, "hosts", 0, false);
        return Ok(ips.to_vec());
    }
    let t0 = Instant::now();
    match resolve_scope(r, cfg, hl, sc, rs_override).await {
        Ok((o, hit)) => {
            let up: Cow<'static, str> = match (hit, sc) {
                (2, Sc::Proxy) => "proxy-server-coalesced".into(),
                (2, Sc::Dir) => "direct-coalesced".into(),
                _ => o.up.into(),
            };
            let (s, l) = if hit == 0 {
                (o.src, ms_since(t0))
            } else {
                ("cache", 0)
            };
            r.rec_ips(dom, 0, s, &o.ips, up, l, hit != 0);
            if sc == Sc::Std && o.ips.is_empty() {
                bail!("no IP answers for {dom} ({})", o.rc);
            }
            Ok(o.ips.to_vec())
        }
        Err(e) => {
            let srvs = if sc == Sc::Std {
                cfg.ns.clone()
            } else {
                let alias = host_chain_norm(cfg, hl).0;
                let qh = alias.as_deref().unwrap_or(hl);
                r.pick_scoped(cfg, hl, qh, sc, rs_override).0
            };
            r.rec_err(dom, 0, &srvs, t0);
            Err(e)
        }
    }
}
async fn resolve_pub(r: &DnsResolver, dom: &str, hl: &str, sc: Sc) -> Result<Vec<IpAddr>> {
    if let Ok(ip) = strip_b(dom).parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let cfg = r.current_config_view();
    if let Some(ips) = host_chain_norm(&cfg, hl).1 {
        r.rec_ips(dom, 0, "hosts", ips, "hosts", 0, false);
        return Ok(ips.to_vec());
    }
    if sc == Sc::Proxy {
        if let Some((ips, _, _, true)) = r
            .cache_raw_for_gen(&format!("proxy:{hl}"), cfg.gen)
            .filter(|x| !x.0.is_empty())
        {
            r.rec_ips(dom, 0, "cache", &ips, "proxy-server-stale", 0, true);
            if let (Some(me), Ok(rt)) = (r.self_weak.read().upgrade(), Handle::try_current()) {
                let (cfg_bg, h) = (cfg.clone(), hl.to_string());
                rt.spawn(async move {
                    let _ = resolve_scope(&me, &cfg_bg, &h, Sc::Proxy, None).await;
                });
            }
            return Ok(ips.to_vec());
        }
    }
    resolve_pub_with_view(r, &cfg, None, dom, hl, sc).await
}
async fn race_group<
    T,
    F: Fn(Spec) -> Fut,
    Fut: Future<Output = Result<T>>,
    A: FnMut(T) -> Option<T>,
>(
    r: &DnsResolver,
    srvs: &[Spec],
    mk: F,
    mut on_ok: A,
) -> Result<(T, String)> {
    async fn run_one<T, Fut: Future<Output = Result<T>>>(
        i: usize,
        t: Instant,
        f: Fut,
    ) -> (usize, Instant, Result<T>) {
        (i, t, f.await)
    }
    let ord = r.order_srvs(srvs);
    if ord.is_empty() {
        bail!("no dns servers");
    }
    let (mut infl, mut pend, mut next) = (FuturesUnordered::new(), Vec::with_capacity(RACE_MAX), 0);
    let (mut err, stag) = (
        anyhow!("all dns servers failed"),
        tokio::time::sleep(RACE_STAG),
    );
    tokio::pin!(stag);
    macro_rules! go {
        ($rst:expr) => {{
            let (i, t, f) = (next, Instant::now(), mk(ord[next].clone()));
            next += 1;
            pend.push(i);
            infl.push(run_one(i, t, f));
            if $rst {
                stag.as_mut().reset(tokio::time::Instant::now() + RACE_STAG);
            }
        }};
    }
    go!(false);
    loop {
        tokio::select! { done = infl.next() => {
        let Some((i, t, res)) = done else { break }; pend.retain(|&p| p != i); match res {
            Ok(v) => { r.note_health(&ord[i].raw, Some(ms_since(t) as u32), false);
                if let Some(w) = on_ok(v) { return Ok((w, ord[i].raw.clone())); }
                if infl.is_empty() && next < ord.len() { go!(true); } }
            Err(e) => { r.note_health(&ord[i].raw, None, true); err = e;
                if next < ord.len() { go!(true); } } } }
        _ = &mut stag, if next < ord.len() && infl.len() < RACE_MAX => {
            for &s in &pend { r.note_health(&ord[s].raw, None, false); } go!(true); } }
    }
    Err(err)
}
async fn query_group(
    r: &DnsResolver,
    c: &Cfg,
    h: &str,
    srvs: &[Spec],
    sc: Sc,
    rs_override: Option<&dyn RuleSetLookup>,
) -> Result<QOut> {
    if srvs.is_empty() {
        return system_lookup(h, c.ipv6)
            .await
            .map(|v| (v, NoError, Some(60), None));
    }
    let mut empty: Option<(RC, Option<u32>, CnameVia)> = None;
    race_group(
        r,
        srvs,
        |srv| async move { query_one(r, c, h, &srv, sc, rs_override).await },
        |(ips, rc, ttl, via)| {
            if !ips.is_empty() {
                Some((ips, rc, ttl, via))
            } else {
                if empty.is_none() || rc == NXDomain {
                    empty = Some((rc, ttl, via));
                }
                None
            }
        },
    )
    .await
    .map(|(w, _)| w)
    .or_else(|e| empty.map_or(Err(e), |(rc, t, v)| Ok((vec![], rc, t, v))))
}
async fn query_cname(
    r: &DnsResolver,
    c: &Cfg,
    h: &str,
    rt: RT,
    srv: &Spec,
    sc: Sc,
    rs_override: Option<&dyn RuleSetLookup>,
) -> Result<QOut> {
    let (mut cur, mut ttl, mut grp, mut via) = (norm_dom(h), None, vec![srv.clone()], None);
    let (mut vis, keep) = (vec![cur.clone()], |ip: &IpAddr| {
        matches!((rt, ip), (RT::A, V4(_)) | (RT::AAAA, V6(_)))
    });
    for _ in 0..=5 {
        let (req, mut hop, mut err) = (build_query(&cur, rt)?, None, None);
        for s in &grp {
            if let UK::System = s.kind {
                if let Ok(v) = system_lookup(&cur, c.ipv6).await {
                    return Ok((v.into_iter().filter(keep).collect(), NoError, Some(60), via));
                }
                continue;
            }
            match wire_one(r, c, s, &req, sc).await {
                Ok((_, m)) => {
                    let ok = auth_rc(m.response_code()) || !m.answers().is_empty();
                    hop = Some((m, s.raw.clone()));
                    if ok {
                        break;
                    }
                }
                Err(e) => err = Some(e),
            }
        }
        let Some((msg, act)) = hop else {
            return Err(err.unwrap_or_else(|| anyhow!("dns fail")));
        };
        let (rc, mut ips) = (msg.response_code(), Vec::new());
        let ip_ttl = extract_ips(&msg, Some(rt), &mut ips);
        if let Some((tgt, ct)) = extract_cname(&msg, &cur).filter(|(t, _)| !vis.contains(t)) {
            ttl = min_ttl(ttl, ct);
            let (al_opt, hips) = host_chain_norm(c, &tgt);
            let al_str = al_opt.as_deref().unwrap_or(&tgt);
            if let Some(hi) = hips {
                return Ok((
                    hi.iter().copied().filter(keep).collect(),
                    NoError,
                    ttl,
                    Some(("hosts", "hosts".into())),
                ));
            }
            let rf = |g| match sc {
                Sc::Boot(_) => None,
                Sc::Dir if !c.direct_follow => None,
                Sc::Proxy => r.proxy_pol(c, &tgt, al_str, rs_override),
                _ => r
                    .pol_alias(&c.pol, &tgt, al_str, g, rs_override)
                    .map(|v| ("policy", v.to_vec())),
            };
            let rd = rf(false)
                .or_else(|| ips.is_empty().then(|| rf(true)).flatten())
                .filter(|(_, srvs)| !srvs.iter().any(|s| s.raw == act));
            if rd.is_some() || (ips.is_empty() && (al_opt.is_some() || rc == NoError)) {
                let next_cur = al_opt.unwrap_or_else(|| tgt.clone());
                vis.push(tgt);
                if !vis.contains(&next_cur) {
                    vis.push(next_cur.clone());
                }
                if let Some((ps, s)) = rd {
                    via = Some((ps, srv_lbl(&s)));
                    grp = r.order_srvs(&s);
                }
                cur = next_cur;
                continue;
            }
        }
        if !ips.is_empty() {
            ttl = min_ttl(ttl, ip_ttl);
            return Ok((ips, NoError, ttl, via));
        }
        if auth_rc(rc) {
            ttl = min_ttl(ttl, extract_soa_ttl(&msg));
            return Ok((vec![], rc, ttl, via));
        }
        bail!("dns {act} rcode {rc}");
    }
    Ok((vec![], NoError, ttl, via))
}
async fn query_one(
    r: &DnsResolver,
    c: &Cfg,
    host: &str,
    srv: &Spec,
    sc: Sc,
    rs_override: Option<&dyn RuleSetLookup>,
) -> Result<QOut> {
    if matches!(srv.kind, UK::System) {
        return system_lookup(host, c.ipv6)
            .await
            .map(|v| (v, NoError, Some(60), None));
    }
    if !c.ipv6 {
        return query_cname(r, c, host, RT::A, srv, sc, rs_override).await;
    }
    let (ra, r6) = tokio::join!(
        query_cname(r, c, host, RT::A, srv, sc, rs_override),
        query_cname(r, c, host, RT::AAAA, srv, sc, rs_override)
    );
    let (mut vs, mut ok, mut rc, mut ttl, mut empty_ttl, mut v, mut e) =
        (vec![], false, ServFail, None, None, None, None);
    for res in [ra, r6] {
        match res {
            Err(er) => {
                if e.is_none() {
                    e = Some(er);
                }
            }
            Ok((ips, c, t, vi)) => {
                ok = true;
                if rc != NoError {
                    rc = c;
                }
                if !ips.is_empty() {
                    ttl = min_ttl(ttl, t);
                    v = vi.or(v);
                } else {
                    empty_ttl = min_ttl(empty_ttl, t);
                    v = v.or(vi);
                }
                for ip in ips {
                    if !vs.contains(&ip) {
                        vs.push(ip);
                    }
                }
            }
        }
    }
    if !vs.is_empty() {
        Ok((vs, NoError, ttl, v))
    } else if ok {
        Ok((vec![], rc, empty_ttl, v))
    } else {
        Err(e.unwrap_or_else(|| anyhow!("dns {} failed", srv.raw)))
    }
}
async fn tls_conn<S: DnsStream>(
    cfg: &Arc<rustls::ClientConfig>,
    sni: &str,
    s: S,
) -> Result<tokio_rustls::client::TlsStream<S>> {
    let sn = ServerName::try_from(sni.to_string()).map_err(|_| anyhow!("bad TLS host: {sni}"))?;
    timed(
        3000,
        "DNS TLS",
        TlsConnector::from(cfg.clone()).connect(sn, s),
    )
    .await
}
async fn stream_one<
    S: DnsStream,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<S>>,
    K: FnOnce() -> String,
>(
    r: &DnsResolver,
    view_gen: u64,
    srv: &Spec,
    req: &[u8],
    mk_key: K,
    tr: Option<(Vec<u8>, Message)>,
    dial: F,
) -> Result<(Vec<u8>, Message)> {
    let res = match &srv.kind {
        UK::Doh {
            host, port, path, ..
        } => doh_pooled(r, view_gen, mk_key(), host, *port, path, req, dial).await,
        UK::Tls { sni, .. } => {
            framed(tls_conn(&r.tls_cfg, sni, dial().await?).await?, req, "DoT").await
        }
        _ => framed(dial().await?, req, "TCP DNS").await,
    };
    match (res, tr) {
        (Ok(v), _) | (Err(_), Some(v)) => Ok(v),
        (Err(e), None) => Err(e),
    }
}
async fn bootstrap(r: &DnsResolver, c: &Cfg, host: &str, depth: u8) -> Result<IpAddr> {
    let clean = strip_b(host);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(ip);
    }
    if depth > 2 {
        bail!("DNS bootstrap depth exceeded for {host}");
    }
    let norm = norm_dom(clean);
    let (al_opt, hips) = host_chain_norm(c, &norm);
    let qh = al_opt.as_deref().unwrap_or(&norm);
    if let Some(ip) = hips
        .and_then(|v| v.first().copied())
        .or_else(|| strip_b(qh).parse().ok())
    {
        return Ok(ip);
    }
    let epoch0 = r.cache_epoch.load(Acquire);
    let key = format!("bootstrap:{qh}");
    if let Some(ip) = r
        .get_cached_for_gen(&key, c.gen)
        .and_then(|x| x.0.first().copied())
    {
        return Ok(ip);
    }
    let mut cands = vec![];
    let mut add = |l: &[Spec], d: bool| {
        for s in l {
            if !matches!(s.kind, UK::System)
                && (!d || is_dir(s))
                && !srv_eq(s, &norm, qh)
                && !cands.iter().any(|x: &Spec| x.raw == s.raw)
            {
                cands.push(s.clone());
            }
        }
    };
    if depth < 2 {
        if let Some(p) = r.pol_alias(&c.proxy_pol, &norm, qh, false, None) {
            add(p, false);
        }
        if let Some(p) = r.pol_alias(&c.pol, &norm, qh, false, None) {
            add(p, true);
        }
    }
    add(&c.def_ns, false);
    for srv in &cands {
        if let Ok((ips, _, ttl, _)) =
            Box::pin(query_one(r, c, qh, srv, Sc::Boot(depth), None)).await
        {
            if let Some(&first) = ips.first() {
                r.put_cached(
                    c.gen,
                    epoch0,
                    key,
                    Arc::from(ips),
                    NoError,
                    ttl.or(Some(300)),
                );
                return Ok(first);
            }
        }
    }
    let ips = system_lookup(qh, c.ipv6).await?;
    let f = *ips.first().ok_or_else(|| anyhow!("empty"))?;
    r.put_cached(c.gen, epoch0, key, Arc::from(ips), NoError, Some(120));
    Ok(f)
}
#[allow(clippy::too_many_arguments)]
async fn doh_pooled<S: DnsStream, F: FnOnce() -> Fut, Fut: Future<Output = Result<S>>>(
    r: &DnsResolver,
    view_gen: u64,
    key: String,
    h: &str,
    p: u16,
    path: &str,
    req: &[u8],
    dial: F,
) -> Result<(Vec<u8>, Message)> {
    let (bare, gen, now) = (strip_b(h), r.current_doh_gen(), Instant::now());
    let use_pool = view_gen == gen.1;
    let fresh = |e: &PooledDoh, n| !e.s.is_closed() && e.g == gen && n <= e.exp && n <= e.idle;
    let hh = match (bare.contains(':'), p == 443) {
        (true, true) => format!("[{bare}]"),
        (true, false) => format!("[{bare}]:{p}"),
        (false, true) => bare.into(),
        (false, false) => format!("{bare}:{p}"),
    };
    let pooled = use_pool
        .then(|| {
            r.doh_pool.lock().get_mut(&key).and_then(|e| {
                fresh(e, now).then(|| {
                    e.idle = now + DOH_IDLE;
                    e.s.clone()
                })
            })
        })
        .flatten();
    if let Some(mut s) = pooled {
        if let Ok(v) = doh_h2(&mut s, &hh, path, req).await {
            return Ok(v);
        }
        let mut p = r.doh_pool.lock();
        if p.get(&key).is_some_and(|e| e.g == gen || e.s.is_closed()) {
            p.remove(&key);
        }
    }
    let tls = tls_conn(&r.doh_tls, bare, dial().await?).await?;
    let (h2, io) = (
        tls.get_ref().1.alpn_protocol() == Some(b"h2"),
        TokioIo::new(tls),
    );
    if !h2 {
        let (mut s, c) = timed(3000, "DoH H1", http1::handshake(io)).await?;
        tokio::spawn(async move {
            let _ = c.await;
        });
        let q = doh_req(path, Some(&hh), req)?;
        return doh_resp(timed(3000, "DoH H1", s.send_request(q)).await?, req).await;
    }
    let (mut s, c) = timed(3000, "DoH H2", http2::handshake(TokioExecutor::new(), io)).await?;
    tokio::spawn(async move {
        let _ = c.await;
    });
    let resp = doh_h2(&mut s, &hh, path, req).await?;
    if use_pool && !s.is_closed() {
        let (n, mut p) = (Instant::now(), r.doh_pool.lock());
        let cur_gen = r.current_doh_gen();
        if gen == cur_gen && view_gen == cur_gen.1 {
            p.retain(|_, e| fresh(e, n));
            if p.len() >= DOH_MAX && !p.contains_key(&key) {
                if let Some(k) = p.iter().min_by_key(|x| x.1.idle).map(|x| x.0.clone()) {
                    p.remove(&k);
                }
            }
            p.insert(
                key,
                PooledDoh {
                    s,
                    exp: n + DOH_AGE,
                    idle: n + DOH_IDLE,
                    g: gen,
                },
            );
        }
    }
    Ok(resp)
}
async fn wire_one(
    r: &DnsResolver,
    c: &Cfg,
    srv: &Spec,
    req: &[u8],
    sc: Sc,
) -> Result<(Vec<u8>, Message)> {
    let Some((net, h, p)) = srv.upstream_endpoint() else {
        bail!("no endpoint for system");
    };
    let dl = (!matches!(sc, Sc::Proxy | Sc::Boot(_)) && !in_dns_detour())
        .then(|| r.detour.read().as_ref().and_then(Weak::upgrade))
        .flatten();
    let det = dl.as_ref().and_then(|d| match srv.detour.as_deref() {
        Some(x) if x.eq_ignore_ascii_case("DIRECT") => None,
        Some(x) => Some(x.to_string()),
        None if c.respect_rules => d.resolve_dns_detour(net, h, p),
        None => None,
    });
    let is_udp = matches!(srv.kind, UK::Udp(..));
    if let (Some(nm), Some(dl)) = (det, dl) {
        return IN_DNS_DETOUR
            .scope(true, async move {
                let mut tr = None;
                if is_udp {
                    if let Ok(rel) = timed(3000, "detour UDP", dl.dial_dns_udp(&nm, h, p)).await {
                        let tgt = strip_b(h).parse().map_or_else(
                            |_| TargetAddr::Domain(h.into(), p),
                            |ip| TargetAddr::Ip(SocketAddr::new(ip, p)),
                        );
                        let v = udp_exch(UdpSrc::Det(&*rel, &tgt), req, &[400, 900, 1500]).await?;
                        if !is_trunc(&v.0) {
                            return Ok(v);
                        }
                        tr = Some(v);
                    }
                }
                stream_one(
                    r,
                    c.gen,
                    srv,
                    req,
                    || format!("detour:{nm}|{h}:{p}"),
                    tr,
                    || timed(3000, "detour TCP", dl.dial_dns_tcp(&nm, h, p)),
                )
                .await
            })
            .await;
    }
    let sa = SocketAddr::new(
        bootstrap(
            r,
            c,
            h,
            match sc {
                Sc::Boot(d) => d + 1,
                _ => 0,
            },
        )
        .await?,
        p,
    );
    let mut tr = None;
    if is_udp {
        let sock = create_udp_socket_for_ip(sa.is_ipv6(), sa.ip().is_loopback())?;
        let v = udp_exch(UdpSrc::Dir(&sock, sa), req, &[250, 750, 1500]).await?;
        if !is_trunc(&v.0) {
            return Ok(v);
        }
        tr = Some(v);
    }
    stream_one(
        r,
        c.gen,
        srv,
        req,
        || format!("direct|{sa}|{h}"),
        tr,
        || dial_physical_tcp(sa, Duration::from_millis(2500)),
    )
    .await
}
fn is_dir(s: &Spec) -> bool {
    s.detour
        .as_deref()
        .is_none_or(|d| d.eq_ignore_ascii_case("DIRECT"))
}
fn srv_eq(s: &Spec, a: &str, b: &str) -> bool {
    s.upstream_endpoint().is_some_and(|(_, h, _)| {
        let n = strip_b(h).trim_end_matches('.');
        n.eq_ignore_ascii_case(a) || n.eq_ignore_ascii_case(b)
    })
}
fn srv_lbl(s: &[Spec]) -> String {
    match s.first() {
        None => "system".into(),
        Some(f) if s.len() > 1 => format!("{} (+{})", f.raw, s.len() - 1),
        Some(f) => f.raw.clone(),
    }
}
async fn timed<T, E: Into<anyhow::Error>>(
    ms: u64,
    lbl: &str,
    f: impl Future<Output = std::result::Result<T, E>>,
) -> Result<T> {
    timeout(Duration::from_millis(ms), f)
        .await
        .map_err(|_| anyhow!("{lbl} timeout"))?
        .map_err(Into::into)
}
#[inline]
fn is_trunc(b: &[u8]) -> bool {
    b.len() >= 3 && (b[2] & 0x02) != 0
}
#[inline]
fn min_ttl(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    a.into_iter().chain(b).min()
}
#[inline(always)]
fn parse_wire_q1<'b>(
    req: &[u8],
    nb: &'b mut [MaybeUninit<u8>; 256],
) -> Option<(usize, u16, u16, &'b str, u64, bool)> {
    if req.len() < 17 {
        return None;
    }
    let be = |o: usize| u16::from_be_bytes([req[o], req[o + 1]]);
    let (fl, ar) = (be(2), be(10));
    if (fl & 0xFA0F) != 0 || be(4) != 1 || be(6) != 0 || be(8) != 0 || ar > 1 {
        return None;
    }
    let (mut nlen, mut pos, mut ascii_or, mut has_colon, mut h) =
        (0usize, 12usize, 0u8, false, H_SEED);
    loop {
        let len = *req.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || len > 63 || pos + len > req.len() {
            return None;
        }
        let add = (nlen > 0) as usize;
        if nlen + add + len > 253 {
            return None;
        }
        if add != 0 {
            nb[nlen].write(b'.');
            h = rhash_step(h, b'.');
            nlen += 1;
        }
        for (&b, slot) in req[pos..pos + len].iter().zip(&mut nb[nlen..nlen + len]) {
            if b == b'.' {
                return None;
            }
            let lo = b.to_ascii_lowercase();
            ascii_or |= lo;
            has_colon |= b == b':';
            h = rhash_step(h, lo);
            slot.write(lo);
        }
        nlen += len;
        pos += len;
    }
    if nlen == 0 || pos + 4 > req.len() {
        return None;
    }
    let (qt, qc) = (be(pos), be(pos + 2));
    if qc != 1 || !matches!(qt, 1 | 28 | 64 | 65) {
        return None;
    }
    let q_end = pos + 4;
    if ar == 0 {
        if req.len() != q_end {
            return None;
        }
    } else if req.len() < q_end + 11
        || req[q_end] != 0
        || be(q_end + 1) != 41
        || req[q_end + 6] != 0
        || q_end + 11 + (be(q_end + 9) as usize) != req.len()
    {
        return None;
    }
    let bs = unsafe { std::slice::from_raw_parts(nb.as_ptr().cast::<u8>(), nlen) };
    let qn = if ascii_or < 0x80 {
        unsafe { std::str::from_utf8_unchecked(bs) }
    } else {
        std::str::from_utf8(bs).ok()?
    };
    Some((q_end, fl & 0x0110, qt, qn, h ^ (h >> 32), has_colon))
}
#[inline(always)]
fn write_fast_single_v4(
    req: &[u8],
    q_end: usize,
    rd: u16,
    ttl: u32,
    ip: Ipv4Addr,
    out: &mut [u8],
) -> Option<usize> {
    let total = q_end + 16;
    if out.len() < total {
        return None;
    }
    out[..q_end].copy_from_slice(&req[..q_end]);
    let fl = (0x8080u16 | rd).to_be_bytes();
    out[2..12].copy_from_slice(&[fl[0], fl[1], 0, 1, 0, 1, 0, 0, 0, 0]);
    let (t, a) = (ttl.to_be_bytes(), ip.octets());
    out[q_end..total].copy_from_slice(&[
        0xC0, 0x0C, 0, 1, 0, 1, t[0], t[1], t[2], t[3], 0, 4, a[0], a[1], a[2], a[3],
    ]);
    Some(total)
}
fn write_fast_resp(
    req: &[u8],
    (qe, rd, rc, qt, ttl): (usize, u16, u8, u16, u32),
    ips: &[IpAddr],
    out: &mut [u8],
) -> Option<usize> {
    if out.len() < qe {
        return None;
    }
    out[..qe].copy_from_slice(&req[..qe]);
    let fl = (0x8080u16 | rd | (rc as u16 & 0xF)).to_be_bytes();
    out[2..12].copy_from_slice(&[fl[0], fl[1], 0, 1, 0, 0, 0, 0, 0, 0]);
    let (mut off, mut an, t, qb) = (qe, 0u16, ttl.to_be_bytes(), qt.to_be_bytes());
    for &ip in ips {
        let (v4, v6);
        let rd: &[u8] = match (qt, ip) {
            (1, V4(a)) => {
                v4 = a.octets();
                &v4
            }
            (28, V6(a)) => {
                v6 = a.octets();
                &v6
            }
            _ => continue,
        };
        if off + 12 + rd.len() > out.len() {
            return None;
        }
        an = an.checked_add(1)?;
        let h = [
            0xC0,
            0x0C,
            qb[0],
            qb[1],
            0,
            1,
            t[0],
            t[1],
            t[2],
            t[3],
            0,
            rd.len() as u8,
        ];
        out[off..off + 12].copy_from_slice(&h);
        out[off + 12..off + 12 + rd.len()].copy_from_slice(rd);
        off += 12 + rd.len();
    }
    out[6..8].copy_from_slice(&an.to_be_bytes());
    Some(off)
}
fn reply_msg(
    req: &Message,
    q: Option<&Query>,
    rc: RC,
    ttl: u32,
    ips: &[IpAddr],
) -> Result<Vec<u8>> {
    let mut r = Message::new();
    r.set_id(req.id())
        .set_message_type(MessageType::Response)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(req.recursion_desired())
        .set_recursion_available(true)
        .set_response_code(rc);
    if let Some(q) = q {
        r.add_query(q.clone());
        for &ip in ips {
            let rd = match (q.query_type(), ip) {
                (RT::A, V4(a)) => RData::A(A(a)),
                (RT::AAAA, V6(a)) => RData::AAAA(AAAA(a)),
                _ => continue,
            };
            r.add_answer(Record::from_rdata(q.name().clone(), ttl, rd));
        }
    }
    Ok(r.to_vec()?)
}
fn build_query(host: &str, rt: RT) -> Result<Vec<u8>> {
    let mut m = Message::new();
    m.set_id(rand::random::<u16>())
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true);
    let fqdn = if host.ends_with('.') {
        host.to_string()
    } else {
        format!("{host}.")
    };
    m.add_query(Query::query(Name::from_str(&fqdn)?, rt));
    Ok(m.to_vec()?)
}
type WireReqHead<'a> = (u16, Option<(&'a [u8], RT)>);
fn parse_wire_req_head(req_b: &[u8]) -> Option<WireReqHead<'_>> {
    if req_b.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([req_b[0], req_b[1]]);
    let qd = u16::from_be_bytes([req_b[4], req_b[5]]);
    if qd == 0 {
        return Some((id, None));
    }
    let mut pos = 12usize;
    loop {
        let len = *req_b.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || pos + len > req_b.len() {
            return None;
        }
        pos += len;
    }
    if pos + 4 > req_b.len() {
        return None;
    }
    let qt = RT::from(u16::from_be_bytes([req_b[pos], req_b[pos + 1]]));
    Some((id, Some((&req_b[12..pos], qt))))
}
fn wire_qname_eq(mut wire: &[u8], name: &Name) -> bool {
    let mut it = name.iter();
    loop {
        let Some(&len_b) = wire.first() else {
            return false;
        };
        let len = len_b as usize;
        wire = &wire[1..];
        if len == 0 {
            return it.next().is_none();
        }
        if wire.len() < len {
            return false;
        }
        let Some(lbl) = it.next() else {
            return false;
        };
        if !wire[..len].eq_ignore_ascii_case(lbl) {
            return false;
        }
        wire = &wire[len..];
    }
}
fn validate_resp(req_b: &[u8], resp_b: &[u8]) -> Result<Message> {
    let resp = Message::from_vec(resp_b)?;
    if resp.message_type() != MessageType::Response {
        bail!("DNS upstream QR=0");
    }
    if let Some((req_id, q_opt)) = parse_wire_req_head(req_b) {
        if resp.id() != req_id {
            bail!("DNS ID mismatch");
        }
        let Some((wire_qname, req_qt)) = q_opt else {
            return Ok(resp);
        };
        let Some(aq) = resp.queries().first() else {
            if resp.response_code() == NoError && !resp.answers().is_empty() {
                bail!("DNS no question");
            }
            return Ok(resp);
        };
        if aq.query_type() != req_qt {
            bail!("DNS qtype mismatch");
        }
        if !wire_qname_eq(wire_qname, aq.name()) {
            bail!("DNS qname mismatch");
        }
        return Ok(resp);
    }
    let Ok(req) = Message::from_vec(req_b) else {
        return Ok(resp);
    };
    if resp.id() != req.id() {
        bail!("DNS ID mismatch");
    }
    let Some(rq) = req.queries().first() else {
        return Ok(resp);
    };
    let Some(aq) = resp.queries().first() else {
        if resp.response_code() == NoError && !resp.answers().is_empty() {
            bail!("DNS no question");
        }
        return Ok(resp);
    };
    if aq.query_type() != rq.query_type() {
        bail!("DNS qtype mismatch");
    }
    let (rn, an) = (rq.name().to_utf8(), aq.name().to_utf8());
    if !rn
        .trim_end_matches('.')
        .eq_ignore_ascii_case(an.trim_end_matches('.'))
    {
        bail!("DNS qname mismatch");
    }
    Ok(resp)
}
fn extract_soa_ttl(msg: &Message) -> Option<u32> {
    let mut t = None;
    for rec in msg.name_servers() {
        if let Some(RData::SOA(soa)) = rec.data() {
            t = min_ttl(t, Some(rec.ttl().min(soa.minimum())));
        }
    }
    t
}
fn extract_ips(msg: &Message, flt: Option<RT>, out: &mut Vec<IpAddr>) -> Option<u32> {
    let mut t = None;
    for rec in msg.answers() {
        let ip = match (flt, rec.data()) {
            (None | Some(RT::A), Some(RData::A(a))) => V4(a.0),
            (None | Some(RT::AAAA), Some(RData::AAAA(a))) => V6(a.0),
            _ => continue,
        };
        t = min_ttl(t, Some(rec.ttl()));
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    t
}
fn extract_cname(msg: &Message, host: &str) -> Option<(String, Option<u32>)> {
    if !msg
        .answers()
        .iter()
        .any(|rec| matches!(rec.data(), Some(RData::CNAME(_))))
    {
        return None;
    }
    let (mut cur, mut seen, mut t, mut ok) = (norm_dom(host), vec![norm_dom(host)], None, false);
    for _ in 0..8 {
        let Some((tgt, ttl)) = msg.answers().iter().find_map(|rec| match rec.data() {
            Some(RData::CNAME(cn)) if norm_dom(&rec.name().to_utf8()) == cur => {
                let s = norm_dom(&cn.0.to_utf8());
                (!s.is_empty() && !seen.contains(&s)).then_some((s, rec.ttl()))
            }
            _ => None,
        }) else {
            break;
        };
        ok = true;
        t = min_ttl(t, Some(ttl));
        seen.push(tgt.clone());
        cur = tgt;
    }
    ok.then_some((cur, t))
}
async fn system_lookup(host: &str, ipv6: bool) -> Result<Vec<IpAddr>> {
    if TUN_IPV4_ACTIVE.load(Relaxed)
        || TUN_IPV6_ACTIVE.load(Relaxed)
        || EGRESS_IPV4_IF_INDEX.load(Relaxed) != 0
        || EGRESS_IPV6_IF_INDEX.load(Relaxed) != 0
    {
        bail!("skipping system DNS while TUN active for {host}");
    }
    let (mut v4, mut v6) = (vec![], vec![]);
    for sa in timed(4000, "system DNS", tokio::net::lookup_host((host, 0u16))).await? {
        match sa.ip() {
            ip @ V4(_) if !v4.contains(&ip) => v4.push(ip),
            ip @ V6(_) if ipv6 && !v6.contains(&ip) => v6.push(ip),
            _ => {}
        }
    }
    v4.extend(v6);
    if v4.is_empty() {
        bail!("system DNS empty for {host}");
    }
    Ok(v4)
}
pub fn bind_egress_socket_options(sock: &Socket, is_v6: bool) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::*;
        let (idx, lvl, uo, mo, val) = if !is_v6 {
            let i = EGRESS_IPV4_IF_INDEX.load(Relaxed);
            (i, IPPROTO_IP, IP_UNICAST_IF, IP_MULTICAST_IF, i.to_be())
        } else {
            let i = EGRESS_IPV6_IF_INDEX.load(Relaxed);
            (i, IPPROTO_IPV6, IPV6_UNICAST_IF, IPV6_MULTICAST_IF, i)
        };
        if idx != 0 {
            let (raw, p) = (
                sock.as_raw_socket() as usize,
                &val as *const u32 as *const u8,
            );
            unsafe {
                setsockopt(raw, lvl, uo, p, 4);
                setsockopt(raw, lvl, mo, p, 4);
            }
        }
    }
    #[cfg(not(windows))]
    let _ = (sock, is_v6);
}
fn bind_physical_socket(v6: bool, lo: bool, tcp: bool) -> Result<Socket> {
    if !lo {
        let (tun, eg) = if v6 {
            (
                TUN_IPV6_ACTIVE.load(Relaxed),
                EGRESS_IPV6_IF_INDEX.load(Relaxed),
            )
        } else {
            (
                TUN_IPV4_ACTIVE.load(Relaxed),
                EGRESS_IPV4_IF_INDEX.load(Relaxed),
            )
        };
        if tun && eg == 0 {
            bail!("no physical egress while TUN active");
        }
    }
    let (dom, ty, pr) = (
        if v6 { Domain::IPV6 } else { Domain::IPV4 },
        if tcp { Type::STREAM } else { Type::DGRAM },
        if tcp { Protocol::TCP } else { Protocol::UDP },
    );
    let s = Socket::new(dom, ty, Some(pr))?;
    s.set_nonblocking(true)?;
    if tcp {
        cs::tune_tcp_socket(&s);
        if lo {
            let _ = s.set_send_buffer_size(1 << 20);
            let _ = s.set_recv_buffer_size(1 << 20);
        }
    } else {
        cs::tune_udp_socket(&s);
    }
    #[cfg(windows)]
    if !tcp {
        crate::dns::disable_udp_connreset_raw(s.as_raw_socket() as usize);
    }
    if !lo {
        bind_egress_socket_options(&s, v6);
    }
    let ip = match (v6, lo) {
        (true, true) => V6(Ipv6Addr::LOCALHOST),
        (true, false) => V6(Ipv6Addr::UNSPECIFIED),
        (false, true) => V4(Ipv4Addr::LOCALHOST),
        (false, false) => V4(Ipv4Addr::UNSPECIFIED),
    };
    s.bind(&SocketAddr::new(ip, 0).into())?;
    Ok(s)
}
pub async fn dial_physical_tcp(target: SocketAddr, to: Duration) -> Result<TcpStream> {
    let s = bind_physical_socket(target.is_ipv6(), target.ip().is_loopback(), true)?;
    let c = timeout(
        to,
        tokio::net::TcpSocket::from_std_stream(s.into()).connect(target),
    )
    .await
    .map_err(|_| anyhow!("TCP connect timeout {target}"))??;
    let _ = c.set_nodelay(true);
    Ok(c)
}
pub fn create_std_udp_socket_for_ip(v6: bool, lo: bool) -> Result<std::net::UdpSocket> {
    Ok(bind_physical_socket(v6, lo, false)?.into())
}
pub fn create_udp_socket_for_ip(v6: bool, lo: bool) -> Result<UdpSocket> {
    Ok(UdpSocket::from_std(create_std_udp_socket_for_ip(v6, lo)?)?)
}
pub fn create_physical_udp_socket(v6: bool) -> Result<UdpSocket> {
    create_udp_socket_for_ip(v6, false)
}
#[derive(Clone, Copy)]
enum UdpSrc<'a> {
    Dir(&'a UdpSocket, SocketAddr),
    Det(&'a dyn PacketRelay, &'a TargetAddr),
}
async fn udp_exch(src: UdpSrc<'_>, q: &[u8], waits: &[u64]) -> Result<(Vec<u8>, Message)> {
    use UdpSrc::*;
    let mut buf = vec![0u8; 4096];
    for &ms in waits {
        match src {
            Dir(s, a) => {
                s.send_to(q, a).await?;
            }
            Det(r, t) => {
                r.send_to(q, t).await?;
            }
        }
        let dl = Instant::now() + Duration::from_millis(ms);
        while let Some(rem) = dl
            .checked_duration_since(Instant::now())
            .filter(|r| !r.is_zero())
        {
            let Ok(r) = timeout(rem, async {
                match src {
                    Det(r, _) => r.recv_from(&mut buf).await.map(|(n, _)| Some(n)),
                    Dir(s, a) => match s.recv_from(&mut buf).await {
                        Ok((n, f)) => Ok((f == a).then_some(n)),
                        Err(e) if is_transient_udp_err(&e) => Ok(None),
                        Err(e) => Err(e.into()),
                    },
                }
            })
            .await
            else {
                break;
            };
            if let Some(n) = r? {
                if let Ok(msg) = validate_resp(q, &buf[..n]) {
                    buf.truncate(n);
                    return Ok((buf, msg));
                }
            }
        }
    }
    bail!("UDP DNS timeout")
}
async fn framed<S: DnsStream>(mut s: S, req: &[u8], lbl: &str) -> Result<(Vec<u8>, Message)> {
    let n = u16::try_from(req.len()).map_err(|_| anyhow!("{lbl} >64KiB"))?;
    let mut f = Vec::with_capacity(2 + req.len());
    f.extend_from_slice(&n.to_be_bytes());
    f.extend_from_slice(req);
    timed(3000, lbl, async {
        s.write_all(&f).await?;
        s.flush().await
    })
    .await?;
    let mut buf = vec![0u8; timed(3000, lbl, s.read_u16()).await? as usize];
    timed(3000, lbl, s.read_exact(&mut buf)).await?;
    let msg = validate_resp(req, &buf)?;
    Ok((buf, msg))
}
fn doh_req(uri: &str, hh: Option<&str>, req: &[u8]) -> Result<Request<Full<Bytes>>> {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(CONTENT_TYPE, DOH_CT)
        .header(ACCEPT, DOH_CT);
    if let Some(h) = hh {
        b = b.header("host", h);
    }
    Ok(b.body(Full::new(req.to_vec().into()))?)
}
async fn doh_resp(
    resp: hyper::Response<hyper::body::Incoming>,
    req: &[u8],
) -> Result<(Vec<u8>, Message)> {
    if !resp.status().is_success() {
        bail!("DoH status {}", resp.status());
    }
    if resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .map(str::trim)
        .is_some_and(|c| !c.is_empty() && !c.eq_ignore_ascii_case(DOH_CT))
    {
        bail!("DoH bad CT");
    }
    let b = timed(3000, "DoH body", async {
        Limited::new(resp.into_body(), 65536)
            .collect()
            .await
            .map_err(|e| anyhow!("DoH body: {e}"))
    })
    .await?
    .to_bytes();
    let msg = validate_resp(req, &b)?;
    Ok((b.to_vec(), msg))
}
async fn doh_h2(s: &mut DohH2, hh: &str, path: &str, req: &[u8]) -> Result<(Vec<u8>, Message)> {
    timed(2000, "DoH H2 ready", s.ready()).await?;
    let r = doh_req(&format!("https://{hh}{path}"), None, req)?;
    doh_resp(timed(3000, "DoH H2", s.send_request(r)).await?, req).await
}
