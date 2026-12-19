use crate::common::{
    process_win::find_process_for_socket,
    stream::{
        relay_bidirectional_managed, set_tcp_keepalive_config, AbortOnDropTcpStream, BoxedStream,
        ConnCounters, PrefixedStream, TrackedStream, TrafficCounters,
        DEFAULT_HALF_CLOSE_IDLE_TIMEOUT,
    },
    Metadata, Network, TargetAddr,
};
use crate::proxy::{
    group::{
        enter_sync_group_depth, run_with_group_depth, smart::SmartGroup, DynamicProviderLookup,
        GroupBase, GroupKind, MemberSource, PolicyGroup,
    },
    outbound::{
        build_outbound,
        direct::{DirectOutbound, MissingOutbound, RejectOutbound},
    },
    DialedTcp, DialedUdp, OutboundHandler, PacketRelay, ProxyInfoJson,
};
use crate::{
    config::{normalize_tun_mtu, ProxyGroupConfig, RawConfig},
    dns::{resolver::DnsDetourDialer, DnsResolver},
    geodata::{fgd::normalize_ip, GeoDatabase},
    log_store::{LogHub, LogLevel},
    rules::{RuleEngine, RuleSetLookup, RuleSummary},
    sniffer::Sniffer,
    transport::{
        http_status,
        tls::{connect_tls, TlsOptions},
    },
};
use std::{
    collections::{HashMap, HashSet},
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{
            AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize,
            Ordering::{AcqRel, Acquire, Relaxed, Release},
        },
        Arc, Weak,
    },
    time::{Duration, Instant, SystemTime},
};
use {
    anyhow::{anyhow, bail, Result},
    arc_swap::{ArcSwap, ArcSwapOption},
    async_trait::async_trait,
    dashmap::DashMap,
    parking_lot::RwLock,
    regex::Regex,
    serde::Serialize,
    tokio::io::{AsyncReadExt, AsyncWriteExt},
    tokio_util::sync::CancellationToken,
};
type Handler = Arc<dyn OutboundHandler>;
type RegMap = HashMap<String, Handler>;
type Waker = tokio::sync::mpsc::UnboundedSender<()>;
const TEST_URL: &str = "http://www.gstatic.com/generate_204";
#[async_trait]
pub trait InboundRebinder: Send + Sync {
    async fn rebind(
        &self,
        allow_lan: bool,
        bind_address: String,
        ipv6: bool,
        ports: Vec<u16>,
    ) -> Result<()>;
    async fn sync_runtime_services(&self, _cfg: &RawConfig) -> Result<()> {
        Ok(())
    }
    fn manages_tun(&self) -> bool {
        false
    }
    fn sync_tun_mtu(&self, _mtu: u32) {}
}
fn canonical_builtin_proxy(name: &str) -> Option<&'static str> {
    if name.eq_ignore_ascii_case("DIRECT") {
        Some("DIRECT")
    } else if name.eq_ignore_ascii_case("REJECT") {
        Some("REJECT")
    } else if name.eq_ignore_ascii_case("REJECT-DROP") {
        Some("REJECT-DROP")
    } else if name.eq_ignore_ascii_case("PASS") {
        Some("PASS")
    } else if name.eq_ignore_ascii_case("COMPATIBLE") {
        Some("COMPATIBLE")
    } else if name.eq_ignore_ascii_case("GLOBAL") {
        Some("GLOBAL")
    } else {
        None
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyHandshake {
    HttpConnect,
    HttpPlain,
    Socks4,
    Socks5,
}
fn s5_rep(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}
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
pub struct SharedRuleSets(pub Arc<dyn RuleSetLookup>);
struct LazyNamedFallback {
    name: String,
    reg: Arc<RwLock<RegMap>>,
    dyn_p: Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
}
impl LazyNamedFallback {
    fn res(&self) -> Handler {
        let from_reg = {
            let reg = self.reg.read();
            reg.get(&self.name)
                .or_else(|| canonical_builtin_proxy(&self.name).and_then(|c| reg.get(c)))
                .cloned()
        };
        from_reg
            .or_else(|| {
                self.dyn_p
                    .read()
                    .as_ref()
                    .and_then(|p| p.find_proxy(&self.name))
            })
            .unwrap_or_else(|| MissingOutbound::not_found(&self.name))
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
        enter_sync_group_depth().is_some_and(|_g| self.res().support_udp())
    }
    fn relay_endpoint(&self, m: &Metadata) -> Option<(String, u16)> {
        let _g = enter_sync_group_depth()?;
        self.res().relay_endpoint(m)
    }
    fn select_relay_member(&self, _: &Metadata) -> Option<Handler> {
        Some(self.res())
    }
    async fn dial_tcp(&self, m: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async { self.res().dial_tcp(m).await }).await
    }
    async fn dial_tcp_over(&self, s: BoxedStream, m: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async { self.res().dial_tcp_over(s, m).await }).await
    }
    async fn dial_udp(&self, m: &Metadata) -> Result<DialedUdp> {
        run_with_group_depth(&self.name, async { self.res().dial_udp(m).await }).await
    }
}
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TunnelMode {
    #[default]
    Rule = 0,
    Global = 1,
    Direct = 2,
}
impl TunnelMode {
    #[inline]
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Global,
            2 => Self::Direct,
            _ => Self::Rule,
        }
    }
    pub fn parse(s: &str) -> Self {
        let t = s.trim();
        if t.eq_ignore_ascii_case("global") {
            Self::Global
        } else if t.eq_ignore_ascii_case("direct") {
            Self::Direct
        } else {
            Self::Rule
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
#[serde(rename_all = "camelCase")]
pub struct ConnectionMetadataJson {
    pub host: String,
    #[serde(rename = "destinationIP")]
    pub destination_ip: String,
    pub destination_port: String,
    pub network: String,
    #[serde(rename = "type")]
    pub inbound_type: String,
    #[serde(rename = "sourceIP")]
    pub source_ip: String,
    pub source_port: String,
    pub process: String,
    pub process_path: String,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionItemJson {
    pub id: String,
    pub start: String,
    pub upload: u64,
    pub download: u64,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    pub metadata: ConnectionMetadataJson,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionsSnapshotJson {
    pub upload_total: u64,
    pub download_total: u64,
    pub connections: Vec<ConnectionItemJson>,
}
static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);
pub struct ActiveConnection {
    pub id: u64,
    pub stats: Arc<ConnCounters>,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    start: SystemTime,
    host: String,
    dst_ip: Option<IpAddr>,
    dst_port: u16,
    network: Network,
    inbound_type: String,
    src_addr: Option<SocketAddr>,
    process: Option<String>,
    process_path: Option<String>,
}
impl ActiveConnection {
    pub fn to_json(&self) -> ConnectionItemJson {
        let (source_ip, source_port) = self
            .src_addr
            .map(|s| (s.ip().to_string(), s.port().to_string()))
            .unwrap_or_default();
        ConnectionItemJson {
            id: self.id.to_string(),
            start: chrono::DateTime::<chrono::Utc>::from(self.start).to_rfc3339(),
            upload: self.stats.upload.load(Relaxed),
            download: self.stats.download.load(Relaxed),
            rule: self.rule.clone(),
            rule_payload: self.rule_payload.clone(),
            chains: self.chains.clone(),
            metadata: ConnectionMetadataJson {
                host: self.host.clone(),
                destination_ip: self.dst_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                destination_port: self.dst_port.to_string(),
                network: self.network.as_str().into(),
                inbound_type: self.inbound_type.clone(),
                source_ip,
                source_port,
                process: self.process.clone().unwrap_or_default(),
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
        m: &Metadata,
        rule: String,
        rp: String,
        chains: Vec<String>,
    ) -> Arc<ActiveConnection> {
        let id = NEXT_CONN_ID.fetch_add(1, Relaxed);
        let conn = Arc::new(ActiveConnection {
            id,
            stats: Arc::new(ConnCounters::new()),
            rule,
            rule_payload: rp,
            chains,
            start: SystemTime::now(),
            host: m.effective_host().into(),
            dst_ip: m.dst_ip,
            dst_port: m.dst_port,
            network: m.network,
            inbound_type: m.inbound_type.clone(),
            src_addr: m.src_addr,
            process: m.process_name.clone(),
            process_path: m.process_path.clone(),
        });
        self.conns.insert(id, conn.clone());
        conn
    }
    pub fn unregister(&self, id: u64) {
        self.conns.remove(&id);
    }
    pub fn close_one(&self, id: &str) -> bool {
        id.parse::<u64>()
            .ok()
            .and_then(|n| self.conns.remove(&n))
            .map(|(_, c)| c.stats.cancel.cancel())
            .is_some()
    }
    pub fn close_all(&self) {
        self.conns.retain(|_, c| {
            c.stats.cancel.cancel();
            false
        });
    }
    pub fn snapshot(&self) -> ConnectionsSnapshotJson {
        let (upload_total, download_total) = self.traffic.totals();
        ConnectionsSnapshotJson {
            upload_total,
            download_total,
            connections: self.conns.iter().map(|e| e.value().to_json()).collect(),
        }
    }
}
pub struct Tunnel {
    pub config: RwLock<RawConfig>,
    mode: AtomicU8,
    pub geo: Arc<GeoDatabase>,
    pub dns: Arc<DnsResolver>,
    pub sniffer: ArcSwap<Sniffer>,
    pub rules: ArcSwap<RuleEngine>,
    pub proxies: Arc<RwLock<RegMap>>,
    pub dynamic_providers: Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    pub rule_providers: ArcSwapOption<SharedRuleSets>,
    pub connections: Arc<ConnectionManager>,
    pub find_process: AtomicBool,
    pub unified_delay: AtomicBool,
    pub tun_active: AtomicBool,
    pub tun_mtu: Arc<AtomicU32>,
    tun_stack: RwLock<String>,
    tun_iface: RwLock<Option<(u64, bool)>>,
    wakers: RwLock<Vec<Waker>>,
    local_ports: Arc<RwLock<HashSet<u16>>>,
    cfg_path: RwLock<Option<PathBuf>>,
    rebinder: RwLock<Option<Arc<dyn InboundRebinder>>>,
    hc_cancel: RwLock<CancellationToken>,
    self_weak: RwLock<Weak<Self>>,
    hc_ms: AtomicU64,
    config_gen: AtomicU64,
    reload_lock: tokio::sync::Mutex<()>,
}
fn strip_brackets(s: &str) -> &str {
    s.trim().trim_start_matches('[').trim_end_matches(']')
}
pub(crate) fn normalize_stack_name(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        "gvisor".into()
    } else {
        t.to_ascii_lowercase()
    }
}
fn collect_local_ports(cfg: &RawConfig) -> HashSet<u16> {
    let mut ps: HashSet<u16> = Tunnel::listen_ports_from_config(cfg).into_iter().collect();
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
fn parse_target_hp(host: &str, port: u16) -> TargetAddr {
    let c = strip_brackets(host);
    c.parse::<IpAddr>()
        .map(|ip| TargetAddr::Ip(SocketAddr::new(ip, port)))
        .unwrap_or_else(|_| TargetAddr::Domain(c.into(), port))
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
    fn rebuild_proxies(&self, cfg: &RawConfig) {
        let dir: Handler = DirectOutbound::with_local_ports(
            "DIRECT",
            self.dns.clone(),
            cfg.tcp_concurrent,
            self.local_ports.clone(),
        );
        let (mut staged, rej) = (
            HashMap::with_capacity(6 + cfg.proxies.len() + cfg.proxy_groups.len()),
            |n| -> Handler { RejectOutbound::new(n) },
        );
        for (k, v) in [
            ("DIRECT", dir.clone()),
            ("REJECT", rej("REJECT")),
            ("REJECT-DROP", rej("REJECT-DROP")),
            ("PASS", dir.clone()),
            ("COMPATIBLE", dir.clone()),
        ] {
            staged.insert(k.into(), v);
        }
        let mut sn = Vec::new();
        for p in &cfg.proxies {
            match build_outbound(p, self.dns.clone(), cfg.tcp_concurrent) {
                Ok(h) => {
                    sn.push(p.name.clone());
                    staged.insert(p.name.clone(), h);
                }
                Err(e) => crate::klog_warn!("skipping proxy '{}': {e:#}", p.name),
            }
        }
        let cre = |o: &Option<String>| {
            o.as_deref()
                .filter(|s| !s.is_empty())
                .and_then(|p| Regex::new(p).ok())
        };
        let (mut has_global, rw, pm, dp) = (
            false,
            || RwLock::new(String::new()),
            &self.proxies,
            &self.dynamic_providers,
        );
        for g in &cfg.proxy_groups {
            has_global |= g.name == "GLOBAL";
            let inc = g.include_all.unwrap_or(false);
            let src = MemberSource::new(
                g.proxies.clone(),
                g.use_providers.clone(),
                inc || g.include_all_proxies.unwrap_or(false),
                inc || g.include_all_providers.unwrap_or(false),
                sn.clone(),
                cre(&g.filter),
                cre(&g.exclude_filter),
                g.exclude_type.as_deref(),
                pm.clone(),
                dp.clone(),
            );
            let fb: Handler = g
                .empty_fallback
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map_or_else(
                    || MissingOutbound::empty_group(&g.name) as Handler,
                    |n| {
                        staged
                            .get(n)
                            .or_else(|| canonical_builtin_proxy(n).and_then(|c| staged.get(c)))
                            .cloned()
                            .unwrap_or_else(|| {
                                Arc::new(LazyNamedFallback {
                                    name: n.into(),
                                    reg: pm.clone(),
                                    dyn_p: dp.clone(),
                                })
                            })
                    },
                );
            let (du, hid, icon) = (
                g.disable_udp.unwrap_or(false),
                g.hidden.unwrap_or(false),
                g.icon.clone(),
            );
            let (url, gt) = (
                g.url.clone().unwrap_or_else(|| TEST_URL.into()),
                g.group_type.trim().to_ascii_lowercase(),
            );
            let group: Handler = match gt.as_str() {
                "smart" => SmartGroup::new(
                    g.name.clone(),
                    g.mode.clone().unwrap_or_else(|| "balanced".into()),
                    url,
                    du,
                    hid,
                    icon,
                    src,
                    fb,
                ),
                s => {
                    let kind = match s {
                        "url-test" => GroupKind::UrlTest {
                            url,
                            tolerance: g.tolerance.unwrap_or(150),
                            current: rw(),
                        },
                        "fallback" => GroupKind::Fallback { url, current: rw() },
                        "relay" => GroupKind::Relay,
                        "load-balance" => GroupKind::LoadBalance {
                            round_robin: g
                                .strategy
                                .as_deref()
                                .is_some_and(|x| x.eq_ignore_ascii_case("round-robin")),
                            rr: AtomicUsize::new(0),
                        },
                        _ => GroupKind::Selector(rw()),
                    };
                    PolicyGroup::new(
                        GroupBase::new(g.name.clone(), du || s == "relay", hid, icon, src, fb),
                        kind,
                    )
                }
            };
            staged.insert(g.name.clone(), group);
        }
        if !has_global {
            let mut ms: Vec<_> = cfg
                .proxy_groups
                .iter()
                .map(|g| g.name.clone())
                .chain(sn.iter().cloned())
                .collect();
            ms.push("DIRECT".into());
            let src = MemberSource::new(
                ms,
                vec![],
                false,
                true,
                sn,
                None,
                None,
                None,
                pm.clone(),
                dp.clone(),
            );
            staged.insert(
                "GLOBAL".into(),
                PolicyGroup::new(
                    GroupBase::new("GLOBAL".into(), false, false, None, src, dir),
                    GroupKind::Selector(rw()),
                ),
            );
        }
        *self.proxies.write() = staged;
    }
    fn commit_config(&self, mut cfg: RawConfig, apply_mtu: bool) {
        let (mtu, mode, stack) = (
            cfg.tun.mtu,
            TunnelMode::parse(&cfg.mode),
            normalize_stack_name(&cfg.tun.stack),
        );
        self.rebuild_proxies(&cfg);
        self.sync_all_groups();
        self.find_process
            .store(!cfg.find_process_mode.eq_ignore_ascii_case("off"), Relaxed);
        self.unified_delay.store(cfg.unified_delay, Relaxed);
        set_tcp_keepalive_config(cfg.keep_alive_idle, cfg.keep_alive_interval);
        if self.tun_active.load(Acquire) {
            cfg.tun.stack = self.tun_stack.read().clone();
        } else {
            *self.tun_stack.write() = stack;
        }
        *self.config.write() = cfg;
        self.mode.store(mode as u8, Release);
        if apply_mtu {
            self.set_tun_mtu(mtu);
        }
        self.config_gen.fetch_add(1, AcqRel);
        self.restart_health_checks(&self.config.read().proxy_groups);
    }
    pub fn from_config(mut cfg: RawConfig, workdir: &Path) -> Result<Arc<Self>> {
        crate::init_crypto_provider();
        let (mtu, geo) = (
            normalize_tun_mtu(cfg.tun.mtu),
            Arc::new(GeoDatabase::open(workdir)),
        );
        cfg.tun.mtu = mtu;
        let store_fake = cfg.profile.store_fake_ip && (cfg.dns.enable || cfg.tun.enable);
        let dns = DnsResolver::new(&cfg.dns, &cfg.hosts, geo.clone(), store_fake);
        let (sniffer, rules) = (
            ArcSwap::from_pointee(Sniffer::from_config(&cfg.sniffer)),
            ArcSwap::from_pointee(RuleEngine::compile(&cfg.rules, geo.clone())),
        );
        cfg.rules.clear();
        let tun = Arc::new(Self {
            config: RwLock::default(),
            mode: AtomicU8::new(TunnelMode::Rule as u8),
            geo,
            dns,
            sniffer,
            rules,
            proxies: Arc::default(),
            dynamic_providers: Arc::default(),
            rule_providers: ArcSwapOption::empty(),
            connections: Arc::new(ConnectionManager::new()),
            find_process: AtomicBool::default(),
            unified_delay: AtomicBool::default(),
            tun_active: AtomicBool::default(),
            tun_mtu: Arc::new(AtomicU32::new(mtu)),
            tun_stack: RwLock::default(),
            tun_iface: RwLock::default(),
            wakers: RwLock::default(),
            local_ports: Arc::new(RwLock::new(collect_local_ports(&cfg))),
            cfg_path: RwLock::default(),
            rebinder: RwLock::default(),
            hc_cancel: RwLock::default(),
            self_weak: RwLock::default(),
            hc_ms: AtomicU64::new(DEFAULT_HALF_CLOSE_IDLE_TIMEOUT.as_millis() as u64),
            config_gen: AtomicU64::new(0),
            reload_lock: tokio::sync::Mutex::new(()),
        });
        *tun.self_weak.write() = Arc::downgrade(&tun);
        tun.dns
            .set_detour_dialer(Arc::downgrade(&tun) as Weak<dyn DnsDetourDialer>);
        tun.commit_config(cfg, false);
        Ok(tun)
    }
    pub async fn lock_config_op(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.reload_lock.lock().await
    }
    pub fn local_inbound_ports(&self) -> Arc<RwLock<HashSet<u16>>> {
        self.local_ports.clone()
    }
    pub fn set_config_path(&self, p: PathBuf) {
        *self.cfg_path.write() = Some(p);
    }
    pub fn config_path(&self) -> Option<PathBuf> {
        self.cfg_path.read().clone()
    }
    pub fn config_generation(&self) -> u64 {
        self.config_gen.load(Acquire)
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
    pub async fn apply_runtime_services_sync(&self) -> Result<()> {
        let rb = self.rebinder.read().clone();
        let cfg = self.config.read().clone();
        if let Some(rb) = rb {
            rb.sync_runtime_services(&cfg).await?;
        }
        if !self.tun_active.load(Acquire) {
            *self.tun_stack.write() = normalize_stack_name(&cfg.tun.stack);
        }
        Ok(())
    }
    pub fn register_tun_interface(&self, luid: u64, v6: bool) {
        *self.tun_iface.write() = Some((luid, v6));
    }
    pub fn unregister_tun_interface(&self) {
        *self.tun_iface.write() = None;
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
        TunnelMode::from_u8(self.mode.load(Acquire))
    }
    pub fn set_mode(&self, m: TunnelMode) {
        self.config.write().mode = m.as_str().into();
        self.mode.store(m as u8, Release);
    }
    pub fn rules_summary(&self) -> Vec<RuleSummary> {
        self.rules.load().summaries()
    }
    pub fn set_half_close_timeout(&self, t: Duration) {
        self.hc_ms
            .store(t.as_millis().clamp(1, u64::MAX as u128) as u64, Relaxed);
    }
    pub fn set_tun_mtu(&self, raw: u32) -> u32 {
        let mtu = normalize_tun_mtu(raw);
        let prev = {
            self.config.write().tun.mtu = mtu;
            self.tun_mtu.swap(mtu, AcqRel)
        };
        let rb = self.rebinder.read().clone();
        if let Some(rb) = rb {
            rb.sync_tun_mtu(mtu);
        }
        if let Some((luid, v6)) = *self.tun_iface.read() {
            crate::inbound::tun::win_route::update_interface_mtu(luid, mtu, v6);
        }
        if prev != mtu {
            for w in self.wakers.read().iter() {
                let _ = w.send(());
            }
            crate::klog_info!("[TUN] Updated TUN MTU: {prev} -> {mtu}");
        }
        mtu
    }
    pub async fn apply_inbound_rebind(&self) -> Result<()> {
        let Some(rb) = self.rebinder.read().clone() else {
            return Ok(());
        };
        let (lan, addr, v6, ps) = {
            let c = self.config.read();
            (
                c.allow_lan,
                c.bind_address.clone(),
                c.ipv6,
                Self::listen_ports_from_config(&c),
            )
        };
        rb.rebind(lan, addr, v6, ps).await
    }
    pub async fn reload_config(&self, mut cfg: RawConfig) -> Result<()> {
        if !cfg.tun.mtu_explicit.0 && cfg.tun.mtu == crate::config::DEFAULT_TUN_MTU {
            cfg.tun.mtu = self.get_tun_mtu();
        } else {
            cfg.tun.mtu = normalize_tun_mtu(cfg.tun.mtu);
        }
        let (sn, rl) = (
            Arc::new(Sniffer::from_config(&cfg.sniffer)),
            Arc::new(RuleEngine::compile(&cfg.rules, self.geo.clone())),
        );
        cfg.rules.clear();
        let (log, np, pp) = (
            LogLevel::parse(&cfg.log_level),
            collect_local_ports(&cfg),
            self.local_ports.read().clone(),
        );
        let rb = self.rebinder.read().clone();
        if let Some(rb) = rb {
            self.local_ports.write().extend(np.iter().copied());
            if let Err(err) = rb.sync_runtime_services(&cfg).await {
                *self.local_ports.write() = pp;
                return Err(err);
            }
        }
        *self.local_ports.write() = np;
        let store_fake = cfg.profile.store_fake_ip && (cfg.dns.enable || cfg.tun.enable);
        self.dns
            .reload_from_config(&cfg.dns, &cfg.hosts, store_fake);
        self.sniffer.store(sn);
        self.rules.store(rl);
        LogHub::global().set_level(log);
        self.commit_config(cfg, true);
        crate::klog_info!("[config] applied snapshot gen={}", self.config_generation());
        Ok(())
    }
    pub fn set_providers(&self, pp: Arc<dyn DynamicProviderLookup>, rp: Arc<dyn RuleSetLookup>) {
        *self.dynamic_providers.write() = Some(pp);
        self.rule_providers
            .store(Some(Arc::new(SharedRuleSets(rp.clone()))));
        self.dns.set_rule_sets(Some(rp));
        self.sync_all_groups();
    }
    pub fn sync_all_groups(&self) {
        for h in self.proxies.read().values().cloned().collect::<Vec<_>>() {
            h.sync_dynamic_members();
        }
    }
    pub fn get_proxy(&self, name: &str) -> Option<Handler> {
        let from_reg = {
            let reg = self.proxies.read();
            reg.get(name)
                .or_else(|| canonical_builtin_proxy(name).and_then(|c| reg.get(c)))
                .cloned()
        };
        from_reg.or_else(|| {
            self.dynamic_providers
                .read()
                .as_ref()
                .and_then(|p| p.find_proxy(name))
        })
    }
    pub fn all_proxies_json(&self) -> HashMap<String, ProxyInfoJson> {
        let mut map: HashMap<_, _> = self
            .proxies
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<Vec<_>>()
            .into_iter()
            .map(|(k, v)| (k, v.info_json()))
            .collect();
        if let Some(prov) = self.dynamic_providers.read().as_ref() {
            for p in prov.all_provider_proxies() {
                map.entry(p.name().into()).or_insert_with(|| p.info_json());
            }
        }
        map
    }
    pub fn try_resolve_route_fast(&self, meta: &mut Metadata) -> Option<(Handler, String, String)> {
        if let Some(sp) = meta
            .special_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some((
                self.get_proxy(sp)
                    .unwrap_or_else(|| MissingOutbound::not_found(sp)),
                "LISTENER".into(),
                meta.inbound_name.clone(),
            ));
        }
        let (target, rt, rp) = match self.get_mode() {
            TunnelMode::Direct => ("DIRECT".into(), "DIRECT".into(), String::new()),
            TunnelMode::Global => ("GLOBAL".into(), "GLOBAL".into(), String::new()),
            TunnelMode::Rule => {
                let (rp, rules) = (self.rule_providers.load_full(), self.rules.load_full());
                rules.try_match_rule_fast(meta, &self.dns, rp.as_ref().map(|s| s.0.as_ref()))?
            }
        };
        Some((
            self.get_proxy(&target)
                .unwrap_or_else(|| MissingOutbound::not_found(&target)),
            rt,
            rp,
        ))
    }
    pub async fn resolve_route(&self, meta: &mut Metadata) -> (Handler, String, String) {
        if let Some(sp) = meta
            .special_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return (
                self.get_proxy(sp)
                    .unwrap_or_else(|| MissingOutbound::not_found(sp)),
                "LISTENER".into(),
                meta.inbound_name.clone(),
            );
        }
        let (target, rt, rp) = match self.get_mode() {
            TunnelMode::Direct => ("DIRECT".into(), "DIRECT".into(), String::new()),
            TunnelMode::Global => ("GLOBAL".into(), "GLOBAL".into(), String::new()),
            TunnelMode::Rule => {
                let (rp, rules) = (self.rule_providers.load_full(), self.rules.load_full());
                rules
                    .match_rule(meta, &self.dns, rp.as_ref().map(|s| s.0.as_ref()))
                    .await
            }
        };
        (
            self.get_proxy(&target)
                .unwrap_or_else(|| MissingOutbound::not_found(&target)),
            rt,
            rp,
        )
    }
    fn enrich_metadata(&self, m: &mut Metadata) {
        if m.dst_ip.is_none() && !m.dst_host.is_empty() {
            if let Ok(ip) = strip_brackets(&m.dst_host).parse::<IpAddr>() {
                (m.dst_ip, m.dst_host) = (Some(ip), String::new());
            }
        }
        if let Some(host) = m.dst_ip.and_then(|ip| self.dns.fakeip.lookup(ip)) {
            (m.dst_host, m.is_fake_ip, m.dst_ip) = (host, true, None);
        }
        if self.find_process.load(Relaxed) && m.process_name.is_none() {
            if let Some(p) = m
                .src_addr
                .and_then(|s| find_process_for_socket(m.network, s))
            {
                (m.process_name, m.process_path) = (Some(p.name.clone()), Some(p.path.clone()));
            }
        }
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
    fn pre_route(&self, m: &mut Metadata, proto: &str) -> Result<(Arc<Sniffer>, bool, bool)> {
        self.enrich_metadata(m);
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
        let (sn, in_fake) = (
            self.sniffer.load_full(),
            m.is_fake_ip || m.dst_ip.is_some_and(|ip| self.dns.fakeip.is_fake_ip(ip)),
        );
        let can = (in_fake || !m.dst_ip.is_some_and(|ip| sn.should_skip_ip(ip)))
            && (!(m.dst_host.is_empty() && !in_fake) || sn.parse_pure_ip)
            && (m.dst_host.is_empty() || m.is_fake_ip || in_fake || sn.force_dns_mapping);
        Ok((sn, in_fake, can))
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
    fn sniff_can_change_outcome(&self, meta: &Metadata, sn: &Sniffer, in_fake: bool) -> bool {
        let is_terminal = |target: &str| {
            target.eq_ignore_ascii_case("REJECT")
                || target.eq_ignore_ascii_case("REJECT-DROP")
                || self
                    .get_proxy(target)
                    .is_none_or(|h| h.proto_type() == "Missing")
        };
        if let Some(sp) = meta
            .special_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if is_terminal(sp) {
                return false;
            }
            return sn.override_destination || (in_fake && meta.dst_host.is_empty());
        }
        match self.get_mode() {
            TunnelMode::Direct | TunnelMode::Global => {
                sn.override_destination || (in_fake && meta.dst_host.is_empty())
            }
            TunnelMode::Rule => {
                let (rp, rules) = (self.rule_providers.load_full(), self.rules.load_full());
                match rules.try_match_host_independent(
                    meta,
                    in_fake,
                    rp.as_ref().map(|s| s.0.as_ref()),
                ) {
                    Some((target, _, _)) => {
                        if is_terminal(target) {
                            false
                        } else {
                            sn.override_destination || (in_fake && meta.dst_host.is_empty())
                        }
                    }
                    None => true,
                }
            }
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
        let (sn, in_fake, can_sniff) = match self.pre_route(&mut meta, "TCP") {
            Ok(v) => v,
            Err(e) => {
                write_proxy_err(&mut client, hs, "").await;
                return Err(e);
            }
        };
        let mut peek = left;
        let mut sniff_done = false;
        if can_sniff && sn.should_sniff_tcp_port(meta.dst_port) && !peek.is_empty() {
            if let Some((h, o)) = sn.sniff_tcp(meta.dst_port, &peek) {
                Self::apply_sniffed("TCP", &mut meta, in_fake, h, o);
                sniff_done = true;
            } else if !needs_more_sniff_bytes(&peek) {
                sniff_done = true;
            }
        }
        let need_pre_ack_sniff = hs != ProxyHandshake::HttpPlain
            && can_sniff
            && sn.should_sniff_tcp_port(meta.dst_port)
            && !sniff_done
            && self.sniff_can_change_outcome(&meta, &sn, in_fake);
        let mut ack_sent = false;
        if need_pre_ack_sniff {
            if sd.is_cancelled() {
                return Ok(());
            }
            write_proxy_ack(&mut client, hs).await?;
            ack_sent = true;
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
                        if let Some((h, o)) = sn.sniff_tcp(meta.dst_port, &peek) {
                            Self::apply_sniffed("TCP", &mut meta, in_fake, h, o);
                            break;
                        }
                        if !needs_more_sniff_bytes(&peek) {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
        if let Err(e) = Self::finalize_fake_ip(&mut meta, in_fake, "TCP") {
            if !ack_sent {
                write_proxy_err(&mut client, hs, "").await;
            }
            return Err(e);
        }
        let (ob, rt, rp) = self.resolve_route(&mut meta).await;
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
        if !ack_sent {
            if sd.is_cancelled() {
                return Ok(());
            }
            write_proxy_ack(&mut client, hs).await?;
        }
        if !peek.is_empty() {
            client = Box::new(PrefixedStream::new(peek, client));
        }
        self.relay_dialed_tcp(client, dialed, &meta, rt, rp, abort)
            .await
    }
    async fn relay_dialed_tcp(
        &self,
        mut client: BoxedStream,
        dialed: DialedTcp,
        meta: &Metadata,
        rt: String,
        rp: String,
        abort: Option<&AtomicBool>,
    ) -> Result<()> {
        let (hc, active) = (
            Duration::from_millis(self.hc_ms.load(Relaxed)),
            self.connections.register(meta, rt, rp, dialed.chain),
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
        let (sn, in_fake, can_sniff) = self.pre_route(&mut meta, "TCP")?;
        if can_sniff && sn.should_sniff_tcp_port(meta.dst_port) {
            let (mut peek, mut chunk, dl) = (
                Vec::with_capacity(2048),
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
                        if let Some((h, o)) = sn.sniff_tcp(meta.dst_port, &peek) {
                            Self::apply_sniffed("TCP", &mut meta, in_fake, h, o);
                            break;
                        }
                        if !needs_more_sniff_bytes(&peek) {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            if !peek.is_empty() {
                client = Box::new(PrefixedStream::new(peek, client));
            }
        }
        Self::finalize_fake_ip(&mut meta, in_fake, "TCP")?;
        let (ob, rt, rp) = self.resolve_route(&mut meta).await;
        let dialed = ob
            .dial_tcp(&meta)
            .await
            .inspect_err(|e| Self::log_dial("TCP", &meta, &rt, &rp, ob.name(), Err(e)))?;
        Self::log_dial("TCP", &meta, &rt, &rp, ob.name(), Ok(&dialed.chain));
        self.relay_dialed_tcp(client, dialed, &meta, rt, rp, abort)
            .await
    }
    pub fn prepare_udp_meta(&self, meta: &mut Metadata, first_pkt: Option<&[u8]>) -> Result<()> {
        let (sn, in_fake, can) = self.pre_route(meta, "UDP")?;
        if let Some((h, o)) = first_pkt
            .filter(|_| can && sn.should_sniff_quic_port(meta.dst_port))
            .and_then(|p| sn.sniff_quic(meta.dst_port, p))
        {
            Self::apply_sniffed("QUIC", meta, in_fake, h, o);
        }
        Self::finalize_fake_ip(meta, in_fake, "UDP")
    }
    pub async fn dial_udp_for_meta(
        &self,
        meta: &mut Metadata,
        first_pkt: Option<&[u8]>,
    ) -> Result<(DialedUdp, Arc<ActiveConnection>)> {
        self.prepare_udp_meta(meta, first_pkt)?;
        let (ob, rt, rp) = self.resolve_route(meta).await;
        let dialed = ob
            .dial_udp(meta)
            .await
            .inspect_err(|e| Self::log_dial("UDP", meta, &rt, &rp, ob.name(), Err(e)))?;
        Self::log_dial("UDP", meta, &rt, &rp, ob.name(), Ok(&dialed.chain));
        let active = self
            .connections
            .register(meta, rt, rp, dialed.chain.clone());
        Ok((dialed, active))
    }
    pub async fn probe_proxy_delay(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u64,
    ) -> Result<u16> {
        let proxy = self
            .get_proxy(name)
            .ok_or_else(|| anyhow!("proxy '{name}' not found"))?;
        let u = url::Url::parse(test_url)
            .map_err(|e| anyhow!("invalid delay test URL '{test_url}': {e}"))?;
        let tls = match u.scheme().to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            s => bail!("unsupported scheme '{s}'"),
        };
        let rh = u
            .host_str()
            .ok_or_else(|| anyhow!("delay test URL missing host"))?;
        let bare = strip_brackets(rh);
        if bare.is_empty() {
            bail!("delay test URL has empty host");
        }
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
        let (meta, budget, unified, t0, mut last_err) = (
            Metadata::from_target(
                Network::Tcp,
                "DelayProbe",
                None,
                parse_target_hp(bare, port),
            ),
            Duration::from_millis(timeout_ms.clamp(500, 60_000)),
            self.unified_delay.load(Relaxed),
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
        Err(last_err)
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
            let (name, url, wt, ct) = (
                g.name.clone(),
                g.url.clone().unwrap_or_else(|| TEST_URL.into()),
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
                    for m in tun
                        .get_proxy(&name)
                        .and_then(|grp| grp.members())
                        .unwrap_or_default()
                    {
                        if ct.is_cancelled() {
                            break;
                        }
                        let _ = tun.probe_proxy_delay(&m, &url, 5000).await;
                    }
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
        let eff = if self.get_mode() == TunnelMode::Direct && name.eq_ignore_ascii_case("GLOBAL") {
            "DIRECT"
        } else {
            name
        };
        let ob = self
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
        match self.get_mode() {
            TunnelMode::Direct => None,
            TunnelMode::Global => Some("GLOBAL".into()),
            TunnelMode::Rule => {
                let clean = strip_brackets(host).trim_end_matches('.');
                let mut m = Metadata::from_target(net, "DNS", None, parse_target_hp(clean, port));
                if m.dst_ip.is_none() {
                    m.dst_ip = self
                        .dns
                        .lookup_cached_ips_any(clean)
                        .into_iter()
                        .find(|&ip| !self.dns.fakeip.is_fake_ip(ip));
                }
                let (rp, rules) = (self.rule_providers.load(), self.rules.load());
                let (t, _, _) = rules.match_rule_sync(&m, (*rp).as_ref().map(|s| s.0.as_ref()));
                (!t.eq_ignore_ascii_case("DIRECT")
                    && !t.eq_ignore_ascii_case("PASS")
                    && !t.eq_ignore_ascii_case("COMPATIBLE"))
                .then(|| t.into())
            }
        }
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
