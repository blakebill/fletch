mod config_view;
mod transport;
mod wire;

use crate::common::{stream::BoxedStream, wc_bytes, Metadata, Network, TargetAddr};
use crate::{
    config::{DnsConfig, StringOrVec},
    geodata::GeoDatabase,
    proxy::PacketRelay,
};
use crate::{
    dns::fakeip::FakeIpPool,
    rules::{HostLower, RuleSetLookup},
};
pub(crate) use config_view::count_dns_geodata_dependencies;
pub use config_view::{
    DnsConfigView, DnsServerSpec, FallbackCidrIndex, FallbackDomainIndex, UpstreamKind,
};
use config_view::{UpstreamKind as UK, *};
use hickory_proto::op::{
    Message, MessageType,
    ResponseCode::{self as RC, *},
};
use hickory_proto::rr::{Record, RecordType as RT};
use http_body_util::Full;
use hyper::client::conn::http2;
use parking_lot::{Mutex, RwLock};
use std::sync::{
    atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering::*},
    Arc, Weak,
};
use std::time::{Duration, Instant};
use std::{borrow::Cow, collections::HashMap, future::Future, mem::MaybeUninit};
use std::{
    net::IpAddr::{self, V4, V6},
    num::NonZeroUsize,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::{runtime::Handle, sync::watch};
use transport::*;
pub use transport::{
    bind_egress_socket_options, create_std_udp_socket_for_ip, create_udp_socket_for_ip,
    dial_physical_tcp,
};
use wire::*;
use {
    anyhow::{anyhow, bail, Result},
    arc_swap::ArcSwap,
    async_trait::async_trait,
    bytes::Bytes,
};
use {
    futures_util::stream::{FuturesUnordered, StreamExt},
    lru::LruCache,
    serde::Serialize,
};

trait DnsStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> DnsStream for T {}
tokio::task_local! { static IN_DNS_DETOUR: bool; }
#[inline]
pub fn in_dns_detour() -> bool {
    IN_DNS_DETOUR.try_with(|v| *v).unwrap_or(false)
}
#[inline(never)]
pub(super) fn box_fut<F: Future>(mk: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(mk())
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
pub static ROUTING_MARK: AtomicU32 = AtomicU32::new(0);
static EGRESS_IFACE_NAME: RwLock<String> = RwLock::new(String::new());
pub static TUN_IPV4_ACTIVE: AtomicBool = AtomicBool::new(false);
pub static TUN_IPV6_ACTIVE: AtomicBool = AtomicBool::new(false);
pub static TUN_AUTO_DETECT_INTERFACE: AtomicBool = AtomicBool::new(true);
pub static LINUX_TUN_ACTIVE: AtomicBool = AtomicBool::new(false);
pub static EGRESS_GENERATION: AtomicU64 = AtomicU64::new(1);
#[inline]
pub fn current_egress_generation() -> u64 {
    EGRESS_GENERATION.load(Acquire)
}
#[inline]
pub fn bump_egress_generation() {
    EGRESS_GENERATION.fetch_add(1, AcqRel);
}
pub fn set_linux_egress_options(mark: u32, iface: &str) {
    let trimmed = iface.trim();
    let prev_mark = ROUTING_MARK.swap(mark, AcqRel);
    let iface_changed = {
        let cur = EGRESS_IFACE_NAME.read();
        cur.as_str() != trimmed
    };
    if iface_changed {
        let mut w = EGRESS_IFACE_NAME.write();
        w.clear();
        w.push_str(trimmed);
    }
    if prev_mark != mark || iface_changed {
        bump_egress_generation();
    }
}
pub fn current_egress_iface() -> Option<String> {
    let cur = EGRESS_IFACE_NAME.read();
    (!cur.is_empty()).then(|| cur.clone())
}
const MAX_REC: usize = 500;
const DOH_MAX: usize = 32;
const RACE_MAX: usize = 3;
const DOH_CT: &str = "application/dns-message";
const RACE_STAG: Duration = Duration::from_millis(180);
const DOH_AGE: Duration = Duration::from_secs(90);
const DOH_IDLE: Duration = Duration::from_secs(30);
const UDP_DIRECT_AGE: Duration = Duration::from_secs(60);
const H3_COOLDOWN_BASE: Duration = Duration::from_secs(30);
const H3_COOLDOWN_MAX: Duration = Duration::from_secs(300);
const H3_FALLBACK_STAGGER: Duration = Duration::from_millis(180);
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
#[derive(Clone)]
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
#[derive(Clone)]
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
impl Rec {
    fn domain_str(&self) -> &str {
        match self.dom_heap.as_deref() {
            Some(s) => s,
            None => std::str::from_utf8(&self.dom_buf[..self.dom_len as usize]).unwrap_or(""),
        }
    }
    fn qtype_cow(&self) -> Cow<'static, str> {
        match self.qtype {
            0 => Cow::Borrowed("HOST"),
            1 => Cow::Borrowed("A"),
            28 => Cow::Borrowed("AAAA"),
            64 => Cow::Borrowed("SVCB"),
            65 => Cow::Borrowed("HTTPS"),
            o => Cow::Owned(RT::from(o).to_string()),
        }
    }
}
#[derive(Default)]
struct History {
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
    refresh_at: Instant,
    cfg_gen: u64,
}
/// Expired positive answers (TTL >= 30 s) stay servable for this long while a background
/// refresh runs (RFC 8767 serve-stale / optimistic caching).
const CACHE_STALE_SERVE: Duration = Duration::from_secs(300);
/// TTL handed to clients for a stale answer so they re-ask once the refresh has landed.
const CACHE_STALE_REPLY_TTL: u32 = 1;
/// Backoff between background refresh attempts for the same entry.
const CACHE_REFRESH_RETRY: Duration = Duration::from_secs(5);
struct CacheHit {
    ips: Arc<[IpAddr]>,
    rc: RC,
    ttl: u32,
    stale: bool,
    /// This caller won the (backoff-guarded) right to start a background refresh.
    refresh: bool,
}
#[derive(Clone, Default)]
struct UpHealth {
    fails: u32,
    cd: Option<Instant>,
    ewma: Option<u32>,
}
type DohH2 = http2::SendRequest<Full<Bytes>>;
type DohGen = (u64, u64, u64);
pub(super) type DialKey = (DohGen, String);
#[derive(Clone)]
pub(super) enum DohDialOut {
    H2(DohH2),
    Http1,
}
pub(super) type DohDialRes = std::result::Result<DohDialOut, String>;
pub(super) type QuicDialRes = std::result::Result<Arc<DnsQuicSession>, String>;
pub(super) type MuxDialRes<C> = std::result::Result<C, String>;
pub(super) struct PoolState<E, R> {
    pub(super) entries: HashMap<String, E>,
    pub(super) inflight: HashMap<DialKey, watch::Receiver<Option<R>>>,
    pub(super) next_id: u64,
}
impl<E, R> Default for PoolState<E, R> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            inflight: HashMap::new(),
            next_id: 0,
        }
    }
}
pub(super) enum PoolSlot<'a, P, E, R> {
    Pooled(P),
    Wait(watch::Receiver<Option<R>>),
    Lead(Option<DialGuard<'a, E, R>>),
}
impl<E, R> PoolState<E, R> {
    pub(super) fn alloc_id(&mut self) -> u64 {
        self.next_id = self.next_id.wrapping_add(1);
        self.next_id
    }
    pub(super) fn drain_all(&mut self) -> HashMap<String, E> {
        self.inflight.clear();
        std::mem::take(&mut self.entries)
    }
    pub(super) fn acquire_slot<'a, P>(
        pool_lock: &'a Mutex<Self>,
        use_pool: bool,
        gen: DohGen,
        key: &str,
        now: Instant,
        try_reuse: impl FnOnce(&mut E, Instant) -> Option<P>,
    ) -> PoolSlot<'a, P, E, R> {
        if !use_pool {
            return PoolSlot::Lead(None);
        }
        let mut pool = pool_lock.lock();
        if let Some(p) = pool.entries.get_mut(key).and_then(|e| try_reuse(e, now)) {
            return PoolSlot::Pooled(p);
        }
        let dial_key = (gen, key.to_string());
        if let Some(rx) = pool.inflight.get(&dial_key) {
            PoolSlot::Wait(rx.clone())
        } else {
            let (tx, rx) = watch::channel(None);
            pool.inflight.insert(dial_key.clone(), rx);
            PoolSlot::Lead(Some(DialGuard::new(pool_lock, dial_key, tx)))
        }
    }
    pub(super) fn prune_for_insert(
        &mut self,
        key: &str,
        now: Instant,
        is_fresh: impl Fn(&E, Instant) -> bool,
        idle_of: impl Fn(&E) -> Instant,
        to_drop: &mut Vec<E>,
    ) {
        let stale_keys: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, e)| !is_fresh(e, now))
            .map(|(k, _)| k.clone())
            .collect();
        for k in stale_keys {
            if let Some(old) = self.entries.remove(&k) {
                to_drop.push(old);
            }
        }
        if self.entries.len() >= DOH_MAX && !self.entries.contains_key(key) {
            if let Some(ev) = self
                .entries
                .iter()
                .min_by_key(|x| idle_of(x.1))
                .map(|x| x.0.clone())
            {
                if let Some(old) = self.entries.remove(&ev) {
                    to_drop.push(old);
                }
            }
        }
    }
}
pub(super) struct DialGuard<'a, E, R> {
    pool: &'a Mutex<PoolState<E, R>>,
    key: DialKey,
    tx: Option<watch::Sender<Option<R>>>,
}
impl<'a, E, R> DialGuard<'a, E, R> {
    pub(super) fn new(
        pool: &'a Mutex<PoolState<E, R>>,
        key: DialKey,
        tx: watch::Sender<Option<R>>,
    ) -> Self {
        Self {
            pool,
            key,
            tx: Some(tx),
        }
    }
    pub(super) fn take_for_locked_publish(
        &mut self,
        state: &mut PoolState<E, R>,
    ) -> Option<watch::Sender<Option<R>>> {
        let tx = self.tx.take()?;
        state.inflight.remove(&self.key);
        Some(tx)
    }
    pub(super) fn done(&mut self, res: R) {
        if let Some(tx) = self.tx.take() {
            self.pool.lock().inflight.remove(&self.key);
            let _ = tx.send(Some(res));
        }
    }
}
impl<E, R> Drop for DialGuard<'_, E, R> {
    fn drop(&mut self) {
        if self.tx.is_some() {
            self.pool.lock().inflight.remove(&self.key);
        }
    }
}
pub(super) struct PooledDoh {
    pub(super) id: u64,
    pub(super) s: DohH2,
    pub(super) exp: Instant,
    pub(super) idle: Instant,
    pub(super) g: DohGen,
}
pub(super) struct DnsQuicSession {
    pub(super) ep: quinn::Endpoint,
    pub(super) conn: quinn::Connection,
    pub(super) _h3_ctrl: Option<quinn::SendStream>,
    pub(super) relay_cancel: Option<tokio_util::sync::CancellationToken>,
}
impl Drop for DnsQuicSession {
    fn drop(&mut self) {
        if let Some(c) = self.relay_cancel.take() {
            c.cancel();
        }
        self.ep.close(0u32.into(), b"evict");
    }
}
pub(super) struct PooledDnsQuic {
    pub(super) sess: Arc<DnsQuicSession>,
    pub(super) exp: Instant,
    pub(super) idle: Instant,
    pub(super) g: DohGen,
}
pub(super) struct PooledDnsMux<C> {
    pub(super) id: u64,
    pub(super) conn: C,
    pub(super) exp: Instant,
    pub(super) idle: Instant,
    pub(super) g: DohGen,
}
pub(super) struct H3Cooldown {
    pub(super) fails: u32,
    pub(super) until: Instant,
    pub(super) g: DohGen,
    pub(super) probing: bool,
}
#[derive(Clone, Copy)]
pub(super) enum DnsTlsKind {
    Dot,
    Doh,
    Doq,
    Doh3,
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

type DnsRecordsCacheKey = (u64, u64, bool, usize, usize, u64, u64, u64, u64);

pub struct DnsResolver {
    pub fakeip: Arc<FakeIpPool>,
    next_view_gen: AtomicU64,
    cache_epoch: AtomicU64,
    cached_unix_ms: AtomicI64,
    hist_next_id: AtomicU64,
    hist_commit_id: AtomicU64,
    hist_clear_gen: AtomicU64,
    hist_total: AtomicU64,
    hist_cache_hits: AtomicU64,
    hist_fake_hits: AtomicU64,
    hist_errors: AtomicU64,
    cfg: ArcSwap<Cfg>,
    geo: Arc<GeoDatabase>,
    rule_sets: RwLock<Option<Arc<dyn RuleSetLookup>>>,
    detour: RwLock<Option<Weak<dyn DnsDetourDialer>>>,
    self_weak: RwLock<Weak<Self>>,
    cache: Mutex<LruCache<String, CacheEnt>>,
    inflight: FMap,
    health: Mutex<HashMap<String, UpHealth>>,
    doh_pool: Mutex<PoolState<PooledDoh, DohDialRes>>,
    quic_pool: Mutex<PoolState<PooledDnsQuic, QuicDialRes>>,
    stream_pool: Mutex<PoolState<PooledDnsMux<DnsMuxClient>, MuxDialRes<DnsMuxClient>>>,
    udp_pool: Mutex<PoolState<PooledDnsMux<DnsUdpMuxClient>, MuxDialRes<DnsUdpMuxClient>>>,
    h3_cooldown: Mutex<HashMap<String, H3Cooldown>>,
    history: Mutex<History>,
    records_json_cache: RwLock<Option<(DnsRecordsCacheKey, Bytes)>>,
    doh_tls_override: Option<Arc<rustls::ClientConfig>>,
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
        fn d<T: Default>() -> T {
            T::default()
        }
        crate::init_crypto_provider();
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
            cached_unix_ms: crate::common::unix_ms().into(),
            hist_next_id: AtomicU64::new(0),
            hist_commit_id: AtomicU64::new(0),
            hist_clear_gen: AtomicU64::new(0),
            hist_total: AtomicU64::new(0),
            hist_cache_hits: AtomicU64::new(0),
            hist_fake_hits: AtomicU64::new(0),
            hist_errors: AtomicU64::new(0),
            cfg: ArcSwap::from_pointee(Cfg::default()),
            geo,
            rule_sets: d(),
            detour: d(),
            self_weak: d(),
            health: d(),
            inflight: d(),
            doh_pool: d(),
            quic_pool: d(),
            stream_pool: d(),
            udp_pool: d(),
            h3_cooldown: d(),
            doh_tls_override: doh_tls,
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap())),
            history: Mutex::new(History { ring, ..d() }),
            records_json_cache: RwLock::new(None),
        });
        *r.self_weak.write() = Arc::downgrade(&r);
        r.reload_from_config(cfg, hosts, store);
        r
    }
    pub(super) fn client_tls(
        &self,
        kind: DnsTlsKind,
        skip_cert_verify: bool,
    ) -> Arc<rustls::ClientConfig> {
        use crate::transport::tls::{
            build_quic_rustls_client_config as mk_qtls, build_rustls_client_config as mk_tls,
            TlsOptions,
        };
        if matches!(kind, DnsTlsKind::Doh) && !skip_cert_verify {
            if let Some(cfg) = &self.doh_tls_override {
                return cfg.clone();
            }
        }
        match kind {
            DnsTlsKind::Dot => mk_tls(&TlsOptions {
                sni: String::new(),
                alpn: vec![],
                skip_cert_verify,
            }),
            DnsTlsKind::Doh => mk_tls(&TlsOptions {
                sni: String::new(),
                alpn: vec!["h2".into(), "http/1.1".into()],
                skip_cert_verify,
            }),
            DnsTlsKind::Doq => mk_qtls(&TlsOptions {
                sni: String::new(),
                alpn: vec!["doq".into()],
                skip_cert_verify,
            }),
            DnsTlsKind::Doh3 => mk_qtls(&TlsOptions {
                sni: String::new(),
                alpn: vec!["h3".into()],
                skip_cert_verify,
            }),
        }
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
    fn clear_runtime_state(&self) {
        self.inflight.lock().clear();
        self.health.lock().clear();
        let evicted_doh = self.doh_pool.lock().drain_all();
        let evicted_quic = self.quic_pool.lock().drain_all();
        let evicted_streams = self.stream_pool.lock().drain_all();
        let evicted_udp = self.udp_pool.lock().drain_all();
        self.h3_cooldown.lock().clear();
        drop((evicted_doh, evicted_quic, evicted_streams, evicted_udp));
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
        self.clear_runtime_state();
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
    pub(super) fn has_fresh_quic_session(&self, key: &str, view_gen: u64, gen: DohGen) -> bool {
        if view_gen != gen.1 {
            return false;
        }
        let (now, pool) = (Instant::now(), self.quic_pool.lock());
        pool.entries.get(key).is_some_and(|e| {
            e.sess.conn.close_reason().is_none() && e.g == gen && now <= e.exp && now <= e.idle
        })
    }
    pub(super) fn h3_in_cooldown(&self, key: &str, gen: DohGen) -> bool {
        let (now, mut map) = (Instant::now(), self.h3_cooldown.lock());
        match map.get(key) {
            Some(e) if e.g == gen => now < e.until,
            Some(_) => {
                map.remove(key);
                false
            }
            None => false,
        }
    }
    fn update_h3_cooldown(
        &self,
        key: &str,
        gen: DohGen,
        on_existing: impl FnOnce(&mut H3Cooldown, Instant),
        on_insert: impl FnOnce(Instant) -> H3Cooldown,
    ) {
        if gen != self.current_doh_gen() {
            return;
        }
        let (now, mut map) = (Instant::now(), self.h3_cooldown.lock());
        map.retain(|_, e| e.g == gen);
        if let Some(e) = map.get_mut(key) {
            on_existing(e, now);
            return;
        }
        if map.len() >= DOH_MAX {
            map.retain(|_, e| e.until > now);
            if map.len() >= DOH_MAX {
                if let Some(ev) = map.iter().min_by_key(|x| x.1.until).map(|x| x.0.clone()) {
                    map.remove(&ev);
                }
            }
        }
        map.insert(key.to_string(), on_insert(now));
    }
    pub(super) fn note_h3_slow_race(&self, key: &str, gen: DohGen) {
        self.update_h3_cooldown(
            key,
            gen,
            |e, now| {
                if now < e.until {
                    return;
                }
                e.until = now + Duration::from_secs(2);
                e.probing = true;
            },
            |now| H3Cooldown {
                fails: 0,
                until: now + Duration::from_secs(2),
                g: gen,
                probing: true,
            },
        );
    }
    pub(super) fn record_h3_failure(&self, key: &str, gen: DohGen) {
        self.update_h3_cooldown(
            key,
            gen,
            |e, now| {
                if !e.probing && now < e.until {
                    return;
                }
                e.probing = false;
                e.fails = e.fails.saturating_add(1);
                let secs = (H3_COOLDOWN_BASE.as_secs() << e.fails.saturating_sub(1).min(4))
                    .min(H3_COOLDOWN_MAX.as_secs());
                e.until = now + Duration::from_secs(secs);
            },
            |now| H3Cooldown {
                fails: 1,
                until: now + H3_COOLDOWN_BASE,
                g: gen,
                probing: false,
            },
        );
    }
    pub(super) fn clear_h3_cooldown(&self, key: &str) {
        self.h3_cooldown.lock().remove(key);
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
    fn resolve_cached_with_view(
        &self,
        view: &DnsConfigView,
        host: &str,
        key_prefix: Option<&str>,
    ) -> Option<Vec<IpAddr>> {
        let bare = strip_b(host).trim_end_matches('.');
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Some(vec![ip]);
        }
        let h = norm_dom(bare);
        if let Some(ips) = host_chain_norm(view, &h).1 {
            return Some(ips.to_vec());
        }
        if h.is_empty() {
            return None;
        }
        let key = match key_prefix {
            Some(prefix) => Cow::Owned(format!("{prefix}{h}")),
            None => Cow::Borrowed(h.as_str()),
        };
        self.get_cached_for_gen(&key, view.gen)
            .map(|(ips, _, _)| ips.to_vec())
            .filter(|v| !v.is_empty())
    }
    pub(crate) fn try_resolve_cached_with_view(
        &self,
        view: &DnsConfigView,
        host: &str,
    ) -> Option<Vec<IpAddr>> {
        self.resolve_cached_with_view(view, host, None)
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
        self.resolve_cached_with_view(view, host, Some("direct:"))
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
        self.clear_runtime_state();
    }
    #[doc(hidden)]
    pub fn backdate_stream_pool_for_test(
        &self,
        idle_backdate: Option<Duration>,
        max_age_backdate: Option<Duration>,
    ) {
        let now = Instant::now();
        let mut sp = self.stream_pool.lock();
        for e in sp.entries.values_mut() {
            if let Some(d) = idle_backdate {
                e.idle = e.idle.checked_sub(d).unwrap_or(now);
            }
            if let Some(d) = max_age_backdate {
                e.exp = e.exp.checked_sub(d).unwrap_or(now);
            }
        }
    }
    #[doc(hidden)]
    pub fn debug_current_doh_gen(&self) -> (u64, u64, u64) {
        self.current_doh_gen()
    }
    #[doc(hidden)]
    pub fn debug_h3_in_cooldown(&self, key: &str, gen: (u64, u64, u64)) -> bool {
        self.h3_in_cooldown(key, gen)
    }
    #[doc(hidden)]
    pub fn debug_note_h3_slow_race(&self, key: &str, gen: (u64, u64, u64)) {
        self.note_h3_slow_race(key, gen);
    }
    #[doc(hidden)]
    pub fn debug_record_h3_failure(&self, key: &str, gen: (u64, u64, u64)) {
        self.record_h3_failure(key, gen);
    }
    #[doc(hidden)]
    pub fn debug_h3_cooldown_snapshot(&self) -> Vec<(String, u32, bool, Duration)> {
        let now = Instant::now();
        let map = self.h3_cooldown.lock();
        map.iter()
            .map(|(k, e)| {
                (
                    k.clone(),
                    e.fails,
                    e.probing,
                    e.until.saturating_duration_since(now),
                )
            })
            .collect()
    }
    #[doc(hidden)]
    pub fn debug_backdate_h3_cooldown(&self, key: &str, by: Duration) {
        let mut map = self.h3_cooldown.lock();
        if let Some(e) = map.get_mut(key) {
            e.until = e.until.checked_sub(by).unwrap_or(e.until);
        }
    }
    #[doc(hidden)]
    pub fn debug_put_cached(&self, key: &str, ips: Vec<IpAddr>, ttl_s: u32) {
        let rc = if ips.is_empty() { NXDomain } else { NoError };
        self.put_cached(
            self.cfg.load().gen,
            self.cache_epoch.load(Acquire),
            key.to_string(),
            ips.into(),
            rc,
            Some(ttl_s),
        );
    }
    fn fallback_hedge_delay(&self, srvs: &[Spec]) -> Duration {
        const FB_HEDGE_MIN_MS: u64 = 35;
        const FB_HEDGE_MAX_MS: u64 = 60;
        const FB_HEDGE_DEFAULT_MS: u64 = 50;

        if srvs.is_empty() {
            return Duration::from_millis(FB_HEDGE_MIN_MS);
        }
        let now = Instant::now();
        let hl = self.health.lock();
        let mut best_healthy: Option<u32> = None;
        let mut any_observed = false;
        for s in srvs {
            if let Some(h) = hl.get(&s.raw) {
                any_observed = true;
                let cooling = h.cd.is_some_and(|t| t > now) || h.fails > 0;
                if !cooling {
                    if let Some(ewma) = h.ewma {
                        best_healthy = Some(best_healthy.map_or(ewma, |b| b.min(ewma)));
                    }
                }
            }
        }
        drop(hl);
        let ms = match best_healthy {
            Some(ewma) if (ewma as u64) > FB_HEDGE_MAX_MS => FB_HEDGE_MIN_MS,
            Some(ewma) => {
                ((ewma as u64).saturating_mul(3) / 2 + 10).clamp(FB_HEDGE_MIN_MS, FB_HEDGE_MAX_MS)
            }
            None if any_observed => FB_HEDGE_MIN_MS,
            None => FB_HEDGE_DEFAULT_MS,
        };
        Duration::from_millis(ms)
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
        self.hist_clear_gen.fetch_add(1, AcqRel);
    }
    pub fn records_snapshot(&self) -> DnsRecordsSnapshot {
        let cache_count = self.cache.lock().len();
        let fake_ip_count = self.fakeip.len();
        let snapshot_recs: Vec<Rec> = {
            let h = self.history.lock();
            let mut v = Vec::with_capacity(h.len);
            for k in (0..h.len).rev() {
                v.push(h.ring[(h.head + k) % MAX_REC].clone());
            }
            v
        };
        let total_queries = self.hist_total.load(Relaxed);
        let cache_hits = self.hist_cache_hits.load(Relaxed);
        let fake_ip_hits = self.hist_fake_hits.load(Relaxed);
        let error_count = self.hist_errors.load(Relaxed);
        let records = snapshot_recs
            .into_iter()
            .map(|r| {
                let domain = r.domain_str().to_owned();
                let qtype = r.qtype_cow().into_owned();
                let answers = match r.answers {
                    Ans::Empty => vec![],
                    Ans::One(i) => vec![i.to_string()],
                    Ans::Strs(s) => s,
                    Ans::Ips(v) => v.iter().map(ToString::to_string).collect(),
                };
                DnsQueryRecord {
                    id: r.id,
                    domain,
                    source: r.source.into(),
                    answers,
                    qtype,
                    time: chrono::DateTime::from_timestamp_millis(r.unix_ms)
                        .unwrap_or(chrono::DateTime::UNIX_EPOCH)
                        .to_rfc3339(),
                    upstream: r.up.into_owned(),
                    latency_ms: r.lat_ms as u64,
                    cached: r.cached,
                }
            })
            .collect();
        DnsRecordsSnapshot {
            fake_ip_enabled: self.fakeip.is_enabled(),
            cache_count,
            fake_ip_count,
            total_queries,
            cache_hits,
            fake_ip_hits,
            error_count,
            records,
        }
    }
    fn records_cache_key(&self) -> DnsRecordsCacheKey {
        (
            self.hist_next_id.load(Acquire),
            self.hist_clear_gen.load(Acquire),
            self.fakeip.is_enabled(),
            self.cache.lock().len(),
            self.fakeip.len(),
            self.hist_total.load(Relaxed),
            self.hist_cache_hits.load(Relaxed),
            self.hist_fake_hits.load(Relaxed),
            self.hist_errors.load(Relaxed),
        )
    }
    pub fn records_json_bytes(&self) -> Bytes {
        struct DisplayStr<'a, T>(&'a T);
        impl<T: std::fmt::Display> Serialize for DisplayStr<'_, T> {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                serializer.collect_str(self.0)
            }
        }
        struct TimestampRef(i64);
        impl Serialize for TimestampRef {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                use chrono::{Datelike, Timelike};
                let dt = chrono::DateTime::from_timestamp_millis(self.0)
                    .unwrap_or(chrono::DateTime::UNIX_EPOCH);
                let year = dt.year();
                if !(0..=9999).contains(&year) {
                    return serializer.serialize_str(&dt.to_rfc3339());
                }
                let sub_ms = dt.timestamp_subsec_millis();
                if sub_ms == 0 {
                    serializer.collect_str(&format_args!(
                        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}+00:00",
                        year,
                        dt.month(),
                        dt.day(),
                        dt.hour(),
                        dt.minute(),
                        dt.second()
                    ))
                } else {
                    serializer.collect_str(&format_args!(
                        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}+00:00",
                        year,
                        dt.month(),
                        dt.day(),
                        dt.hour(),
                        dt.minute(),
                        dt.second(),
                        sub_ms
                    ))
                }
            }
        }
        struct AnsRef<'a>(&'a Ans);
        impl Serialize for AnsRef<'_> {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                use serde::ser::SerializeSeq;
                match self.0 {
                    Ans::Empty => serializer.serialize_seq(Some(0))?.end(),
                    Ans::One(ip) => {
                        let mut seq = serializer.serialize_seq(Some(1))?;
                        seq.serialize_element(&DisplayStr(ip))?;
                        seq.end()
                    }
                    Ans::Strs(s) => {
                        let mut seq = serializer.serialize_seq(Some(s.len()))?;
                        for item in s {
                            seq.serialize_element(item.as_str())?;
                        }
                        seq.end()
                    }
                    Ans::Ips(v) => {
                        let mut seq = serializer.serialize_seq(Some(v.len()))?;
                        for ip in v {
                            seq.serialize_element(&DisplayStr(ip))?;
                        }
                        seq.end()
                    }
                }
            }
        }
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct DnsQueryRecordRef<'a> {
            id: u64,
            time: TimestampRef,
            domain: &'a str,
            qtype: Cow<'static, str>,
            source: &'a str,
            answers: AnsRef<'a>,
            upstream: &'a str,
            latency_ms: u64,
            cached: bool,
        }
        struct HistoryRef<'a>(&'a History);
        impl Serialize for HistoryRef<'_> {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                use serde::ser::SerializeSeq;
                let h = self.0;
                let mut seq = serializer.serialize_seq(Some(h.len))?;
                for k in (0..h.len).rev() {
                    let r = &h.ring[(h.head + k) % MAX_REC];
                    seq.serialize_element(&DnsQueryRecordRef {
                        id: r.id,
                        time: TimestampRef(r.unix_ms),
                        domain: r.domain_str(),
                        qtype: r.qtype_cow(),
                        source: r.source,
                        answers: AnsRef(&r.answers),
                        upstream: r.up.as_ref(),
                        latency_ms: r.lat_ms as u64,
                        cached: r.cached,
                    })?;
                }
                seq.end()
            }
        }
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct DnsRecordsSnapshotRef<'a> {
            fake_ip_enabled: bool,
            cache_count: usize,
            fake_ip_count: usize,
            total_queries: u64,
            cache_hits: u64,
            fake_ip_hits: u64,
            error_count: u64,
            records: HistoryRef<'a>,
        }

        let key_before = self.records_cache_key();
        if let Some((cached_key, cached_bytes)) = self.records_json_cache.read().as_ref() {
            if *cached_key == key_before {
                return cached_bytes.clone();
            }
        }

        let (
            _,
            _,
            fake_ip_enabled,
            cache_count,
            fake_ip_count,
            total_queries,
            cache_hits,
            fake_ip_hits,
            error_count,
        ) = key_before;
        let bytes = {
            let h = self.history.lock();
            let mut buf = Vec::with_capacity(160 + h.len * 192);
            let _ = serde_json::to_writer(
                &mut buf,
                &DnsRecordsSnapshotRef {
                    fake_ip_enabled,
                    cache_count,
                    fake_ip_count,
                    total_queries,
                    cache_hits,
                    fake_ip_hits,
                    error_count,
                    records: HistoryRef(&h),
                },
            );
            if buf.is_empty() {
                Bytes::from_static(
                    b"{\"fakeIpEnabled\":false,\"cacheCount\":0,\"fakeIpCount\":0,\"totalQueries\":0,\"cacheHits\":0,\"fakeIpHits\":0,\"errorCount\":0,\"records\":[]}",
                )
            } else {
                Bytes::from(buf)
            }
        };

        let key_after = self.records_cache_key();
        if key_after == key_before && self.hist_commit_id.load(Acquire) == key_before.0 {
            let mut slot = self.records_json_cache.write();
            if slot
                .as_ref()
                .is_none_or(|(k, _)| (k.0, k.1) <= (key_before.0, key_before.1))
            {
                *slot = Some((key_before, bytes.clone()));
            }
        }
        bytes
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
        let id = self.hist_next_id.fetch_add(1, Relaxed).wrapping_add(1);
        self.hist_total.fetch_add(1, Relaxed);
        if cached {
            self.hist_cache_hits.fetch_add(1, Relaxed);
        }
        if src == "fake-ip" {
            self.hist_fake_hits.fetch_add(1, Relaxed);
        }
        if src == "error" {
            self.hist_errors.fetch_add(1, Relaxed);
        }
        let unix_ms = if (id & 63) == 1 {
            let m = crate::common::unix_ms();
            self.cached_unix_ms.store(m, Relaxed);
            m
        } else {
            self.cached_unix_ms.load(Relaxed)
        };
        let up_cow = up.into();
        let lat_ms = lat.min(u32::MAX as u64) as u32;
        let db = dom.as_bytes();
        let dom_heap = if db.len() > 64 {
            Some(Box::<str>::from(dom))
        } else {
            None
        };
        let evicted = {
            let mut h = self.history.lock();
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
            s.cached = cached;
            s.lat_ms = lat_ms;
            let old_ans = std::mem::replace(&mut s.answers, ans);
            let old_up = std::mem::replace(&mut s.up, up_cow);
            let old_dom = if db.len() <= 64 {
                s.dom_buf[..db.len()].copy_from_slice(db);
                s.dom_len = db.len() as u8;
                s.dom_heap.take()
            } else {
                s.dom_len = 0;
                std::mem::replace(&mut s.dom_heap, dom_heap)
            };
            self.hist_commit_id.fetch_add(1, Release);
            (old_ans, old_up, old_dom)
        };
        drop(evicted);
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
    #[doc(hidden)]
    pub fn match_nameserver_policy_with<R>(
        &self,
        domain: &str,
        allow_geo: bool,
        f: impl FnOnce(&[DnsServerSpec]) -> R,
    ) -> Option<R> {
        let cfg = self.cfg.load();
        self.match_pol(&cfg.pol, domain, allow_geo, None).map(f)
    }
    fn match_pol<'a>(
        &self,
        index: &'a PolicyIndex,
        d: &str,
        geo: bool,
        rs_override: Option<&dyn RuleSetLookup>,
    ) -> Option<&'a [Spec]> {
        let hl = HostLower::from_raw(d);
        let db = hl.as_str().as_bytes();
        let mut best = u32::MAX;
        if !db.is_empty() {
            best = index.table.lookup(db);
            for (pol_idx, pat, catch_all) in &index.globs {
                if *pol_idx >= best {
                    break;
                }
                if (geo || !*catch_all) && wc_bytes(pat, db) {
                    best = *pol_idx;
                    break;
                }
            }
        }
        if geo && !index.dynamic.is_empty() {
            let mut rs_loaded: Option<Option<Arc<dyn RuleSetLookup>>> = None;
            let mut meta_cached: Option<Metadata> = None;
            for (pol_idx, dm) in &index.dynamic {
                if *pol_idx >= best {
                    break;
                }
                let matched = match dm {
                    DynMat::Geo(g, b) => self.geo.match_geosite_bound(g, d, b),
                    DynMat::Rule(r) => {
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
                };
                if matched {
                    best = *pol_idx;
                    break;
                }
            }
        }
        (best < u32::MAX).then(|| index.servers[best as usize].as_slice())
    }
    fn pol_alias<'a>(
        &self,
        l: &'a PolicyIndex,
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
    fn cache_raw_for_gen(&self, k: &str, gen: u64, claim_refresh: bool) -> Option<CacheHit> {
        let (mut c, now) = (self.cache.lock(), Instant::now());
        let e = c.get_mut(k)?;
        if e.cfg_gen != gen {
            return None;
        }
        let fresh = e.exp > now;
        if !fresh && e.stale <= now {
            c.pop(k);
            return None;
        }
        // Prefetch inside the last ~10% of the TTL, or refresh an expired-but-servable entry.
        let refresh = claim_refresh && e.stale > e.exp && now >= e.refresh_at;
        if refresh {
            e.refresh_at = now + CACHE_REFRESH_RETRY;
        }
        Some(CacheHit {
            ips: e.ips.clone(),
            rc: e.rc,
            ttl: if fresh {
                (e.exp - now).as_secs().clamp(1, 3600) as u32
            } else {
                0
            },
            stale: !fresh,
            refresh,
        })
    }
    fn get_cached_for_gen(&self, k: &str, gen: u64) -> Option<(Arc<[IpAddr]>, RC, u32)> {
        self.cache_raw_for_gen(k, gen, false)
            .filter(|h| !h.stale)
            .map(|h| (h.ips, h.rc, h.ttl))
    }
    /// Test/bench hook: ages every cache entry by `by` (expiry, stale and prefetch deadlines).
    #[doc(hidden)]
    pub fn debug_age_cache(&self, by: Duration) {
        let mut c = self.cache.lock();
        for (_, e) in c.iter_mut() {
            let back = |t: Instant| t.checked_sub(by).unwrap_or(t);
            (e.exp, e.stale, e.refresh_at) = (back(e.exp), back(e.stale), back(e.refresh_at));
        }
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
        let (stale, refresh_at) = if !ips.is_empty() && rc == NoError && secs >= 30 {
            (
                exp + CACHE_STALE_SERVE,
                exp - Duration::from_secs((secs / 10).clamp(2, 60)),
            )
        } else {
            (exp, exp)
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
                refresh_at,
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
        let hit = self.cache_raw_for_gen(qn, cfg.gen, true)?;
        if hit.refresh {
            spawn_cache_refresh(self, cfg.gen, qn, Sc::Std);
        }
        if hit.stale {
            // The async path serves the stale answer (refresh already claimed above).
            return None;
        }
        let (ips, rc, ttl) = (hit.ips, hit.rc, hit.ttl);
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
    async fn run_inflight<Check, Comp, Fut>(
        &self,
        fk: String,
        mut check: Check,
        compute: Comp,
    ) -> Result<(FOut, u8)>
    where
        Check: FnMut() -> Result<Option<FOut>>,
        Comp: FnOnce() -> Fut,
        Fut: Future<Output = Result<FOut>>,
    {
        for _ in 0..4 {
            let slot = {
                let mut m = self.inflight.lock();
                if let Some(rx) = m.get(&fk) {
                    Err(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(None);
                    m.insert(fk.clone(), rx);
                    Ok(Fg(&self.inflight, fk.clone(), Some(tx)))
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
                Ok(None) => compute().await.map(|o| (o, 0)),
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
        compute().await.map(|o| (o, 0))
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
    let (ck, clbl, stale_lbl) = scope_cache_key(h, sc);
    let to_out = |ips: Arc<[IpAddr]>, rc: RC, ttl: u32| -> Result<Option<FOut>> {
        if sc == Sc::Std || !ips.is_empty() {
            return Ok(Some(FOut {
                ips,
                src: "cache",
                up: clbl.into(),
                rc,
                ttl,
            }));
        }
        if rc == NXDomain {
            bail!("cached NXDomain for {ck}");
        }
        Ok(None)
    };
    // Background refreshes re-run the scope without rule-set overrides, so only claim
    // prefetch/stale refreshes (and serve stale answers) for override-free lookups.
    let plain = rs_override.is_none();
    if let Some(hit) = r.cache_raw_for_gen(&ck, cfg.gen, plain) {
        if hit.refresh {
            spawn_cache_refresh(r, cfg.gen, h, sc);
        }
        if !hit.stale {
            if let Some(o) = to_out(hit.ips, hit.rc, hit.ttl)? {
                return Ok((o, 1));
            }
        } else if plain && !hit.ips.is_empty() {
            return Ok((
                FOut {
                    ips: hit.ips,
                    src: "cache",
                    up: stale_lbl.into(),
                    rc: hit.rc,
                    ttl: CACHE_STALE_REPLY_TTL,
                },
                1,
            ));
        }
    }
    let check = || match r.get_cached_for_gen(&ck, cfg.gen) {
        Some((ips, rc, ttl)) => to_out(ips, rc, ttl),
        None => Ok(None),
    };
    let fk = scope_flight_key(cfg.gen, epoch0, h, sc, &ck);
    r.run_inflight(fk, check, || {
        compute_scope(r, cfg, epoch0, h, &ck, sc, rs_override)
    })
    .await
}
fn scope_cache_key(h: &str, sc: Sc) -> (Cow<'_, str>, &'static str, &'static str) {
    match sc {
        Sc::Std => (Cow::Borrowed(h), "cache", "cache-stale"),
        Sc::Proxy => (
            Cow::Owned(format!("proxy:{h}")),
            "proxy-server-cache",
            "proxy-server-stale",
        ),
        _ => (
            Cow::Owned(format!("direct:{h}")),
            "direct-cache",
            "direct-stale",
        ),
    }
}
fn scope_flight_key(gen: u64, epoch: u64, h: &str, sc: Sc, ck: &str) -> String {
    if sc == Sc::Std {
        format!("{gen}:{epoch}:s:{h}")
    } else {
        format!("{gen}:{epoch}:{ck}")
    }
}
/// Refreshes one cache entry in the background, coalesced with any foreground lookup of
/// the same name through the shared singleflight map (the leader always re-queries).
fn spawn_cache_refresh(r: &DnsResolver, gen: u64, h: &str, sc: Sc) {
    let (Some(me), Ok(rt)) = (r.self_weak.read().upgrade(), Handle::try_current()) else {
        return;
    };
    let h = h.to_string();
    rt.spawn(async move {
        let cfg = me.current_config_view();
        if cfg.gen != gen {
            return;
        }
        let epoch0 = me.cache_epoch.load(Acquire);
        let ck = scope_cache_key(&h, sc).0;
        let fk = scope_flight_key(gen, epoch0, &h, sc, &ck);
        let _ = me
            .run_inflight(
                fk,
                || Ok(None),
                || compute_scope(&me, &cfg, epoch0, &h, &ck, sc, None),
            )
            .await;
    });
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
    let (prim, fb_res) = if c.fb.is_empty() {
        (
            query_group(r, c, qh, &c.ns, sc, rs_override).await.ok(),
            None,
        )
    } else if c.fb_doms.matches(qh) {
        match query_group(r, c, qh, &c.fb, sc, rs_override).await {
            Ok((fb, frc, ft, fv)) if !fb.is_empty() || auth_rc(frc) => {
                (None, Some(Ok((fb, frc, ft, fv))))
            }
            _ => (
                query_group(r, c, qh, &c.ns, sc, rs_override).await.ok(),
                None,
            ),
        }
    } else {
        let hedge_delay = r.fallback_hedge_delay(&c.ns);
        let prim_fut = query_group(r, c, qh, &c.ns, sc, rs_override);
        let hedge_sleep = tokio::time::sleep(hedge_delay);
        tokio::pin!(prim_fut);
        tokio::pin!(hedge_sleep);
        let (prim, fb_started): (Option<QOut>, bool) = tokio::select! {
            biased;
            res = &mut prim_fut => (res.ok(), false),
            _ = &mut hedge_sleep => (None, true),
        };
        let fb_fut = query_group(r, c, qh, &c.fb, sc, rs_override);
        tokio::pin!(fb_fut);
        let mut fb_buf: Option<Result<QOut>> = None;
        let prim = if fb_started {
            loop {
                tokio::select! {
                    res = &mut prim_fut => break res.ok(),
                    res = &mut fb_fut, if fb_buf.is_none() => fb_buf = Some(res),
                }
            }
        } else {
            prim
        };
        let need_fb = match &prim {
            Some((ips, _, _, None)) if !ips.is_empty() => ips.iter().any(|&ip| {
                c.fb_cidrs.contains(ip)
                    || (c.fb_geoip
                        && !r.geo.match_geoip_bound(
                            &c.fb_code,
                            c.fb_geoip_priv,
                            ip,
                            &c.fb_geoip_bind,
                        ))
            }),
            Some((ips, _, _, Some(_))) if !ips.is_empty() => false,
            _ => true,
        };
        let fb_res = if need_fb {
            Some(match fb_buf {
                Some(res) => res,
                None => fb_fut.await,
            })
        } else {
            None
        };
        (prim, fb_res)
    };
    if let Some(Ok((fb, frc, ft, fv))) = fb_res {
        if !fb.is_empty() || (prim.as_ref().is_none_or(|x| x.0.is_empty()) && auth_rc(frc)) {
            return done(fb, frc, ft, fv, "fallback", &c.fb);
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
    enum CnameHop {
        Sys(Vec<IpAddr>),
        Wire(Message, String),
    }
    let (mut cur, mut ttl, mut grp, mut via) = (norm_dom(h), None, vec![srv.clone()], None);
    let (mut vis, keep) = (vec![cur.clone()], |ip: &IpAddr| {
        matches!((rt, ip), (RT::A, V4(_)) | (RT::AAAA, V6(_)))
    });
    for _ in 0..=5 {
        let req = build_query(&cur, rt)?;
        let (msg, act) = if via.is_none() && grp.len() == 1 {
            let s = &grp[0];
            if let UK::System = s.kind {
                let v = system_lookup(&cur, c.ipv6).await?;
                return Ok((v.into_iter().filter(keep).collect(), NoError, Some(60), via));
            }
            let (_, m) = wire_one(r, c, s, &req, sc).await?;
            (m, s.raw.clone())
        } else {
            let mut fallback: Option<(Message, String)> = None;
            let (cur_ref, req_ref) = (cur.as_str(), req.as_slice());
            let raced = box_fut(|| {
                race_group(
                    r,
                    &grp,
                    |s| async move {
                        if let UK::System = s.kind {
                            return system_lookup(cur_ref, c.ipv6).await.map(CnameHop::Sys);
                        }
                        wire_one(r, c, &s, req_ref, sc)
                            .await
                            .map(|(_, m)| CnameHop::Wire(m, s.raw))
                    },
                    |hop| match hop {
                        CnameHop::Sys(v) => Some(CnameHop::Sys(v)),
                        CnameHop::Wire(m, act) => {
                            if auth_rc(m.response_code()) || !m.answers().is_empty() {
                                Some(CnameHop::Wire(m, act))
                            } else {
                                fallback = Some((m, act));
                                None
                            }
                        }
                    },
                )
            })
            .await;
            match raced {
                Ok((CnameHop::Sys(v), _)) => {
                    return Ok((v.into_iter().filter(keep).collect(), NoError, Some(60), via));
                }
                Ok((CnameHop::Wire(m, act), _)) => (m, act),
                Err(e) => match fallback {
                    Some(fb) => fb,
                    None => return Err(e),
                },
            }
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
                    grp = s;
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
