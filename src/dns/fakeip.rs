use crate::{
    common::{write_bytes_atomic, FastMap, Metadata, Network, TargetAddr},
    geodata::{CachedGeoSiteBinding, GeoDatabase},
};
use std::sync::{
    atomic::{
        AtomicBool, AtomicU64,
        Ordering::{Acquire, Relaxed, Release},
    },
    Arc,
};
use std::{
    hash::Hash,
    net::{
        IpAddr::{self, V4, V6},
        Ipv4Addr, Ipv6Addr,
    },
};
use {
    crate::rules::{HostLower, RuleSetLookup},
    arc_swap::ArcSwap,
    ipnet::{Ipv4Net, Ipv6Net},
    lru::LruCache,
};
use {
    parking_lot::{Mutex, RwLock},
    serde::{Deserialize, Serialize},
    std::path::PathBuf,
};
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FakeIpFilterMode {
    Blacklist,
    Whitelist,
}
#[derive(Debug, Serialize, Deserialize, Default)]
struct PersistedFakeIp {
    v4: Vec<(String, Ipv4Addr)>,
    v6: Vec<(String, Ipv6Addr)>,
    #[serde(default)]
    v4_cursor: Option<Ipv4Addr>,
    #[serde(default)]
    v6_cursor: Option<Ipv6Addr>,
}
pub(crate) const H_SEED: u64 = 0x517C_C1B7_2722_0A95;
pub(crate) const H_MUL: u64 = 0x9E37_79B9_7F4A_7C15;
const EX: u8 = 1;
const PL: u8 = 2;
const DT: u8 = 4;
const ST: u8 = 8;
#[inline(always)]
pub(crate) fn rhash_step(h: u64, b: u8) -> u64 {
    (h ^ b as u64).wrapping_mul(H_MUL)
}
#[inline(always)]
fn v6_hi(a: Ipv6Addr) -> u64 {
    (u128::from(a) >> 64) as u64
}
#[inline(always)]
fn bloom_bit(fh: u64) -> (usize, u64) {
    (
        ((fh >> 24) & 3) as usize,
        (1u64 << (fh & 63)) | (1u64 << ((fh >> 6) & 63)),
    )
}
#[inline(always)]
fn slot_is(a: &[u8], s: u64, k: &[u8]) -> bool {
    let (l, o) = (((s >> 4) & 0xFFFF) as usize, (s >> 20) as usize);
    l == k.len() && &a[o..o + l] == k
}
trait IpOrd: Copy + Eq + Hash + Ord + Into<u128> {
    fn inc(self) -> Self;
}
impl IpOrd for u32 {
    #[inline]
    fn inc(self) -> Self {
        self.saturating_add(1)
    }
}
impl IpOrd for u128 {
    #[inline]
    fn inc(self) -> Self {
        self.saturating_add(1)
    }
}
struct BiLruPool<U: IpOrd> {
    c: U,
    lo: U,
    hi: U,
    cap: usize,
    mru: Option<U>,
    retired: bool,
    h2i: FastMap<Arc<str>, U>,
    i2h: LruCache<U, Arc<str>>,
}
impl<U: IpOrd> BiLruPool<U> {
    fn new(lo: U, hi: U) -> Self {
        let cap = (hi
            .into()
            .saturating_sub(lo.into())
            .min(usize::MAX as u128 - 1) as usize)
            + 1;
        Self {
            c: lo,
            lo,
            hi,
            cap,
            mru: None,
            retired: false,
            h2i: Default::default(),
            i2h: LruCache::unbounded(),
        }
    }
    fn bind(&mut self, h: Arc<str>, ip: U) {
        self.mru = Some(ip);
        if let Some(ph) = self.i2h.put(ip, h.clone()).filter(|x| x != &h) {
            if self.h2i.get(&ph) == Some(&ip) {
                self.h2i.remove(&ph);
            }
        }
        if let Some(p) = self.h2i.insert(h, ip).filter(|&p| p != ip) {
            self.i2h.pop(&p);
        }
    }
    fn load<A: Into<U>>(&mut self, es: Vec<(String, A)>, cu: Option<A>) {
        for (k, a) in es {
            let hl = HostLower::from_raw(&k);
            let (h, v) = (hl.as_str(), a.into());
            if !h.is_empty() && (self.lo..=self.hi).contains(&v) {
                self.bind(Arc::from(h), v);
                self.c = self.c.max(if v >= self.hi { self.lo } else { v.inc() });
            }
        }
        if let Some(x) = cu
            .map(Into::into)
            .filter(|x| (self.lo..=self.hi).contains(x))
        {
            self.c = x;
        }
    }
    fn allocate(&mut self, h: &str) -> (U, bool) {
        if let Some(&ip) = self.h2i.get(h) {
            self.i2h.promote(&ip);
            self.mru = Some(ip);
            return (ip, false);
        }
        let (ip, ev) = if self.i2h.len() >= self.cap {
            (
                self.i2h.pop_lru().map_or(self.lo, |(l, o)| {
                    if self.h2i.get(&o) == Some(&l) {
                        self.h2i.remove(&o);
                    }
                    l
                }),
                true,
            )
        } else {
            (
                (0..self.cap)
                    .find_map(|_| {
                        let c = self.c;
                        self.c = if c >= self.hi { self.lo } else { c.inc() };
                        (!self.i2h.contains(&c)).then_some(c)
                    })
                    .unwrap_or(self.lo),
                false,
            )
        };
        self.bind(Arc::from(h), ip);
        (ip, ev)
    }
    fn clear(&mut self) {
        self.h2i.clear();
        self.i2h.clear();
        self.c = self.lo;
        self.mru = None;
    }
    fn export<A: From<U>>(&self) -> (Vec<(String, A)>, Option<A>) {
        (
            self.i2h
                .iter()
                .rev()
                .map(|(&i, h)| (h.to_string(), A::from(i)))
                .collect(),
            Some(A::from(self.c)),
        )
    }
}
#[derive(Default)]
struct FilterTable {
    arena: String,
    slots: Vec<u64>,
    bloom: [u64; 4],
}
impl FilterTable {
    fn build(es: Vec<(String, u8)>) -> Self {
        if es.is_empty() {
            return Self::default();
        }
        let cap = (es.len() * 2).next_power_of_two().max(16);
        let (m, mut sl, mut bl, mut ar) = (cap - 1, vec![0u64; cap], [0u64; 4], String::new());
        for (p, k) in es {
            let h = p.bytes().rev().fold(H_SEED, rhash_step);
            let fh = h ^ (h >> 32);
            let (bw, bm) = bloom_bit(fh);
            bl[bw] |= bm;
            let mut i = ((fh >> 12) as usize) & m;
            while sl[i] != 0 && !slot_is(ar.as_bytes(), sl[i], p.as_bytes()) {
                i = (i + 1) & m;
            }
            if sl[i] == 0 {
                sl[i] = ((ar.len() as u64) << 20) | ((p.len() as u64) << 4) | k as u64;
                ar.push_str(&p);
            } else {
                sl[i] |= k as u64;
            }
        }
        Self {
            arena: ar,
            slots: sl,
            bloom: bl,
        }
    }
    #[inline(always)]
    fn matches(&self, d: &[u8]) -> bool {
        if self.slots.is_empty() {
            return false;
        }
        let (mask, mut h, mut i) = (self.slots.len() - 1, H_SEED, d.len());
        while i > 0 {
            i -= 1;
            h = rhash_step(h, d[i]);
            if i != 0 && d[i - 1] != b'.' {
                continue;
            }
            let fh = h ^ (h >> 32);
            let (bw, bm) = bloom_bit(fh);
            if (self.bloom[bw] & bm) != bm {
                continue;
            }
            let (key, req) = (&d[i..], if i == 0 { EX | PL } else { PL | DT | ST });
            let mut j = ((fh >> 12) as usize) & mask;
            while self.slots[j] != 0 {
                let s = self.slots[j];
                if slot_is(self.arena.as_bytes(), s, key) {
                    let k = s as u8 & req;
                    if k != 0 && (i == 0 || (k & 6) != 0 || !d[..i - 1].contains(&b'.')) {
                        return true;
                    }
                    break;
                }
                j = (j + 1) & mask;
            }
        }
        false
    }
}
#[derive(Default)]
struct FilterIndex {
    table: FilterTable,
    globs: Vec<(usize, Box<[u8]>)>,
    glob_mask: [u64; 4],
    geosites: Vec<(String, CachedGeoSiteBinding)>,
    rulesets: Vec<String>,
}
impl FilterIndex {
    fn build(pats: Vec<String>, geo: &GeoDatabase) -> Self {
        let (mut idx, mut es) = (Self::default(), Vec::new());
        let csv = |v: &mut Vec<String>, s: &str| {
            v.extend(
                s.split(',')
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .map(Into::into),
            )
        };
        for raw in pats {
            let rt = raw.trim();
            if rt
                .get(..9)
                .is_some_and(|p| p.eq_ignore_ascii_case("rule-set:"))
            {
                csv(&mut idx.rulesets, &rt[9..]);
                continue;
            }
            let t = rt.trim_end_matches('.').to_ascii_lowercase();
            if let Some(s) = t.strip_prefix("geosite:") {
                for g in s.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                    let b = CachedGeoSiteBinding::new(g.contains('@'));
                    geo.bind_geosite_into(g, &b);
                    idx.geosites.push((g.into(), b));
                }
                continue;
            }
            let (k, r) = if let Some(r) = t.strip_prefix("+.") {
                (PL, r)
            } else if let Some(r) = t.strip_prefix('.') {
                (DT, r)
            } else if let Some(r) = t.strip_prefix("*.").filter(|x| !x.contains(['*', '?'])) {
                (ST, r)
            } else {
                (EX, t.as_str())
            };
            let rb = r.as_bytes();
            if rb.is_empty() {
                continue;
            }
            if r.contains(['*', '?']) || rb.len() > u16::MAX as usize {
                let pl = if k == EX {
                    r.find(['*', '?']).unwrap_or(rb.len())
                } else {
                    0
                };
                if pl > 0 {
                    idx.glob_mask[(rb[0] >> 6) as usize] |= 1u64 << (rb[0] & 63);
                } else {
                    idx.glob_mask = [u64::MAX; 4];
                }
                idx.globs.push((pl, t.as_bytes().into()));
            } else {
                es.push((r.into(), k));
            }
        }
        idx.table = FilterTable::build(es);
        idx
    }
    #[inline]
    fn matches(
        &self,
        d: &str,
        geo: &GeoDatabase,
        rs: &RwLock<Option<Arc<dyn RuleSetLookup>>>,
    ) -> bool {
        let db = d.as_bytes();
        if self.table.matches(db) {
            return true;
        }
        if db
            .first()
            .is_some_and(|&b| (self.glob_mask[(b >> 6) as usize] & (1u64 << (b & 63))) != 0)
            && self
                .globs
                .iter()
                .any(|(l, p)| db.starts_with(&p[..*l]) && wc_bytes(p, db))
        {
            return true;
        }
        self.geosites
            .iter()
            .any(|(g, b)| geo.match_geosite_bound(g, d, b))
            || (!self.rulesets.is_empty()
                && rs.read().as_ref().is_some_and(|lk| {
                    let m = Metadata::from_target(
                        Network::Tcp,
                        "FakeIP",
                        None,
                        TargetAddr::Domain(d.into(), 0),
                    );
                    self.rulesets
                        .iter()
                        .any(|n| lk.matches_rule_set_pre_dns(n, &m) == Some(true))
                }))
    }
}
#[derive(Default)]
struct FakeIpCfg {
    wl: bool,
    filters: FilterIndex,
    store: Option<PathBuf>,
}
#[inline(always)]
fn try_alloc<U: IpOrd>(
    p: &RwLock<BiLruPool<U>>,
    ep: &AtomicU64,
    h: &str,
    is_current: impl Fn() -> bool,
) -> Option<U> {
    {
        let r = p.read();
        if r.retired {
            return is_current().then_some(r.lo);
        }
        if let Some(&ip) = r.h2i.get(h) {
            if r.mru == Some(ip) || (r.cap >= 1024 && r.i2h.len() * 2 < r.cap) {
                return Some(ip);
            }
        }
    }
    let (ip, ev) = {
        let mut w = p.write();
        if w.retired {
            return is_current().then_some(w.lo);
        }
        w.allocate(h)
    };
    if ev && ep.load(Relaxed) != 0 {
        ep.store(NEXT_EPOCH.fetch_add(1, Relaxed), Release);
    }
    Some(ip)
}
fn lookup_p<U: IpOrd>(p: &RwLock<BiLruPool<U>>, k: U) -> Option<String> {
    {
        let r = p.read();
        if r.mru == Some(k) || (r.cap >= 1024 && r.i2h.len() * 2 < r.cap) || !r.i2h.contains(&k) {
            return r.i2h.peek(&k).map(|s| s.to_string());
        }
    }
    let mut g = p.write();
    let v = g.i2h.get(&k).map(|s| s.to_string());
    if v.is_some() {
        g.mru = Some(k);
    }
    v
}
static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1);
#[derive(Clone, Copy)]
struct TlsV4 {
    ep: u64,
    h: u64,
    len: u8,
    ip: Option<Ipv4Addr>,
    host: [u8; 63],
}
const EMPTY_TLS: TlsV4 = TlsV4 {
    ep: 0,
    h: 0,
    len: 0,
    ip: None,
    host: [0; 63],
};
thread_local! { static TLS_V4: std::cell::RefCell<[TlsV4; 16]> = const { std::cell::RefCell::new([EMPTY_TLS; 16]) }; }
fn fakeip_bounds(v4: Ipv4Net, v6: Option<Ipv6Net>) -> ((u32, u32), (u128, u128)) {
    let b4 = match (
        v4.prefix_len(),
        u32::from(v4.network()),
        u32::from(v4.broadcast()),
    ) {
        (31..=32, b, c) => (b, c),
        (30, b, c) => (b + 1, c - 1),
        (29, b, c) => (b + 2, c - 1),
        (_, b, c) => (b + 4, c - 1),
    };
    let b6 = v6.map_or((0, 0), |n| {
        match (
            n.prefix_len(),
            u128::from(n.network()),
            u128::from(n.broadcast()),
        ) {
            (127..=128, b, c) => (b, c),
            (126, b, c) => (b + 1, c - 1),
            (_, b, c) => (b + 4, b.saturating_add(1_048_575).min(c)),
        }
    });
    (b4, b6)
}
fn fakeip_masks(v4: Ipv4Net, v6: Option<Ipv6Net>) -> (u64, u64) {
    let v4p = ((u32::from(v4.network()) as u64) << 32) | (u32::from(v4.netmask()) as u64);
    let v6f = v6.map_or(0, |n| match n.prefix_len() {
        p @ 1..=56 => (v6_hi(n.network()) & !0xff) | p as u64,
        _ => u64::MAX,
    });
    (v4p, v6f)
}
pub(crate) struct FakeIpGenState {
    on: bool,
    v4: Ipv4Net,
    v6: Option<Ipv6Net>,
    v4p: u64,
    v6f: u64,
    v4_pool: Arc<RwLock<BiLruPool<u32>>>,
    v6_pool: Arc<RwLock<BiLruPool<u128>>>,
}
impl Default for FakeIpGenState {
    fn default() -> Self {
        Self {
            on: false,
            v4: Ipv4Net::default(),
            v6: None,
            v4p: 0,
            v6f: 0,
            v4_pool: Arc::new(RwLock::new(BiLruPool::new(0, 0))),
            v6_pool: Arc::new(RwLock::new(BiLruPool::new(0, 0))),
        }
    }
}
impl FakeIpGenState {
    fn new_empty(on: bool, v4: Ipv4Net, v6: Option<Ipv6Net>) -> Arc<Self> {
        let ((a4, m4), (a6, m6)) = fakeip_bounds(v4, v6);
        let (v4p, v6f) = fakeip_masks(v4, v6);
        Arc::new(Self {
            on,
            v4,
            v6,
            v4p,
            v6f,
            v4_pool: Arc::new(RwLock::new(BiLruPool::new(a4, m4))),
            v6_pool: Arc::new(RwLock::new(BiLruPool::new(a6, m6))),
        })
    }
    #[inline]
    pub(crate) fn is_fake_ip(&self, ip: IpAddr) -> bool {
        if !self.on {
            return false;
        }
        let m = |a| (u32::from(a) & self.v4p as u32) == (self.v4p >> 32) as u32;
        match ip {
            V4(a) => m(a),
            V6(a) => a.to_ipv4_mapped().map_or_else(
                || match self.v6f {
                    0 => false,
                    u64::MAX => self.v6.is_some_and(|n| n.contains(&a)),
                    f => (v6_hi(a) & (!0u64 << (64 - (f & 0xff) as u32))) == (f & !0xff),
                },
                m,
            ),
        }
    }
    pub(crate) fn lookup(&self, ip: IpAddr) -> Option<String> {
        if !self.is_fake_ip(ip) {
            return None;
        }
        match ip {
            V4(a) => lookup_p(&self.v4_pool, u32::from(a)),
            V6(a) => a.to_ipv4_mapped().map_or_else(
                || lookup_p(&self.v6_pool, u128::from(a)),
                |v| lookup_p(&self.v4_pool, u32::from(v)),
            ),
        }
    }
}
fn persist_state(store: Option<&PathBuf>, st: &FakeIpGenState) {
    let Some(p) = store.filter(|_| st.on) else {
        return;
    };
    let (v4, v4_cursor) = st.v4_pool.read().export();
    let (v6, v6_cursor) = st.v6_pool.read().export();
    if let Ok(j) = serde_json::to_string(&PersistedFakeIp {
        v4,
        v6,
        v4_cursor,
        v6_cursor,
    }) {
        let _ = write_bytes_atomic(p, j.as_bytes());
    }
}
pub struct FakeIpPool {
    on: AtomicBool,
    epoch: AtomicU64,
    v4p: AtomicU64,
    v6f: AtomicU64,
    cfg: ArcSwap<FakeIpCfg>,
    geo: Arc<GeoDatabase>,
    rs: RwLock<Option<Arc<dyn RuleSetLookup>>>,
    state: ArcSwap<FakeIpGenState>,
    reload_mu: Mutex<()>,
}
impl FakeIpPool {
    pub fn new(
        on: bool,
        v4: &str,
        v6: Option<&str>,
        md: &str,
        fl: Vec<String>,
        geo: Arc<GeoDatabase>,
        store: Option<PathBuf>,
    ) -> Self {
        let p = Self {
            on: false.into(),
            epoch: 0.into(),
            v4p: 0.into(),
            v6f: 0.into(),
            cfg: Default::default(),
            geo,
            rs: Default::default(),
            state: ArcSwap::from_pointee(FakeIpGenState::default()),
            reload_mu: Mutex::new(()),
        };
        p.reload(on, v4, v6, md, fl, store);
        p
    }
    #[inline]
    pub(crate) fn current_state(&self) -> Arc<FakeIpGenState> {
        self.state.load_full()
    }
    pub(crate) fn build_detached_state(
        on: bool,
        v4_c: &str,
        v6_c: Option<&str>,
    ) -> Arc<FakeIpGenState> {
        let v4: Ipv4Net = v4_c
            .trim()
            .parse()
            .unwrap_or_else(|_| "198.18.0.1/16".parse().unwrap());
        let v6: Option<Ipv6Net> = v6_c.and_then(|s| s.trim().parse().ok());
        FakeIpGenState::new_empty(on, v4, v6)
    }
    fn set_epoch(&self, cacheable: bool) {
        self.epoch.store(
            if cacheable {
                NEXT_EPOCH.fetch_add(1, Relaxed)
            } else {
                0
            },
            Release,
        );
    }
    pub(crate) fn reload_returning_state(
        &self,
        on: bool,
        v4_c: &str,
        v6_c: Option<&str>,
        mode: &str,
        pats: Vec<String>,
        store: Option<PathBuf>,
    ) -> Arc<FakeIpGenState> {
        let _rl = self.reload_mu.lock();
        let v4: Ipv4Net = v4_c
            .trim()
            .parse()
            .unwrap_or_else(|_| "198.18.0.1/16".parse().unwrap());
        let v6: Option<Ipv6Net> = v6_c.and_then(|s| s.trim().parse().ok());
        let (wl, filters, prev_cfg, prev_state) = (
            mode.eq_ignore_ascii_case("whitelist"),
            FilterIndex::build(pats, &self.geo),
            self.cfg.load_full(),
            self.state.load_full(),
        );
        let (v4p, v6f) = fakeip_masks(v4, v6);
        let share_v4 = on && prev_state.on && prev_state.v4 == v4;
        let share_v6 = on && prev_state.on && prev_state.v6 == v6 && v6.is_some();
        let retire_v4 = !share_v4;
        let retire_v6 = !share_v6 && prev_state.v6.is_some();
        let ((a4, m4), (a6, m6)) = fakeip_bounds(v4, v6);
        let persisted = if on && (!share_v4 || (v6.is_some() && !share_v6)) {
            store
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .and_then(|r| serde_json::from_str::<PersistedFakeIp>(&r).ok())
        } else {
            None
        };
        let v4_pool = if share_v4 {
            prev_state.v4_pool.clone()
        } else {
            let mut a = BiLruPool::new(a4, m4);
            if let Some(ref d) = persisted {
                a.load(d.v4.clone(), d.v4_cursor);
            }
            Arc::new(RwLock::new(a))
        };
        let v6_pool = if share_v6 {
            prev_state.v6_pool.clone()
        } else {
            let mut b = BiLruPool::new(a6, m6);
            if v6.is_some() {
                if let Some(ref d) = persisted {
                    b.load(d.v6.clone(), d.v6_cursor);
                }
            }
            Arc::new(RwLock::new(b))
        };
        let cacheable = on
            && v4_pool.read().cap >= 1024
            && filters.geosites.is_empty()
            && filters.rulesets.is_empty();
        let next_state = Arc::new(FakeIpGenState {
            on,
            v4,
            v6,
            v4p,
            v6f,
            v4_pool,
            v6_pool,
        });
        {
            let mut g4 = retire_v4.then(|| prev_state.v4_pool.write());
            let mut g6 = retire_v6.then(|| prev_state.v6_pool.write());
            if let Some(ref mut w) = g4 {
                w.retired = true;
            }
            if let Some(ref mut w) = g6 {
                w.retired = true;
            }
            if !on {
                self.on.store(false, Release);
            }
            self.state.store(next_state.clone());
            self.cfg.store(Arc::new(FakeIpCfg { wl, filters, store }));
            self.v4p.store(v4p, Release);
            self.v6f.store(v6f, Release);
            self.on.store(on, Release);
            self.set_epoch(cacheable);
        }
        if prev_state.on && (retire_v4 || retire_v6) {
            persist_state(prev_cfg.store.as_ref(), &prev_state);
        }
        next_state
    }
    pub fn reload(
        &self,
        on: bool,
        v4_c: &str,
        v6_c: Option<&str>,
        mode: &str,
        pats: Vec<String>,
        store: Option<PathBuf>,
    ) {
        let _ = self.reload_returning_state(on, v4_c, v6_c, mode, pats, store);
    }
    pub fn set_rule_sets(&self, rs: Option<Arc<dyn RuleSetLookup>>) {
        *self.rs.write() = rs;
        if self.epoch.load(Relaxed) != 0 {
            self.set_epoch(true);
        }
    }
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.on.load(Acquire)
    }
    pub fn len(&self) -> usize {
        let st = self.state.load();
        let n4 = st.v4_pool.read().h2i.len();
        let n6 = st.v6_pool.read().h2i.len();
        n4 + n6
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    #[inline]
    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        if !self.on.load(Acquire) {
            return false;
        }
        let m = |a| {
            let p = self.v4p.load(Relaxed);
            (u32::from(a) & p as u32) == (p >> 32) as u32
        };
        match ip {
            V4(a) => m(a),
            V6(a) => a.to_ipv4_mapped().map_or_else(
                || match self.v6f.load(Relaxed) {
                    0 => false,
                    u64::MAX => self.state.load().v6.is_some_and(|n| n.contains(&a)),
                    f => (v6_hi(a) & (!0u64 << (64 - (f & 0xff) as u32))) == (f & !0xff),
                },
                m,
            ),
        }
    }
    #[inline]
    pub(crate) fn should_fake_norm(&self, qn: &str, colon: bool) -> bool {
        if !self.on.load(Acquire) || qn.is_empty() {
            return false;
        }
        if (colon || qn.as_bytes()[0].is_ascii_digit()) && qn.parse::<IpAddr>().is_ok() {
            return false;
        }
        let c = self.cfg.load();
        c.filters.matches(qn, &self.geo, &self.rs) == c.wl
    }
    #[inline(always)]
    pub(crate) fn current_epoch(&self) -> u64 {
        self.epoch.load(Acquire)
    }
    #[inline(always)]
    pub(crate) fn probe_tls_v4(&self, qn: &str, h: u64) -> Option<Option<Ipv4Addr>> {
        let (ep, b) = (self.epoch.load(Acquire), qn.as_bytes());
        if ep == 0 || b.len() > 63 {
            return None;
        }
        TLS_V4.with(|t| {
            let s = &t.borrow()[(h as usize) & 15];
            (s.ep == ep && s.h == h && s.len as usize == b.len() && &s.host[..b.len()] == b)
                .then_some(s.ip)
        })
    }
    #[inline]
    pub(crate) fn store_tls_v4(&self, ep: u64, qn: &str, h: u64, ip: Option<Ipv4Addr>) {
        let b = qn.as_bytes();
        if ep != 0 && b.len() <= 63 && self.epoch.load(Acquire) == ep {
            TLS_V4.with(|t| {
                let s = &mut t.borrow_mut()[(h as usize) & 15];
                s.ep = ep;
                s.h = h;
                s.len = b.len() as u8;
                s.ip = ip;
                s.host[..b.len()].copy_from_slice(b);
            });
        }
    }
    pub fn should_fake(&self, d: &str) -> bool {
        self.on.load(Acquire) && norm(d, |s| self.should_fake_norm(s, s.contains(':')))
    }
    #[inline]
    pub(crate) fn allocate_v4_norm(&self, q: &str) -> Ipv4Addr {
        loop {
            let st = self.state.load();
            if let Some(ip) = try_alloc(&st.v4_pool, &self.epoch, q, || {
                Arc::ptr_eq(&st, &self.state.load())
            }) {
                return ip.into();
            }
        }
    }
    pub fn allocate_v4(&self, d: &str) -> Ipv4Addr {
        norm(d, |h| self.allocate_v4_norm(h))
    }
    #[inline]
    pub(crate) fn allocate_v6_norm(&self, q: &str) -> Option<Ipv6Addr> {
        loop {
            if self.v6f.load(Acquire) == 0 {
                return None;
            }
            let st = self.state.load();
            st.v6?;
            if let Some(ip) = try_alloc(&st.v6_pool, &self.epoch, q, || {
                Arc::ptr_eq(&st, &self.state.load())
            }) {
                return Some(ip.into());
            }
        }
    }
    pub fn allocate_v6(&self, d: &str) -> Option<Ipv6Addr> {
        norm(d, |h| self.allocate_v6_norm(h))
    }
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        self.state.load().lookup(ip)
    }
    pub fn flush(&self) {
        let _rl = self.reload_mu.lock();
        let cur = self.state.load();
        cur.v4_pool.write().clear();
        cur.v6_pool.write().clear();
        if self.epoch.load(Relaxed) != 0 {
            self.set_epoch(true);
        }
        if let Some(ref p) = self.cfg.load().store {
            let _ = std::fs::remove_file(p);
        }
    }
    pub fn persist(&self) {
        let c = self.cfg.load();
        let st = self.current_state();
        persist_state(c.store.as_ref(), &st);
    }
}
#[inline]
fn norm<R>(r: &str, f: impl FnOnce(&str) -> R) -> R {
    let hl = HostLower::from_raw(r);
    f(hl.as_str())
}
pub fn wildcard_domain_match(pat: &str, dom: &str) -> bool {
    norm(pat, |p| norm(dom, |d| wc_bytes(p.as_bytes(), d.as_bytes())))
}
#[inline]
fn wc_bytes(p: &[u8], d: &[u8]) -> bool {
    if p.is_empty() || d.is_empty() {
        return false;
    }
    if let Some((sub, r)) = p
        .strip_prefix(b"+.")
        .map(|r| (false, r))
        .or_else(|| p.strip_prefix(b".").map(|r| (true, r)))
    {
        if r.is_empty() {
            return false;
        }
        if !r.iter().any(|&c| c == b'*' || c == b'?') {
            let (dl, rl) = (d.len(), r.len());
            return if dl < rl {
                false
            } else if dl == rl {
                !sub && d == r
            } else {
                d[dl - rl - 1] == b'.' && &d[dl - rl..] == r
            };
        }
        return (!sub && labels_wc(false, r, d)) || labels_wc(true, r, d);
    }
    if p.iter().any(|&c| c == b'*' || c == b'?') {
        labels_wc(false, p, d)
    } else {
        p == d
    }
}
fn labels_wc_slices(pre: bool, p: &[u8], dl: &[&[u8]], dp: &mut [bool]) -> bool {
    let n = dl.len();
    dp[0] = true;
    for pl in pre
        .then_some(&b"**"[..])
        .into_iter()
        .chain(p.split(|&c| c == b'.'))
    {
        if pl == b"**" {
            let mut s = false;
            for x in &mut dp[..=n] {
                s |= std::mem::replace(x, s);
            }
        } else {
            for j in (1..=n).rev() {
                dp[j] = dp[j - 1] && label_glob(pl, dl[j - 1]);
            }
            dp[0] = false;
        }
    }
    dp[n]
}
fn labels_wc(pre: bool, p: &[u8], d: &[u8]) -> bool {
    let mut stack = [&[][..]; 128];
    let mut n = 0usize;
    let mut overflow = false;
    for seg in d.split(|&c| c == b'.') {
        if n < stack.len() {
            stack[n] = seg;
            n += 1;
        } else {
            overflow = true;
            break;
        }
    }
    if !overflow {
        let mut dp = [false; 129];
        return labels_wc_slices(pre, p, &stack[..n], &mut dp[..=n]);
    }
    let dl: Vec<_> = d.split(|&c| c == b'.').collect();
    let mut dp = vec![false; dl.len() + 1];
    labels_wc_slices(pre, p, &dl, &mut dp)
}
fn label_glob(p: &[u8], t: &[u8]) -> bool {
    let (mut pi, mut ti, mut sp, mut st) = (0, 0, None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            sp = Some(pi);
            pi += 1;
            st = ti;
        } else if let Some(s) = sp {
            pi = s + 1;
            st += 1;
            ti = st;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}
