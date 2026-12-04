use crate::common::{write_bytes_atomic, Metadata, Network, TargetAddr};
use crate::{geodata::GeoDatabase, rules::RuleSetLookup};
use arc_swap::ArcSwap;
use ipnet::{Ipv4Net, Ipv6Net};
use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::{hash::Hash, net::{IpAddr, Ipv4Addr, Ipv6Addr}, path::PathBuf, sync::{atomic::{AtomicBool, AtomicU64, Ordering}, Arc}};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FakeIpFilterMode { Blacklist, Whitelist }

#[derive(Debug, Serialize, Deserialize, Default)]
struct PersistedFakeIp {
    v4: Vec<(String, Ipv4Addr)>, v6: Vec<(String, Ipv6Addr)>,
    #[serde(default)] v4_cursor: Option<Ipv4Addr>, #[serde(default)] v6_cursor: Option<Ipv6Addr>,
}

trait IpOrd: Copy + Eq + Hash + Ord { fn inc(self) -> Self; fn span(a: Self, b: Self) -> usize; }
impl IpOrd for u32 {
    #[inline] fn inc(self) -> Self { self.saturating_add(1) }
    #[inline] fn span(a: Self, b: Self) -> usize { ((b - a) as usize).saturating_add(1).max(1) }
}
impl IpOrd for u128 {
    #[inline] fn inc(self) -> Self { self.saturating_add(1) }
    #[inline] fn span(a: Self, b: Self) -> usize {
        usize::try_from(b - a).unwrap_or(usize::MAX).saturating_add(1).max(1)
    }
}
struct BiLruPool<U: IpOrd> {
    cursor: U, min: U, max: U, cap: usize,
    host_to_ip: HashMap<String, U>, ip_to_host: LruCache<U, String>,
}
impl<U: IpOrd> BiLruPool<U> {
    fn new(min: U, max: U) -> Self {
        let (host_to_ip, ip_to_host) = (HashMap::new(), LruCache::unbounded());
        Self { cursor: min, min, max, cap: U::span(min, max), host_to_ip, ip_to_host }
    }
    fn bind(&mut self, host: String, ip: U) {
        if let Some(ph) = self.ip_to_host.put(ip, host.clone()).filter(|h| h != &host) {
            if self.host_to_ip.get(&ph) == Some(&ip) { self.host_to_ip.remove(&ph); }
        }
        if let Some(p) = self.host_to_ip.insert(host, ip).filter(|&p| p != ip) {
            self.ip_to_host.pop(&p);
        }
    }
    fn load_persisted<A: Copy>(
        &mut self, entries: impl IntoIterator<Item = (String, A)>,
        to_u: impl Fn(A) -> U, contains: impl Fn(A) -> bool, saved_cursor: Option<A>,
    ) {
        for (raw_h, addr) in entries {
            let (h, v) = (raw_h.trim().trim_end_matches('.').to_ascii_lowercase(), to_u(addr));
            if h.is_empty() || !contains(addr) || v < self.min || v > self.max { continue; }
            self.bind(h, v);
            let next = if v >= self.max { self.min } else { v.inc() };
            if next > self.cursor { self.cursor = next; }
        }
        if let Some(c) = saved_cursor.map(to_u).filter(|&c| c >= self.min && c <= self.max) {
            self.cursor = c;
        }
    }
    fn allocate(&mut self, host: &str) -> U {
        if let Some(&ip) = self.host_to_ip.get(host) { self.ip_to_host.promote(&ip); return ip; }
        let ip = if self.ip_to_host.len() >= self.cap {
            self.ip_to_host.pop_lru().map_or(self.min, |(lru_ip, old_h)| {
                if self.host_to_ip.get(&old_h) == Some(&lru_ip) { self.host_to_ip.remove(&old_h); }
                lru_ip
            })
        } else {
            if self.cursor > self.max || self.cursor < self.min { self.cursor = self.min; }
            let mut chosen = self.cursor;
            for _ in 0..self.cap {
                let c = self.cursor;
                self.cursor = if self.cursor >= self.max { self.min } else { self.cursor.inc() };
                if !self.ip_to_host.contains(&c) { chosen = c; break; }
            }
            chosen
        };
        self.bind(host.into(), ip);
        ip
    }
    fn lookup(&mut self, ip: U) -> Option<String> { self.ip_to_host.get(&ip).cloned() }
    fn clear(&mut self) { self.host_to_ip.clear(); self.ip_to_host.clear(); self.cursor = self.min; }
    fn export<A>(&self, f: impl Fn(U) -> A) -> (Vec<(String, A)>, Option<A>) {
        // LRU -> MRU order so reload restores exact recency ordering.
        (self.ip_to_host.iter().rev().map(|(&ip, h)| (h.clone(), f(ip))).collect(), Some(f(self.cursor)))
    }
}

struct GlobFilter { pre: Box<[u8]>, suf: Box<[u8]>, pat: Box<[u8]> }
#[derive(Default)]
struct FilterIndex {
    exact: HashSet<String>, plus: HashSet<String>, dot: HashSet<String>, star: HashSet<String>,
    globs: Vec<GlobFilter>, geosites: Vec<String>, rulesets: Vec<String>,
}
impl FilterIndex {
    fn build(patterns: Vec<String>) -> Self {
        let mut idx = Self::default();
        for raw in patterns {
            let t = raw.trim().to_ascii_lowercase();
            if let Some((s, dst)) = t.strip_prefix("geosite:").map(|s| (s, &mut idx.geosites))
                .or_else(|| t.strip_prefix("rule-set:").map(|s| (s, &mut idx.rulesets)))
            {
                dst.extend(s.split(',').map(str::trim).filter(|x| !x.is_empty()).map(Into::into));
                continue;
            }
            let p = t.trim_end_matches('.');
            if p.is_empty() { continue; }
            let (set, root) = if let Some(r) = p.strip_prefix("+.") { (&mut idx.plus, r) }
            else if let Some(r) = p.strip_prefix('.') { (&mut idx.dot, r) }
            else if let Some(r) = p.strip_prefix("*.") {
                if !r.is_empty() && !has_glob(r.as_bytes()) { idx.star.insert(r.into()); continue; }
                (&mut idx.exact, p)
            } else { (&mut idx.exact, p) };
            if !root.is_empty() {
                if has_glob(root.as_bytes()) {
                    let pb = p.as_bytes();
                    let body = pb.strip_prefix(b"+.").or_else(|| pb.strip_prefix(b".")).unwrap_or(pb);
                    let pre = if body.len() == pb.len() {
                        &pb[..pb.iter().position(|&c| c == b'*' || c == b'?').unwrap_or(pb.len())]
                    } else { &[][..] };
                    let suf = body.iter().rposition(|&c| c == b'*' || c == b'?').map_or(&[][..], |i| &body[i + 1..]);
                    idx.globs.push(GlobFilter { pre: pre.into(), suf: suf.into(), pat: pb.into() });
                } else { set.insert(root.into()); }
            }
        }
        idx
    }
    fn matches(&self, d: &str, geo: &GeoDatabase, rs: &RwLock<Option<Arc<dyn RuleSetLookup>>>) -> bool {
        if self.exact.contains(d) || self.plus.contains(d) { return true; }
        if !self.star.is_empty() && d.split_once('.').is_some_and(|(_, r)| self.star.contains(r)) { return true; }
        if (!self.plus.is_empty() || !self.dot.is_empty()) && d.as_bytes().iter().enumerate()
            .any(|(i, &b)| b == b'.' && (self.plus.contains(&d[i + 1..]) || self.dot.contains(&d[i + 1..])))
        { return true; }
        let db = d.as_bytes();
        if self.globs.iter().any(|g| {
            db.starts_with(&g.pre) && db.ends_with(&g.suf) && wildcard_bytes_match(&g.pat, db)
        }) || self.geosites.iter().any(|gs| geo.match_geosite(gs, d))
        { return true; }
        if self.rulesets.is_empty() { return false; }
        rs.read().as_ref().is_some_and(|lk| {
            let m = Metadata::from_target(Network::Tcp, "FakeIP", None, TargetAddr::Domain(d.into(), 0));
            self.rulesets.iter().any(|n| lk.matches_rule_set_pre_dns(n, &m) == Some(true))
        })
    }
}

#[inline] fn pack_v4(net: Ipv4Net) -> u64 { ((u32::from(net.network()) as u64) << 32) | (u32::from(net.netmask()) as u64) }
#[inline] fn match_v4_packed(packed: u64, v4: Ipv4Addr) -> bool { (u32::from(v4) & (packed as u32)) == ((packed >> 32) as u32) }
#[inline] fn pack_v6(net: Option<Ipv6Net>) -> u64 {
    match net {
        None => 0,
        Some(n6) => match n6.prefix_len() {
            plen @ 1..=56 => (u64::from_be_bytes(n6.network().octets()[..8].try_into().unwrap()) & !0xff) | (plen as u64),
            _ => u64::MAX,
        },
    }
}

struct FakeIpCfg {
    enabled: bool, v4_net: Ipv4Net, v6_net: Option<Ipv6Net>,
    filter_mode: FakeIpFilterMode, filters: FilterIndex, store_path: Option<PathBuf>,
}

pub struct FakeIpPool {
    enabled: AtomicBool, v4_packed: AtomicU64, v6_fast: AtomicU64,
    cfg: ArcSwap<FakeIpCfg>, geo: Arc<GeoDatabase>, rule_sets: RwLock<Option<Arc<dyn RuleSetLookup>>>,
    v4: Mutex<BiLruPool<u32>>, v6: Mutex<BiLruPool<u128>>,
}
impl FakeIpPool {
    pub fn new(
        enabled: bool, v4_cidr: &str, v6_cidr: Option<&str>, filter_mode: &str,
        filter_patterns: Vec<String>, geo: Arc<GeoDatabase>, store_path: Option<PathBuf>,
    ) -> Self {
        let idle = FakeIpCfg {
            enabled: false, v4_net: Ipv4Net::default(), v6_net: None,
            filter_mode: FakeIpFilterMode::Blacklist, filters: FilterIndex::default(), store_path: None,
        };
        let pool = Self {
            enabled: AtomicBool::new(false), v4_packed: AtomicU64::new(0), v6_fast: AtomicU64::new(0),
            cfg: ArcSwap::from_pointee(idle), geo, rule_sets: RwLock::new(None),
            v4: Mutex::new(BiLruPool::new(0, 0)), v6: Mutex::new(BiLruPool::new(0, 0)),
        };
        pool.reload(enabled, v4_cidr, v6_cidr, filter_mode, filter_patterns, store_path);
        pool
    }
    /// Hot-swaps settings; pools are rebuilt (restoring persisted mappings) only when enablement or ranges change.
    pub fn reload(
        &self, enabled: bool, v4_cidr: &str, v6_cidr: Option<&str>, filter_mode: &str,
        filter_patterns: Vec<String>, store_path: Option<PathBuf>,
    ) {
        let v4_net: Ipv4Net = v4_cidr.trim().parse().unwrap_or_else(|_| "198.18.0.1/16".parse().unwrap());
        let v6_net: Option<Ipv6Net> = v6_cidr.and_then(|s| s.trim().parse().ok());
        let prev = self.cfg.load_full();
        if !enabled || !prev.enabled || prev.v4_net != v4_net || prev.v6_net != v6_net {
            self.persist();
            if !enabled { self.enabled.store(false, Ordering::Release); }
            let (b4, bc4) = (u32::from(v4_net.network()), u32::from(v4_net.broadcast()));
            let (v4_min, v4_max) = match v4_net.prefix_len() {
                31..=32 => (b4, bc4), 30 => (b4.saturating_add(1), bc4.saturating_sub(1)),
                29 => (b4.saturating_add(2), bc4.saturating_sub(1)),
                _ => { let mx = bc4.saturating_sub(1); (b4.saturating_add(4).min(mx), mx) }
            };
            let (v6_min, v6_max) = v6_net.map_or((0, 0), |n6| {
                let (b, bc) = (u128::from(n6.network()), u128::from(n6.broadcast()));
                match n6.prefix_len() {
                    127..=128 => (b, bc), 126 => (b.saturating_add(1), bc.saturating_sub(1)),
                    _ => { let top = b.saturating_add(1_048_575).min(bc); (b.saturating_add(4).min(top), top) }
                }
            });
            let (mut v4_pool, mut v6_pool) = (BiLruPool::new(v4_min, v4_max), BiLruPool::new(v6_min, v6_max));
            if let Some(saved) = store_path.as_ref().filter(|_| enabled).and_then(|p| std::fs::read_to_string(p).ok())
                .and_then(|raw| serde_json::from_str::<PersistedFakeIp>(&raw).ok())
            {
                v4_pool.load_persisted(saved.v4, u32::from, |ip| v4_net.contains(&ip), saved.v4_cursor);
                if let Some(n6) = v6_net {
                    v6_pool.load_persisted(saved.v6, u128::from, |ip| n6.contains(&ip), saved.v6_cursor);
                }
            }
            (*self.v4.lock(), *self.v6.lock()) = (v4_pool, v6_pool);
        }
        let filter_mode = if filter_mode.eq_ignore_ascii_case("whitelist") { FakeIpFilterMode::Whitelist }
        else { FakeIpFilterMode::Blacklist };
        self.cfg.store(Arc::new(FakeIpCfg {
            enabled, v4_net, v6_net, filter_mode, filters: FilterIndex::build(filter_patterns), store_path,
        }));
        self.v4_packed.store(pack_v4(v4_net), Ordering::Release);
        self.v6_fast.store(pack_v6(v6_net), Ordering::Release);
        self.enabled.store(enabled, Ordering::Release);
    }
    pub fn set_rule_sets(&self, rs: Option<Arc<dyn RuleSetLookup>>) { *self.rule_sets.write() = rs; }
    #[inline] pub fn is_enabled(&self) -> bool { self.enabled.load(Ordering::Acquire) }
    pub fn len(&self) -> usize { self.v4.lock().host_to_ip.len() + self.v6.lock().host_to_ip.len() }
    #[inline]
    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        if !self.enabled.load(Ordering::Acquire) { return false; }
        match ip {
            IpAddr::V4(v4) => match_v4_packed(self.v4_packed.load(Ordering::Relaxed), v4),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => match_v4_packed(self.v4_packed.load(Ordering::Relaxed), v4),
                None => match self.v6_fast.load(Ordering::Relaxed) {
                    0 => false,
                    u64::MAX => self.cfg.load().v6_net.is_some_and(|n| n.contains(&v6)),
                    f => {
                        let mask = !0u64 << (64 - ((f & 0xff) as u32));
                        (u64::from_be_bytes(v6.octets()[..8].try_into().unwrap()) & mask) == (f & !0xff)
                    }
                },
            },
        }
    }
    pub fn should_fake(&self, domain: &str) -> bool {
        if !self.enabled.load(Ordering::Acquire) { return false; }
        let c = self.cfg.load();
        c.enabled && with_norm(domain, |d| {
            !d.is_empty() && !is_ip_literal(d)
                && (c.filters.matches(d, &self.geo, &self.rule_sets)
                    == (c.filter_mode == FakeIpFilterMode::Whitelist))
        })
    }
    pub fn allocate_v4(&self, d: &str) -> Ipv4Addr {
        with_norm(d, |h| Ipv4Addr::from(self.v4.lock().allocate(h)))
    }
    pub fn allocate_v6(&self, d: &str) -> Option<Ipv6Addr> {
        (self.v6_fast.load(Ordering::Acquire) != 0).then(|| with_norm(d, |h| Ipv6Addr::from(self.v6.lock().allocate(h))))
    }
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        if !self.is_fake_ip(ip) { return None; }
        match ip {
            IpAddr::V4(v4) => self.v4.lock().lookup(u32::from(v4)),
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
                || self.v6.lock().lookup(u128::from(v6)), |v4| self.v4.lock().lookup(u32::from(v4)),
            ),
        }
    }
    pub fn flush(&self) {
        self.v4.lock().clear(); self.v6.lock().clear();
        if let Some(ref p) = self.cfg.load().store_path { let _ = std::fs::remove_file(p); }
    }
    pub fn persist(&self) {
        let c = self.cfg.load();
        let Some(p) = c.store_path.as_ref().filter(|_| c.enabled) else { return; };
        let ((v4, v4_cursor), (v6, v6_cursor)) =
            (self.v4.lock().export(Ipv4Addr::from), self.v6.lock().export(Ipv6Addr::from));
        if let Ok(j) = serde_json::to_string(&PersistedFakeIp { v4, v6, v4_cursor, v6_cursor }) {
            let _ = write_bytes_atomic(p, j.as_bytes());
        }
    }
}
#[inline]
fn is_ip_literal(d: &str) -> bool {
    let b = d.as_bytes();
    !b.is_empty() && (b.contains(&b':') || b.iter().all(|c| c.is_ascii_digit() || *c == b'.'))
        && d.parse::<IpAddr>().is_ok()
}
#[inline] fn has_glob(b: &[u8]) -> bool { b.iter().any(|&c| c == b'*' || c == b'?') }
#[inline] fn ends_with_dot_root(d: &[u8], r: &[u8]) -> bool {
    d.len() > r.len() && d[d.len() - r.len() - 1] == b'.' && &d[d.len() - r.len()..] == r
}
#[inline] fn with_norm<R>(raw: &str, f: impl FnOnce(&str) -> R) -> R {
    let s = raw.trim().trim_end_matches('.');
    if !s.bytes().any(|b| b.is_ascii_uppercase()) { return f(s); }
    let mut buf = [0u8; 256];
    if s.len() <= buf.len() {
        for (dst, &src) in buf.iter_mut().zip(s.as_bytes()) { *dst = src.to_ascii_lowercase(); }
        f(std::str::from_utf8(&buf[..s.len()]).unwrap_or(""))
    } else { f(&s.to_ascii_lowercase()) }
}
/// Supports `+.example.com`, `.example.com`, `**.example.com`, `*.example.com`, intra-label `*`/`?`, exact.
pub fn wildcard_domain_match(pattern: &str, domain: &str) -> bool {
    with_norm(pattern, |p| with_norm(domain, |d| wildcard_bytes_match(p.as_bytes(), d.as_bytes())))
}
fn wildcard_bytes_match(p: &[u8], d: &[u8]) -> bool {
    if p.is_empty() || d.is_empty() { return false; }
    let (sub_only, root) = if let Some(r) = p.strip_prefix(b"+.") { (false, Some(r)) }
    else if let Some(r) = p.strip_prefix(b".") { (true, Some(r)) } else { (false, None) };
    if let Some(r) = root {
        if r.is_empty() { return false; }
        if !has_glob(r) { return (!sub_only && d == r) || ends_with_dot_root(d, r); }
        return (!sub_only && labels_wildcard_match(false, r, d)) || labels_wildcard_match(true, r, d);
    }
    if !has_glob(p) { return p == d; }
    labels_wildcard_match(false, p, d)
}
fn labels_wildcard_match(prepend_star: bool, p: &[u8], d: &[u8]) -> bool {
    let (mut sd, mut dn, mut vd, mut sdp, mut vdp) =
        ([b"".as_slice(); 64], 0usize, Vec::new(), [false; 65], Vec::new());
    for lbl in d.split(|&c| c == b'.') {
        if dn < 64 { sd[dn] = lbl; dn += 1; } else { vd = d.split(|&c| c == b'.').collect(); break; }
    }
    let dl: &[&[u8]] = if vd.is_empty() { &sd[..dn] } else { &vd };
    let n = dl.len();
    let dp: &mut [bool] = if n <= 64 { &mut sdp[..=n] } else { vdp.resize(n + 1, false); &mut vdp };
    dp[0] = true;
    let step = |pl: &[u8], dp: &mut [bool]| {
        if pl == b"**" {
            let mut seen = dp[0]; dp[0] = false;
            for j in 1..=n { let old = dp[j]; dp[j] = seen; seen |= old; }
        } else {
            for j in (1..=n).rev() { dp[j] = dp[j - 1] && label_glob_match(pl, dl[j - 1]); }
            dp[0] = false;
        }
    };
    if prepend_star { step(b"**", dp); }
    for pl in p.split(|&c| c == b'.') { step(pl, dp); }
    dp[n]
}
fn label_glob_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti, mut sp, mut st) = (0usize, 0usize, None, 0usize);
    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == text[ti]) { pi += 1; ti += 1; }
        else if pi < pat.len() && pat[pi] == b'*' { sp = Some(pi); pi += 1; st = ti; }
        else if let Some(s) = sp { pi = s + 1; st += 1; ti = st; } else { return false; }
    }
    while pi < pat.len() && pat[pi] == b'*' { pi += 1; }
    pi == pat.len()
}
