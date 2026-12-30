use crate::common::{wc_bytes, HostLower, Network};
use crate::dns::fakeip::{rhash_step, wildcard_domain_match, FakeIpPool, H_SEED};
use crate::{
    config::{DnsConfig, StringOrVec},
    geodata::{CachedGeoIpBinding, CachedGeoSiteBinding, GeoDatabase},
};
use hickory_proto::op::ResponseCode::{self as RC, *};
use ipnet::IpNet;
use std::net::{
    IpAddr::{self},
    Ipv6Addr,
};
use std::sync::Arc;
use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet},
};
use std::{path::PathBuf, time::Instant};

#[derive(Debug, Clone)]
pub enum UpstreamKind {
    System,
    Udp(String, u16),
    Tcp(String, u16),
    Tls {
        host: String,
        port: u16,
        sni: String,
        skip_cert_verify: bool,
    },
    Doh {
        url: String,
        host: String,
        port: u16,
        path: String,
        sni: String,
        skip_cert_verify: bool,
        prefer_h3: bool,
        force_h3: bool,
    },
    Doq {
        host: String,
        port: u16,
        sni: String,
        skip_cert_verify: bool,
    },
}
use UpstreamKind as UK;
pub(super) type Spec = DnsServerSpec;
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
            UK::Udp(h, p)
            | UK::Doq {
                host: h, port: p, ..
            } => Some((Network::Udp, h, *p)),
            UK::Doh {
                host: h,
                port: p,
                force_h3,
                ..
            } => Some((
                if *force_h3 {
                    Network::Udp
                } else {
                    Network::Tcp
                },
                h,
                *p,
            )),
            UK::Tcp(h, p)
            | UK::Tls {
                host: h, port: p, ..
            } => Some((Network::Tcp, h, *p)),
        }
    }
    pub fn parse(raw: &str) -> Option<Self> {
        Self::parse_with_prefer_h3(raw, false)
    }
    pub fn parse_with_prefer_h3(raw: &str, default_prefer_h3: bool) -> Option<Self> {
        let t = raw.trim();
        if t.is_empty() {
            return None;
        }
        let (a, f) = t
            .split_once('#')
            .map_or((t, None), |(a, f)| (a.trim(), Some(f.trim())));
        let mut detour: Option<String> = None;
        let mut sni_override: Option<String> = None;
        let mut skip_cert_verify = false;
        let mut h3_override: Option<bool> = None;
        if let Some(frag) = f {
            for part in frag.split('&').map(str::trim).filter(|s| !s.is_empty()) {
                if let Some((k, v)) = part.split_once('=') {
                    let (kl, vt) = (k.trim().to_ascii_lowercase(), v.trim());
                    let vb = matches!(
                        vt.to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    );
                    match kl.as_str() {
                        "sni" | "servername" => {
                            let clean = strip_b(vt);
                            if !clean.is_empty() {
                                sni_override = Some(clean.into());
                            }
                        }
                        "skip-cert-verify" | "skip_cert_verify" | "insecure" => {
                            skip_cert_verify = vb;
                        }
                        "h3" | "http3" => {
                            h3_override = Some(vb);
                        }
                        _ => {}
                    }
                } else if detour.is_none() {
                    detour = Some(part.into());
                }
            }
        }
        let (sc, r) = a
            .split_once("://")
            .unwrap_or(if a.eq_ignore_ascii_case("system") {
                ("dhcp", "")
            } else {
                ("udp", a)
            });
        let sc_low = sc.to_ascii_lowercase();
        let kind = match sc_low.as_str() {
            "dhcp" => UK::System,
            "https" | "doh" | "h3" | "doh3" | "http3" => {
                let norm_url = if sc_low == "https" {
                    a.to_string()
                } else {
                    format!("https://{r}")
                };
                let u = url::Url::parse(&norm_url).ok()?;
                let mut path: String = match u.path() {
                    "" | "/" => "/dns-query",
                    p => p,
                }
                .into();
                if let Some(q) = u.query() {
                    path.push('?');
                    path.push_str(q);
                }
                let host: String = strip_b(u.host_str()?).into();
                let force_h3 = matches!(sc_low.as_str(), "h3" | "doh3" | "http3");
                let prefer_h3 = force_h3 || h3_override.unwrap_or(default_prefer_h3);
                UK::Doh {
                    url: norm_url,
                    sni: sni_override.unwrap_or_else(|| host.clone()),
                    host,
                    port: u.port().unwrap_or(443),
                    path,
                    skip_cert_verify,
                    prefer_h3,
                    force_h3,
                }
            }
            "tls" | "dot" => {
                let (h, p) = split_hp(r, 853)?;
                UK::Tls {
                    sni: sni_override.unwrap_or_else(|| h.clone()),
                    host: h,
                    port: p,
                    skip_cert_verify,
                }
            }
            "quic" | "doq" => {
                let (h, p) = split_hp(r, 853)?;
                UK::Doq {
                    sni: sni_override.unwrap_or_else(|| h.clone()),
                    host: h,
                    port: p,
                    skip_cert_verify,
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
pub(super) fn strip_b(s: &str) -> &str {
    s.trim().trim_start_matches('[').trim_end_matches(']')
}
#[inline]
pub(super) fn norm_dom(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}
#[inline]
pub(super) fn ms_since(t: Instant) -> u64 {
    t.elapsed().as_millis() as u64
}
#[inline]
pub(super) fn auth_rc(rc: RC) -> bool {
    matches!(rc, NoError | NXDomain)
}
#[inline]
pub(super) fn strip_ci<'a>(s: &'a str, p: &str) -> Option<&'a str> {
    s.get(..p.len())
        .is_some_and(|x| x.eq_ignore_ascii_case(p))
        .then(|| s[p.len()..].trim())
}
pub(super) fn split_hp(raw: &str, def: u16) -> Option<(String, u16)> {
    let s = raw.trim().split('/').next().unwrap_or("").trim();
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Sc {
    Std,
    Dir,
    Proxy,
    Boot(u8),
}
pub(super) type CnameVia = Option<(&'static str, String)>;
pub(super) type QOut = (Vec<IpAddr>, RC, Option<u32>, CnameVia);
const POL_EX: u8 = 1;
const POL_PL: u8 = 2;
const POL_DT: u8 = 4;
const POL_ST: u8 = 8;

#[inline(always)]
fn pol_bloom_bit(fh: u64) -> (usize, u64) {
    (
        ((fh >> 24) & 3) as usize,
        (1u64 << (fh & 63)) | (1u64 << ((fh >> 6) & 63)),
    )
}

#[derive(Clone, Copy)]
struct PolicySlot {
    off: u32,
    len: u16,
    exact: u32,
    plus: u32,
    dot: u32,
    star: u32,
}
impl Default for PolicySlot {
    fn default() -> Self {
        Self {
            off: 0,
            len: 0,
            exact: u32::MAX,
            plus: u32::MAX,
            dot: u32::MAX,
            star: u32::MAX,
        }
    }
}

#[derive(Default)]
pub(super) struct PolicyTable {
    arena: String,
    slots: Vec<PolicySlot>,
    bloom: [u64; 4],
}
impl PolicyTable {
    fn build(es: Vec<(String, u8, u32)>) -> Self {
        if es.is_empty() {
            return Self::default();
        }
        let cap = (es.len() * 2).next_power_of_two().max(16);
        let mask = cap - 1;
        let mut slots = vec![PolicySlot::default(); cap];
        let mut bloom = [0u64; 4];
        let mut arena = String::new();
        for (p, kind, pol_idx) in es {
            let pb = p.as_bytes();
            let h = pb.iter().rev().fold(H_SEED, |acc, &b| rhash_step(acc, b));
            let fh = h ^ (h >> 32);
            let (bw, bm) = pol_bloom_bit(fh);
            bloom[bw] |= bm;
            let mut i = ((fh >> 12) as usize) & mask;
            while slots[i].len != 0 {
                let o = slots[i].off as usize;
                let l = slots[i].len as usize;
                if l == pb.len() && &arena.as_bytes()[o..o + l] == pb {
                    break;
                }
                i = (i + 1) & mask;
            }
            if slots[i].len == 0 {
                slots[i].off = arena.len() as u32;
                slots[i].len = pb.len() as u16;
                arena.push_str(&p);
            }
            match kind {
                POL_EX => slots[i].exact = slots[i].exact.min(pol_idx),
                POL_PL => slots[i].plus = slots[i].plus.min(pol_idx),
                POL_DT => slots[i].dot = slots[i].dot.min(pol_idx),
                POL_ST => slots[i].star = slots[i].star.min(pol_idx),
                _ => {}
            }
        }
        Self {
            arena,
            slots,
            bloom,
        }
    }

    #[inline(always)]
    pub(super) fn lookup(&self, d: &[u8]) -> u32 {
        if self.slots.is_empty() {
            return u32::MAX;
        }
        let mask = self.slots.len() - 1;
        let arena = self.arena.as_bytes();
        let mut h = H_SEED;
        let mut i = d.len();
        let mut best = u32::MAX;
        while i > 0 {
            i -= 1;
            h = rhash_step(h, d[i]);
            if i != 0 && d[i - 1] != b'.' {
                continue;
            }
            let fh = h ^ (h >> 32);
            let (bw, bm) = pol_bloom_bit(fh);
            if (self.bloom[bw] & bm) != bm {
                continue;
            }
            let key = &d[i..];
            let mut j = ((fh >> 12) as usize) & mask;
            loop {
                let s = self.slots[j];
                if s.len == 0 {
                    break;
                }
                let o = s.off as usize;
                let l = s.len as usize;
                if l == key.len() && &arena[o..o + l] == key {
                    if i == 0 {
                        best = best.min(s.exact).min(s.plus);
                    } else {
                        best = best.min(s.plus).min(s.dot);
                        if s.star < best && !d[..i - 1].contains(&b'.') {
                            best = s.star;
                        }
                    }
                    break;
                }
                j = (j + 1) & mask;
            }
        }
        best
    }

    #[inline(always)]
    pub(super) fn matches(&self, d: &[u8]) -> bool {
        if self.slots.is_empty() {
            return false;
        }
        let mask = self.slots.len() - 1;
        let arena = self.arena.as_bytes();
        let mut h = H_SEED;
        let mut i = d.len();
        while i > 0 {
            i -= 1;
            h = rhash_step(h, d[i]);
            if i != 0 && d[i - 1] != b'.' {
                continue;
            }
            let fh = h ^ (h >> 32);
            let (bw, bm) = pol_bloom_bit(fh);
            if (self.bloom[bw] & bm) != bm {
                continue;
            }
            let key = &d[i..];
            let mut j = ((fh >> 12) as usize) & mask;
            loop {
                let s = self.slots[j];
                if s.len == 0 {
                    break;
                }
                let o = s.off as usize;
                let l = s.len as usize;
                if l == key.len() && &arena[o..o + l] == key {
                    if i == 0 {
                        if s.exact != u32::MAX || s.plus != u32::MAX {
                            return true;
                        }
                    } else if s.plus != u32::MAX
                        || s.dot != u32::MAX
                        || (s.star != u32::MAX && !d[..i - 1].contains(&b'.'))
                    {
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
#[doc(hidden)]
pub struct FallbackDomainIndex {
    table: PolicyTable,
    globs: Vec<Box<[u8]>>,
}

impl FallbackDomainIndex {
    pub fn build<'a>(pats: impl IntoIterator<Item = &'a str>) -> Self {
        let mut entries = Vec::new();
        let mut globs = Vec::new();
        for raw in pats {
            let norm = raw.trim().trim_end_matches('.').to_ascii_lowercase();
            if norm.is_empty() {
                continue;
            }
            let (kind, rest) = if let Some(r) = norm.strip_prefix("+.") {
                (POL_PL, r)
            } else if let Some(r) = norm.strip_prefix('.') {
                (POL_DT, r)
            } else if let Some(r) = norm.strip_prefix("*.").filter(|x| !x.contains(['*', '?'])) {
                (POL_ST, r)
            } else {
                (POL_EX, norm.as_str())
            };
            if rest.is_empty() {
                continue;
            }
            if rest.contains(['*', '?']) || rest.len() > u16::MAX as usize {
                globs.push(norm.into_bytes().into_boxed_slice());
            } else {
                entries.push((rest.to_string(), kind, 0));
            }
        }
        Self {
            table: PolicyTable::build(entries),
            globs,
        }
    }

    #[inline]
    pub fn matches(&self, dom: &str) -> bool {
        if self.table.slots.is_empty() && self.globs.is_empty() {
            return false;
        }
        let hl = HostLower::from_raw(dom);
        let db = hl.as_str().as_bytes();
        if db.is_empty() {
            return false;
        }
        self.table.matches(db) || self.globs.iter().any(|p| wc_bytes(p, db))
    }
}

#[inline]
fn cidr_mix64(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^ (x >> 33)
}

#[inline]
fn cidr_v4_key(ip: u32, plen: u32) -> u64 {
    (1u64 << plen) | ((ip as u64) >> (32 - plen))
}

#[derive(Default)]
struct FallbackCidrV4 {
    l1: Option<Box<[u32; 4096]>>,
    pmask: u32,
    has_zero: bool,
    table: Vec<u64>,
}

impl FallbackCidrV4 {
    fn build(es: Vec<(u32, u8)>) -> Self {
        let mut has_zero = false;
        let mut pmask = 0u32;
        let nz = es.iter().filter(|e| e.1 > 0 && e.1 <= 32).count();
        let cap = if nz == 0 {
            0
        } else {
            ((nz * 10) / 6 + 1).next_power_of_two().max(16)
        };
        let mut table = vec![0u64; cap];
        let mut l1: Option<Box<[u32; 4096]>> =
            (nz > 8).then(|| vec![0u32; 4096].into_boxed_slice().try_into().unwrap());
        for (net, plen) in es {
            if plen == 0 {
                has_zero = true;
                continue;
            }
            if plen > 32 {
                continue;
            }
            let bit = 1u32 << (plen - 1);
            pmask |= bit;
            if let Some(ref mut a) = l1 {
                let s = (net >> 20) as usize;
                let n = if plen < 12 { 1usize << (12 - plen) } else { 1 };
                for b in s..s + n {
                    a[b] |= bit;
                }
            }
            let key = cidr_v4_key(net, plen as u32);
            let mask = cap - 1;
            let mut pos = (cidr_mix64(key) as usize) & mask;
            while table[pos] != 0 && table[pos] != key {
                pos = (pos + 1) & mask;
            }
            table[pos] = key;
        }
        Self {
            l1,
            pmask,
            has_zero,
            table,
        }
    }

    #[inline]
    fn contains(&self, ip: u32) -> bool {
        if self.has_zero {
            return true;
        }
        if self.table.is_empty() {
            return false;
        }
        let mut pm = self
            .l1
            .as_ref()
            .map_or(self.pmask, |a| a[(ip >> 20) as usize]);
        let mask = self.table.len() - 1;
        while pm != 0 {
            let plen = pm.trailing_zeros() + 1;
            pm &= pm - 1;
            let key = cidr_v4_key(ip, plen);
            let mut pos = (cidr_mix64(key) as usize) & mask;
            while self.table[pos] != 0 {
                if self.table[pos] == key {
                    return true;
                }
                pos = (pos + 1) & mask;
            }
        }
        false
    }
}

#[derive(Default)]
struct FallbackCidrV6 {
    has_zero: bool,
    pfxs: Vec<u8>,
    set: HashSet<(u128, u8)>,
}

impl FallbackCidrV6 {
    fn build(es: Vec<(u128, u8)>) -> Self {
        let mut has_zero = false;
        let mut pfxs = Vec::new();
        let mut set = HashSet::with_capacity(es.len());
        for (net, plen) in es {
            if plen == 0 {
                has_zero = true;
                continue;
            }
            if plen <= 128 {
                pfxs.push(plen);
                set.insert((net, plen));
            }
        }
        pfxs.sort_unstable();
        pfxs.dedup();
        Self {
            has_zero,
            pfxs,
            set,
        }
    }

    #[inline]
    fn contains(&self, ip: u128) -> bool {
        if self.has_zero {
            return true;
        }
        if self.pfxs.is_empty() {
            return false;
        }
        for &p in &self.pfxs {
            let m = if p >= 128 {
                ip
            } else {
                ip & (u128::MAX << (128 - p))
            };
            if self.set.contains(&(m, p)) {
                return true;
            }
        }
        false
    }
}

#[derive(Default)]
#[doc(hidden)]
pub struct FallbackCidrIndex {
    v4: FallbackCidrV4,
    v6: FallbackCidrV6,
}

impl FallbackCidrIndex {
    pub fn build(nets: impl IntoIterator<Item = IpNet>) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for net in nets {
            match net {
                IpNet::V4(n) => v4.push((n.network().to_bits(), n.prefix_len())),
                IpNet::V6(n) => v6.push((n.network().to_bits(), n.prefix_len())),
            }
        }
        Self {
            v4: FallbackCidrV4::build(v4),
            v6: FallbackCidrV6::build(v6),
        }
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.v4.contains(v4.to_bits()),
            IpAddr::V6(v6) => self.v6.contains(v6.to_bits()),
        }
    }
}

enum Mat {
    Geo(String, CachedGeoSiteBinding),
    Rule(String),
    Dom(String),
}
struct Pol {
    ms: Vec<Mat>,
    servers: Vec<Spec>,
}
pub(super) enum DynMat {
    Geo(String, CachedGeoSiteBinding),
    Rule(String),
}
#[derive(Default)]
pub(super) struct PolicyIndex {
    pub(super) servers: Vec<Vec<Spec>>,
    pub(super) table: PolicyTable,
    pub(super) globs: Vec<(u32, Box<[u8]>, bool)>,
    pub(super) dynamic: Vec<(u32, DynMat)>,
}
impl PolicyIndex {
    fn build(pols: Vec<Pol>) -> Self {
        let mut servers = Vec::with_capacity(pols.len());
        let mut entries = Vec::new();
        let mut globs = Vec::new();
        let mut dynamic = Vec::new();

        for (idx, pol) in pols.into_iter().enumerate() {
            let pol_idx = idx as u32;
            servers.push(pol.servers);
            for m in pol.ms {
                match m {
                    Mat::Geo(g, b) => dynamic.push((pol_idx, DynMat::Geo(g, b))),
                    Mat::Rule(r) => dynamic.push((pol_idx, DynMat::Rule(r))),
                    Mat::Dom(d) => {
                        if matches!(d.as_str(), "*" | "+.*" | ".*") {
                            globs.push((pol_idx, d.into_bytes().into_boxed_slice(), true));
                            continue;
                        }
                        let (kind, rest) = if let Some(r) = d.strip_prefix("+.") {
                            (POL_PL, r)
                        } else if let Some(r) = d.strip_prefix('.') {
                            (POL_DT, r)
                        } else if let Some(r) =
                            d.strip_prefix("*.").filter(|x| !x.contains(['*', '?']))
                        {
                            (POL_ST, r)
                        } else {
                            (POL_EX, d.as_str())
                        };
                        if rest.is_empty() {
                            continue;
                        }
                        if rest.contains(['*', '?']) || rest.len() > u16::MAX as usize {
                            globs.push((pol_idx, d.into_bytes().into_boxed_slice(), false));
                        } else {
                            entries.push((rest.to_string(), kind, pol_idx));
                        }
                    }
                }
            }
        }

        Self {
            servers,
            table: PolicyTable::build(entries),
            globs,
            dynamic,
        }
    }
}
pub(super) enum Hv {
    Ips(Vec<IpAddr>),
    Alias(String),
}
#[derive(Default)]
#[doc(hidden)]
pub struct DnsConfigView {
    pub(crate) gen: u64,
    pub(crate) ipv6: bool,
    pub(crate) has_hosts: bool,
    pub(super) respect_rules: bool,
    pub(super) direct_follow: bool,
    pub(super) fb_geoip: bool,
    pub(super) exp_proxy_ns: bool,
    pub(super) hosts: HashMap<String, Hv>,
    pub(super) whosts: Vec<(String, Hv)>,
    pub(super) def_ns: Vec<Spec>,
    pub(super) proxy_ns: Vec<Spec>,
    pub(super) proxy_pol: PolicyIndex,
    pub(super) direct_ns: Vec<Spec>,
    pub(super) ns: Vec<Spec>,
    pub(super) fb: Vec<Spec>,
    pub(super) pol: PolicyIndex,
    pub(super) fb_code: String,
    pub(super) fb_geoip_priv: bool,
    pub(super) fb_geoip_bind: CachedGeoIpBinding,
    pub(super) fb_cidrs: FallbackCidrIndex,
    pub(super) fb_doms: FallbackDomainIndex,
    pub(super) fakeip_state: arc_swap::ArcSwap<crate::dns::fakeip::FakeIpGenState>,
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
pub(super) type Cfg = DnsConfigView;
pub(super) fn is_wc(p: &str) -> bool {
    p.contains(['*', '?']) || p.starts_with("+.") || p.starts_with('.')
}
pub(super) fn wc_key(p: &str) -> (u8, Reverse<usize>, String) {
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
pub(super) fn host_chain_norm<'a>(
    c: &'a Cfg,
    dom_norm: &str,
) -> (Option<String>, Option<&'a [IpAddr]>) {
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
pub(super) fn build_cfg(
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
    let pref_h3 = cfg.prefer_h3;
    let pl = |l: &[String]| {
        l.iter()
            .filter_map(|s| Spec::parse_with_prefer_h3(s, pref_h3))
            .collect::<Vec<_>>()
    };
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
    let pp = |raw: &HashMap<String, StringOrVec>| -> PolicyIndex {
        let mut out: Vec<_> = raw
            .iter()
            .filter_map(|(k, v)| {
                let (servers, mut ms) = (pl(&v.as_vec()), Vec::new());
                for_each_policy_token(k, |rs, r| match rs {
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
                });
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
        PolicyIndex::build(out)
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
        fb_cidrs: FallbackCidrIndex::build(ff.ipcidr.iter().filter_map(|s| s.trim().parse().ok())),
        fb_doms: FallbackDomainIndex::build(ff.domain.iter().map(String::as_str)),
        fakeip_state,
    })
}

fn for_each_policy_token<'a>(key: &'a str, mut f: impl FnMut(Option<bool>, &'a str)) {
    let mut pref = None;
    for p in key
        .trim()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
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
        f(rs, r);
    }
}

pub(crate) fn count_dns_geodata_dependencies(cfg: &DnsConfig) -> (usize, bool, usize) {
    let count_policy = |raw: &HashMap<String, StringOrVec>| -> usize {
        let mut count = 0usize;
        for (k, v) in raw {
            if !v
                .as_vec()
                .iter()
                .any(|s| Spec::parse_with_prefer_h3(s, cfg.prefer_h3).is_some())
            {
                continue;
            }
            for_each_policy_token(k, |rs, r| {
                if rs == Some(false) && !r.is_empty() {
                    count += 1;
                }
            });
        }
        count
    };
    let nameserver_policy_geosite =
        count_policy(&cfg.nameserver_policy) + count_policy(&cfg.proxy_server_nameserver_policy);
    let fb_code = if cfg.fallback_filter.geoip_code.is_empty() {
        "CN"
    } else {
        cfg.fallback_filter.geoip_code.as_str()
    };
    let fallback_filter_geoip =
        cfg.fallback_filter.geoip && !fb_code.eq_ignore_ascii_case("PRIVATE");
    let fake_ip_filter_geosite = if cfg.enable && cfg.enhanced_mode.eq_ignore_ascii_case("fake-ip")
    {
        cfg.fake_ip_filter
            .iter()
            .map(|raw| {
                let t = raw.trim().trim_end_matches('.').to_ascii_lowercase();
                t.strip_prefix("geosite:").map_or(0, |s| {
                    s.split(',')
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .count()
                })
            })
            .sum()
    } else {
        0
    };
    (
        nameserver_policy_geosite,
        fallback_filter_geoip,
        fake_ip_filter_geosite,
    )
}
