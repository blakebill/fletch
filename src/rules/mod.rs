use crate::common::{Metadata, Network};
use crate::dns::fakeip::wildcard_domain_match;
use crate::geodata::fgd::normalize_ip;
use crate::geodata::{CachedGeoIpBinding, CachedGeoSiteBinding, GeoDatabase};
use crate::sniffer::PortRange;
use anyhow::{anyhow, bail, Result};
use ipnet::{IpNet, Ipv4Net};
use regex::Regex;
use serde::Serialize;
use std::cell::Cell;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

/// Zero-allocation stack ASCII lowercaser for strings <= 256 bytes (heap fallback above 256B).
pub(crate) enum HostLower { Stack { buf: [u8; 256], len: usize }, Heap(String) }
impl HostLower {
    #[inline] pub fn from_exact(raw: &str) -> Self {
        let bytes = raw.as_bytes();
        if bytes.len() <= 256 {
            let mut buf = [0u8; 256];
            for (d, &s) in buf.iter_mut().zip(bytes) { *d = s.to_ascii_lowercase(); }
            Self::Stack { buf, len: bytes.len() }
        } else { Self::Heap(raw.to_ascii_lowercase()) }
    }
    #[inline] pub fn from_raw(raw: &str) -> Self { Self::from_exact(raw.trim().trim_end_matches('.')) }
    #[inline] pub fn as_str(&self) -> &str {
        match self {
            // SAFETY: input was valid UTF-8 and `to_ascii_lowercase` only modifies ASCII bytes.
            Self::Stack { buf, len } => unsafe { std::str::from_utf8_unchecked(&buf[..*len]) },
            Self::Heap(s) => s.as_str(),
        }
    }
}

#[inline] fn matches_domain_suffix_lower(host: &str, suffix: &str) -> bool {
    if host.len() < suffix.len() { return false; }
    if host.len() == suffix.len() { return host == suffix; }
    let split = host.len() - suffix.len();
    host.as_bytes()[split - 1] == b'.' && &host[split..] == suffix
}
#[inline] fn normalize_process_path_cmp(p: &str) -> String {
    #[cfg(windows)] { p.replace('/', "\\") }
    #[cfg(not(windows))] { p.to_string() }
}
#[inline] fn upd_min(best: &mut Option<usize>, cand: Option<usize>) {
    if let Some(i) = cand { *best = Some(best.map_or(i, |p| p.min(i))); }
}

pub trait RuleSetLookup: Send + Sync {
    fn matches_rule_set(&self, name: &str, meta: &Metadata) -> bool;
    fn needs_ip_resolution(&self, name: &str) -> bool;
    fn matches_rule_set_pre_dns(&self, name: &str, meta: &Metadata) -> Option<bool> {
        if meta.dst_ip.is_some() || !self.needs_ip_resolution(name) {
            return Some(self.matches_rule_set(name, meta));
        }
        self.matches_rule_set(name, meta).then_some(true)
    }
}

thread_local! { static RULE_SET_DEPTH: Cell<u8> = const { Cell::new(0) }; }
struct RuleSetDepthGuard;
impl Drop for RuleSetDepthGuard {
    fn drop(&mut self) { RULE_SET_DEPTH.with(|d| d.set(d.get().saturating_sub(1))); }
}
fn enter_rule_set_depth() -> Option<RuleSetDepthGuard> {
    RULE_SET_DEPTH.with(|d| { let c = d.get(); (c < 8).then(|| { d.set(c + 1); RuleSetDepthGuard }) })
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleSummary {
    #[serde(rename = "type")] pub rule_type: String, pub payload: String, pub proxy: String,
}

#[derive(Debug, Clone)]
pub enum RuleMatcher {
    Domain(String), DomainSuffix(String), DomainKeyword(String),
    DomainWildcard(String), DomainRegex(Regex),
    IpCidr(IpNet), SrcIpCidr(IpNet), IpAsn(u32), SrcIpAsn(u32),
    GeoIp { code: String, is_private: bool, binding: Arc<CachedGeoIpBinding> },
    GeoSite { code: String, binding: Arc<CachedGeoSiteBinding> },
    DstPort(Vec<PortRange>), SrcPort(Vec<PortRange>),
    Network(Network), InType(String), ProcessName(String), ProcessPath(String),
    RuleSet(String), And(Vec<RuleMatcher>), Or(Vec<RuleMatcher>),
    Not(Box<RuleMatcher>), NoResolve(Box<RuleMatcher>), MatchAll,
}

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub rule_type: String, pub payload: String, pub target: String,
    pub no_resolve: bool, pub matcher: RuleMatcher,
}
impl CompiledRule {
    pub fn summary(&self) -> RuleSummary {
        RuleSummary {
            rule_type: self.rule_type.clone(), payload: self.payload.clone(), proxy: self.target.clone(),
        }
    }
    pub fn needs_ip(&self, rs: Option<&dyn RuleSetLookup>) -> bool {
        !self.no_resolve && matcher_needs_ip(&self.matcher, rs)
    }
    pub fn matches(&self, meta: &Metadata, geo: &GeoDatabase, rs: Option<&dyn RuleSetLookup>) -> bool {
        eval_matcher_fast(&self.matcher, HostLower::from_raw(meta.effective_host()).as_str(), meta, geo, rs)
    }
}

fn matcher_needs_ip(m: &RuleMatcher, rs: Option<&dyn RuleSetLookup>) -> bool {
    match m {
        RuleMatcher::NoResolve(_) => false,
        RuleMatcher::IpCidr(_) | RuleMatcher::GeoIp { .. } | RuleMatcher::IpAsn(_) => true,
        RuleMatcher::RuleSet(n) => {
            enter_rule_set_depth().is_some_and(|_| rs.is_some_and(|r| r.needs_ip_resolution(n)))
        }
        RuleMatcher::And(xs) | RuleMatcher::Or(xs) => xs.iter().any(|c| matcher_needs_ip(c, rs)),
        RuleMatcher::Not(inner) => matcher_needs_ip(inner, rs),
        _ => false,
    }
}

fn bind_matcher(m: &RuleMatcher, geo: &GeoDatabase) {
    match m {
        RuleMatcher::GeoSite { code, binding } => geo.bind_geosite_into(code, binding),
        RuleMatcher::GeoIp { code, is_private, binding } if !is_private => geo.bind_geoip_into(code, binding),
        RuleMatcher::And(xs) | RuleMatcher::Or(xs) => xs.iter().for_each(|c| bind_matcher(c, geo)),
        RuleMatcher::Not(inner) | RuleMatcher::NoResolve(inner) => bind_matcher(inner, geo),
        _ => {}
    }
}

fn eval_matcher_fast(
    m: &RuleMatcher, host: &str, meta: &Metadata, geo: &GeoDatabase, rs: Option<&dyn RuleSetLookup>,
) -> bool {
    match m {
        RuleMatcher::MatchAll => true,
        RuleMatcher::Domain(t) => !host.is_empty() && host == t.as_str(),
        RuleMatcher::DomainSuffix(s) => !host.is_empty() && matches_domain_suffix_lower(host, s),
        RuleMatcher::DomainKeyword(kw) => !host.is_empty() && host.contains(kw.as_str()),
        RuleMatcher::DomainWildcard(pat) => !host.is_empty() && wildcard_domain_match(pat, host),
        RuleMatcher::DomainRegex(re) => !host.is_empty() && re.is_match(host),
        RuleMatcher::IpCidr(c) => meta.dst_ip.is_some_and(|ip| c.contains(&normalize_ip(ip))),
        RuleMatcher::SrcIpCidr(c) => meta.src_addr.is_some_and(|s| c.contains(&normalize_ip(s.ip()))),
        RuleMatcher::IpAsn(asn) => meta.dst_ip.and_then(|ip| geo.lookup_asn(ip)) == Some(*asn),
        RuleMatcher::SrcIpAsn(asn) => meta.src_addr.and_then(|s| geo.lookup_asn(s.ip())) == Some(*asn),
        RuleMatcher::GeoIp { code, is_private, binding } => {
            meta.dst_ip.is_some_and(|ip| geo.match_geoip_bound(code, *is_private, ip, binding))
        }
        RuleMatcher::GeoSite { code, binding } => {
            !host.is_empty() && geo.match_geosite_bound(code, host, binding)
        }
        RuleMatcher::DstPort(ps) => ps.iter().any(|r| r.contains(meta.dst_port)),
        RuleMatcher::SrcPort(ps) => meta.src_addr.is_some_and(|s| ps.iter().any(|r| r.contains(s.port()))),
        RuleMatcher::Network(net) => meta.network == *net,
        RuleMatcher::InType(t) => meta.inbound_type.eq_ignore_ascii_case(t),
        RuleMatcher::ProcessName(n) => meta.process_name.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(n)),
        RuleMatcher::ProcessPath(p) => meta.process_path.as_deref()
            .is_some_and(|x| normalize_process_path_cmp(x).eq_ignore_ascii_case(p)),
        RuleMatcher::RuleSet(n) => {
            enter_rule_set_depth().is_some_and(|_| rs.is_some_and(|r| r.matches_rule_set(n, meta)))
        }
        RuleMatcher::And(xs) => xs.iter().all(|c| eval_matcher_fast(c, host, meta, geo, rs)),
        RuleMatcher::Or(xs) => xs.iter().any(|c| eval_matcher_fast(c, host, meta, geo, rs)),
        RuleMatcher::Not(inner) => !eval_matcher_fast(inner, host, meta, geo, rs),
        RuleMatcher::NoResolve(inner) => eval_matcher_fast(inner, host, meta, geo, rs),
    }
}

fn eval_matcher_without_ip(
    m: &RuleMatcher, host: &str, meta: &Metadata, geo: &GeoDatabase,
    rs: Option<&dyn RuleSetLookup>, no_resolve: bool,
) -> Option<bool> {
    match m {
        RuleMatcher::NoResolve(inner) => eval_matcher_without_ip(inner, host, meta, geo, rs, true),
        RuleMatcher::IpCidr(_) | RuleMatcher::GeoIp { .. } | RuleMatcher::IpAsn(_) => {
            (meta.dst_ip.is_some() || no_resolve).then(|| eval_matcher_fast(m, host, meta, geo, rs))
        }
        RuleMatcher::RuleSet(name) => {
            let (Some(_g), Some(lookup)) = (enter_rule_set_depth(), rs) else { return Some(false) };
            if meta.dst_ip.is_some() || no_resolve { Some(lookup.matches_rule_set(name, meta)) }
            else { lookup.matches_rule_set_pre_dns(name, meta) }
        }
        RuleMatcher::And(xs) | RuleMatcher::Or(xs) => {
            let (sc, mut unresolved) = (matches!(m, RuleMatcher::Or(_)), false);
            for c in xs {
                match eval_matcher_without_ip(c, host, meta, geo, rs, no_resolve) {
                    Some(v) if v == sc => return Some(v), Some(_) => {} None => unresolved = true,
                }
            }
            (!unresolved).then_some(!sc)
        }
        RuleMatcher::Not(inner) => eval_matcher_without_ip(inner, host, meta, geo, rs, no_resolve).map(|b| !b),
        _ => Some(eval_matcher_fast(m, host, meta, geo, rs)),
    }
}

// ==================== Rule Parser ====================

fn peel_no_resolve(s: &str) -> (&str, bool) {
    s.rsplit_once(',')
        .filter(|(_, last)| last.trim().eq_ignore_ascii_case("no-resolve"))
        .map_or((s.trim(), false), |(before, _)| (before.trim(), true))
}
fn split_target_tail(after: &str, raw: &str) -> Result<(String, bool)> {
    let mut tail = after.split(',').map(str::trim);
    let target = tail.next().filter(|t| !t.is_empty())
        .ok_or_else(|| anyhow!("rule missing target: {raw}"))?.to_string();
    Ok((target, tail.any(|t| t.eq_ignore_ascii_case("no-resolve"))))
}

pub fn parse_rule_line(raw: &str) -> Result<CompiledRule> {
    let (rt, rest) = raw.trim().split_once(',').ok_or_else(|| anyhow!("invalid rule syntax: {raw}"))?;
    let (rule_type, rest) = (rt.trim().to_ascii_uppercase(), rest.trim());
    if rule_type == "MATCH" || rule_type == "FINAL" {
        let (target, _) = split_target_tail(rest, raw)?;
        return Ok(CompiledRule {
            rule_type: "MATCH".into(), payload: String::new(), target,
            no_resolve: true, matcher: RuleMatcher::MatchAll,
        });
    }
    if matches!(rule_type.as_str(), "AND" | "OR" | "NOT") {
        let close = find_matching_paren(rest)?;
        let payload = rest[..=close].trim().to_string();
        let after = rest[close + 1..].trim_start().strip_prefix(',')
            .ok_or_else(|| anyhow!("logical rule missing target: {raw}"))?;
        let (target, no_resolve) = split_target_tail(after, raw)?;
        let matcher = parse_logical_matcher(&rule_type, &payload, 0)?;
        return Ok(CompiledRule { rule_type, payload, target, no_resolve, matcher });
    }
    let (payload, target, no_resolve) = if rule_type == "DOMAIN-REGEX" {
        let (body, nr) = peel_no_resolve(rest);
        let (pat, tgt) = body.rsplit_once(',').ok_or_else(|| anyhow!("rule missing payload/target: {raw}"))?;
        let target = tgt.trim().to_string();
        if target.is_empty() { bail!("rule missing target: {raw}"); }
        (pat.trim().to_string(), target, nr)
    } else {
        let (pl, after) = rest.split_once(',').ok_or_else(|| anyhow!("rule missing payload/target: {raw}"))?;
        let (target, nr) = split_target_tail(after, raw)?;
        (pl.trim().to_string(), target, nr)
    };
    let matcher = parse_simple_matcher(&rule_type, &payload)?;
    Ok(CompiledRule { rule_type, payload, target, no_resolve, matcher })
}

fn parse_port_ranges_strict(spec: &str) -> Result<Vec<PortRange>> {
    let mut out = Vec::new();
    for part in spec.split([',', '/']) {
        let p = part.trim();
        if p.is_empty() { bail!("empty port token in '{spec}'"); }
        let (s, e) = if let Some((a, b)) = p.split_once('-') {
            let s: u16 = a.trim().parse().map_err(|_| anyhow!("invalid port start in '{p}'"))?;
            let e: u16 = b.trim().parse().map_err(|_| anyhow!("invalid port end in '{p}'"))?;
            (s.min(e), s.max(e))
        } else {
            let v: u16 = p.parse().map_err(|_| anyhow!("invalid port value '{p}'"))?;
            (v, v)
        };
        out.push(PortRange { start: s, end: e });
    }
    if out.is_empty() { bail!("empty port specification"); }
    Ok(out)
}
fn parse_ip_net_or_addr(p: &str) -> Result<IpNet> {
    p.parse::<IpNet>().or_else(|_| p.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| anyhow!("invalid IP/CIDR: {p}"))
}
fn parse_condition_parts(rtype: &str, rest: &str, depth: usize) -> Result<RuleMatcher> {
    let (body, nr) = peel_no_resolve(rest);
    let inner = if matches!(rtype, "AND" | "OR" | "NOT") {
        parse_logical_matcher(rtype, body, depth)?
    } else {
        let pl = if matches!(rtype, "DOMAIN-REGEX" | "DST-PORT" | "SRC-PORT") { body }
            else { body.split(',').next().unwrap_or("").trim() };
        parse_simple_matcher(rtype, pl)?
    };
    Ok(if nr { RuleMatcher::NoResolve(Box::new(inner)) } else { inner })
}
pub fn parse_classical_condition(raw: &str) -> Result<RuleMatcher> {
    let (rt, rest) = raw.trim().split_once(',').ok_or_else(|| anyhow!("invalid classical rule: {raw}"))?;
    parse_condition_parts(&rt.trim().to_ascii_uppercase(), rest.trim(), 0)
}

fn parse_simple_matcher(rule_type: &str, payload: &str) -> Result<RuleMatcher> {
    let p = payload.trim();
    let req = |w: &str| if p.is_empty() { bail!("empty {w} payload") } else { Ok(p) };
    let clean_dom = |lead: bool, w: &str| -> Result<String> {
        let c = (if lead { p.trim_start_matches('.') } else { p }).trim_end_matches('.').to_ascii_lowercase();
        if c.is_empty() { bail!("empty {w} payload"); }
        Ok(c)
    };
    match rule_type {
        "DOMAIN" => Ok(RuleMatcher::Domain(clean_dom(false, "DOMAIN")?)),
        "DOMAIN-SUFFIX" => Ok(RuleMatcher::DomainSuffix(clean_dom(true, "DOMAIN-SUFFIX")?)),
        "DOMAIN-KEYWORD" => Ok(RuleMatcher::DomainKeyword(req("DOMAIN-KEYWORD")?.to_ascii_lowercase())),
        "DOMAIN-WILDCARD" => Ok(RuleMatcher::DomainWildcard(req("DOMAIN-WILDCARD")?.to_ascii_lowercase())),
        "DOMAIN-REGEX" => Ok(RuleMatcher::DomainRegex(Regex::new(req("DOMAIN-REGEX")?)?)),
        "IP-CIDR" | "IP-CIDR6" => Ok(RuleMatcher::IpCidr(parse_ip_net_or_addr(p)?)),
        "SRC-IP-CIDR" => Ok(RuleMatcher::SrcIpCidr(parse_ip_net_or_addr(p)?)),
        "IP-ASN" => Ok(RuleMatcher::IpAsn(p.parse()?)),
        "SRC-IP-ASN" => Ok(RuleMatcher::SrcIpAsn(p.parse()?)),
        "GEOIP" => {
            let code = req("GEOIP")?.to_ascii_uppercase();
            let is_private = code == "PRIVATE";
            Ok(RuleMatcher::GeoIp { code, is_private, binding: Arc::new(CachedGeoIpBinding::default()) })
        }
        "GEOSITE" => {
            let code = req("GEOSITE")?.to_ascii_lowercase();
            let binding = Arc::new(CachedGeoSiteBinding::new(code.contains('@')));
            Ok(RuleMatcher::GeoSite { code, binding })
        }
        "DST-PORT" => Ok(RuleMatcher::DstPort(parse_port_ranges_strict(p)?)),
        "SRC-PORT" => Ok(RuleMatcher::SrcPort(parse_port_ranges_strict(p)?)),
        "NETWORK" => match p.to_ascii_lowercase().as_str() {
            "tcp" => Ok(RuleMatcher::Network(Network::Tcp)),
            "udp" => Ok(RuleMatcher::Network(Network::Udp)),
            _ => bail!("invalid NETWORK value: {p}"),
        },
        "IN-TYPE" => Ok(RuleMatcher::InType(req("IN-TYPE")?.to_string())),
        "PROCESS-NAME" => Ok(RuleMatcher::ProcessName(req("PROCESS-NAME")?.to_ascii_lowercase())),
        "PROCESS-PATH" => Ok(RuleMatcher::ProcessPath(normalize_process_path_cmp(req("PROCESS-PATH")?))),
        "RULE-SET" => Ok(RuleMatcher::RuleSet(req("RULE-SET")?.to_string())),
        other => bail!("unsupported rule type: {other}"),
    }
}

fn find_matching_paren(s: &str) -> Result<usize> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'(') { bail!("logical payload must start with '('"); }
    let (mut depth, mut in_br, mut esc) = (0i32, false, false);
    for (i, &b) in bytes.iter().enumerate() {
        if esc { esc = false; continue; }
        if b == b'\\' { esc = true; continue; }
        if in_br { if b == b']' { in_br = false; } continue; }
        match b {
            b'[' => in_br = true,
            b'(' => depth += 1,
            b')' => { depth -= 1; if depth == 0 { return Ok(i); } }
            _ => {}
        }
    }
    bail!("unbalanced parentheses in logical rule")
}

fn parse_logical_matcher(logical_type: &str, payload: &str, depth: usize) -> Result<RuleMatcher> {
    if depth >= 16 { bail!("logical rule nesting exceeds max depth (16)"); }
    let t = payload.trim();
    if !t.starts_with('(') || !t.ends_with(')') || find_matching_paren(t)? != t.len() - 1 {
        bail!("invalid logical payload: {payload}");
    }
    let (inner, mut children, mut i) = (t[1..t.len() - 1].trim(), Vec::new(), 0usize);
    let bytes = inner.as_bytes();
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b',' || bytes[i].is_ascii_whitespace()) { i += 1; }
        if i >= bytes.len() { break; }
        if bytes[i] != b'(' { bail!("expected '(' in logical rule at: {}", &inner[i..]); }
        let end = i + find_matching_paren(&inner[i..])?;
        let child = inner[i + 1..end].trim();
        let (st, sr) = child.split_once(',').ok_or_else(|| anyhow!("invalid logical child: {child}"))?;
        children.push(parse_condition_parts(&st.trim().to_ascii_uppercase(), sr.trim(), depth + 1)?);
        i = end + 1;
    }
    match logical_type {
        "AND" if !children.is_empty() => Ok(RuleMatcher::And(children)),
        "OR" if !children.is_empty() => Ok(RuleMatcher::Or(children)),
        "NOT" if children.len() == 1 => Ok(RuleMatcher::Not(Box::new(children.remove(0)))),
        _ => bail!("invalid {logical_type} child count: {}", children.len()),
    }
}

// ==================== Compact Rules & O(1) / O(prefix) Indices ====================

#[derive(Default)]
struct FastIntHasher(u64);
impl Hasher for FastIntHasher {
    #[inline] fn finish(&self) -> u64 {
        let h = (self.0 ^ (self.0 >> 33)).wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^ (h >> 33)
    }
    #[inline] fn write(&mut self, bs: &[u8]) {
        for &b in bs { self.0 = self.0.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ b as u64; }
    }
    #[inline] fn write_u8(&mut self, i: u8) { self.0 = self.0.rotate_left(7) ^ i as u64; }
    #[inline] fn write_u16(&mut self, i: u16) { self.0 = self.0.rotate_left(13) ^ i as u64; }
    #[inline] fn write_u32(&mut self, i: u32) { self.0 = self.0.rotate_left(19) ^ i as u64; }
    #[inline] fn write_u128(&mut self, i: u128) {
        self.0 = (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (i >> 64) as u64;
    }
}
type FastMap<K, V> = HashMap<K, V, BuildHasherDefault<FastIntHasher>>;

trait IpBits: Copy + Eq + Hash { const MAX_PREFIX: usize; fn mask(self, plen: u8) -> Self; }
impl IpBits for u32 {
    const MAX_PREFIX: usize = 32;
    #[inline] fn mask(self, p: u8) -> Self {
        if p == 0 { 0 } else if p >= 32 { self } else { self & (u32::MAX << (32 - p)) }
    }
}
impl IpBits for u128 {
    const MAX_PREFIX: usize = 128;
    #[inline] fn mask(self, p: u8) -> Self {
        if p == 0 { 0 } else if p >= 128 { self } else { self & (u128::MAX << (128 - p)) }
    }
}

struct CidrIndex<T: IpBits> { prefixes: Vec<u8>, map: FastMap<(T, u8), u32>, min_idx: usize, max_idx: usize }
impl<T: IpBits> CidrIndex<T> {
    fn build(entries: Vec<(T, u8, u32)>) -> Self {
        if entries.is_empty() {
            return Self { prefixes: Vec::new(), map: FastMap::default(), min_idx: usize::MAX, max_idx: 0 };
        }
        let (mut pfx, mut lo, mut hi) = ([false; 129], usize::MAX, 0usize);
        let mut map = FastMap::with_capacity_and_hasher(entries.len(), Default::default());
        for (net, plen, idx) in entries {
            if (plen as usize) <= T::MAX_PREFIX { pfx[plen as usize] = true; }
            lo = lo.min(idx as usize); hi = hi.max(idx as usize);
            map.entry((net, plen)).or_insert(idx);
        }
        let prefixes = pfx[..=T::MAX_PREFIX].iter().enumerate()
            .filter_map(|(i, &p)| p.then_some(i as u8)).collect();
        Self { prefixes, map, min_idx: lo, max_idx: hi }
    }
    #[inline] fn find_best(&self, ip: T) -> Option<usize> {
        let mut best = None;
        for &p in &self.prefixes {
            if let Some(&idx) = self.map.get(&(ip.mask(p), p)) { upd_min(&mut best, Some(idx as usize)); }
        }
        best
    }
}

#[inline] fn hash_str_fnv(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s.as_bytes() { h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3); }
    h ^ (h >> 33)
}

#[derive(Clone, Copy)]
enum CompactKind { Domain, Suffix, Keyword, IpV4 { net: u32, plen: u8, no_resolve: bool } }
enum CompactRule { Fast { kind: CompactKind, off: u32, len: u16, target: u16 }, Other(Box<CompiledRule>) }
impl CompactRule {
    #[inline] fn rule_type(&self) -> &str {
        match self {
            Self::Fast { kind: CompactKind::Domain, .. } => "DOMAIN",
            Self::Fast { kind: CompactKind::Suffix, .. } => "DOMAIN-SUFFIX",
            Self::Fast { kind: CompactKind::Keyword, .. } => "DOMAIN-KEYWORD",
            Self::Fast { kind: CompactKind::IpV4 { .. }, .. } => "IP-CIDR",
            Self::Other(r) => &r.rule_type,
        }
    }
    #[inline] fn payload<'a>(&'a self, arena: &'a str) -> &'a str {
        match self {
            Self::Fast { off, len, .. } => &arena[*off as usize..*off as usize + *len as usize],
            Self::Other(r) => &r.payload,
        }
    }
    #[inline] fn target<'a>(&'a self, targets: &'a [Box<str>]) -> &'a str {
        match self { Self::Fast { target, .. } => &targets[*target as usize], Self::Other(r) => &r.target }
    }
    #[inline] fn index_str_key<'a>(&'a self, arena: &'a str) -> Option<&'a str> {
        match self {
            Self::Fast { kind: CompactKind::Domain | CompactKind::Suffix, .. } => Some(self.payload(arena)),
            Self::Other(r) => match &r.matcher {
                RuleMatcher::Domain(s) | RuleMatcher::DomainSuffix(s) | RuleMatcher::ProcessName(s) => Some(s),
                _ => None,
            },
            _ => None,
        }
    }
    #[inline] fn needs_ip(&self) -> bool {
        match self {
            Self::Fast { kind: CompactKind::IpV4 { no_resolve, .. }, .. } => !*no_resolve,
            Self::Fast { .. } => false,
            Self::Other(r) => r.needs_ip(None),
        }
    }
    #[inline] fn matches_fast(
        &self, arena: &str, host: &str, meta: &Metadata, geo: &GeoDatabase, rs: Option<&dyn RuleSetLookup>,
    ) -> bool {
        match self {
            Self::Fast { kind: CompactKind::Domain, .. } => !host.is_empty() && host == self.payload(arena),
            Self::Fast { kind: CompactKind::Suffix, .. } => {
                !host.is_empty() && matches_domain_suffix_lower(host, self.payload(arena))
            }
            Self::Fast { kind: CompactKind::Keyword, .. } => {
                !host.is_empty() && host.contains(self.payload(arena))
            }
            Self::Fast { kind: CompactKind::IpV4 { net, plen, .. }, .. } => matches!(
                meta.dst_ip.map(normalize_ip), Some(IpAddr::V4(v4)) if u32::from(v4).mask(*plen) == *net
            ),
            Self::Other(r) => eval_matcher_fast(&r.matcher, host, meta, geo, rs),
        }
    }
    #[inline] fn eval_without_ip(
        &self, arena: &str, host: &str, meta: &Metadata, geo: &GeoDatabase, rs: Option<&dyn RuleSetLookup>,
    ) -> Option<bool> {
        match self {
            Self::Fast { kind: CompactKind::IpV4 { no_resolve, .. }, .. } if meta.dst_ip.is_none() => {
                (*no_resolve).then_some(false)
            }
            Self::Fast { .. } => Some(self.matches_fast(arena, host, meta, geo, rs)),
            Self::Other(r) => eval_matcher_without_ip(&r.matcher, host, meta, geo, rs, r.no_resolve),
        }
    }
}

struct ArenaStrIndex(Vec<u32>);
impl ArenaStrIndex {
    fn build(rules: &[CompactRule], arena: &str, indices: &[u32]) -> Self {
        if indices.is_empty() { return Self(Vec::new()); }
        let cap = ((indices.len() * 10) / 6 + 1).next_power_of_two().max(16);
        let (mask, mut slots) = (cap - 1, vec![0u32; cap]);
        for &idx in indices {
            let Some(key) = rules[idx as usize].index_str_key(arena) else { continue };
            let mut pos = (hash_str_fnv(key) as usize) & mask;
            while slots[pos] != 0 {
                if rules[(slots[pos] - 1) as usize].index_str_key(arena) == Some(key) { break; }
                pos = (pos + 1) & mask;
            }
            if slots[pos] == 0 { slots[pos] = idx + 1; }
        }
        Self(slots)
    }
    #[inline] fn is_empty(&self) -> bool { self.0.is_empty() }
    #[inline] fn get(&self, rules: &[CompactRule], arena: &str, needle: &str) -> Option<usize> {
        if self.0.is_empty() { return None; }
        let mask = self.0.len() - 1;
        let mut pos = (hash_str_fnv(needle) as usize) & mask;
        while self.0[pos] != 0 {
            let idx = (self.0[pos] - 1) as usize;
            if rules[idx].index_str_key(arena) == Some(needle) { return Some(idx); }
            pos = (pos + 1) & mask;
        }
        None
    }
}

fn try_parse_compact_rule(
    raw: &str, arena: &mut String, targets: &mut Vec<Box<str>>, target_map: &mut HashMap<Box<str>, u16>,
) -> Option<CompactRule> {
    let (raw_type, rest) = raw.trim().split_once(',')?;
    let (rtype, (pl_raw, after)) = (raw_type.trim(), rest.trim().split_once(',')?);
    let payload = pl_raw.trim();
    let mut tail = after.split(',').map(str::trim);
    let target_str = tail.next().filter(|t| !t.is_empty())?;
    let no_resolve = tail.any(|t| t.eq_ignore_ascii_case("no-resolve"));
    let lower_ok = !payload.is_empty() && !payload.bytes().any(|b| b.is_ascii_uppercase());
    let kind = if rtype.eq_ignore_ascii_case("DOMAIN") && lower_ok && !payload.ends_with('.') {
        CompactKind::Domain
    } else if rtype.eq_ignore_ascii_case("DOMAIN-SUFFIX")
        && lower_ok && !payload.starts_with('.') && !payload.ends_with('.')
    { CompactKind::Suffix }
    else if rtype.eq_ignore_ascii_case("DOMAIN-KEYWORD") && lower_ok { CompactKind::Keyword }
    else if rtype.eq_ignore_ascii_case("IP-CIDR") {
        let v4 = payload.parse::<Ipv4Net>().ok()
            .or_else(|| payload.parse::<Ipv4Addr>().ok().map(Ipv4Net::from))?;
        CompactKind::IpV4 { net: u32::from(v4.network()), plen: v4.prefix_len(), no_resolve }
    } else { return None };
    if payload.len() > u16::MAX as usize || arena.len() + payload.len() > u32::MAX as usize { return None; }
    let target = if let Some(&id) = target_map.get(target_str) { id } else {
        if targets.len() >= u16::MAX as usize { return None; }
        let (id, owned): (u16, Box<str>) = (targets.len() as u16, target_str.into());
        targets.push(owned.clone()); target_map.insert(owned, id); id
    };
    let off = arena.len() as u32;
    arena.push_str(payload);
    Some(CompactRule::Fast { kind, off, len: payload.len() as u16, target })
}

// ==================== Fully Indexed Clash-Order-Exact RuleEngine ====================

pub struct RuleEngine {
    arena: String, targets: Vec<Box<str>>, rules: Vec<CompactRule>,
    exact_domain_index: ArenaStrIndex, suffix_domain_index: ArenaStrIndex, process_name_index: ArenaStrIndex,
    no_resolve_v4_index: CidrIndex<u32>, resolving_v4_index: CidrIndex<u32>,
    no_resolve_v6_index: CidrIndex<u128>, resolving_v6_index: CidrIndex<u128>,
    dst_port_index: FastMap<u16, u32>, src_port_index: FastMap<u16, u32>,
    asn_index_no_resolve: FastMap<u32, u32>, asn_index_resolving: FastMap<u32, u32>,
    first_idx_res: usize, max_no_resolve_ip_idx: usize, other_rule_indices: Vec<u32>,
    geo: Arc<GeoDatabase>,
}

fn try_index_ports(ranges: &[PortRange], idx: u32, map: &mut FastMap<u16, u32>) -> bool {
    if ranges.iter().map(|r| (r.end as usize - r.start as usize) + 1).sum::<usize>() > 64 { return false; }
    for r in ranges { for p in r.start..=r.end { map.entry(p).or_insert(idx); } }
    true
}

impl RuleEngine {
    pub fn compile(raw_rules: &[String], geo: Arc<GeoDatabase>) -> Self {
        let mut arena = String::with_capacity(raw_rules.len().saturating_mul(28));
        let (mut targets, mut target_map) = (Vec::with_capacity(16), HashMap::with_capacity(16));
        let mut rules = Vec::with_capacity(raw_rules.len());
        let (mut exact_ids, mut suffix_ids, mut proc_ids) = (Vec::new(), Vec::new(), Vec::new());
        let (mut nr_v4, mut r_v4, mut nr_v6, mut r_v6) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let (mut dst_port_index, mut src_port_index) = (FastMap::default(), FastMap::default());
        let (mut asn_nores, mut asn_res) = (FastMap::default(), FastMap::default());
        let (mut min_asn_res, mut max_asn_nores, mut other_rule_indices) = (usize::MAX, 0usize, Vec::new());

        for line in raw_rules {
            let rule = match try_parse_compact_rule(line, &mut arena, &mut targets, &mut target_map) {
                Some(c) => c,
                None => match parse_rule_line(line) {
                    Ok(r) => { bind_matcher(&r.matcher, &geo); CompactRule::Other(Box::new(r)) }
                    Err(err) => {
                        if !line.trim().is_empty() && !line.trim_start().starts_with('#') {
                            crate::klog_warn!("[rules] skipping invalid rule '{line}': {err:#}");
                        }
                        continue;
                    }
                },
            };
            let idx = rules.len() as u32;
            let indexed = match &rule {
                CompactRule::Fast { kind: CompactKind::Domain, .. } => { exact_ids.push(idx); true }
                CompactRule::Fast { kind: CompactKind::Suffix, .. } => { suffix_ids.push(idx); true }
                CompactRule::Fast { kind: CompactKind::IpV4 { net, plen, no_resolve }, .. } => {
                    (if *no_resolve { &mut nr_v4 } else { &mut r_v4 }).push((*net, *plen, idx));
                    true
                }
                CompactRule::Other(r) => match &r.matcher {
                    RuleMatcher::Domain(_) => { exact_ids.push(idx); true }
                    RuleMatcher::DomainSuffix(_) => { suffix_ids.push(idx); true }
                    RuleMatcher::ProcessName(_) => { proc_ids.push(idx); true }
                    RuleMatcher::IpCidr(IpNet::V4(n)) => {
                        (if r.no_resolve { &mut nr_v4 } else { &mut r_v4 })
                            .push((u32::from(n.network()), n.prefix_len(), idx));
                        true
                    }
                    RuleMatcher::IpCidr(IpNet::V6(n)) => {
                        (if r.no_resolve { &mut nr_v6 } else { &mut r_v6 })
                            .push((u128::from(n.network()), n.prefix_len(), idx));
                        true
                    }
                    RuleMatcher::DstPort(rs) => try_index_ports(rs, idx, &mut dst_port_index),
                    RuleMatcher::SrcPort(rs) => try_index_ports(rs, idx, &mut src_port_index),
                    RuleMatcher::IpAsn(asn) => {
                        if r.no_resolve {
                            asn_nores.entry(*asn).or_insert(idx);
                            max_asn_nores = max_asn_nores.max(idx as usize);
                        } else {
                            asn_res.entry(*asn).or_insert(idx);
                            min_asn_res = min_asn_res.min(idx as usize);
                        }
                        true
                    }
                    _ => false,
                },
                _ => false,
            };
            if !indexed { other_rule_indices.push(idx); }
            rules.push(rule);
        }
        arena.shrink_to_fit(); targets.shrink_to_fit();
        rules.shrink_to_fit(); other_rule_indices.shrink_to_fit();

        let exact_domain_index = ArenaStrIndex::build(&rules, &arena, &exact_ids);
        let suffix_domain_index = ArenaStrIndex::build(&rules, &arena, &suffix_ids);
        let process_name_index = ArenaStrIndex::build(&rules, &arena, &proc_ids);
        let (no_resolve_v4_index, resolving_v4_index) = (CidrIndex::build(nr_v4), CidrIndex::build(r_v4));
        let (no_resolve_v6_index, resolving_v6_index) = (CidrIndex::build(nr_v6), CidrIndex::build(r_v6));
        let first_idx_res = resolving_v4_index.min_idx.min(resolving_v6_index.min_idx).min(min_asn_res);
        let max_no_resolve_ip_idx = no_resolve_v4_index.max_idx
            .max(no_resolve_v6_index.max_idx).max(max_asn_nores);
        Self {
            arena, targets, rules, exact_domain_index, suffix_domain_index, process_name_index,
            no_resolve_v4_index, resolving_v4_index, no_resolve_v6_index, resolving_v6_index,
            dst_port_index, src_port_index, asn_index_no_resolve: asn_nores,
            asn_index_resolving: asn_res, first_idx_res, max_no_resolve_ip_idx, other_rule_indices, geo,
        }
    }

    pub fn rule_count(&self) -> usize { self.rules.len() }
    pub fn summaries(&self) -> Vec<RuleSummary> {
        self.rules.iter().map(|r| RuleSummary {
            rule_type: r.rule_type().into(), payload: r.payload(&self.arena).into(),
            proxy: r.target(&self.targets).into(),
        }).collect()
    }
    pub fn any_rule_needs_ip(&self) -> bool {
        self.first_idx_res < usize::MAX
            || self.other_rule_indices.iter().any(|&i| self.rules[i as usize].needs_ip())
    }

    #[inline] fn find_ip_indexed(&self, ip: IpAddr, after_trigger: Option<usize>) -> (Option<usize>, bool) {
        let (mut best, mut need_nr_scan) = (None, false);
        let mut apply_nr = |best: &mut Option<usize>, cand: Option<usize>| match (cand, after_trigger) {
            (Some(i), Some(t)) if i <= t => need_nr_scan = true,
            (c, _) => upd_min(best, c),
        };
        match normalize_ip(ip) {
            IpAddr::V4(v4) => {
                let u = u32::from(v4);
                upd_min(&mut best, self.resolving_v4_index.find_best(u));
                apply_nr(&mut best, self.no_resolve_v4_index.find_best(u));
            }
            IpAddr::V6(v6) => {
                let u = u128::from(v6);
                upd_min(&mut best, self.resolving_v6_index.find_best(u));
                apply_nr(&mut best, self.no_resolve_v6_index.find_best(u));
            }
        }
        if !self.asn_index_resolving.is_empty() || !self.asn_index_no_resolve.is_empty() {
            if let Some(asn) = self.geo.lookup_asn(ip) {
                upd_min(&mut best, self.asn_index_resolving.get(&asn).map(|&i| i as usize));
                apply_nr(&mut best, self.asn_index_no_resolve.get(&asn).map(|&i| i as usize));
            }
        }
        (best, need_nr_scan)
    }

    #[inline] fn find_best_pre_idx(&self, host: &str, meta: &Metadata) -> Option<usize> {
        let mut best = None;
        if !host.is_empty() {
            upd_min(&mut best, self.exact_domain_index.get(&self.rules, &self.arena, host));
            if !self.suffix_domain_index.is_empty() {
                let mut cur = host;
                loop {
                    upd_min(&mut best, self.suffix_domain_index.get(&self.rules, &self.arena, cur));
                    match cur.find('.') { Some(dot) => cur = &cur[dot + 1..], None => break }
                }
            }
        }
        upd_min(&mut best, self.dst_port_index.get(&meta.dst_port).map(|&i| i as usize));
        if let Some(sa) = meta.src_addr {
            upd_min(&mut best, self.src_port_index.get(&sa.port()).map(|&i| i as usize));
        }
        if !self.process_name_index.is_empty() {
            if let Some(ref p) = meta.process_name {
                upd_min(&mut best, self.process_name_index.get(
                    &self.rules, &self.arena, HostLower::from_exact(p).as_str(),
                ));
            }
        }
        if let Some(ip) = meta.dst_ip { upd_min(&mut best, self.find_ip_indexed(ip, None).0); }
        best
    }
    fn find_no_resolve_ip_after(&self, ip: IpAddr, after_idx: usize, limit_excl: usize) -> Option<usize> {
        let end = limit_excl.min(self.rules.len());
        if after_idx + 1 >= end || self.max_no_resolve_ip_idx <= after_idx { return None; }
        let (norm, mut cached_asn) = (normalize_ip(ip), None::<Option<u32>>);
        for (off, rule) in self.rules[after_idx + 1..end].iter().enumerate() {
            let hit = match rule {
                CompactRule::Fast { kind: CompactKind::IpV4 { net, plen, no_resolve: true }, .. } => {
                    matches!(norm, IpAddr::V4(v4) if u32::from(v4).mask(*plen) == *net)
                }
                CompactRule::Other(r) if r.no_resolve => match &r.matcher {
                    RuleMatcher::IpCidr(c) => c.contains(&norm),
                    RuleMatcher::IpAsn(a) => {
                        *cached_asn.get_or_insert_with(|| self.geo.lookup_asn(ip)) == Some(*a)
                    }
                    _ => false,
                },
                _ => false,
            };
            if hit { return Some(after_idx + 1 + off); }
        }
        None
    }
    #[inline] fn rule_tuple(&self, idx: usize) -> (&str, &str, &str) {
        let r = &self.rules[idx];
        (r.target(&self.targets), r.rule_type(), r.payload(&self.arena))
    }
    #[inline] fn rule_tuple_owned(&self, idx: usize) -> (String, String, String) {
        let (t, rt, pl) = self.rule_tuple(idx);
        (t.to_string(), rt.to_string(), pl.to_string())
    }
    pub fn matches_any_sync(&self, meta: &Metadata, geo: &GeoDatabase) -> bool {
        self.matches_any_sync_with_rule_sets(meta, geo, None)
    }
    pub fn matches_any_sync_with_rule_sets(
        &self, meta: &Metadata, geo: &GeoDatabase, rs: Option<&dyn RuleSetLookup>,
    ) -> bool {
        let hl = HostLower::from_raw(meta.effective_host());
        self.find_best_pre_idx(hl.as_str(), meta).is_some()
            || self.other_rule_indices.iter()
                .any(|&i| self.rules[i as usize].matches_fast(&self.arena, hl.as_str(), meta, geo, rs))
    }
    pub fn matches_any_pre_dns(
        &self, meta: &Metadata, geo: &GeoDatabase, rs: Option<&dyn RuleSetLookup>,
    ) -> Option<bool> {
        let hl = HostLower::from_raw(meta.effective_host());
        if self.find_best_pre_idx(hl.as_str(), meta).is_some() { return Some(true); }
        let mut unresolved = meta.dst_ip.is_none() && self.first_idx_res < usize::MAX;
        for &idx in &self.other_rule_indices {
            match self.rules[idx as usize].eval_without_ip(&self.arena, hl.as_str(), meta, geo, rs) {
                Some(true) => return Some(true), Some(false) => {} None => unresolved = true,
            }
        }
        (!unresolved).then_some(false)
    }
    pub fn match_rule_sync(&self, meta: &Metadata, rs: Option<&dyn RuleSetLookup>) -> (&str, &str, &str) {
        let hl = HostLower::from_raw(meta.effective_host());
        let best = self.find_best_pre_idx(hl.as_str(), meta).unwrap_or(usize::MAX);
        for &idx_u32 in &self.other_rule_indices {
            let idx = idx_u32 as usize;
            if idx >= best { break; }
            if self.rules[idx].matches_fast(&self.arena, hl.as_str(), meta, &self.geo, rs) {
                return self.rule_tuple(idx);
            }
        }
        if best < self.rules.len() { self.rule_tuple(best) } else { ("DIRECT", "MATCH", "") }
    }
    pub fn match_rule_linear_reference(
        &self, meta: &Metadata, rs: Option<&dyn RuleSetLookup>,
    ) -> (&str, &str, &str) {
        let hl = HostLower::from_raw(meta.effective_host());
        for (idx, rule) in self.rules.iter().enumerate() {
            if rule.matches_fast(&self.arena, hl.as_str(), meta, &self.geo, rs) { return self.rule_tuple(idx); }
        }
        ("DIRECT", "MATCH", "")
    }
    async fn resolve_once_into(
        &self, host: &str, trigger_idx: usize, best_idx: &mut usize,
        meta: &mut Metadata, dns: &crate::dns::DnsResolver,
    ) {
        if host.is_empty() { return; }
        let Ok(ips) = dns.resolve(host).await else { return };
        let Some(&first) = ips.iter().find(|&&ip| !dns.fakeip.is_fake_ip(ip)) else { return };
        meta.dst_ip = Some(first);
        let (idx_hit, need_nr_scan) = self.find_ip_indexed(first, Some(trigger_idx));
        if let Some(i) = idx_hit { *best_idx = (*best_idx).min(i); }
        if need_nr_scan {
            if let Some(nr) = self.find_no_resolve_ip_after(first, trigger_idx, *best_idx) {
                *best_idx = (*best_idx).min(nr);
            }
        }
    }
    pub async fn match_rule(
        &self, meta: &mut Metadata, dns: &crate::dns::DnsResolver, rs: Option<&dyn RuleSetLookup>,
    ) -> (String, String, String) {
        if meta.dst_ip.is_none() && !meta.dst_host.is_empty() {
            let t = meta.dst_host.trim().trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = t.parse::<IpAddr>() { meta.dst_ip = Some(ip); meta.dst_host.clear(); }
        }
        if let Some(ip) = meta.dst_ip.filter(|&ip| dns.fakeip.is_fake_ip(ip)) {
            meta.is_fake_ip = true;
            if meta.dst_host.is_empty() { if let Some(h) = dns.fakeip.lookup(ip) { meta.dst_host = h; } }
            meta.dst_ip = None;
        }
        let hl = HostLower::from_raw(meta.effective_host());
        let host = hl.as_str();
        let mut best_idx = self.find_best_pre_idx(host, meta).unwrap_or(usize::MAX);
        let mut resolved = meta.dst_ip.is_some();
        for &idx_u32 in &self.other_rule_indices {
            let idx = idx_u32 as usize;
            if !resolved && self.first_idx_res < idx && self.first_idx_res < best_idx {
                resolved = true;
                self.resolve_once_into(host, self.first_idx_res, &mut best_idx, meta, dns).await;
            }
            if idx >= best_idx { break; }
            let rule = &self.rules[idx];
            if !resolved {
                match rule.eval_without_ip(&self.arena, host, meta, &self.geo, rs) {
                    Some(true) => return self.rule_tuple_owned(idx),
                    Some(false) => continue,
                    None => {
                        resolved = true;
                        self.resolve_once_into(host, idx, &mut best_idx, meta, dns).await;
                    }
                }
            }
            if rule.matches_fast(&self.arena, host, meta, &self.geo, rs) { return self.rule_tuple_owned(idx); }
        }
        if !resolved && self.first_idx_res < best_idx {
            self.resolve_once_into(host, self.first_idx_res, &mut best_idx, meta, dns).await;
        }
        if best_idx < self.rules.len() { return self.rule_tuple_owned(best_idx); }
        ("DIRECT".into(), "MATCH".into(), String::new())
    }
}
