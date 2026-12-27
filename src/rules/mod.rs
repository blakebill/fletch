pub(crate) use crate::common::HostLower;
use crate::common::{parse_ip_or_cidr, peel_no_resolve as peel_nr, Metadata, Network};
use crate::dns::fakeip::wildcard_domain_match;
use crate::geodata::{fgd::normalize_ip, CachedGeoIpBinding, CachedGeoSiteBinding, GeoDatabase};
use crate::sniffer::PortRange;
use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use ipnet::IpNet;
use regex::Regex;
use serde::Serialize;
use std::{
    cell::Cell,
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, OnceLock},
};
#[inline]
fn matches_suffix(h: &str, s: &str) -> bool {
    let (hl, sl) = (h.len(), s.len());
    hl >= sl
        && (hl == sl && h == s
            || hl > sl && h.as_bytes()[hl - sl - 1] == b'.' && &h[hl - sl..] == s)
}
#[inline]
fn norm_path(p: &str) -> String {
    #[cfg(windows)]
    {
        p.replace('/', "\\")
    }
    #[cfg(not(windows))]
    {
        p.to_string()
    }
}
#[inline]
fn upd_min(b: &mut Option<usize>, c: Option<usize>) {
    if let Some(i) = c {
        *b = Some(b.map_or(i, |p| p.min(i)));
    }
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
pub(crate) struct DepthGuard;
impl Drop for DepthGuard {
    fn drop(&mut self) {
        RULE_SET_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}
pub(crate) fn enter_depth() -> Option<DepthGuard> {
    RULE_SET_DEPTH.with(|d| {
        (d.get() < 8).then(|| {
            d.set(d.get() + 1);
            DepthGuard
        })
    })
}
type Rs<'a> = Option<&'a dyn RuleSetLookup>;
#[derive(Debug, Clone, Serialize)]
pub struct RuleSummary {
    #[serde(rename = "type")]
    pub rule_type: String,
    pub payload: String,
    pub proxy: String,
}
#[derive(Debug, Clone)]
pub enum RuleMatcher {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainWildcard(String),
    DomainRegex(Regex),
    IpCidr(IpNet),
    SrcIpCidr(IpNet),
    IpAsn(u32),
    SrcIpAsn(u32),
    GeoIp {
        code: String,
        is_private: bool,
        binding: Arc<CachedGeoIpBinding>,
    },
    GeoSite {
        code: String,
        binding: Arc<CachedGeoSiteBinding>,
    },
    DstPort(Vec<PortRange>),
    SrcPort(Vec<PortRange>),
    Network(Network),
    InType(String),
    InName(String),
    InPort(Vec<PortRange>),
    InUser(String),
    ProcessName(String),
    ProcessPath(String),
    RuleSet(String),
    And(Vec<RuleMatcher>),
    Or(Vec<RuleMatcher>),
    Not(Box<RuleMatcher>),
    NoResolve(Box<RuleMatcher>),
    MatchAll,
}
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub rule_type: String,
    pub payload: String,
    pub target: String,
    pub no_resolve: bool,
    pub matcher: RuleMatcher,
}
impl CompiledRule {
    pub fn needs_ip(&self, rs: Option<&dyn RuleSetLookup>) -> bool {
        !self.no_resolve && matcher_needs_ip(&self.matcher, rs)
    }
    pub fn matches(
        &self,
        meta: &Metadata,
        geo: &GeoDatabase,
        rs: Option<&dyn RuleSetLookup>,
    ) -> bool {
        let hl = HostLower::from_raw(meta.effective_host());
        eval_matcher(
            &self.matcher,
            hl.as_str(),
            meta,
            geo,
            rs,
            true,
            self.no_resolve,
        ) == Some(true)
    }
}
fn matcher_depends_on_host(m: &RuleMatcher) -> bool {
    use RuleMatcher::*;
    match m {
        Domain(_)
        | DomainSuffix(_)
        | DomainKeyword(_)
        | DomainWildcard(_)
        | DomainRegex(_)
        | GeoSite { .. }
        | RuleSet(_) => true,
        And(xs) | Or(xs) => xs.iter().any(matcher_depends_on_host),
        Not(x) | NoResolve(x) => matcher_depends_on_host(x),
        _ => false,
    }
}
fn matcher_depends_on_sniff(m: &RuleMatcher, meta: &Metadata, in_fake: bool, nr: bool) -> bool {
    use RuleMatcher::*;
    match m {
        Domain(_)
        | DomainSuffix(_)
        | DomainKeyword(_)
        | DomainWildcard(_)
        | DomainRegex(_)
        | GeoSite { .. }
        | RuleSet(_) => true,
        IpCidr(_) | IpAsn(_) | GeoIp { .. } => !nr && (in_fake || meta.dst_ip.is_none()),
        NoResolve(x) => matcher_depends_on_sniff(x, meta, in_fake, true),
        And(xs) | Or(xs) => xs
            .iter()
            .any(|c| matcher_depends_on_sniff(c, meta, in_fake, nr)),
        Not(x) => matcher_depends_on_sniff(x, meta, in_fake, nr),
        _ => false,
    }
}
fn matcher_needs_ip(m: &RuleMatcher, rs: Rs<'_>) -> bool {
    use RuleMatcher::*;
    match m {
        NoResolve(_) => false,
        IpCidr(_) | GeoIp { .. } | IpAsn(_) => true,
        RuleSet(n) => enter_depth().is_some_and(|_| rs.is_some_and(|r| r.needs_ip_resolution(n))),
        And(xs) | Or(xs) => xs.iter().any(|c| matcher_needs_ip(c, rs)),
        Not(x) => matcher_needs_ip(x, rs),
        _ => false,
    }
}
fn bind_matcher(m: &RuleMatcher, geo: &GeoDatabase) {
    use RuleMatcher::*;
    match m {
        GeoSite { code, binding } => geo.bind_geosite_into(code, binding),
        GeoIp {
            code,
            is_private,
            binding,
        } if !is_private => geo.bind_geoip_into(code, binding),
        And(xs) | Or(xs) => xs.iter().for_each(|c| bind_matcher(c, geo)),
        Not(x) | NoResolve(x) => bind_matcher(x, geo),
        _ => {}
    }
}
fn collect_matcher_geodata_deps(
    m: &RuleMatcher,
    has_geosite: &mut bool,
    has_geoip: &mut bool,
    has_asn: &mut bool,
) {
    use RuleMatcher::*;
    match m {
        GeoSite { .. } => *has_geosite = true,
        GeoIp { is_private, .. } if !is_private => *has_geoip = true,
        IpAsn(_) | SrcIpAsn(_) => *has_asn = true,
        And(xs) | Or(xs) => xs
            .iter()
            .for_each(|c| collect_matcher_geodata_deps(c, has_geosite, has_geoip, has_asn)),
        Not(x) | NoResolve(x) => {
            collect_matcher_geodata_deps(x, has_geosite, has_geoip, has_asn);
        }
        _ => {}
    }
}
pub(crate) fn count_rule_geodata_dependencies(raw_rules: &[String]) -> (usize, usize, usize) {
    let (mut geosite, mut geoip, mut asn) = (0usize, 0usize, 0usize);
    for line in raw_rules {
        if let Ok(rule) = parse_rule_line(line) {
            let (mut gs, mut gi, mut a) = (false, false, false);
            collect_matcher_geodata_deps(&rule.matcher, &mut gs, &mut gi, &mut a);
            geosite += usize::from(gs);
            geoip += usize::from(gi);
            asn += usize::from(a);
        }
    }
    (geosite, geoip, asn)
}
fn eval_matcher(
    m: &RuleMatcher,
    host: &str,
    md: &Metadata,
    geo: &GeoDatabase,
    rs: Rs<'_>,
    allow_ip: bool,
    nr: bool,
) -> Option<bool> {
    use RuleMatcher::*;
    let (wait, hh) = (!allow_ip && md.dst_ip.is_none() && !nr, !host.is_empty());
    match m {
        MatchAll => Some(true),
        NoResolve(x) => eval_matcher(x, host, md, geo, rs, allow_ip, true),
        Domain(t) => Some(hh && host == t.as_str()),
        DomainSuffix(s) => Some(hh && matches_suffix(host, s)),
        DomainKeyword(kw) => Some(hh && host.contains(kw.as_str())),
        DomainWildcard(p) => Some(hh && wildcard_domain_match(p, host)),
        DomainRegex(re) => Some(hh && re.is_match(host)),
        IpCidr(c) => (!wait).then(|| md.dst_ip.is_some_and(|ip| c.contains(&normalize_ip(ip)))),
        SrcIpCidr(c) => Some(
            md.src_addr
                .is_some_and(|s| c.contains(&normalize_ip(s.ip()))),
        ),
        IpAsn(a) => (!wait).then(|| md.dst_ip.and_then(|ip| geo.lookup_asn(ip)) == Some(*a)),
        SrcIpAsn(a) => Some(md.src_addr.and_then(|s| geo.lookup_asn(s.ip())) == Some(*a)),
        GeoIp {
            code,
            is_private,
            binding,
        } => (!wait).then(|| {
            md.dst_ip
                .is_some_and(|ip| geo.match_geoip_bound(code, *is_private, ip, binding))
        }),
        GeoSite { code, binding } => Some(hh && geo.match_geosite_bound(code, host, binding)),
        DstPort(ps) => Some(ps.iter().any(|r| r.contains(md.dst_port))),
        SrcPort(ps) => Some(
            md.src_addr
                .is_some_and(|s| ps.iter().any(|r| r.contains(s.port()))),
        ),
        Network(n) => Some(md.network == *n),
        InType(t) => Some(md.inbound_type.eq_ignore_ascii_case(t)),
        InName(n) => Some(md.inbound_name.eq_ignore_ascii_case(n)),
        InPort(ps) => Some(md.inbound_port > 0 && ps.iter().any(|r| r.contains(md.inbound_port))),
        InUser(u) => Some(
            md.inbound_user
                .as_deref()
                .is_some_and(|x| x.eq_ignore_ascii_case(u)),
        ),
        ProcessName(n) => Some(
            md.process_name
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(n)),
        ),
        ProcessPath(p) => Some(
            md.process_path
                .as_deref()
                .is_some_and(|x| norm_path(x).eq_ignore_ascii_case(p)),
        ),
        RuleSet(n) => {
            let (Some(_g), Some(lk)) = (enter_depth(), rs) else {
                return Some(false);
            };
            if !wait {
                Some(lk.matches_rule_set(n, md))
            } else {
                lk.matches_rule_set_pre_dns(n, md)
            }
        }
        And(xs) | Or(xs) => {
            let (sc, mut unres) = (matches!(m, Or(_)), false);
            for c in xs {
                match eval_matcher(c, host, md, geo, rs, allow_ip, nr) {
                    Some(v) if v == sc => return Some(v),
                    Some(_) => {}
                    None => unres = true,
                }
            }
            (!unres).then_some(!sc)
        }
        Not(x) => eval_matcher(x, host, md, geo, rs, allow_ip, nr).map(|b| !b),
    }
}
fn split_tgt(after: &str, raw: &str) -> Result<(String, bool)> {
    let mut tail = after.split(',').map(str::trim);
    let tgt = tail
        .next()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| anyhow!("missing target: {raw}"))?;
    Ok((
        tgt.into(),
        tail.any(|t| t.eq_ignore_ascii_case("no-resolve")),
    ))
}
fn parse_net(p: &str) -> Result<IpNet> {
    parse_ip_or_cidr(p).ok_or_else(|| anyhow!("bad IP: {p}"))
}
pub fn parse_rule_line(raw: &str) -> Result<CompiledRule> {
    let (rt, rest) = raw
        .trim()
        .split_once(',')
        .ok_or_else(|| anyhow!("invalid rule: {raw}"))?;
    let (mut rule_type, rest) = (rt.trim().to_ascii_uppercase(), rest.trim());
    let (payload, target, no_resolve, matcher) = if matches!(rule_type.as_str(), "MATCH" | "FINAL")
    {
        rule_type = "MATCH".into();
        (
            String::new(),
            split_tgt(rest, raw)?.0,
            true,
            RuleMatcher::MatchAll,
        )
    } else if matches!(rule_type.as_str(), "AND" | "OR" | "NOT") {
        let close = find_paren(rest)?;
        let pl = rest[..=close].trim().to_string();
        let after = rest[close + 1..]
            .trim_start()
            .strip_prefix(',')
            .ok_or_else(|| anyhow!("logical missing target: {raw}"))?;
        let (tgt, nr) = split_tgt(after, raw)?;
        (pl.clone(), tgt, nr, parse_logical(&rule_type, &pl, 0)?)
    } else {
        let (pl, tgt, nr): (String, String, bool) = if rule_type == "DOMAIN-REGEX" {
            let (body, nr) = peel_nr(rest);
            let (pat, t) = body
                .rsplit_once(',')
                .ok_or_else(|| anyhow!("missing target: {raw}"))?;
            if t.trim().is_empty() {
                bail!("rule missing target: {raw}");
            }
            (pat.trim().into(), t.trim().into(), nr)
        } else {
            let (p, after) = rest
                .split_once(',')
                .ok_or_else(|| anyhow!("missing target: {raw}"))?;
            let (tgt, nr) = split_tgt(after, raw)?;
            (p.trim().into(), tgt, nr)
        };
        let m = parse_simple(&rule_type, &pl)?;
        (pl, tgt, nr, m)
    };
    Ok(CompiledRule {
        rule_type,
        payload,
        target,
        no_resolve,
        matcher,
    })
}
fn parse_ports(spec: &str) -> Result<Vec<PortRange>> {
    let p16 = |s: &str| {
        s.trim()
            .parse::<u16>()
            .map_err(|_| anyhow!("invalid port '{s}'"))
    };
    let out: Vec<_> = spec
        .split([',', '/'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|p| {
            let (a, b) = p.split_once('-').unwrap_or((p, p));
            let (s, e) = (p16(a)?, p16(b)?);
            Ok(PortRange {
                start: s.min(e),
                end: s.max(e),
            })
        })
        .collect::<Result<_>>()?;
    if out.is_empty() {
        bail!("empty port spec");
    }
    Ok(out)
}
fn parse_simple(rt: &str, payload: &str) -> Result<RuleMatcher> {
    use RuleMatcher::*;
    let p = payload.trim();
    let req = || {
        (!p.is_empty())
            .then_some(p)
            .ok_or_else(|| anyhow!("empty {rt} payload"))
    };
    let dom = |l: bool| {
        let c = (if l { p.trim_start_matches('.') } else { p })
            .trim_end_matches('.')
            .to_ascii_lowercase();
        (!c.is_empty())
            .then_some(c)
            .ok_or_else(|| anyhow!("empty {rt} payload"))
    };
    Ok(match rt {
        "DOMAIN" => Domain(dom(false)?),
        "DOMAIN-SUFFIX" => DomainSuffix(dom(true)?),
        "DOMAIN-KEYWORD" => DomainKeyword(req()?.to_ascii_lowercase()),
        "DOMAIN-WILDCARD" => DomainWildcard(req()?.to_ascii_lowercase()),
        "DOMAIN-REGEX" => DomainRegex(Regex::new(req()?)?),
        "IP-CIDR" | "IP-CIDR6" => IpCidr(parse_net(p)?),
        "SRC-IP-CIDR" => SrcIpCidr(parse_net(p)?),
        "IP-ASN" => IpAsn(p.parse()?),
        "SRC-IP-ASN" => SrcIpAsn(p.parse()?),
        "GEOIP" => {
            let code = req()?.to_ascii_uppercase();
            GeoIp {
                is_private: code == "PRIVATE",
                code,
                binding: Default::default(),
            }
        }
        "GEOSITE" => {
            let code = req()?.to_ascii_lowercase();
            GeoSite {
                binding: Arc::new(CachedGeoSiteBinding::new(code.contains('@'))),
                code,
            }
        }
        "DST-PORT" => DstPort(parse_ports(p)?),
        "SRC-PORT" => SrcPort(parse_ports(p)?),
        "NETWORK" => match p.to_ascii_lowercase().as_str() {
            "tcp" => Network(crate::common::Network::Tcp),
            "udp" => Network(crate::common::Network::Udp),
            _ => bail!("invalid NETWORK: {p}"),
        },
        "IN-TYPE" => InType(req()?.into()),
        "IN-NAME" => InName(req()?.into()),
        "IN-PORT" => InPort(parse_ports(p)?),
        "IN-USER" => InUser(req()?.into()),
        "RULE-SET" => RuleSet(req()?.into()),
        "PROCESS-NAME" => ProcessName(req()?.to_ascii_lowercase()),
        "PROCESS-PATH" => ProcessPath(norm_path(req()?)),
        _ => bail!("unsupported rule type: {rt}"),
    })
}
fn find_paren(s: &str) -> Result<usize> {
    let bs = s.as_bytes();
    if bs.first() != Some(&b'(') {
        bail!("logical must start with '('");
    }
    let (mut depth, mut br, mut esc) = (0i32, false, false);
    for (i, &b) in bs.iter().enumerate() {
        if esc {
            esc = false;
            continue;
        }
        if b == b'\\' {
            esc = true;
            continue;
        }
        if br {
            if b == b']' {
                br = false;
            }
            continue;
        }
        match b {
            b'[' => br = true,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(i);
                }
            }
            _ => {}
        }
    }
    bail!("unbalanced parens in logical rule")
}
fn parse_logical(ltype: &str, payload: &str, depth: usize) -> Result<RuleMatcher> {
    if depth >= 16 {
        bail!("logical rule nesting > 16");
    }
    let t = payload.trim();
    if !t.starts_with('(') || !t.ends_with(')') || find_paren(t)? != t.len() - 1 {
        bail!("bad logical: {payload}");
    }
    let (inner, mut kids, mut i) = (t[1..t.len() - 1].trim(), vec![], 0usize);
    let bs = inner.as_bytes();
    while i < bs.len() {
        while i < bs.len() && (bs[i] == b',' || bs[i].is_ascii_whitespace()) {
            i += 1;
        }
        if i >= bs.len() {
            break;
        }
        if bs[i] != b'(' {
            bail!("expected '(' in logical rule");
        }
        let end = i + find_paren(&inner[i..])?;
        let (st, sr) = inner[i + 1..end]
            .trim()
            .split_once(',')
            .ok_or_else(|| anyhow!("bad child"))?;
        let (rt, (body, nr)) = (st.trim().to_ascii_uppercase(), peel_nr(sr.trim()));
        let m = if matches!(rt.as_str(), "AND" | "OR" | "NOT") {
            parse_logical(&rt, body, depth + 1)?
        } else {
            let pl = if matches!(
                rt.as_str(),
                "DOMAIN-REGEX" | "DST-PORT" | "SRC-PORT" | "IN-PORT"
            ) {
                body
            } else {
                body.split(',').next().unwrap_or("").trim()
            };
            parse_simple(&rt, pl)?
        };
        kids.push(if nr {
            RuleMatcher::NoResolve(Box::new(m))
        } else {
            m
        });
        i = end + 1;
    }
    match ltype {
        "AND" if !kids.is_empty() => Ok(RuleMatcher::And(kids)),
        "OR" if !kids.is_empty() => Ok(RuleMatcher::Or(kids)),
        "NOT" if kids.len() == 1 => Ok(RuleMatcher::Not(Box::new(kids.remove(0)))),
        _ => bail!("invalid {ltype} child count: {}", kids.len()),
    }
}
const HASH_K: u64 = 0x9e37_79b9_7f4a_7c15;
const KEY33_MASK: u64 = (1u64 << 33) - 1;
#[inline]
fn mix64(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^ (x >> 33)
}
#[inline]
fn u32_win(w: &[u8]) -> u32 {
    u32::from_ne_bytes([w[0], w[1], w[2], w[3]])
}
#[inline]
fn kw_hash(w: u32) -> u64 {
    let x = (w as u64).wrapping_mul(HASH_K);
    x ^ (x >> 33)
}
#[inline]
fn bloom_bits(h: u64) -> [usize; 2] {
    [(h as usize) & 0x1FFF, ((h >> 13) as usize) & 0x1FFF]
}
#[inline]
fn v4_key(ip: u32, p: u32) -> u64 {
    (1u64 << p) | ((ip as u64) >> (32 - p))
}
#[inline]
fn hash64(mut b: &[u8]) -> u64 {
    let mut h = (b.len() as u64).wrapping_mul(HASH_K);
    while b.len() >= 8 {
        h = (h ^ u64::from_ne_bytes(b[..8].try_into().unwrap())).wrapping_mul(HASH_K);
        b = &b[8..];
    }
    if b.len() >= 4 {
        h = (h ^ u32_win(b) as u64).wrapping_mul(HASH_K);
        b = &b[4..];
    }
    for &c in b {
        h = (h ^ c as u64).wrapping_mul(HASH_K);
    }
    mix64(h)
}
#[inline]
fn rule_str(r: &CompiledRule) -> Option<&str> {
    match &r.matcher {
        RuleMatcher::Domain(s) | RuleMatcher::DomainSuffix(s) | RuleMatcher::ProcessName(s) => {
            Some(s)
        }
        _ => None,
    }
}
#[inline]
fn slot_eq(rules: &[CompiledRule], s: u64, tag: u32, key: &str) -> bool {
    (s >> 32) as u32 == tag && rule_str(&rules[(s as u32 - 1) as usize]) == Some(key)
}
struct ArenaStrIndex(Vec<u64>);
impl ArenaStrIndex {
    fn build(rules: &[CompiledRule], ids: &[u32]) -> Self {
        if ids.is_empty() {
            return Self(vec![]);
        }
        let cap = ((ids.len() * 10) / 6 + 1).next_power_of_two().max(16);
        let (mask, mut slots) = (cap - 1, vec![0u64; cap]);
        for &idx in ids {
            let Some(key) = rule_str(&rules[idx as usize]) else {
                continue;
            };
            let h = hash64(key.as_bytes());
            let (tag, mut pos) = ((h >> 32) as u32, (h as usize) & mask);
            while slots[pos] != 0 && !slot_eq(rules, slots[pos], tag, key) {
                pos = (pos + 1) & mask;
            }
            if slots[pos] == 0 {
                slots[pos] = ((tag as u64) << 32) | ((idx + 1) as u64);
            }
        }
        Self(slots)
    }
    #[inline]
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    #[inline]
    fn get(&self, rules: &[CompiledRule], needle: &str) -> Option<usize> {
        if self.0.is_empty() {
            return None;
        }
        let h = hash64(needle.as_bytes());
        let (tag, mask) = ((h >> 32) as u32, self.0.len() - 1);
        let mut pos = (h as usize) & mask;
        while self.0[pos] != 0 {
            if slot_eq(rules, self.0[pos], tag, needle) {
                return Some((self.0[pos] as u32 - 1) as usize);
            }
            pos = (pos + 1) & mask;
        }
        None
    }
}
struct KeywordIndex {
    short_ids: Vec<u32>,
    bloom: Option<Box<[u64; 128]>>,
    slots: Vec<(u32, u32, u32)>,
    entries: Vec<u32>,
}
impl KeywordIndex {
    fn build(rules: &[CompiledRule], kw_ids: &[u32]) -> Self {
        let (mut short_ids, mut long) = (vec![], vec![]);
        for &id in kw_ids {
            if let RuleMatcher::DomainKeyword(ref kw) = rules[id as usize].matcher {
                if kw.len() < 4 {
                    short_ids.push(id);
                } else {
                    long.push((id, kw.as_bytes()));
                }
            }
        }
        if long.is_empty() {
            return Self {
                short_ids,
                bloom: None,
                slots: vec![],
                entries: vec![],
            };
        }
        let mut freq = HashMap::<u32, u32>::with_capacity(long.len() * 4);
        for &(_, kb) in &long {
            for w in kb.windows(4) {
                *freq.entry(u32_win(w)).or_default() += 1;
            }
        }
        let mut groups = HashMap::<u32, Vec<u32>>::with_capacity(long.len());
        for &(id, kb) in &long {
            let anc = kb
                .windows(4)
                .map(u32_win)
                .fold((0u32, u32::MAX), |b, k| {
                    if freq[&k] <= b.1 {
                        (k, freq[&k])
                    } else {
                        b
                    }
                })
                .0;
            groups.entry(anc).or_default().push(id);
        }
        let cap = ((groups.len() * 10) / 6 + 1).next_power_of_two().max(16);
        let (mask, mut slots) = (cap - 1, vec![(0, 0, 0); cap]);
        let (mut entries, mut bloom) = (Vec::with_capacity(long.len()), Box::new([0u64; 128]));
        for (anchor, idxs) in groups {
            let (start, len, h) = (entries.len() as u32, idxs.len() as u32, kw_hash(anchor));
            entries.extend_from_slice(&idxs);
            for b in bloom_bits(h) {
                bloom[b >> 6] |= 1u64 << (b & 63);
            }
            let mut pos = ((h >> 26) as usize) & mask;
            while slots[pos].2 != 0 {
                pos = (pos + 1) & mask;
            }
            slots[pos] = (anchor, start, len);
        }
        Self {
            short_ids,
            bloom: Some(bloom),
            slots,
            entries,
        }
    }
    #[inline]
    fn find_best(&self, rules: &[CompiledRule], host: &str, best: &mut Option<usize>) {
        let scan = |ids: &[u32], best: &mut Option<usize>| {
            for &id in ids {
                let idx = id as usize;
                if best.is_some_and(|b| idx >= b) {
                    break;
                }
                if let RuleMatcher::DomainKeyword(ref kw) = rules[idx].matcher {
                    if host.contains(kw.as_str()) {
                        *best = Some(idx);
                        break;
                    }
                }
            }
        };
        if !self.short_ids.is_empty() {
            scan(&self.short_ids, best);
        }
        let (Some(ref bloom), hb) = (&self.bloom, host.as_bytes()) else {
            return;
        };
        if hb.len() < 4 {
            return;
        }
        let mask = self.slots.len() - 1;
        for win in hb.windows(4) {
            let w = u32_win(win);
            let h = kw_hash(w);
            if bloom_bits(h)
                .into_iter()
                .any(|b| (bloom[b >> 6] & (1u64 << (b & 63))) == 0)
            {
                continue;
            }
            let mut pos = ((h >> 26) as usize) & mask;
            while self.slots[pos].2 != 0 {
                let (a, s, l) = self.slots[pos];
                if a == w {
                    scan(&self.entries[s as usize..(s + l) as usize], best);
                    break;
                }
                pos = (pos + 1) & mask;
            }
        }
    }
}
struct CidrIndexV4 {
    l1: Option<Box<[u32; 4096]>>,
    pmask: u32,
    zero: Option<u32>,
    table: Vec<u64>,
    min_idx: usize,
    max_idx: usize,
}
impl CidrIndexV4 {
    fn build(es: Vec<(u32, u8, u32)>) -> Self {
        let (mut min_idx, mut max_idx, mut zero, mut pmask) = (usize::MAX, 0, None, 0u32);
        let nz = es.iter().filter(|e| e.1 > 0).count();
        let cap = if nz == 0 {
            0
        } else {
            ((nz * 10) / 6 + 1).next_power_of_two().max(16)
        };
        let (mut table, mut l1): (_, Option<Box<[u32; 4096]>>) = (
            vec![0u64; cap],
            (nz > 8).then(|| vec![0u32; 4096].into_boxed_slice().try_into().unwrap()),
        );
        for (net, plen, idx) in es {
            min_idx = min_idx.min(idx as usize);
            max_idx = max_idx.max(idx as usize);
            if plen == 0 {
                zero.get_or_insert(idx);
                continue;
            }
            let bit = 1u32 << (plen - 1);
            pmask |= bit;
            if let Some(ref mut a) = l1 {
                let (s, n) = (
                    (net >> 20) as usize,
                    if plen < 12 { 1usize << (12 - plen) } else { 1 },
                );
                for b in s..s + n {
                    a[b] |= bit;
                }
            }
            let (key, mask) = (v4_key(net, plen as u32), cap - 1);
            let mut pos = (mix64(key) as usize) & mask;
            while table[pos] != 0 && (table[pos] & KEY33_MASK) != key {
                pos = (pos + 1) & mask;
            }
            if table[pos] == 0 {
                table[pos] = ((idx as u64) << 33) | key;
            }
        }
        Self {
            l1,
            pmask,
            zero,
            table,
            min_idx,
            max_idx,
        }
    }
    #[inline]
    fn find_best(&self, ip: u32) -> Option<usize> {
        let mut best = self.zero.map(|i| i as usize);
        if self.table.is_empty() {
            return best;
        }
        let (mut pm, mask) = (
            self.l1
                .as_ref()
                .map_or(self.pmask, |a| a[(ip >> 20) as usize]),
            self.table.len() - 1,
        );
        while pm != 0 {
            let plen = pm.trailing_zeros() + 1;
            pm &= pm - 1;
            let key = v4_key(ip, plen);
            let mut pos = (mix64(key) as usize) & mask;
            while self.table[pos] != 0 {
                let s = self.table[pos];
                if (s & KEY33_MASK) == key {
                    upd_min(&mut best, Some((s >> 33) as usize));
                    break;
                }
                pos = (pos + 1) & mask;
            }
        }
        best
    }
}
struct CidrIndexV6 {
    pfxs: Vec<u8>,
    map: HashMap<(u128, u8), u32>,
    min_idx: usize,
    max_idx: usize,
}
impl CidrIndexV6 {
    fn build(es: Vec<(u128, u8, u32)>) -> Self {
        let (mut pfxs, mut lo, mut hi, mut map) =
            (vec![], usize::MAX, 0, HashMap::with_capacity(es.len()));
        for (n, p, i) in es {
            if p <= 128 {
                pfxs.push(p);
            }
            lo = lo.min(i as usize);
            hi = hi.max(i as usize);
            map.entry((n, p)).or_insert(i);
        }
        pfxs.sort_unstable();
        pfxs.dedup();
        Self {
            pfxs,
            map,
            min_idx: lo,
            max_idx: hi,
        }
    }
    #[inline]
    fn find_best(&self, ip: u128) -> Option<usize> {
        self.pfxs
            .iter()
            .filter_map(|&p| {
                let m = if p == 0 {
                    0
                } else if p >= 128 {
                    ip
                } else {
                    ip & (u128::MAX << (128 - p))
                };
                self.map.get(&(m, p)).map(|&i| i as usize)
            })
            .min()
    }
}
enum PortIndex {
    Empty,
    Sparse(HashMap<u16, u32>),
    Dense(Box<[u32; 65536]>),
}
impl PortIndex {
    fn from_map(map: HashMap<u16, u32>) -> Self {
        if map.is_empty() {
            return Self::Empty;
        }
        if map.len() > 64 {
            let mut a: Box<[u32; 65536]> =
                vec![u32::MAX; 65536].into_boxed_slice().try_into().unwrap();
            for (p, i) in map {
                a[p as usize] = i;
            }
            Self::Dense(a)
        } else {
            Self::Sparse(map)
        }
    }
    #[inline]
    fn get(&self, p: u16) -> Option<usize> {
        match self {
            Self::Empty => None,
            Self::Sparse(m) => m.get(&p).map(|&i| i as usize),
            Self::Dense(a) => (a[p as usize] != u32::MAX).then_some(a[p as usize] as usize),
        }
    }
}
fn try_index_ports(rs: &[PortRange], idx: u32, map: &mut HashMap<u16, u32>) -> bool {
    if rs
        .iter()
        .map(|r| (r.end as usize - r.start as usize) + 1)
        .sum::<usize>()
        > 64
    {
        return false;
    }
    for r in rs {
        for p in r.start..=r.end {
            map.entry(p).or_insert(idx);
        }
    }
    true
}
pub struct RuleEngine {
    rules: Vec<CompiledRule>,
    strs: [ArenaStrIndex; 3],
    kw: KeywordIndex,
    v4: [CidrIndexV4; 2],
    v6: [CidrIndexV6; 2],
    ports: [PortIndex; 2],
    asn: [HashMap<u32, u32>; 2],
    first_match_all_idx: usize,
    first_host_dep: usize,
    first_idx_res: usize,
    max_nr_ip: usize,
    others: Vec<u32>,
    geo: Arc<GeoDatabase>,
    geo_deps: (usize, usize, usize),
    rules_json_cache: OnceLock<Bytes>,
}
impl RuleEngine {
    pub fn compile(raw_rules: &[String], geo: Arc<GeoDatabase>) -> Self {
        use RuleMatcher::*;
        let (mut rules, mut others) = (Vec::with_capacity(raw_rules.len()), vec![]);
        let (mut s_ids, mut kw_ids): ([Vec<u32>; 3], Vec<u32>) = Default::default();
        let mut v4: [Vec<(u32, u8, u32)>; 2] = Default::default();
        let mut v6: [Vec<(u128, u8, u32)>; 2] = Default::default();
        let mut pm: [HashMap<u16, u32>; 2] = Default::default();
        let mut asn: [HashMap<u32, u32>; 2] = Default::default();
        let (mut ma, mut first_host_dep, mut min_ar, mut max_anr) =
            (usize::MAX, usize::MAX, usize::MAX, 0usize);
        let (mut dep_gs, mut dep_gi, mut dep_asn) = (0usize, 0usize, 0usize);
        for line in raw_rules {
            let rule = match parse_rule_line(line) {
                Ok(r) => {
                    bind_matcher(&r.matcher, &geo);
                    let (mut gs, mut gi, mut a) = (false, false, false);
                    collect_matcher_geodata_deps(&r.matcher, &mut gs, &mut gi, &mut a);
                    dep_gs += usize::from(gs);
                    dep_gi += usize::from(gi);
                    dep_asn += usize::from(a);
                    r
                }
                Err(e) => {
                    let t = line.trim();
                    if !t.is_empty() && !t.starts_with('#') {
                        crate::klog_warn!("[rules] skip '{line}': {e:#}");
                    }
                    continue;
                }
            };
            let (idx, nr) = (rules.len() as u32, usize::from(rule.no_resolve));
            if first_host_dep == usize::MAX && matcher_depends_on_host(&rule.matcher) {
                first_host_dep = idx as usize;
            }
            let ok = match &rule.matcher {
                Domain(_) => {
                    s_ids[0].push(idx);
                    true
                }
                DomainSuffix(_) => {
                    s_ids[1].push(idx);
                    true
                }
                ProcessName(_) => {
                    s_ids[2].push(idx);
                    true
                }
                DomainKeyword(_) => {
                    kw_ids.push(idx);
                    true
                }
                MatchAll => {
                    ma = ma.min(idx as usize);
                    true
                }
                IpCidr(IpNet::V4(n)) => {
                    v4[nr].push((u32::from(n.network()), n.prefix_len(), idx));
                    true
                }
                IpCidr(IpNet::V6(n)) => {
                    v6[nr].push((u128::from(n.network()), n.prefix_len(), idx));
                    true
                }
                DstPort(rs) => try_index_ports(rs, idx, &mut pm[0]),
                SrcPort(rs) => try_index_ports(rs, idx, &mut pm[1]),
                IpAsn(a) => {
                    asn[nr].entry(*a).or_insert(idx);
                    if nr == 1 {
                        max_anr = max_anr.max(idx as usize);
                    } else {
                        min_ar = min_ar.min(idx as usize);
                    }
                    true
                }
                _ => false,
            };
            if !ok {
                others.push(idx);
            }
            rules.push(rule);
        }
        rules.shrink_to_fit();
        others.shrink_to_fit();
        let (v4, v6) = (v4.map(CidrIndexV4::build), v6.map(CidrIndexV6::build));
        let (first_idx_res, max_nr_ip) = (
            v4[0].min_idx.min(v6[0].min_idx).min(min_ar),
            v4[1].max_idx.max(v6[1].max_idx).max(max_anr),
        );
        let strs = s_ids.map(|ids| ArenaStrIndex::build(&rules, &ids));
        Self {
            strs,
            kw: KeywordIndex::build(&rules, &kw_ids),
            v4,
            v6,
            ports: pm.map(PortIndex::from_map),
            asn,
            first_match_all_idx: ma,
            first_host_dep,
            first_idx_res,
            max_nr_ip,
            others,
            rules,
            geo,
            geo_deps: (dep_gs, dep_gi, dep_asn),
            rules_json_cache: OnceLock::new(),
        }
    }
    pub fn geo_deps(&self) -> (usize, usize, usize) {
        self.geo_deps
    }
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }
    pub fn summaries(&self) -> Vec<RuleSummary> {
        self.rules
            .iter()
            .map(|r| RuleSummary {
                rule_type: r.rule_type.clone(),
                payload: r.payload.clone(),
                proxy: r.target.clone(),
            })
            .collect()
    }
    pub fn rules_json_bytes(&self) -> Bytes {
        #[derive(Serialize)]
        struct RuleSummaryRef<'a> {
            #[serde(rename = "type")]
            rule_type: &'a str,
            payload: &'a str,
            proxy: &'a str,
        }
        struct RulesSliceRef<'a>(&'a [CompiledRule]);
        impl Serialize for RulesSliceRef<'_> {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                use serde::ser::SerializeSeq;
                let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
                for r in self.0 {
                    seq.serialize_element(&RuleSummaryRef {
                        rule_type: &r.rule_type,
                        payload: &r.payload,
                        proxy: &r.target,
                    })?;
                }
                seq.end()
            }
        }
        #[derive(Serialize)]
        struct RulesResponseRef<'a> {
            rules: RulesSliceRef<'a>,
        }
        self.rules_json_cache
            .get_or_init(|| {
                let mut buf = Vec::with_capacity(16 + self.rules.len() * 64);
                let _ = serde_json::to_writer(
                    &mut buf,
                    &RulesResponseRef {
                        rules: RulesSliceRef(&self.rules),
                    },
                );
                if buf.is_empty() {
                    Bytes::from_static(b"{\"rules\":[]}")
                } else {
                    Bytes::from(buf)
                }
            })
            .clone()
    }
    pub fn any_rule_needs_ip(&self) -> bool {
        self.first_idx_res < usize::MAX
            || self
                .others
                .iter()
                .any(|&i| self.rules[i as usize].needs_ip(None))
    }
    #[inline]
    fn find_ip(&self, ip: IpAddr, after: Option<usize>) -> (Option<usize>, bool) {
        let (mut b, mut nr_hit) = (None, false);
        let mut apply = |r: Option<usize>, nr: Option<usize>| {
            upd_min(&mut b, r);
            if nr.zip(after).is_some_and(|(i, t)| i <= t) {
                nr_hit = true;
            } else {
                upd_min(&mut b, nr);
            }
        };
        match normalize_ip(ip) {
            IpAddr::V4(a) => apply(
                self.v4[0].find_best(u32::from(a)),
                self.v4[1].find_best(u32::from(a)),
            ),
            IpAddr::V6(a) => apply(
                self.v6[0].find_best(u128::from(a)),
                self.v6[1].find_best(u128::from(a)),
            ),
        }
        if !self.asn[0].is_empty() || !self.asn[1].is_empty() {
            if let Some(a) = self.geo.lookup_asn(ip) {
                apply(
                    self.asn[0].get(&a).map(|&i| i as usize),
                    self.asn[1].get(&a).map(|&i| i as usize),
                );
            }
        }
        (b, nr_hit)
    }
    #[inline]
    fn find_pre(&self, host: &str, meta: &Metadata) -> Option<usize> {
        let mut best = (self.first_match_all_idx < usize::MAX).then_some(self.first_match_all_idx);
        if !host.is_empty() {
            upd_min(&mut best, self.strs[0].get(&self.rules, host));
            if !self.strs[1].is_empty() {
                let mut cur = host;
                loop {
                    upd_min(&mut best, self.strs[1].get(&self.rules, cur));
                    match cur.find('.') {
                        Some(dot) => cur = &cur[dot + 1..],
                        None => break,
                    }
                }
            }
            self.kw.find_best(&self.rules, host, &mut best);
        }
        upd_min(&mut best, self.ports[0].get(meta.dst_port));
        if let Some(sa) = meta.src_addr {
            upd_min(&mut best, self.ports[1].get(sa.port()));
        }
        if !self.strs[2].is_empty() {
            if let Some(ref p) = meta.process_name {
                upd_min(
                    &mut best,
                    self.strs[2].get(&self.rules, HostLower::from_exact(p).as_str()),
                );
            }
        }
        if let Some(ip) = meta.dst_ip {
            upd_min(&mut best, self.find_ip(ip, None).0);
        }
        best
    }
    fn find_nr_after(&self, ip: IpAddr, aft: usize, lim: usize) -> Option<usize> {
        let end = lim.min(self.rules.len());
        if aft + 1 >= end || self.max_nr_ip <= aft {
            return None;
        }
        let (norm, mut asn) = (normalize_ip(ip), None::<Option<u32>>);
        for (off, r) in self.rules[aft + 1..end].iter().enumerate() {
            if !r.no_resolve {
                continue;
            }
            let hit = match &r.matcher {
                RuleMatcher::IpCidr(c) => c.contains(&norm),
                RuleMatcher::IpAsn(a) => {
                    *asn.get_or_insert_with(|| self.geo.lookup_asn(ip)) == Some(*a)
                }
                _ => false,
            };
            if hit {
                return Some(aft + 1 + off);
            }
        }
        None
    }
    #[inline]
    fn tup(&self, i: usize) -> (&str, &str, &str) {
        let r = &self.rules[i];
        (&r.target, &r.rule_type, &r.payload)
    }
    #[inline]
    fn owned(&self, i: usize) -> (String, String, String) {
        if i < self.rules.len() {
            let (t, rt, pl) = self.tup(i);
            (t.into(), rt.into(), pl.into())
        } else {
            ("DIRECT".into(), "MATCH".into(), String::new())
        }
    }
    #[inline]
    fn eval_i(
        &self,
        i: usize,
        h: &str,
        m: &Metadata,
        g: &GeoDatabase,
        rs: Rs<'_>,
        ip: bool,
    ) -> Option<bool> {
        let r = &self.rules[i];
        eval_matcher(&r.matcher, h, m, g, rs, ip, r.no_resolve)
    }
    fn matches_any(
        &self,
        meta: &Metadata,
        geo: &GeoDatabase,
        rs: Rs<'_>,
        allow_ip: bool,
    ) -> Option<bool> {
        if self.first_match_all_idx < usize::MAX {
            return Some(true);
        }
        let hl = HostLower::from_raw(meta.effective_host());
        if self.find_pre(hl.as_str(), meta).is_some() {
            return Some(true);
        }
        let mut unres = !allow_ip && meta.dst_ip.is_none() && self.first_idx_res < usize::MAX;
        for &idx in &self.others {
            match self.eval_i(idx as usize, hl.as_str(), meta, geo, rs, allow_ip) {
                Some(true) => return Some(true),
                Some(false) => {}
                None => unres = true,
            }
        }
        (!unres).then_some(false)
    }
    pub fn matches_any_sync_with_rule_sets(
        &self,
        m: &Metadata,
        g: &GeoDatabase,
        rs: Option<&dyn RuleSetLookup>,
    ) -> bool {
        self.matches_any(m, g, rs, true) == Some(true)
    }
    pub fn matches_any_pre_dns(
        &self,
        m: &Metadata,
        g: &GeoDatabase,
        rs: Option<&dyn RuleSetLookup>,
    ) -> Option<bool> {
        self.matches_any(m, g, rs, false)
    }
    pub fn match_rule_sync(
        &self,
        meta: &Metadata,
        rs: Option<&dyn RuleSetLookup>,
    ) -> (&str, &str, &str) {
        let hl = HostLower::from_raw(meta.effective_host());
        let h = hl.as_str();
        let best = self.find_pre(h, meta).unwrap_or(usize::MAX);
        for &id in &self.others {
            let i = id as usize;
            if i >= best {
                break;
            }
            if self.eval_i(i, h, meta, &self.geo, rs, true) == Some(true) {
                return self.tup(i);
            }
        }
        if best < self.rules.len() {
            self.tup(best)
        } else {
            ("DIRECT", "MATCH", "")
        }
    }
    pub fn match_rule_linear_reference(
        &self,
        meta: &Metadata,
        rs: Option<&dyn RuleSetLookup>,
    ) -> (&str, &str, &str) {
        let hl = HostLower::from_raw(meta.effective_host());
        for i in 0..self.rules.len() {
            if self.eval_i(i, hl.as_str(), meta, &self.geo, rs, true) == Some(true) {
                return self.tup(i);
            }
        }
        ("DIRECT", "MATCH", "")
    }
    async fn resolve_into(
        &self,
        trig: usize,
        best: &mut usize,
        meta: &mut Metadata,
        dns: &crate::dns::DnsResolver,
        dns_view: &crate::dns::DnsConfigView,
        rs: Option<&dyn RuleSetLookup>,
    ) {
        let ip = {
            let host = meta.effective_host().trim().trim_end_matches('.');
            if host.is_empty() {
                return;
            }
            let Ok(ips) = dns.resolve_with_view(dns_view, rs, host).await else {
                return;
            };
            let Some(&ip) = ips.iter().find(|&&ip| !dns_view.is_fake_ip(ip)) else {
                return;
            };
            ip
        };
        meta.dst_ip = Some(ip);
        let (hit, need_nr) = self.find_ip(ip, Some(trig));
        if let Some(i) = hit {
            *best = (*best).min(i);
        }
        if need_nr {
            if let Some(nr) = self.find_nr_after(ip, trig, *best) {
                *best = (*best).min(nr);
            }
        }
    }
    pub fn try_match_host_independent(
        &self,
        meta: &Metadata,
        in_fake: bool,
        rs: Option<&dyn RuleSetLookup>,
    ) -> Option<(&str, &str, &str)> {
        let barrier = if in_fake || meta.dst_ip.is_none() {
            self.first_host_dep.min(self.first_idx_res)
        } else {
            self.first_host_dep
        };
        let mut best = if self.first_match_all_idx < barrier {
            self.first_match_all_idx
        } else {
            usize::MAX
        };
        if let Some(i) = self.ports[0].get(meta.dst_port) {
            best = best.min(i);
        }
        if let Some(sa) = meta.src_addr {
            if let Some(i) = self.ports[1].get(sa.port()) {
                best = best.min(i);
            }
        }
        if !self.strs[2].is_empty() {
            if let Some(ref p) = meta.process_name {
                if let Some(i) = self.strs[2].get(&self.rules, HostLower::from_exact(p).as_str()) {
                    best = best.min(i);
                }
            }
        }
        if !in_fake {
            if let Some(ip) = meta.dst_ip {
                if let Some(i) = self.find_ip(ip, None).0 {
                    best = best.min(i);
                }
            }
        }
        let allow_ip = !in_fake && meta.dst_ip.is_some();
        for &id in &self.others {
            let i = id as usize;
            if i >= best || i >= barrier {
                break;
            }
            let r = &self.rules[i];
            if matcher_depends_on_sniff(&r.matcher, meta, in_fake, r.no_resolve) {
                return None;
            }
            match self.eval_i(i, "", meta, &self.geo, rs, allow_ip) {
                Some(true) => return Some(self.tup(i)),
                Some(false) => {}
                None => return None,
            }
        }
        if best < barrier && best < self.rules.len() {
            Some(self.tup(best))
        } else if barrier == usize::MAX {
            Some(("DIRECT", "MATCH", ""))
        } else {
            None
        }
    }
    pub fn try_match_rule_fast(
        &self,
        meta: &mut Metadata,
        dns: &crate::dns::DnsResolver,
        rs: Option<&dyn RuleSetLookup>,
    ) -> Option<(String, String, String)> {
        let dns_view = dns.current_config_view();
        self.try_match_rule_fast_with_dns_view(meta, dns, &dns_view, rs)
    }
    pub(crate) fn try_match_rule_fast_with_dns_view(
        &self,
        meta: &mut Metadata,
        dns: &crate::dns::DnsResolver,
        dns_view: &crate::dns::DnsConfigView,
        rs: Option<&dyn RuleSetLookup>,
    ) -> Option<(String, String, String)> {
        if meta.dst_ip.is_none() && !meta.dst_host.is_empty() {
            if let Ok(ip) = meta
                .dst_host
                .trim()
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
            {
                meta.dst_ip = Some(ip);
                meta.dst_host.clear();
            }
        }
        if let Some(ip) = meta.dst_ip.filter(|&ip| dns_view.is_fake_ip(ip)) {
            meta.is_fake_ip = true;
            if meta.dst_host.is_empty() {
                if let Some(h) = dns_view.lookup_fake_ip(ip) {
                    meta.dst_host = h;
                }
            }
            meta.dst_ip = None;
        }
        let mut best = {
            let hl = HostLower::from_raw(meta.effective_host());
            let b = self.find_pre(hl.as_str(), meta).unwrap_or(usize::MAX);
            if self.others.is_empty() && (meta.dst_ip.is_some() || self.first_idx_res >= b) {
                return Some(self.owned(b));
            }
            b
        };
        let mut resolved = meta.dst_ip.is_some();
        let mut oi = 0usize;
        loop {
            let mut need_res: Option<usize> = None;
            {
                let hl = HostLower::from_raw(meta.effective_host());
                let host = hl.as_str();
                while oi < self.others.len() {
                    let idx = self.others[oi] as usize;
                    if !resolved && self.first_idx_res < idx.min(best) {
                        need_res = Some(self.first_idx_res);
                        break;
                    }
                    if idx >= best {
                        break;
                    }
                    match self.eval_i(idx, host, meta, &self.geo, rs, resolved) {
                        Some(true) => return Some(self.owned(idx)),
                        Some(false) => oi += 1,
                        None => {
                            need_res = Some(idx);
                            break;
                        }
                    }
                }
                if need_res.is_none() && !resolved && self.first_idx_res < best {
                    need_res = Some(self.first_idx_res);
                    oi = self.others.len();
                }
            }
            if let Some(trig) = need_res {
                let host = meta.effective_host().trim().trim_end_matches('.');
                if host.is_empty() {
                    resolved = true;
                    continue;
                }
                let ips = dns.try_resolve_cached_with_view(dns_view, host)?;
                resolved = true;
                if let Some(&ip) = ips.iter().find(|&&ip| !dns_view.is_fake_ip(ip)) {
                    meta.dst_ip = Some(ip);
                    let (hit, need_nr) = self.find_ip(ip, Some(trig));
                    if let Some(i) = hit {
                        best = best.min(i);
                    }
                    if need_nr {
                        if let Some(nr) = self.find_nr_after(ip, trig, best) {
                            best = best.min(nr);
                        }
                    }
                }
            } else {
                break;
            }
        }
        Some(self.owned(best))
    }
    pub async fn match_rule(
        &self,
        meta: &mut Metadata,
        dns: &crate::dns::DnsResolver,
        rs: Option<&dyn RuleSetLookup>,
    ) -> (String, String, String) {
        let dns_view = dns.current_config_view();
        self.match_rule_with_dns_view(meta, dns, &dns_view, rs)
            .await
    }
    pub(crate) async fn match_rule_with_dns_view(
        &self,
        meta: &mut Metadata,
        dns: &crate::dns::DnsResolver,
        dns_view: &crate::dns::DnsConfigView,
        rs: Option<&dyn RuleSetLookup>,
    ) -> (String, String, String) {
        if meta.dst_ip.is_none() && !meta.dst_host.is_empty() {
            if let Ok(ip) = meta
                .dst_host
                .trim()
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
            {
                meta.dst_ip = Some(ip);
                meta.dst_host.clear();
            }
        }
        if let Some(ip) = meta.dst_ip.filter(|&ip| dns_view.is_fake_ip(ip)) {
            meta.is_fake_ip = true;
            if meta.dst_host.is_empty() {
                if let Some(h) = dns_view.lookup_fake_ip(ip) {
                    meta.dst_host = h;
                }
            }
            meta.dst_ip = None;
        }
        let mut best = {
            let hl = HostLower::from_raw(meta.effective_host());
            let b = self.find_pre(hl.as_str(), meta).unwrap_or(usize::MAX);
            if self.others.is_empty() && (meta.dst_ip.is_some() || self.first_idx_res >= b) {
                return self.owned(b);
            }
            b
        };
        let mut resolved = meta.dst_ip.is_some();
        let mut oi = 0usize;
        loop {
            let mut need_res: Option<usize> = None;
            {
                let hl = HostLower::from_raw(meta.effective_host());
                let host = hl.as_str();
                while oi < self.others.len() {
                    let idx = self.others[oi] as usize;
                    if !resolved && self.first_idx_res < idx.min(best) {
                        need_res = Some(self.first_idx_res);
                        break;
                    }
                    if idx >= best {
                        break;
                    }
                    match self.eval_i(idx, host, meta, &self.geo, rs, resolved) {
                        Some(true) => return self.owned(idx),
                        Some(false) => oi += 1,
                        None => {
                            need_res = Some(idx);
                            break;
                        }
                    }
                }
                if need_res.is_none() && !resolved && self.first_idx_res < best {
                    need_res = Some(self.first_idx_res);
                    oi = self.others.len();
                }
            }
            if let Some(trig) = need_res {
                resolved = true;
                self.resolve_into(trig, &mut best, meta, dns, dns_view, rs)
                    .await;
            } else {
                break;
            }
        }
        self.owned(best)
    }
}
