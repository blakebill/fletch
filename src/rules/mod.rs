use crate::common::{Metadata, Network};
use crate::dns::fakeip::wildcard_domain_match;
use crate::geodata::{CachedGeoIpBinding, CachedGeoSiteBinding, GeoDatabase};
use crate::sniffer::PortRange;
use anyhow::{bail, Result};
use ipnet::{IpNet, Ipv4Net};
use parking_lot::RwLock;
use regex::Regex;
use serde::Serialize;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

/// Zero-allocation stack lowercase host normalizer for hostnames <= 256 bytes.
pub(crate) enum HostLower {
    Stack { buf: [u8; 256], len: usize },
    Heap(String),
}

impl HostLower {
    #[inline]
    pub fn from_raw(raw: &str) -> Self {
        let trimmed = raw.trim().trim_end_matches('.');
        let bytes = trimmed.as_bytes();
        if bytes.len() <= 256 {
            let mut buf = [0u8; 256];
            for (dst, &src) in buf.iter_mut().zip(bytes.iter()) {
                *dst = src.to_ascii_lowercase();
            }
            Self::Stack {
                buf,
                len: bytes.len(),
            }
        } else {
            Self::Heap(trimmed.to_ascii_lowercase())
        }
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Stack { buf, len } => {
                // SAFETY: `trimmed` was valid UTF-8 and `to_ascii_lowercase` only modifies ASCII bytes.
                unsafe { std::str::from_utf8_unchecked(&buf[..*len]) }
            }
            Self::Heap(s) => s.as_str(),
        }
    }
}

#[inline]
fn matches_domain_suffix_lower(host_lower: &str, suffix_lower: &str) -> bool {
    if host_lower.len() < suffix_lower.len() {
        return false;
    }
    if host_lower.len() == suffix_lower.len() {
        return host_lower == suffix_lower;
    }
    let split = host_lower.len() - suffix_lower.len();
    host_lower.as_bytes()[split - 1] == b'.' && &host_lower[split..] == suffix_lower
}

#[inline]
fn normalize_ip_mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

#[inline]
fn normalize_process_path_cmp(p: &str) -> String {
    #[cfg(windows)]
    {
        p.replace('/', "\\")
    }
    #[cfg(not(windows))]
    {
        p.to_string()
    }
}

pub trait RuleSetLookup: Send + Sync {
    fn matches_rule_set(&self, name: &str, meta: &Metadata) -> bool;
    fn needs_ip_resolution(&self, name: &str) -> bool;
    fn matches_rule_set_pre_dns(&self, name: &str, meta: &Metadata) -> Option<bool> {
        if meta.dst_ip.is_some() || !self.needs_ip_resolution(name) {
            return Some(self.matches_rule_set(name, meta));
        }
        if self.matches_rule_set(name, meta) {
            Some(true)
        } else {
            None
        }
    }
}

thread_local! {
    static RULE_SET_DEPTH: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

struct RuleSetDepthGuard;

impl Drop for RuleSetDepthGuard {
    fn drop(&mut self) {
        RULE_SET_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

fn enter_rule_set_depth() -> Option<RuleSetDepthGuard> {
    const MAX_RULE_SET_DEPTH: u8 = 8;
    RULE_SET_DEPTH.with(|d| {
        let cur = d.get();
        if cur >= MAX_RULE_SET_DEPTH {
            None
        } else {
            d.set(cur + 1);
            Some(RuleSetDepthGuard)
        }
    })
}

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
        binding: Arc<RwLock<CachedGeoIpBinding>>,
    },
    GeoSite {
        code: String,
        binding: Arc<RwLock<CachedGeoSiteBinding>>,
    },
    DstPort(Vec<PortRange>),
    SrcPort(Vec<PortRange>),
    Network(Network),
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
    pub fn summary(&self) -> RuleSummary {
        RuleSummary {
            rule_type: self.rule_type.clone(),
            payload: self.payload.clone(),
            proxy: self.target.clone(),
        }
    }

    pub fn needs_ip(&self, rule_sets: Option<&dyn RuleSetLookup>) -> bool {
        if self.no_resolve {
            return false;
        }
        matcher_needs_ip(&self.matcher, rule_sets)
    }

    pub fn matches(
        &self,
        meta: &Metadata,
        geo: &GeoDatabase,
        rule_sets: Option<&dyn RuleSetLookup>,
    ) -> bool {
        let host_lower = HostLower::from_raw(meta.effective_host());
        eval_matcher_fast(&self.matcher, host_lower.as_str(), meta, geo, rule_sets)
    }
}

fn matcher_needs_ip(m: &RuleMatcher, rule_sets: Option<&dyn RuleSetLookup>) -> bool {
    match m {
        RuleMatcher::NoResolve(_) => false,
        RuleMatcher::IpCidr(_) | RuleMatcher::GeoIp { .. } | RuleMatcher::IpAsn(_) => true,
        RuleMatcher::RuleSet(name) => {
            let Some(_guard) = enter_rule_set_depth() else {
                return false;
            };
            rule_sets
                .map(|rs| rs.needs_ip_resolution(name))
                .unwrap_or(false)
        }
        RuleMatcher::And(items) | RuleMatcher::Or(items) => {
            items.iter().any(|c| matcher_needs_ip(c, rule_sets))
        }
        RuleMatcher::Not(inner) => matcher_needs_ip(inner, rule_sets),
        _ => false,
    }
}

fn bind_matcher(m: &RuleMatcher, geo: &GeoDatabase) {
    match m {
        RuleMatcher::GeoSite { code, binding } => {
            *binding.write() = geo.bind_geosite(code);
        }
        RuleMatcher::GeoIp {
            code,
            is_private,
            binding,
        } => {
            if !is_private {
                *binding.write() = geo.bind_geoip(code);
            }
        }
        RuleMatcher::And(items) | RuleMatcher::Or(items) => {
            for item in items {
                bind_matcher(item, geo);
            }
        }
        RuleMatcher::Not(inner) | RuleMatcher::NoResolve(inner) => bind_matcher(inner, geo),
        _ => {}
    }
}

fn eval_matcher_fast(
    m: &RuleMatcher,
    host_lower: &str,
    meta: &Metadata,
    geo: &GeoDatabase,
    rule_sets: Option<&dyn RuleSetLookup>,
) -> bool {
    match m {
        RuleMatcher::MatchAll => true,
        RuleMatcher::Domain(target) => !host_lower.is_empty() && host_lower == target.as_str(),
        RuleMatcher::DomainSuffix(suffix) => {
            !host_lower.is_empty() && matches_domain_suffix_lower(host_lower, suffix.as_str())
        }
        RuleMatcher::DomainKeyword(kw) => !host_lower.is_empty() && host_lower.contains(kw.as_str()),
        RuleMatcher::DomainWildcard(pat) => {
            !host_lower.is_empty() && wildcard_domain_match(pat, host_lower)
        }
        RuleMatcher::DomainRegex(re) => !host_lower.is_empty() && re.is_match(host_lower),
        RuleMatcher::IpCidr(cidr) => meta
            .dst_ip
            .map(|ip| cidr.contains(&normalize_ip_mapped(ip)))
            .unwrap_or(false),
        RuleMatcher::SrcIpCidr(cidr) => meta
            .src_addr
            .map(|sa| cidr.contains(&normalize_ip_mapped(sa.ip())))
            .unwrap_or(false),
        RuleMatcher::IpAsn(asn) => meta
            .dst_ip
            .and_then(|ip| geo.lookup_asn(ip))
            .map(|found| found == *asn)
            .unwrap_or(false),
        RuleMatcher::SrcIpAsn(asn) => meta
            .src_addr
            .and_then(|sa| geo.lookup_asn(sa.ip()))
            .map(|found| found == *asn)
            .unwrap_or(false),
        RuleMatcher::GeoIp {
            code,
            is_private,
            binding,
        } => meta
            .dst_ip
            .map(|ip| geo.match_geoip_bound(code, *is_private, ip, binding))
            .unwrap_or(false),
        RuleMatcher::GeoSite { code, binding } => {
            !host_lower.is_empty() && geo.match_geosite_bound(code, host_lower, binding)
        }
        RuleMatcher::DstPort(ranges) => ranges.iter().any(|r| r.contains(meta.dst_port)),
        RuleMatcher::SrcPort(ranges) => meta
            .src_addr
            .map(|sa| ranges.iter().any(|r| r.contains(sa.port())))
            .unwrap_or(false),
        RuleMatcher::Network(net) => meta.network == *net,
        RuleMatcher::ProcessName(name) => meta
            .process_name
            .as_deref()
            .map(|p| p.eq_ignore_ascii_case(name))
            .unwrap_or(false),
        RuleMatcher::ProcessPath(path) => meta
            .process_path
            .as_deref()
            .map(|p| normalize_process_path_cmp(p).eq_ignore_ascii_case(path))
            .unwrap_or(false),
        RuleMatcher::RuleSet(name) => {
            let Some(_guard) = enter_rule_set_depth() else {
                return false;
            };
            rule_sets
                .map(|rs| rs.matches_rule_set(name, meta))
                .unwrap_or(false)
        }
        RuleMatcher::And(items) => items
            .iter()
            .all(|c| eval_matcher_fast(c, host_lower, meta, geo, rule_sets)),
        RuleMatcher::Or(items) => items
            .iter()
            .any(|c| eval_matcher_fast(c, host_lower, meta, geo, rule_sets)),
        RuleMatcher::Not(inner) => !eval_matcher_fast(inner, host_lower, meta, geo, rule_sets),
        RuleMatcher::NoResolve(inner) => eval_matcher_fast(inner, host_lower, meta, geo, rule_sets),
    }
}

/// Tri-state matcher evaluation without triggering DNS resolution:
/// - `Some(true)` / `Some(false)`: definitively decided without needing `meta.dst_ip`
/// - `None`: depends on an IP rule and `meta.dst_ip` is currently `None` (caller should resolve DNS)
fn eval_matcher_without_ip(
    m: &RuleMatcher,
    host_lower: &str,
    meta: &Metadata,
    geo: &GeoDatabase,
    rule_sets: Option<&dyn RuleSetLookup>,
    no_resolve: bool,
) -> Option<bool> {
    match m {
        RuleMatcher::NoResolve(inner) => {
            eval_matcher_without_ip(inner, host_lower, meta, geo, rule_sets, true)
        }
        RuleMatcher::IpCidr(_) | RuleMatcher::GeoIp { .. } | RuleMatcher::IpAsn(_) => {
            if meta.dst_ip.is_some() || no_resolve {
                Some(eval_matcher_fast(m, host_lower, meta, geo, rule_sets))
            } else {
                None
            }
        }
        RuleMatcher::RuleSet(name) => {
            let Some(_guard) = enter_rule_set_depth() else {
                return Some(false);
            };
            let Some(rs) = rule_sets else {
                return Some(false);
            };
            if meta.dst_ip.is_some() || no_resolve {
                return Some(rs.matches_rule_set(name, meta));
            }
            rs.matches_rule_set_pre_dns(name, meta)
        }
        RuleMatcher::And(items) => {
            let mut unresolved = false;
            for c in items {
                match eval_matcher_without_ip(c, host_lower, meta, geo, rule_sets, no_resolve) {
                    Some(false) => return Some(false),
                    Some(true) => {}
                    None => unresolved = true,
                }
            }
            if unresolved {
                None
            } else {
                Some(true)
            }
        }
        RuleMatcher::Or(items) => {
            let mut unresolved = false;
            for c in items {
                match eval_matcher_without_ip(c, host_lower, meta, geo, rule_sets, no_resolve) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => unresolved = true,
                }
            }
            if unresolved {
                None
            } else {
                Some(false)
            }
        }
        RuleMatcher::Not(inner) => {
            eval_matcher_without_ip(inner, host_lower, meta, geo, rule_sets, no_resolve)
                .map(|b| !b)
        }
        _ => Some(eval_matcher_fast(m, host_lower, meta, geo, rule_sets)),
    }
}

pub fn parse_rule_line(raw: &str) -> Result<CompiledRule> {
    let s = raw.trim();
    let Some((raw_type, rest)) = s.split_once(',') else {
        bail!("invalid rule syntax: {raw}");
    };
    let rule_type = raw_type.trim().to_ascii_uppercase();
    let rest = rest.trim();

    if rule_type == "MATCH" || rule_type == "FINAL" {
        let mut parts = rest.split(',').map(str::trim);
        let target = parts
            .next()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| anyhow::anyhow!("MATCH rule missing target: {raw}"))?
            .to_string();
        return Ok(CompiledRule {
            rule_type: "MATCH".to_string(),
            payload: String::new(),
            target,
            no_resolve: true,
            matcher: RuleMatcher::MatchAll,
        });
    }

    if matches!(rule_type.as_str(), "AND" | "OR" | "NOT") {
        let close_idx = find_matching_paren(rest)?;
        let payload = rest[..=close_idx].trim().to_string();
        let after = rest[close_idx + 1..]
            .trim_start()
            .strip_prefix(',')
            .ok_or_else(|| anyhow::anyhow!("logical rule missing target: {raw}"))?;
        let mut tail = after.split(',').map(str::trim);
        let target = tail
            .next()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| anyhow::anyhow!("logical rule empty target: {raw}"))?
            .to_string();
        let no_resolve = tail.any(|t| t.eq_ignore_ascii_case("no-resolve"));
        let matcher = parse_logical_matcher(&rule_type, &payload, 0)?;
        return Ok(CompiledRule {
            rule_type,
            payload,
            target,
            no_resolve,
            matcher,
        });
    }

    // For `DOMAIN-REGEX`, patterns frequently contain commas (e.g. `{1,5}` quantifiers).
    // Peel optional trailing `,no-resolve`, then split the target from the right.
    let (payload, target, no_resolve) = if rule_type == "DOMAIN-REGEX" {
        let (body, no_res) = if let Some((before, last)) = rest.rsplit_once(',') {
            if last.trim().eq_ignore_ascii_case("no-resolve") {
                (before.trim(), true)
            } else {
                (rest, false)
            }
        } else {
            (rest, false)
        };
        let Some((pat, tgt)) = body.rsplit_once(',') else {
            bail!("rule missing payload or target: {raw}");
        };
        let target = tgt.trim().to_string();
        if target.is_empty() {
            bail!("rule missing target: {raw}");
        }
        (pat.trim().to_string(), target, no_res)
    } else {
        let Some((payload_raw, after_payload)) = rest.split_once(',') else {
            bail!("rule missing payload or target: {raw}");
        };
        let payload = payload_raw.trim().to_string();
        let mut tail = after_payload.split(',').map(str::trim);
        let target = tail
            .next()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| anyhow::anyhow!("rule missing target: {raw}"))?
            .to_string();
        let no_resolve = tail.any(|t| t.eq_ignore_ascii_case("no-resolve"));
        (payload, target, no_resolve)
    };
    let matcher = parse_simple_matcher(&rule_type, &payload)?;

    Ok(CompiledRule {
        rule_type,
        payload,
        target,
        no_resolve,
        matcher,
    })
}

fn peel_trailing_no_resolve(s: &str) -> (&str, bool) {
    if let Some((before, last)) = s.rsplit_once(',') {
        if last.trim().eq_ignore_ascii_case("no-resolve") {
            return (before.trim(), true);
        }
    }
    (s.trim(), false)
}

fn parse_port_ranges_strict(spec: &str) -> Result<Vec<PortRange>> {
    let mut out = Vec::new();
    for part in spec.split(&[',', '/'][..]) {
        let p = part.trim();
        if p.is_empty() {
            bail!("empty port token in '{spec}'");
        }
        if let Some((a, b)) = p.split_once('-') {
            let start: u16 = a
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid port range start in '{p}'"))?;
            let end: u16 = b
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid port range end in '{p}'"))?;
            out.push(PortRange {
                start: start.min(end),
                end: start.max(end),
            });
        } else {
            let v: u16 = p
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid port value '{p}'"))?;
            out.push(PortRange { start: v, end: v });
        }
    }
    if out.is_empty() {
        bail!("empty port specification");
    }
    Ok(out)
}

fn parse_ip_net_or_addr(p: &str) -> Result<IpNet> {
    if let Ok(net) = p.parse::<IpNet>() {
        return Ok(net);
    }
    if let Ok(ip) = p.parse::<IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    bail!("invalid IP/CIDR: {p}")
}

fn parse_condition_parts(rtype: &str, rest: &str, depth: usize) -> Result<RuleMatcher> {
    let (body, no_resolve) = peel_trailing_no_resolve(rest);
    let inner = if matches!(rtype, "AND" | "OR" | "NOT") {
        parse_logical_matcher(rtype, body, depth)?
    } else {
        let payload = if matches!(rtype, "DOMAIN-REGEX" | "DST-PORT" | "SRC-PORT") {
            body
        } else {
            body.split(',').next().unwrap_or("").trim()
        };
        parse_simple_matcher(rtype, payload)?
    };
    if no_resolve {
        Ok(RuleMatcher::NoResolve(Box::new(inner)))
    } else {
        Ok(inner)
    }
}

pub fn parse_classical_condition(raw: &str) -> Result<RuleMatcher> {
    let s = raw.trim();
    let Some((raw_type, rest)) = s.split_once(',') else {
        bail!("invalid classical rule entry: {raw}");
    };
    let rtype = raw_type.trim().to_ascii_uppercase();
    parse_condition_parts(&rtype, rest.trim(), 0)
}

fn parse_simple_matcher(rule_type: &str, payload: &str) -> Result<RuleMatcher> {
    let p = payload.trim();
    match rule_type {
        "DOMAIN" => {
            let clean = p.trim_end_matches('.').to_ascii_lowercase();
            if clean.is_empty() {
                bail!("empty DOMAIN payload");
            }
            Ok(RuleMatcher::Domain(clean))
        }
        "DOMAIN-SUFFIX" => {
            let clean = p
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if clean.is_empty() {
                bail!("empty DOMAIN-SUFFIX payload");
            }
            Ok(RuleMatcher::DomainSuffix(clean))
        }
        "DOMAIN-KEYWORD" => {
            if p.is_empty() {
                bail!("empty DOMAIN-KEYWORD payload");
            }
            Ok(RuleMatcher::DomainKeyword(p.to_ascii_lowercase()))
        }
        "DOMAIN-WILDCARD" => {
            if p.is_empty() {
                bail!("empty DOMAIN-WILDCARD payload");
            }
            Ok(RuleMatcher::DomainWildcard(p.to_ascii_lowercase()))
        }
        "DOMAIN-REGEX" => {
            if p.is_empty() {
                bail!("empty DOMAIN-REGEX payload");
            }
            Ok(RuleMatcher::DomainRegex(Regex::new(p)?))
        }
        "IP-CIDR" | "IP-CIDR6" => Ok(RuleMatcher::IpCidr(parse_ip_net_or_addr(p)?)),
        "SRC-IP-CIDR" => Ok(RuleMatcher::SrcIpCidr(parse_ip_net_or_addr(p)?)),
        "IP-ASN" => Ok(RuleMatcher::IpAsn(p.parse()?)),
        "SRC-IP-ASN" => Ok(RuleMatcher::SrcIpAsn(p.parse()?)),
        "GEOIP" => {
            if p.is_empty() {
                bail!("empty GEOIP payload");
            }
            let code = p.to_ascii_uppercase();
            let is_private = code == "PRIVATE";
            Ok(RuleMatcher::GeoIp {
                code,
                is_private,
                binding: Arc::new(RwLock::new(CachedGeoIpBinding::default())),
            })
        }
        "GEOSITE" => {
            if p.is_empty() {
                bail!("empty GEOSITE payload");
            }
            Ok(RuleMatcher::GeoSite {
                code: p.to_ascii_lowercase(),
                binding: Arc::new(RwLock::new(CachedGeoSiteBinding::default())),
            })
        }
        "DST-PORT" => Ok(RuleMatcher::DstPort(parse_port_ranges_strict(p)?)),
        "SRC-PORT" => Ok(RuleMatcher::SrcPort(parse_port_ranges_strict(p)?)),
        "NETWORK" => match p.to_ascii_lowercase().as_str() {
            "tcp" => Ok(RuleMatcher::Network(Network::Tcp)),
            "udp" => Ok(RuleMatcher::Network(Network::Udp)),
            _ => bail!("invalid NETWORK value: {p}"),
        },
        "PROCESS-NAME" => {
            if p.is_empty() {
                bail!("empty PROCESS-NAME payload");
            }
            Ok(RuleMatcher::ProcessName(p.to_string()))
        }
        "PROCESS-PATH" => {
            if p.is_empty() {
                bail!("empty PROCESS-PATH payload");
            }
            Ok(RuleMatcher::ProcessPath(normalize_process_path_cmp(p)))
        }
        "RULE-SET" => {
            if p.is_empty() {
                bail!("empty RULE-SET payload");
            }
            Ok(RuleMatcher::RuleSet(p.to_string()))
        }
        other => bail!("unsupported rule type: {other}"),
    }
}

fn find_matching_paren(s: &str) -> Result<usize> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'(') {
        bail!("logical payload must start with '('");
    }
    let mut depth = 0i32;
    let mut in_bracket = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            continue;
        }
        if in_bracket {
            if b == b']' {
                in_bracket = false;
            }
            continue;
        }
        match b {
            b'[' => in_bracket = true,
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
    bail!("unbalanced parentheses in logical rule")
}

const MAX_LOGICAL_RULE_DEPTH: usize = 16;

fn parse_logical_matcher(logical_type: &str, payload: &str, depth: usize) -> Result<RuleMatcher> {
    if depth >= MAX_LOGICAL_RULE_DEPTH {
        bail!("logical rule nesting exceeds max depth ({MAX_LOGICAL_RULE_DEPTH})");
    }
    let trimmed = payload.trim();
    if !trimmed.starts_with('(') || !trimmed.ends_with(')') {
        bail!("invalid logical payload: {payload}");
    }
    if find_matching_paren(trimmed)? != trimmed.len() - 1 {
        bail!("logical payload has trailing or unbalanced outer parentheses: {payload}");
    }
    let inner = trimmed[1..trimmed.len() - 1].trim();
    let mut children = Vec::new();
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b',' || bytes[i].is_ascii_whitespace()) {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] != b'(' {
            bail!("expected '(' in logical rule at: {}", &inner[i..]);
        }
        let end = i + find_matching_paren(&inner[i..])?;
        let child_str = inner[i + 1..end].trim();
        let Some((sub_type_raw, sub_rest)) = child_str.split_once(',') else {
            bail!("invalid logical child: {child_str}");
        };
        let sub_type = sub_type_raw.trim().to_ascii_uppercase();
        let child = parse_condition_parts(&sub_type, sub_rest.trim(), depth + 1)?;
        children.push(child);
        i = end + 1;
    }

    match logical_type {
        "AND" => {
            if children.is_empty() {
                bail!("AND rule must contain at least 1 child");
            }
            Ok(RuleMatcher::And(children))
        }
        "OR" => {
            if children.is_empty() {
                bail!("OR rule must contain at least 1 child");
            }
            Ok(RuleMatcher::Or(children))
        }
        "NOT" => {
            if children.len() != 1 {
                bail!("NOT rule must contain exactly 1 child");
            }
            Ok(RuleMatcher::Not(Box::new(children.remove(0))))
        }
        _ => bail!("unknown logical type: {logical_type}"),
    }
}

#[inline]
const fn v4_prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

#[inline]
fn hash_str_fnv(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^ (h >> 33)
}

#[inline]
fn hash_v4_cidr(net: u32, prefix_len: u8) -> u64 {
    let mut k = ((prefix_len as u64) << 32) | (net as u64);
    k ^= k >> 33;
    k = k.wrapping_mul(0xff51_afd7_ed55_8ccd);
    k ^= k >> 33;
    k
}

/// 16-byte cache-line-friendly compact rule representation backed by a single contiguous
/// string arena and interned outbound target table (eliminating ~4–5 heap allocations per rule).
enum CompactRule {
    Domain {
        off: u32,
        len: u16,
        target: u16,
    },
    DomainSuffix {
        off: u32,
        len: u16,
        target: u16,
    },
    DomainKeyword {
        off: u32,
        len: u16,
        target: u16,
    },
    IpCidrV4 {
        off: u32,
        len: u16,
        target: u16,
        net: u32,
        prefix_len: u8,
        no_resolve: bool,
    },
    Other(Box<CompiledRule>),
}

impl CompactRule {
    #[inline]
    fn rule_type(&self) -> &str {
        match self {
            Self::Domain { .. } => "DOMAIN",
            Self::DomainSuffix { .. } => "DOMAIN-SUFFIX",
            Self::DomainKeyword { .. } => "DOMAIN-KEYWORD",
            Self::IpCidrV4 { .. } => "IP-CIDR",
            Self::Other(r) => r.rule_type.as_str(),
        }
    }

    #[inline]
    fn payload<'a>(&'a self, arena: &'a str) -> &'a str {
        match self {
            Self::Domain { off, len, .. }
            | Self::DomainSuffix { off, len, .. }
            | Self::DomainKeyword { off, len, .. }
            | Self::IpCidrV4 { off, len, .. } => {
                let s = *off as usize;
                &arena[s..s + (*len as usize)]
            }
            Self::Other(r) => r.payload.as_str(),
        }
    }

    #[inline]
    fn target<'a>(&'a self, targets: &'a [Box<str>]) -> &'a str {
        match self {
            Self::Domain { target, .. }
            | Self::DomainSuffix { target, .. }
            | Self::DomainKeyword { target, .. }
            | Self::IpCidrV4 { target, .. } => targets[*target as usize].as_ref(),
            Self::Other(r) => r.target.as_str(),
        }
    }

    #[inline]
    fn exact_domain_key<'a>(&'a self, arena: &'a str) -> Option<&'a str> {
        match self {
            Self::Domain { off, len, .. } => {
                let s = *off as usize;
                Some(&arena[s..s + (*len as usize)])
            }
            Self::Other(r) => match &r.matcher {
                RuleMatcher::Domain(d) => Some(d.as_str()),
                _ => None,
            },
            _ => None,
        }
    }

    #[inline]
    fn suffix_domain_key<'a>(&'a self, arena: &'a str) -> Option<&'a str> {
        match self {
            Self::DomainSuffix { off, len, .. } => {
                let s = *off as usize;
                Some(&arena[s..s + (*len as usize)])
            }
            Self::Other(r) => match &r.matcher {
                RuleMatcher::DomainSuffix(s) => Some(s.as_str()),
                _ => None,
            },
            _ => None,
        }
    }

    #[inline]
    fn no_resolve_v4_key(&self) -> Option<(u32, u8)> {
        match self {
            Self::IpCidrV4 {
                net,
                prefix_len,
                no_resolve: true,
                ..
            } => Some((*net, *prefix_len)),
            _ => None,
        }
    }

    fn summary(&self, arena: &str, targets: &[Box<str>]) -> RuleSummary {
        RuleSummary {
            rule_type: self.rule_type().to_string(),
            payload: self.payload(arena).to_string(),
            proxy: self.target(targets).to_string(),
        }
    }

    #[inline]
    fn needs_ip(&self) -> bool {
        match self {
            Self::Domain { .. } | Self::DomainSuffix { .. } | Self::DomainKeyword { .. } => false,
            Self::IpCidrV4 { no_resolve, .. } => !*no_resolve,
            Self::Other(r) => r.needs_ip(None),
        }
    }

    #[inline]
    fn matches_fast(
        &self,
        arena: &str,
        host_lower: &str,
        meta: &Metadata,
        geo: &GeoDatabase,
        rule_sets: Option<&dyn RuleSetLookup>,
    ) -> bool {
        match self {
            Self::Domain { off, len, .. } => {
                !host_lower.is_empty() && host_lower == &arena[*off as usize..*off as usize + *len as usize]
            }
            Self::DomainSuffix { off, len, .. } => {
                !host_lower.is_empty()
                    && matches_domain_suffix_lower(
                        host_lower,
                        &arena[*off as usize..*off as usize + *len as usize],
                    )
            }
            Self::DomainKeyword { off, len, .. } => {
                !host_lower.is_empty()
                    && host_lower.contains(&arena[*off as usize..*off as usize + *len as usize])
            }
            Self::IpCidrV4 {
                net, prefix_len, ..
            } => match meta.dst_ip.map(normalize_ip_mapped) {
                Some(IpAddr::V4(v4)) => (u32::from(v4) & v4_prefix_mask(*prefix_len)) == *net,
                _ => false,
            },
            Self::Other(r) => eval_matcher_fast(&r.matcher, host_lower, meta, geo, rule_sets),
        }
    }

    #[inline]
    fn eval_without_ip(
        &self,
        arena: &str,
        host_lower: &str,
        meta: &Metadata,
        geo: &GeoDatabase,
        rule_sets: Option<&dyn RuleSetLookup>,
    ) -> Option<bool> {
        match self {
            Self::Domain { .. } | Self::DomainSuffix { .. } | Self::DomainKeyword { .. } => {
                Some(self.matches_fast(arena, host_lower, meta, geo, rule_sets))
            }
            Self::IpCidrV4 {
                net,
                prefix_len,
                no_resolve,
                ..
            } => {
                if let Some(ip) = meta.dst_ip.map(normalize_ip_mapped) {
                    Some(match ip {
                        IpAddr::V4(v4) => (u32::from(v4) & v4_prefix_mask(*prefix_len)) == *net,
                        IpAddr::V6(_) => false,
                    })
                } else if *no_resolve {
                    Some(false)
                } else {
                    None
                }
            }
            Self::Other(r) => {
                eval_matcher_without_ip(&r.matcher, host_lower, meta, geo, rule_sets, r.no_resolve)
            }
        }
    }
}

/// Zero-allocation open-addressed hash table storing `rule_idx + 1` (0 = empty) pointing into
/// `RuleEngine.rules` + `RuleEngine.arena`.
struct ArenaStrIndex {
    slots: Vec<u32>,
}

impl ArenaStrIndex {
    fn build(
        rules: &[CompactRule],
        arena: &str,
        indices: &[u32],
        key_fn: for<'a> fn(&'a CompactRule, &'a str) -> Option<&'a str>,
    ) -> Self {
        if indices.is_empty() {
            return Self { slots: Vec::new() };
        }
        let cap = ((indices.len() * 10) / 6 + 1).next_power_of_two().max(16);
        let mask = cap - 1;
        let mut slots = vec![0u32; cap];
        for &idx in indices {
            let Some(key) = key_fn(&rules[idx as usize], arena) else {
                continue;
            };
            let mut pos = (hash_str_fnv(key) as usize) & mask;
            loop {
                let slot = slots[pos];
                if slot == 0 {
                    slots[pos] = idx + 1;
                    break;
                }
                let existing_idx = (slot - 1) as usize;
                if key_fn(&rules[existing_idx], arena) == Some(key) {
                    // Preserve earliest rule index (strict priority semantics)
                    break;
                }
                pos = (pos + 1) & mask;
            }
        }
        Self { slots }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    #[inline]
    fn get(
        &self,
        rules: &[CompactRule],
        arena: &str,
        needle: &str,
        key_fn: for<'a> fn(&'a CompactRule, &'a str) -> Option<&'a str>,
    ) -> Option<usize> {
        let len = self.slots.len();
        if len == 0 {
            return None;
        }
        let mask = len - 1;
        let mut pos = (hash_str_fnv(needle) as usize) & mask;
        loop {
            let slot = self.slots[pos];
            if slot == 0 {
                return None;
            }
            let idx = (slot - 1) as usize;
            if key_fn(&rules[idx], arena) == Some(needle) {
                return Some(idx);
            }
            pos = (pos + 1) & mask;
        }
    }
}

/// Zero-allocation open-addressed IPv4 CIDR hash table keyed by `(network_u32, prefix_len)` for
/// O(distinct_prefix_lens) lookup of `no-resolve` IPv4 `IP-CIDR` rules.
struct V4CidrIndex {
    prefix_mask: u64,
    slots: Vec<u32>,
    max_rule_idx: usize,
}

impl V4CidrIndex {
    fn build(rules: &[CompactRule], indices: &[u32]) -> Self {
        if indices.is_empty() {
            return Self {
                prefix_mask: 0,
                slots: Vec::new(),
                max_rule_idx: 0,
            };
        }
        let cap = ((indices.len() * 10) / 6 + 1).next_power_of_two().max(16);
        let mask = cap - 1;
        let mut slots = vec![0u32; cap];
        let mut prefix_mask = 0u64;
        let mut max_rule_idx = 0usize;
        for &idx in indices {
            let Some((net, plen)) = rules[idx as usize].no_resolve_v4_key() else {
                continue;
            };
            prefix_mask |= 1u64 << (plen as u32);
            max_rule_idx = max_rule_idx.max(idx as usize);
            let mut pos = (hash_v4_cidr(net, plen) as usize) & mask;
            loop {
                let slot = slots[pos];
                if slot == 0 {
                    slots[pos] = idx + 1;
                    break;
                }
                let existing_idx = (slot - 1) as usize;
                if rules[existing_idx].no_resolve_v4_key() == Some((net, plen)) {
                    break;
                }
                pos = (pos + 1) & mask;
            }
        }
        Self {
            prefix_mask,
            slots,
            max_rule_idx,
        }
    }

    #[inline]
    fn find_best(&self, rules: &[CompactRule], ip_u32: u32) -> Option<usize> {
        let len = self.slots.len();
        if len == 0 || self.prefix_mask == 0 {
            return None;
        }
        let mask = len - 1;
        let mut best: Option<usize> = None;
        let mut rem = self.prefix_mask;
        while rem != 0 {
            let plen = rem.trailing_zeros() as u8;
            rem &= rem - 1;
            let net = ip_u32 & v4_prefix_mask(plen);
            let mut pos = (hash_v4_cidr(net, plen) as usize) & mask;
            loop {
                let slot = self.slots[pos];
                if slot == 0 {
                    break;
                }
                let idx = (slot - 1) as usize;
                if rules[idx].no_resolve_v4_key() == Some((net, plen)) {
                    best = Some(best.map_or(idx, |prev| prev.min(idx)));
                    break;
                }
                pos = (pos + 1) & mask;
            }
        }
        best
    }
}

#[inline]
fn intern_target(targets: &mut Vec<Box<str>>, map: &mut HashMap<Box<str>, u16>, raw: &str) -> Option<u16> {
    if let Some(&id) = map.get(raw) {
        return Some(id);
    }
    if targets.len() >= u16::MAX as usize {
        return None;
    }
    let id = targets.len() as u16;
    let owned: Box<str> = raw.into();
    targets.push(owned.clone());
    map.insert(owned, id);
    Some(id)
}

#[inline]
fn push_arena(arena: &mut String, s: &str) -> Option<(u32, u16)> {
    if s.len() > u16::MAX as usize || arena.len() + s.len() > u32::MAX as usize {
        return None;
    }
    let off = arena.len() as u32;
    arena.push_str(s);
    Some((off, s.len() as u16))
}

#[inline]
fn is_already_lower_ascii(s: &str) -> bool {
    !s.bytes().any(|b| b.is_ascii_uppercase())
}

/// Zero-allocation fast parser for the 4 high-volume rule types (`DOMAIN`, `DOMAIN-SUFFIX`,
/// `DOMAIN-KEYWORD`, `IP-CIDR` IPv4), avoiding 4 heap Strings + Box allocations per line.
fn try_parse_compact_rule(
    raw: &str,
    arena: &mut String,
    targets: &mut Vec<Box<str>>,
    target_map: &mut HashMap<Box<str>, u16>,
) -> Option<CompactRule> {
    let s = raw.trim();
    let (raw_type, rest) = s.split_once(',')?;
    let rtype = raw_type.trim();
    let kind = if rtype.eq_ignore_ascii_case("DOMAIN") {
        0u8
    } else if rtype.eq_ignore_ascii_case("DOMAIN-SUFFIX") {
        1u8
    } else if rtype.eq_ignore_ascii_case("DOMAIN-KEYWORD") {
        2u8
    } else if rtype.eq_ignore_ascii_case("IP-CIDR") {
        3u8
    } else {
        return None;
    };

    let (payload_raw, after_payload) = rest.trim().split_once(',')?;
    let payload = payload_raw.trim();
    let mut tail = after_payload.split(',').map(str::trim);
    let target_str = tail.next().filter(|t| !t.is_empty())?;
    let no_resolve = tail.any(|t| t.eq_ignore_ascii_case("no-resolve"));

    match kind {
        0 => {
            if payload.is_empty() || payload.ends_with('.') || !is_already_lower_ascii(payload) {
                return None;
            }
            let target = intern_target(targets, target_map, target_str)?;
            let (off, len) = push_arena(arena, payload)?;
            Some(CompactRule::Domain { off, len, target })
        }
        1 => {
            if payload.is_empty()
                || payload.starts_with('.')
                || payload.ends_with('.')
                || !is_already_lower_ascii(payload)
            {
                return None;
            }
            let target = intern_target(targets, target_map, target_str)?;
            let (off, len) = push_arena(arena, payload)?;
            Some(CompactRule::DomainSuffix { off, len, target })
        }
        2 => {
            if payload.is_empty() || !is_already_lower_ascii(payload) {
                return None;
            }
            let target = intern_target(targets, target_map, target_str)?;
            let (off, len) = push_arena(arena, payload)?;
            Some(CompactRule::DomainKeyword { off, len, target })
        }
        3 => {
            let v4net: Ipv4Net = payload.parse().ok()?;
            let target = intern_target(targets, target_map, target_str)?;
            let (off, len) = push_arena(arena, payload)?;
            Some(CompactRule::IpCidrV4 {
                off,
                len,
                target,
                net: u32::from(v4net.network()),
                prefix_len: v4net.prefix_len(),
                no_resolve,
            })
        }
        _ => None,
    }
}

pub struct RuleEngine {
    arena: String,
    targets: Vec<Box<str>>,
    rules: Vec<CompactRule>,
    /// Earliest rule index for exact `DOMAIN` matches (`O(1)`), zero per-entry heap allocs.
    exact_domain_index: ArenaStrIndex,
    /// Earliest rule index for `DOMAIN-SUFFIX` matches (`O(labels)`), zero per-entry heap allocs.
    suffix_domain_index: ArenaStrIndex,
    /// Earliest rule index for `no-resolve` IPv4 `IP-CIDR` matches (`O(distinct_prefix_lens)`).
    no_resolve_v4_index: V4CidrIndex,
    /// Ordered rule indices of all remaining rules not served by the O(1) indices above.
    other_rule_indices: Vec<u32>,
    geo: Arc<GeoDatabase>,
}

impl RuleEngine {
    pub fn compile(raw_rules: &[String], geo: Arc<GeoDatabase>) -> Self {
        let mut arena = String::with_capacity(raw_rules.len().saturating_mul(28));
        let mut targets: Vec<Box<str>> = Vec::with_capacity(16);
        let mut target_map: HashMap<Box<str>, u16> = HashMap::with_capacity(16);
        let mut rules: Vec<CompactRule> = Vec::with_capacity(raw_rules.len());
        let mut exact_indices: Vec<u32> = Vec::new();
        let mut suffix_indices: Vec<u32> = Vec::new();
        let mut no_resolve_v4_indices: Vec<u32> = Vec::new();
        let mut other_rule_indices: Vec<u32> = Vec::new();

        for line in raw_rules {
            let idx = rules.len() as u32;
            if let Some(compact) =
                try_parse_compact_rule(line, &mut arena, &mut targets, &mut target_map)
            {
                match &compact {
                    CompactRule::Domain { .. } => exact_indices.push(idx),
                    CompactRule::DomainSuffix { .. } => suffix_indices.push(idx),
                    CompactRule::IpCidrV4 {
                        no_resolve: true, ..
                    } => no_resolve_v4_indices.push(idx),
                    _ => other_rule_indices.push(idx),
                }
                rules.push(compact);
            } else {
                match parse_rule_line(line) {
                    Ok(r) => {
                        bind_matcher(&r.matcher, &geo);
                        match &r.matcher {
                            RuleMatcher::Domain(_) => exact_indices.push(idx),
                            RuleMatcher::DomainSuffix(_) => suffix_indices.push(idx),
                            _ => other_rule_indices.push(idx),
                        }
                        rules.push(CompactRule::Other(Box::new(r)));
                    }
                    Err(err) => {
                        if !line.trim().is_empty() && !line.trim_start().starts_with('#') {
                            crate::klog_warn!("[rules] skipping invalid rule '{line}': {err:#}");
                        }
                    }
                }
            }
        }

        arena.shrink_to_fit();
        targets.shrink_to_fit();
        rules.shrink_to_fit();
        other_rule_indices.shrink_to_fit();

        let exact_domain_index =
            ArenaStrIndex::build(&rules, &arena, &exact_indices, CompactRule::exact_domain_key);
        let suffix_domain_index = ArenaStrIndex::build(
            &rules,
            &arena,
            &suffix_indices,
            CompactRule::suffix_domain_key,
        );
        let no_resolve_v4_index = V4CidrIndex::build(&rules, &no_resolve_v4_indices);

        Self {
            arena,
            targets,
            rules,
            exact_domain_index,
            suffix_domain_index,
            no_resolve_v4_index,
            other_rule_indices,
            geo,
        }
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn summaries(&self) -> Vec<RuleSummary> {
        self.rules
            .iter()
            .map(|r| r.summary(&self.arena, &self.targets))
            .collect()
    }

    pub fn any_rule_needs_ip(&self) -> bool {
        self.other_rule_indices
            .iter()
            .any(|&idx| self.rules[idx as usize].needs_ip())
    }

    #[inline]
    fn find_best_domain_index(&self, host_lower: &str) -> Option<usize> {
        if host_lower.is_empty() {
            return None;
        }
        let mut best: Option<usize> = None;
        if !self.exact_domain_index.is_empty() {
            if let Some(idx) = self.exact_domain_index.get(
                &self.rules,
                &self.arena,
                host_lower,
                CompactRule::exact_domain_key,
            ) {
                best = Some(idx);
            }
        }
        if !self.suffix_domain_index.is_empty() {
            let mut cur = host_lower;
            loop {
                if let Some(idx) = self.suffix_domain_index.get(
                    &self.rules,
                    &self.arena,
                    cur,
                    CompactRule::suffix_domain_key,
                ) {
                    best = Some(best.map_or(idx, |prev| prev.min(idx)));
                }
                match cur.find('.') {
                    Some(dot) => cur = &cur[dot + 1..],
                    None => break,
                }
            }
        }
        best
    }

    #[inline]
    fn find_best_fast_index(&self, host_lower: &str, dst_ip: Option<IpAddr>) -> Option<usize> {
        let mut best = self.find_best_domain_index(host_lower);
        if let Some(IpAddr::V4(v4)) = dst_ip.map(normalize_ip_mapped) {
            if let Some(v4_idx) = self.no_resolve_v4_index.find_best(&self.rules, u32::from(v4)) {
                best = Some(best.map_or(v4_idx, |prev| prev.min(v4_idx)));
            }
        }
        best
    }

    /// Scans compact 16-byte rules after `after_idx` for a `no-resolve` IPv4 CIDR match.
    /// Only invoked in the rare case where a non-no-resolve rule resolves DNS mid-loop and
    /// additional `no-resolve` IPv4 CIDR rules exist later in the table.
    fn find_no_resolve_v4_after(
        &self,
        ip_u32: u32,
        after_idx: usize,
        limit_exclusive: usize,
    ) -> Option<usize> {
        let end = limit_exclusive.min(self.rules.len());
        if after_idx + 1 >= end || self.no_resolve_v4_index.max_rule_idx <= after_idx {
            return None;
        }
        for (offset, rule) in self.rules[after_idx + 1..end].iter().enumerate() {
            if let CompactRule::IpCidrV4 {
                net,
                prefix_len,
                no_resolve: true,
                ..
            } = rule
            {
                if (ip_u32 & v4_prefix_mask(*prefix_len)) == *net {
                    return Some(after_idx + 1 + offset);
                }
            }
        }
        None
    }

    #[inline]
    fn rule_tuple(&self, idx: usize) -> (&str, &str, &str) {
        let r = &self.rules[idx];
        (
            r.target(&self.targets),
            r.rule_type(),
            r.payload(&self.arena),
        )
    }

    pub fn matches_any_sync(&self, meta: &Metadata, geo: &GeoDatabase) -> bool {
        self.matches_any_sync_with_rule_sets(meta, geo, None)
    }

    pub fn matches_any_sync_with_rule_sets(
        &self,
        meta: &Metadata,
        geo: &GeoDatabase,
        rule_sets: Option<&dyn RuleSetLookup>,
    ) -> bool {
        let host_lower = HostLower::from_raw(meta.effective_host());
        let host_str = host_lower.as_str();
        if self.find_best_fast_index(host_str, meta.dst_ip).is_some() {
            return true;
        }
        self.other_rule_indices.iter().any(|&idx| {
            self.rules[idx as usize].matches_fast(&self.arena, host_str, meta, geo, rule_sets)
        })
    }

    pub fn matches_any_pre_dns(
        &self,
        meta: &Metadata,
        geo: &GeoDatabase,
        rule_sets: Option<&dyn RuleSetLookup>,
    ) -> Option<bool> {
        let host_lower = HostLower::from_raw(meta.effective_host());
        let host_str = host_lower.as_str();
        if self.find_best_fast_index(host_str, meta.dst_ip).is_some() {
            return Some(true);
        }
        let mut unresolved = false;
        for &idx in &self.other_rule_indices {
            match self.rules[idx as usize].eval_without_ip(
                &self.arena,
                host_str,
                meta,
                geo,
                rule_sets,
            ) {
                Some(true) => return Some(true),
                Some(false) => {}
                None => unresolved = true,
            }
        }
        if unresolved {
            None
        } else {
            Some(false)
        }
    }

    /// Synchronous rule matching without DNS resolution (for benchmarking and pure sync checks).
    pub fn match_rule_sync(
        &self,
        meta: &Metadata,
        rule_sets: Option<&dyn RuleSetLookup>,
    ) -> (&str, &str, &str) {
        let host_lower = HostLower::from_raw(meta.effective_host());
        let host_str = host_lower.as_str();
        let best_fast_idx = self.find_best_fast_index(host_str, meta.dst_ip);

        for &idx_u32 in &self.other_rule_indices {
            let idx = idx_u32 as usize;
            if let Some(best) = best_fast_idx {
                if idx >= best {
                    break;
                }
            }
            if self.rules[idx].matches_fast(&self.arena, host_str, meta, &self.geo, rule_sets) {
                return self.rule_tuple(idx);
            }
        }

        if let Some(best) = best_fast_idx {
            return self.rule_tuple(best);
        }
        ("DIRECT", "MATCH", "")
    }

    /// Reference linear scan (used in tests to verify 100% priority equivalence of the fast index).
    pub fn match_rule_linear_reference(
        &self,
        meta: &Metadata,
        rule_sets: Option<&dyn RuleSetLookup>,
    ) -> (&str, &str, &str) {
        let host_lower = HostLower::from_raw(meta.effective_host());
        let host_str = host_lower.as_str();
        for (idx, rule) in self.rules.iter().enumerate() {
            if rule.matches_fast(&self.arena, host_str, meta, &self.geo, rule_sets) {
                return self.rule_tuple(idx);
            }
        }
        ("DIRECT", "MATCH", "")
    }

    pub async fn match_rule(
        &self,
        meta: &mut Metadata,
        dns: &crate::dns::DnsResolver,
        rule_sets: Option<&dyn RuleSetLookup>,
    ) -> (String, String, String) {
        // Normalize IP literal passed in `dst_host` (e.g. HTTP CONNECT / SOCKS5 domain-typed IP)
        if meta.dst_ip.is_none() && !meta.dst_host.is_empty() {
            let trimmed = meta
                .dst_host
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']');
            if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
                meta.dst_ip = Some(ip);
                meta.dst_host.clear();
            }
        }
        // Defense in depth: a synthetic Fake-IP (e.g. 198.18.x.x) is never a real destination IP.
        // Strip it before rule matching so `IP-CIDR,198.18.0.0/16,DIRECT,no-resolve` cannot hijack
        // proxied domains and non-no-resolve IP rules (e.g. `GEOIP,CN,DIRECT`) resolve real DNS.
        if let Some(ip) = meta.dst_ip {
            if dns.fakeip.is_fake_ip(ip) {
                meta.is_fake_ip = true;
                if meta.dst_host.is_empty() {
                    if let Some(host) = dns.fakeip.lookup(ip) {
                        meta.dst_host = host;
                    }
                }
                meta.dst_ip = None;
            }
        }

        let host_lower = HostLower::from_raw(meta.effective_host());
        let host_str = host_lower.as_str();
        let mut best_fast_idx = self.find_best_fast_index(host_str, meta.dst_ip);
        let mut resolved_attempted = meta.dst_ip.is_some();

        for &idx_u32 in &self.other_rule_indices {
            let idx = idx_u32 as usize;
            if let Some(best) = best_fast_idx {
                if idx >= best {
                    break;
                }
            }
            let rule = &self.rules[idx];
            if !resolved_attempted {
                match rule.eval_without_ip(&self.arena, host_str, meta, &self.geo, rule_sets) {
                    Some(true) => {
                        let (t, rt, pl) = self.rule_tuple(idx);
                        return (t.to_string(), rt.to_string(), pl.to_string());
                    }
                    Some(false) => continue,
                    None => {
                        if !host_str.is_empty() {
                            resolved_attempted = true;
                            if let Ok(ips) = dns.resolve(host_str).await {
                                if let Some(&first) =
                                    ips.iter().find(|&&ip| !dns.fakeip.is_fake_ip(ip))
                                {
                                    meta.dst_ip = Some(first);
                                    if let IpAddr::V4(v4) = normalize_ip_mapped(first) {
                                        let limit = best_fast_idx.unwrap_or(self.rules.len());
                                        if let Some(v4_idx) = self.find_no_resolve_v4_after(
                                            u32::from(v4),
                                            idx,
                                            limit,
                                        ) {
                                            best_fast_idx = Some(v4_idx);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if rule.matches_fast(&self.arena, host_str, meta, &self.geo, rule_sets) {
                let (t, rt, pl) = self.rule_tuple(idx);
                return (t.to_string(), rt.to_string(), pl.to_string());
            }
        }

        if let Some(best) = best_fast_idx {
            let (t, rt, pl) = self.rule_tuple(best);
            return (t.to_string(), rt.to_string(), pl.to_string());
        }
        ("DIRECT".to_string(), "MATCH".to_string(), String::new())
    }
}
