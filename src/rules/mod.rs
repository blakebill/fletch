use crate::common::{Metadata, Network};
use crate::dns::fakeip::wildcard_domain_match;
use crate::geodata::{CachedGeoIpBinding, CachedGeoSiteBinding, GeoDatabase};
use crate::sniffer::PortRange;
use anyhow::{bail, Result};
use ipnet::IpNet;
use parking_lot::RwLock;
use regex::Regex;
use serde::Serialize;
use std::collections::HashMap;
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

pub trait RuleSetLookup: Send + Sync {
    fn matches_rule_set(&self, name: &str, meta: &Metadata) -> bool;
    fn needs_ip_resolution(&self, name: &str) -> bool;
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
        RuleMatcher::IpCidr(_) | RuleMatcher::GeoIp { .. } | RuleMatcher::IpAsn(_) => true,
        RuleMatcher::RuleSet(name) => rule_sets
            .map(|rs| rs.needs_ip_resolution(name))
            .unwrap_or(false),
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
        RuleMatcher::Not(inner) => bind_matcher(inner, geo),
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
        RuleMatcher::IpCidr(cidr) => meta.dst_ip.map(|ip| cidr.contains(&ip)).unwrap_or(false),
        RuleMatcher::SrcIpCidr(cidr) => meta
            .src_addr
            .map(|sa| cidr.contains(&sa.ip()))
            .unwrap_or(false),
        RuleMatcher::IpAsn(asn) => meta
            .dst_ip
            .and_then(|ip| geo.lookup_asn(ip))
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
            .map(|p| p.eq_ignore_ascii_case(path))
            .unwrap_or(false),
        RuleMatcher::RuleSet(name) => rule_sets
            .map(|rs| rs.matches_rule_set(name, meta))
            .unwrap_or(false),
        RuleMatcher::And(items) => items
            .iter()
            .all(|c| eval_matcher_fast(c, host_lower, meta, geo, rule_sets)),
        RuleMatcher::Or(items) => items
            .iter()
            .any(|c| eval_matcher_fast(c, host_lower, meta, geo, rule_sets)),
        RuleMatcher::Not(inner) => !eval_matcher_fast(inner, host_lower, meta, geo, rule_sets),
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
        RuleMatcher::IpCidr(_) | RuleMatcher::GeoIp { .. } | RuleMatcher::IpAsn(_) => {
            if meta.dst_ip.is_some() || no_resolve {
                Some(eval_matcher_fast(m, host_lower, meta, geo, rule_sets))
            } else {
                None
            }
        }
        RuleMatcher::RuleSet(name) => {
            let Some(rs) = rule_sets else {
                return Some(false);
            };
            if meta.dst_ip.is_some() || no_resolve || !rs.needs_ip_resolution(name) {
                return Some(rs.matches_rule_set(name, meta));
            }
            // Classical rule-set containing both domain and IP rules: evaluate non-IP rules first
            // so domain hits short-circuit without triggering DNS resolution.
            if rs.matches_rule_set(name, meta) {
                Some(true)
            } else {
                None
            }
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
        let target = parts.next().unwrap_or("DIRECT").to_string();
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

pub fn parse_classical_condition(raw: &str) -> Result<RuleMatcher> {
    let s = raw.trim();
    let Some((raw_type, rest)) = s.split_once(',') else {
        bail!("invalid classical rule entry: {raw}");
    };
    let rtype = raw_type.trim().to_ascii_uppercase();
    let rest = rest.trim();
    if matches!(rtype.as_str(), "AND" | "OR" | "NOT") {
        return parse_logical_matcher(&rtype, rest, 0);
    }
    let payload = if rtype == "DOMAIN-REGEX" {
        if let Some((before, last)) = rest.rsplit_once(',') {
            if last.trim().eq_ignore_ascii_case("no-resolve") {
                before.trim()
            } else {
                rest
            }
        } else {
            rest
        }
    } else {
        rest.split(',').next().unwrap_or("").trim()
    };
    parse_simple_matcher(&rtype, payload)
}

fn parse_simple_matcher(rule_type: &str, payload: &str) -> Result<RuleMatcher> {
    let p = payload.trim();
    match rule_type {
        "DOMAIN" => Ok(RuleMatcher::Domain(p.to_ascii_lowercase())),
        "DOMAIN-SUFFIX" => Ok(RuleMatcher::DomainSuffix(
            p.trim_start_matches('.').to_ascii_lowercase(),
        )),
        "DOMAIN-KEYWORD" => Ok(RuleMatcher::DomainKeyword(p.to_ascii_lowercase())),
        "DOMAIN-WILDCARD" => Ok(RuleMatcher::DomainWildcard(p.to_ascii_lowercase())),
        "DOMAIN-REGEX" => Ok(RuleMatcher::DomainRegex(Regex::new(p)?)),
        "IP-CIDR" | "IP-CIDR6" => Ok(RuleMatcher::IpCidr(p.parse()?)),
        "SRC-IP-CIDR" => Ok(RuleMatcher::SrcIpCidr(p.parse()?)),
        "IP-ASN" => Ok(RuleMatcher::IpAsn(p.parse()?)),
        "GEOIP" => {
            let code = p.to_ascii_uppercase();
            let is_private = code == "PRIVATE";
            Ok(RuleMatcher::GeoIp {
                code,
                is_private,
                binding: Arc::new(RwLock::new(CachedGeoIpBinding::default())),
            })
        }
        "GEOSITE" => Ok(RuleMatcher::GeoSite {
            code: p.to_ascii_lowercase(),
            binding: Arc::new(RwLock::new(CachedGeoSiteBinding::default())),
        }),
        "DST-PORT" => Ok(RuleMatcher::DstPort(PortRange::parse_list(&[p.to_string()]))),
        "SRC-PORT" => Ok(RuleMatcher::SrcPort(PortRange::parse_list(&[p.to_string()]))),
        "NETWORK" => match p.to_ascii_lowercase().as_str() {
            "tcp" => Ok(RuleMatcher::Network(Network::Tcp)),
            "udp" => Ok(RuleMatcher::Network(Network::Udp)),
            _ => bail!("invalid NETWORK value: {p}"),
        },
        "PROCESS-NAME" => Ok(RuleMatcher::ProcessName(p.to_string())),
        "PROCESS-PATH" => Ok(RuleMatcher::ProcessPath(p.to_string())),
        "RULE-SET" => Ok(RuleMatcher::RuleSet(p.to_string())),
        other => bail!("unsupported rule type: {other}"),
    }
}

fn find_matching_paren(s: &str) -> Result<usize> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'(') {
        bail!("logical payload must start with '('");
    }
    let mut depth = 0i32;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return Ok(i);
            }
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
        let sub_rest = sub_rest.trim();
        let child = if matches!(sub_type.as_str(), "AND" | "OR" | "NOT") {
            parse_logical_matcher(&sub_type, sub_rest, depth + 1)?
        } else {
            let sub_payload = if sub_type == "DOMAIN-REGEX" {
                if let Some((before, last)) = sub_rest.rsplit_once(',') {
                    if last.trim().eq_ignore_ascii_case("no-resolve") {
                        before.trim()
                    } else {
                        sub_rest
                    }
                } else {
                    sub_rest
                }
            } else {
                sub_rest.split(',').next().unwrap_or("").trim()
            };
            parse_simple_matcher(&sub_type, sub_payload)?
        };
        children.push(child);
        i = end + 1;
    }

    match logical_type {
        "AND" => Ok(RuleMatcher::And(children)),
        "OR" => Ok(RuleMatcher::Or(children)),
        "NOT" => {
            if children.len() != 1 {
                bail!("NOT rule must contain exactly 1 child");
            }
            Ok(RuleMatcher::Not(Box::new(children.remove(0))))
        }
        _ => bail!("unknown logical type: {logical_type}"),
    }
}

pub struct RuleEngine {
    rules: Vec<CompiledRule>,
    /// Earliest rule index for exact `DOMAIN` matches (`O(1)`).
    exact_domain_index: HashMap<Box<str>, usize>,
    /// Earliest rule index for `DOMAIN-SUFFIX` matches (`O(labels)`).
    suffix_domain_index: HashMap<Box<str>, usize>,
    /// Ordered rule indices of all non-`DOMAIN` / non-`DOMAIN-SUFFIX` rules.
    other_rule_indices: Vec<usize>,
    geo: Arc<GeoDatabase>,
}

impl RuleEngine {
    pub fn compile(raw_rules: &[String], geo: Arc<GeoDatabase>) -> Self {
        let mut rules = Vec::with_capacity(raw_rules.len());
        let mut exact_domain_index: HashMap<Box<str>, usize> = HashMap::new();
        let mut suffix_domain_index: HashMap<Box<str>, usize> = HashMap::new();
        let mut other_rule_indices: Vec<usize> = Vec::new();

        for line in raw_rules {
            if let Ok(r) = parse_rule_line(line) {
                bind_matcher(&r.matcher, &geo);
                let idx = rules.len();
                match &r.matcher {
                    RuleMatcher::Domain(d) => {
                        exact_domain_index.entry(d.as_str().into()).or_insert(idx);
                    }
                    RuleMatcher::DomainSuffix(s) => {
                        suffix_domain_index.entry(s.as_str().into()).or_insert(idx);
                    }
                    _ => {
                        other_rule_indices.push(idx);
                    }
                }
                rules.push(r);
            }
        }
        Self {
            rules,
            exact_domain_index,
            suffix_domain_index,
            other_rule_indices,
            geo,
        }
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn summaries(&self) -> Vec<RuleSummary> {
        self.rules.iter().map(CompiledRule::summary).collect()
    }

    pub fn any_rule_needs_ip(&self) -> bool {
        self.other_rule_indices
            .iter()
            .any(|&idx| self.rules[idx].needs_ip(None))
    }

    #[inline]
    fn find_best_domain_index(&self, host_lower: &str) -> Option<usize> {
        if host_lower.is_empty() {
            return None;
        }
        let mut best: Option<usize> = None;
        if !self.exact_domain_index.is_empty() {
            if let Some(&idx) = self.exact_domain_index.get(host_lower) {
                best = Some(idx);
            }
        }
        if !self.suffix_domain_index.is_empty() {
            let mut cur = host_lower;
            loop {
                if let Some(&idx) = self.suffix_domain_index.get(cur) {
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

    pub fn matches_any_sync(&self, meta: &Metadata, geo: &GeoDatabase) -> bool {
        let host_lower = HostLower::from_raw(meta.effective_host());
        let host_str = host_lower.as_str();
        if self.find_best_domain_index(host_str).is_some() {
            return true;
        }
        self.other_rule_indices.iter().any(|&idx| {
            eval_matcher_fast(&self.rules[idx].matcher, host_str, meta, geo, None)
        })
    }

    /// Synchronous rule matching without DNS resolution (for benchmarking and pure sync checks).
    pub fn match_rule_sync(
        &self,
        meta: &Metadata,
        rule_sets: Option<&dyn RuleSetLookup>,
    ) -> (&str, &str, &str) {
        let host_lower = HostLower::from_raw(meta.effective_host());
        let host_str = host_lower.as_str();
        let best_domain_idx = self.find_best_domain_index(host_str);

        for &idx in &self.other_rule_indices {
            if let Some(best) = best_domain_idx {
                if idx >= best {
                    break;
                }
            }
            let rule = &self.rules[idx];
            if eval_matcher_fast(&rule.matcher, host_str, meta, &self.geo, rule_sets) {
                return (
                    rule.target.as_str(),
                    rule.rule_type.as_str(),
                    rule.payload.as_str(),
                );
            }
        }

        if let Some(best) = best_domain_idx {
            let rule = &self.rules[best];
            return (
                rule.target.as_str(),
                rule.rule_type.as_str(),
                rule.payload.as_str(),
            );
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
        for rule in &self.rules {
            if eval_matcher_fast(&rule.matcher, host_str, meta, &self.geo, rule_sets) {
                return (
                    rule.target.as_str(),
                    rule.rule_type.as_str(),
                    rule.payload.as_str(),
                );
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
        let best_domain_idx = self.find_best_domain_index(host_str);
        let mut resolved_attempted = meta.dst_ip.is_some();

        for &idx in &self.other_rule_indices {
            if let Some(best) = best_domain_idx {
                if idx >= best {
                    break;
                }
            }
            let rule = &self.rules[idx];
            if !resolved_attempted {
                match eval_matcher_without_ip(
                    &rule.matcher,
                    host_str,
                    meta,
                    &self.geo,
                    rule_sets,
                    rule.no_resolve,
                ) {
                    Some(true) => {
                        return (
                            rule.target.clone(),
                            rule.rule_type.clone(),
                            rule.payload.clone(),
                        );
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
                                }
                            }
                        }
                    }
                }
            }
            if eval_matcher_fast(&rule.matcher, host_str, meta, &self.geo, rule_sets) {
                return (
                    rule.target.clone(),
                    rule.rule_type.clone(),
                    rule.payload.clone(),
                );
            }
        }

        if let Some(best) = best_domain_idx {
            let rule = &self.rules[best];
            return (
                rule.target.clone(),
                rule.rule_type.clone(),
                rule.payload.clone(),
            );
        }
        ("DIRECT".to_string(), "MATCH".to_string(), String::new())
    }
}
