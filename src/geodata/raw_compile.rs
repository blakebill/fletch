use crate::geodata::fgd::{
    self, merge_u128_ranges, merge_u32_ranges, FgdAsnInput, FgdCompileStats, FgdFile,
    FgdGeoIpInput, FgdGeoSiteV2Entry, FgdGeoSiteV2Input, MmapBuf, FGD_MAGIC_V1, FGD_MAGIC_V2,
};
use anyhow::{anyhow, bail, Context, Result};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Inputs for compiling a unified 4-in-1 zero-copy `fletch.fgd` (`FGD\x02`) archive directly from raw
/// upstream sources (GeoSite `domain-list-community`, RIR/BGP Country CSVs, APNIC delegated list,
/// CIDR override files, and raw IPv4/IPv6 ASN CSV/TSV datasets) without intermediate `.dat`/`.mmdb` files.
#[derive(Debug, Clone, Default)]
pub struct RawBuildOptions {
    pub dlc_dir: Option<PathBuf>,
    pub extra_geosite_dir: Option<PathBuf>,
    pub country_ipv4_csv: Option<PathBuf>,
    pub country_ipv6_csv: Option<PathBuf>,
    pub apnic_file: Option<PathBuf>,
    pub geoip_dir: Option<PathBuf>,
    pub asn_ipv4_csv: Option<PathBuf>,
    pub asn_ipv6_csv: Option<PathBuf>,
    pub output_path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RawRuleKind {
    Keyword,
    Regex,
    Suffix,
    Full,
    SubOnly,
}

#[derive(Debug, Clone)]
struct RawDomainRule {
    kind: RawRuleKind,
    value: String,
    attrs: Vec<String>,
}

#[derive(Debug, Clone)]
struct DlcInclusion {
    source: String,
    must_attrs: Vec<String>,
    ban_attrs: Vec<String>,
}

#[derive(Debug, Default)]
struct ParsedDlcFile {
    rules: Vec<RawDomainRule>,
    inclusions: Vec<DlcInclusion>,
}

fn strip_dlc_comment(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return "";
    }
    // Preserve `#` inside Clash `DOMAIN-REGEX,...` rules.
    if let Some((k, _)) = trimmed.split_once(',') {
        if k.trim().eq_ignore_ascii_case("DOMAIN-REGEX") {
            return trimmed;
        }
    }
    let bytes = trimmed.as_bytes();
    for i in 1..bytes.len() {
        if bytes[i] == b'#' && bytes[i - 1].is_ascii_whitespace() {
            return trimmed[..i].trim_end();
        }
    }
    trimmed
}

/// Attempts to parse a full Clash-style comma-delimited rule line (`DOMAIN-SUFFIX,...`, `DOMAIN-REGEX,...`, etc.).
/// Returns `Some(Some((kind, val)))` for supported domain rules, `Some(None)` for recognized
/// non-domain Clash rules (which should be skipped rather than misparsed as domain suffixes),
/// or `None` if the line is not a Clash comma rule.
fn try_parse_clash_rule_line(line: &str) -> Option<Option<(RawRuleKind, String)>> {
    let (kind_s, val_s) = line.split_once(',')?;
    let k = kind_s.trim().to_ascii_uppercase();
    let rest = val_s.trim();
    let rest_no_res = if let Some((before, last)) = rest.rsplit_once(',') {
        if last.trim().eq_ignore_ascii_case("no-resolve") {
            before.trim()
        } else {
            rest
        }
    } else {
        rest
    };
    match k.as_str() {
        "DOMAIN-SUFFIX" => {
            let v = rest_no_res
                .split(',')
                .next()
                .unwrap_or("")
                .trim()
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            Some((!v.is_empty()).then_some((RawRuleKind::Suffix, v)))
        }
        "DOMAIN" => {
            let v = rest_no_res
                .split(',')
                .next()
                .unwrap_or("")
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            Some((!v.is_empty()).then_some((RawRuleKind::Full, v)))
        }
        "DOMAIN-KEYWORD" => {
            let v = rest_no_res
                .split(',')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            Some((!v.is_empty()).then_some((RawRuleKind::Keyword, v)))
        }
        "DOMAIN-REGEX" => {
            if !rest_no_res.is_empty() && regex::Regex::new(rest_no_res).is_ok() {
                Some(Some((RawRuleKind::Regex, rest_no_res.to_string())))
            } else {
                Some(None)
            }
        }
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "GEOIP" | "GEOSITE" | "IP-ASN" | "SRC-IP-ASN"
        | "DST-PORT" | "SRC-PORT" | "PROCESS-NAME" | "PROCESS-PATH" | "NETWORK" | "RULE-SET"
        | "MATCH" | "FINAL" | "AND" | "OR" | "NOT" => Some(None),
        _ => None,
    }
}

fn parse_domain_rule_token(token: &str) -> Option<(RawRuleKind, String)> {
    let t = token.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(rest) = t.strip_prefix("domain:") {
        let v = rest
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if v.is_empty() {
            return None;
        }
        return Some((RawRuleKind::Suffix, v));
    }
    if let Some(rest) = t.strip_prefix("full:") {
        let v = rest.trim().trim_end_matches('.').to_ascii_lowercase();
        if v.is_empty() {
            return None;
        }
        return Some((RawRuleKind::Full, v));
    }
    if let Some(rest) = t.strip_prefix("keyword:") {
        let v = rest.trim().to_ascii_lowercase();
        if v.is_empty() {
            return None;
        }
        return Some((RawRuleKind::Keyword, v));
    }
    if let Some(rest) = t.strip_prefix("regexp:").or_else(|| t.strip_prefix("regex:")) {
        let v = rest.trim().to_string();
        if v.is_empty() {
            return None;
        }
        return Some((RawRuleKind::Regex, v));
    }
    if let Some(clash) = try_parse_clash_rule_line(t) {
        return clash;
    }
    if let Some(rest) = t.strip_prefix("+.") {
        let v = rest
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !v.is_empty() {
            return Some((RawRuleKind::Suffix, v));
        }
        return None;
    }
    if let Some(rest) = t.strip_prefix('.') {
        let v = rest
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !v.is_empty() {
            return Some((RawRuleKind::SubOnly, v));
        }
        return None;
    }
    let clean = t.trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.starts_with("geosite:") {
        return None;
    }
    Some((RawRuleKind::Suffix, clean))
}

fn parse_dlc_file_into(
    path: &Path,
    category: &str,
    files: &mut HashMap<String, ParsedDlcFile>,
    affiliations: &mut HashMap<String, Vec<RawDomainRule>>,
) -> Result<()> {
    let f = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let reader = BufReader::with_capacity(64 * 1024, f);
    let mut parsed_rules = Vec::new();
    let mut parsed_inclusions = Vec::new();

    for line_res in reader.lines() {
        let raw_line = line_res?;
        let line = strip_dlc_comment(&raw_line);
        if line.is_empty() {
            continue;
        }
        // Handle full Clash-style comma rules before whitespace splitting so `DOMAIN-REGEX`
        // patterns containing commas or spaces and `DOMAIN-SUFFIX, example.com` parse intact.
        if let Some(clash_res) = try_parse_clash_rule_line(line) {
            if let Some((kind, value)) = clash_res {
                parsed_rules.push(RawDomainRule {
                    kind,
                    value,
                    attrs: Vec::new(),
                });
            }
            continue;
        }

        let mut parts = line.split_ascii_whitespace();
        let Some(head) = parts.next() else {
            continue;
        };

        if let Some(target_raw) = head.strip_prefix("include:") {
            let source = target_raw.trim().to_ascii_lowercase();
            if source.is_empty() {
                continue;
            }
            let mut must_attrs = Vec::new();
            let mut ban_attrs = Vec::new();
            for tok in parts {
                if let Some(raw_attr) = tok.strip_prefix('@') {
                    // In v2fly DLC syntax, `@-attr` excludes `attr`, while `@!cn` is a literal
                    // required attribute name (matching entries tagged `@!cn`).
                    if let Some(banned) = raw_attr.strip_prefix('-') {
                        let a = banned.trim().to_ascii_lowercase();
                        if !a.is_empty() {
                            ban_attrs.push(a);
                        }
                    } else {
                        let a = raw_attr.trim().to_ascii_lowercase();
                        if !a.is_empty() {
                            must_attrs.push(a);
                        }
                    }
                }
            }
            parsed_inclusions.push(DlcInclusion {
                source,
                must_attrs,
                ban_attrs,
            });
            continue;
        }

        let Some((kind, value)) = parse_domain_rule_token(head) else {
            continue;
        };
        let mut attrs = Vec::new();
        let mut affs = Vec::new();
        for tok in parts {
            if let Some(raw_attr) = tok.strip_prefix('@') {
                let a = raw_attr.trim().to_ascii_lowercase();
                if !a.is_empty() && !attrs.contains(&a) {
                    attrs.push(a);
                }
            } else if let Some(raw_aff) = tok.strip_prefix('&') {
                let target = raw_aff.trim().to_ascii_lowercase();
                if !target.is_empty() && target != category {
                    affs.push(target);
                }
            }
        }
        let rule = RawDomainRule { kind, value, attrs };
        for aff_cat in affs {
            affiliations.entry(aff_cat).or_default().push(rule.clone());
        }
        parsed_rules.push(rule);
    }

    let entry = files.entry(category.to_string()).or_default();
    entry.rules.extend(parsed_rules);
    entry.inclusions.extend(parsed_inclusions);
    Ok(())
}

fn load_geosite_dir(
    dir: &Path,
    strip_txt_ext: bool,
    files: &mut HashMap<String, ParsedDlcFile>,
    affiliations: &mut HashMap<String, Vec<RawDomainRule>>,
) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .with_context(|| format!("failed to read geosite dir {}", dir.display()))?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    paths.sort();

    for path in paths {
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if fname.starts_with('.') || fname.to_ascii_uppercase().starts_with("README") {
            continue;
        }
        let cat = if strip_txt_ext {
            fname
                .strip_suffix(".txt")
                .or_else(|| fname.strip_suffix(".list"))
                .unwrap_or(fname)
                .trim()
                .to_ascii_lowercase()
        } else {
            fname.trim().to_ascii_lowercase()
        };
        if cat.is_empty() {
            continue;
        }
        parse_dlc_file_into(&path, &cat, files, affiliations)?;
    }
    Ok(())
}

fn resolve_dlc_category(
    cat: &str,
    files: &HashMap<String, ParsedDlcFile>,
    resolved: &mut HashMap<String, Vec<RawDomainRule>>,
    visiting: &mut HashSet<String>,
) -> (Vec<RawDomainRule>, bool) {
    if let Some(cached) = resolved.get(cat) {
        return (cached.clone(), false);
    }
    if !visiting.insert(cat.to_string()) {
        return (Vec::new(), true);
    }

    let mut out = Vec::new();
    let mut hit_cycle = false;
    if let Some(parsed) = files.get(cat) {
        out.extend(parsed.rules.iter().cloned());
        for inc in &parsed.inclusions {
            let (child, child_cycle) =
                resolve_dlc_category(&inc.source, files, resolved, visiting);
            hit_cycle |= child_cycle;
            if inc.must_attrs.is_empty() && inc.ban_attrs.is_empty() {
                out.extend(child);
            } else {
                for r in child {
                    let must_ok = inc
                        .must_attrs
                        .iter()
                        .all(|a| r.attrs.iter().any(|ra| ra == a));
                    let ban_ok = inc
                        .ban_attrs
                        .iter()
                        .all(|a| !r.attrs.iter().any(|ra| ra == a));
                    if must_ok && ban_ok {
                        out.push(r);
                    }
                }
            }
        }
    }

    visiting.remove(cat);
    // Avoid poisoning memoization cache with partial cycle results while ancestor nodes are active.
    if !hit_cycle {
        resolved.insert(cat.to_string(), out.clone());
    }
    (out, hit_cycle)
}

fn has_partial_label_wildcard(domain: &str) -> bool {
    domain
        .split('.')
        .any(|lbl| lbl.contains('*') && lbl != "*")
}

fn domain_wildcard_to_regex(pattern: &str, kind: RawRuleKind) -> String {
    let mut body = String::with_capacity(pattern.len() + 16);
    for ch in pattern.chars() {
        match ch {
            '*' => body.push_str(r"[^.]*"),
            '?' => body.push_str(r"[^.]"),
            other => {
                let mut tmp = [0u8; 4];
                body.push_str(&regex::escape(other.encode_utf8(&mut tmp)));
            }
        }
    }
    match kind {
        RawRuleKind::Full => format!("^{body}$"),
        RawRuleKind::Suffix => format!(r"^(?:.+\.)?{body}$"),
        RawRuleKind::SubOnly => format!(r"^.+\.{body}$"),
        _ => body,
    }
}

fn build_geosite_v2_from_raw(rules: &[RawDomainRule]) -> FgdGeoSiteV2Input {
    let mut distinct_attrs = BTreeSet::new();
    for r in rules {
        for a in &r.attrs {
            distinct_attrs.insert(a.clone());
        }
    }
    let attr_names: Vec<String> = distinct_attrs.into_iter().take(64).collect();
    let mut out = FgdGeoSiteV2Input {
        attr_names,
        ..Default::default()
    };

    for r in rules {
        let mut mask = 0u64;
        for a in &r.attrs {
            if let Ok(idx) = out.attr_names.binary_search_by(|k| k.as_str().cmp(a.as_str())) {
                mask |= 1u64 << idx;
            }
        }
        match r.kind {
            RawRuleKind::Keyword => out.keywords.push(FgdGeoSiteV2Entry {
                value: r.value.clone(),
                attr_mask: mask,
            }),
            RawRuleKind::Regex => out.regexes.push(FgdGeoSiteV2Entry {
                value: r.value.clone(),
                attr_mask: mask,
            }),
            RawRuleKind::Suffix => {
                if has_partial_label_wildcard(&r.value) || r.value.contains('?') {
                    out.regexes.push(FgdGeoSiteV2Entry {
                        value: domain_wildcard_to_regex(&r.value, RawRuleKind::Suffix),
                        attr_mask: mask,
                    });
                } else {
                    out.suffixes.push(FgdGeoSiteV2Entry {
                        value: r.value.clone(),
                        attr_mask: mask,
                    });
                }
            }
            RawRuleKind::Full => {
                if has_partial_label_wildcard(&r.value) || r.value.contains('?') {
                    out.regexes.push(FgdGeoSiteV2Entry {
                        value: domain_wildcard_to_regex(&r.value, RawRuleKind::Full),
                        attr_mask: mask,
                    });
                } else {
                    out.full.push(FgdGeoSiteV2Entry {
                        value: r.value.clone(),
                        attr_mask: mask,
                    });
                }
            }
            RawRuleKind::SubOnly => {
                if !r.attrs.is_empty() || r.value.contains('*') || r.value.contains('?') {
                    out.regexes.push(FgdGeoSiteV2Entry {
                        value: domain_wildcard_to_regex(&r.value, RawRuleKind::SubOnly),
                        attr_mask: mask,
                    });
                } else {
                    out.subonly.push(r.value.clone());
                }
            }
        }
    }
    out
}

fn parse_country_csv_v4(path: &Path, geoip_map: &mut BTreeMap<String, FgdGeoIpInput>) -> Result<()> {
    let f = File::open(path).with_context(|| format!("failed to open IPv4 CSV {}", path.display()))?;
    let reader = BufReader::with_capacity(128 * 1024, f);
    for line_res in reader.lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut cols = trimmed.split(',');
        let (Some(s_raw), Some(e_raw), Some(cc_raw)) = (cols.next(), cols.next(), cols.next()) else {
            continue;
        };
        let Ok(s_ip) = s_raw.trim().trim_matches('"').trim().parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(e_ip) = e_raw.trim().trim_matches('"').trim().parse::<Ipv4Addr>() else {
            continue;
        };
        let cc = cc_raw.trim().trim_matches('"').trim().to_ascii_lowercase();
        if cc.is_empty() || cc == "zz" || cc == "-" {
            continue;
        }
        let s_u = u32::from(s_ip);
        let e_u = u32::from(e_ip);
        if s_u <= e_u {
            geoip_map.entry(cc).or_default().v4.push((s_u, e_u));
        }
    }
    Ok(())
}

fn parse_country_csv_v6(path: &Path, geoip_map: &mut BTreeMap<String, FgdGeoIpInput>) -> Result<()> {
    let f = File::open(path).with_context(|| format!("failed to open IPv6 CSV {}", path.display()))?;
    let reader = BufReader::with_capacity(128 * 1024, f);
    for line_res in reader.lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut cols = trimmed.split(',');
        let (Some(s_raw), Some(e_raw), Some(cc_raw)) = (cols.next(), cols.next(), cols.next()) else {
            continue;
        };
        let Ok(s_ip) = s_raw.trim().trim_matches('"').trim().parse::<Ipv6Addr>() else {
            continue;
        };
        let Ok(e_ip) = e_raw.trim().trim_matches('"').trim().parse::<Ipv6Addr>() else {
            continue;
        };
        let cc = cc_raw.trim().trim_matches('"').trim().to_ascii_lowercase();
        if cc.is_empty() || cc == "zz" || cc == "-" {
            continue;
        }
        let s_u = u128::from(s_ip);
        let e_u = u128::from(e_ip);
        if s_u <= e_u {
            geoip_map.entry(cc).or_default().v6.push((s_u, e_u));
        }
    }
    Ok(())
}

fn parse_apnic_delegated(
    path: &Path,
    geoip_map: &mut BTreeMap<String, FgdGeoIpInput>,
) -> Result<()> {
    let f = File::open(path).with_context(|| format!("failed to open APNIC file {}", path.display()))?;
    let reader = BufReader::with_capacity(128 * 1024, f);
    let mut apnic_entries: BTreeMap<String, FgdGeoIpInput> = BTreeMap::new();

    for line_res in reader.lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('|').collect();
        if cols.len() < 7 {
            continue;
        }
        let cc = cols[1].trim().to_ascii_lowercase();
        let kind = cols[2].trim();
        let status = cols[6].trim();
        if cc.len() != 2 || (status != "allocated" && status != "assigned") {
            continue;
        }
        match kind {
            "ipv4" => {
                if let (Ok(start), Ok(count)) = (
                    cols[3].trim().parse::<Ipv4Addr>(),
                    cols[4].trim().parse::<u32>(),
                ) {
                    if count > 0 {
                        let s = u32::from(start);
                        let e = s.saturating_add(count - 1);
                        apnic_entries.entry(cc).or_default().v4.push((s, e));
                    }
                }
            }
            "ipv6" => {
                if let (Ok(addr), Ok(prefix)) = (
                    cols[3].trim().parse::<Ipv6Addr>(),
                    cols[4].trim().parse::<u8>(),
                ) {
                    if let Ok(net) = Ipv6Net::new(addr, prefix) {
                        apnic_entries
                            .entry(cc)
                            .or_default()
                            .v6
                            .push((u128::from(net.network()), u128::from(net.broadcast())));
                    }
                }
            }
            _ => {}
        }
    }

    // Merge APNIC ranges into any missing country codes or missing IPv4/IPv6 families,
    // and ensure `cn` always includes APNIC ranges unless replaced by a later override file.
    for (cc, inp) in apnic_entries {
        let entry = geoip_map.entry(cc.clone()).or_default();
        if cc == "cn" {
            entry.v4.extend(inp.v4);
            entry.v6.extend(inp.v6);
        } else {
            if entry.v4.is_empty() {
                entry.v4 = inp.v4;
            }
            if entry.v6.is_empty() {
                entry.v6 = inp.v6;
            }
        }
    }
    Ok(())
}

fn parse_cidr_file(path: &Path) -> Result<FgdGeoIpInput> {
    let f = File::open(path).with_context(|| format!("failed to open GeoIP file {}", path.display()))?;
    let reader = BufReader::with_capacity(64 * 1024, f);
    let mut input = FgdGeoIpInput::default();

    for line_res in reader.lines() {
        let raw = line_res?;
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        // Strip optional Clash rule prefix like `IP-CIDR,1.2.3.0/24,no-resolve`
        let token = if line.to_ascii_uppercase().starts_with("IP-CIDR") {
            line.split(',').nth(1).unwrap_or("").trim()
        } else {
            line.split_ascii_whitespace().next().unwrap_or("").trim()
        };
        if token.is_empty() {
            continue;
        }
        if let Ok(net) = token.parse::<IpNet>() {
            match net {
                IpNet::V4(n) => input
                    .v4
                    .push((u32::from(n.network()), u32::from(n.broadcast()))),
                IpNet::V6(n) => input
                    .v6
                    .push((u128::from(n.network()), u128::from(n.broadcast()))),
            }
            continue;
        }
        if let Ok(ip) = token.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    let u = u32::from(v4);
                    input.v4.push((u, u));
                }
                IpAddr::V6(v6) => {
                    let u = u128::from(v6);
                    input.v6.push((u, u));
                }
            }
            continue;
        }
        if let Some((a, b)) = token.split_once('-') {
            if let (Ok(s4), Ok(e4)) = (a.trim().parse::<Ipv4Addr>(), b.trim().parse::<Ipv4Addr>()) {
                let s = u32::from(s4);
                let e = u32::from(e4);
                if s <= e {
                    input.v4.push((s, e));
                }
                continue;
            }
            if let (Ok(s6), Ok(e6)) = (a.trim().parse::<Ipv6Addr>(), b.trim().parse::<Ipv6Addr>()) {
                let s = u128::from(s6);
                let e = u128::from(e6);
                if s <= e {
                    input.v6.push((s, e));
                }
            }
        }
    }

    input.v4 = merge_u32_ranges(input.v4);
    input.v6 = merge_u128_ranges(input.v6);
    Ok(input)
}

fn load_geoip_override_dir(
    dir: &Path,
    geoip_map: &mut BTreeMap<String, FgdGeoIpInput>,
) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .with_context(|| format!("failed to read geoip dir {}", dir.display()))?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    paths.sort();

    for path in paths {
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if fname.starts_with('.') || fname.to_ascii_uppercase().starts_with("README") {
            continue;
        }
        let code = fname
            .strip_suffix(".txt")
            .or_else(|| fname.strip_suffix(".cidr"))
            .or_else(|| fname.strip_suffix(".list"))
            .unwrap_or(fname)
            .trim()
            .to_ascii_lowercase();
        if code.is_empty() {
            continue;
        }
        let parsed = parse_cidr_file(&path)?;
        if !parsed.v4.is_empty() || !parsed.v6.is_empty() {
            geoip_map.insert(code, parsed);
        }
    }
    Ok(())
}

fn parse_asn_number(raw: &str) -> Option<u32> {
    let cleaned = raw.trim().trim_matches('"').trim();
    let num = cleaned
        .strip_prefix("AS")
        .or_else(|| cleaned.strip_prefix("as"))
        .unwrap_or(cleaned)
        .trim();
    let val = num.parse::<u32>().ok()?;
    if val == 0 {
        None
    } else {
        Some(val)
    }
}

fn split_asn_row(line: &str) -> Vec<&str> {
    let delim = if line.contains('\t') { '\t' } else { ',' };
    line.split(delim)
        .map(|c| c.trim().trim_matches('"').trim())
        .collect()
}

fn parse_asn_csv_v4(path: &Path, out: &mut Vec<(u32, u32, u32)>) -> Result<()> {
    let f = File::open(path).with_context(|| format!("failed to open ASN IPv4 CSV {}", path.display()))?;
    let reader = BufReader::with_capacity(128 * 1024, f);
    for line_res in reader.lines() {
        let raw = line_res?;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols = split_asn_row(line);
        if cols.len() < 2 {
            continue;
        }
        // Variant A: CIDR CSV (`cidr,asn[,org]`)
        if cols[0].contains('/') {
            if let (Ok(net), Some(asn)) = (cols[0].parse::<Ipv4Net>(), parse_asn_number(cols[1])) {
                out.push((u32::from(net.network()), u32::from(net.broadcast()), asn));
            }
            continue;
        }
        if cols.len() < 3 {
            continue;
        }
        let Some(asn) = parse_asn_number(cols[2]) else {
            continue;
        };
        // Variant B: Range CSV/TSV (`start_ip,end_ip,asn[,org]` or numeric `start_u32,end_u32,asn`)
        let start = cols[0]
            .parse::<Ipv4Addr>()
            .map(u32::from)
            .ok()
            .or_else(|| cols[0].parse::<u32>().ok());
        let end = cols[1]
            .parse::<Ipv4Addr>()
            .map(u32::from)
            .ok()
            .or_else(|| cols[1].parse::<u32>().ok());
        if let (Some(s), Some(e)) = (start, end) {
            if s <= e {
                out.push((s, e, asn));
            }
        }
    }
    Ok(())
}

fn parse_asn_csv_v6(path: &Path, out: &mut Vec<(u128, u128, u32)>) -> Result<()> {
    let f = File::open(path).with_context(|| format!("failed to open ASN IPv6 CSV {}", path.display()))?;
    let reader = BufReader::with_capacity(128 * 1024, f);
    for line_res in reader.lines() {
        let raw = line_res?;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols = split_asn_row(line);
        if cols.len() < 2 {
            continue;
        }
        if cols[0].contains('/') {
            if let (Ok(net), Some(asn)) = (cols[0].parse::<Ipv6Net>(), parse_asn_number(cols[1])) {
                out.push((u128::from(net.network()), u128::from(net.broadcast()), asn));
            }
            continue;
        }
        if cols.len() < 3 {
            continue;
        }
        let Some(asn) = parse_asn_number(cols[2]) else {
            continue;
        };
        let start = cols[0]
            .parse::<Ipv6Addr>()
            .map(u128::from)
            .ok()
            .or_else(|| cols[0].parse::<u128>().ok());
        let end = cols[1]
            .parse::<Ipv6Addr>()
            .map(u128::from)
            .ok()
            .or_else(|| cols[1].parse::<u128>().ok());
        if let (Some(s), Some(e)) = (start, end) {
            if s <= e {
                out.push((s, e, asn));
            }
        }
    }
    Ok(())
}

/// Compiles authoritative raw upstream GeoSite (`v2fly/domain-list-community`), GeoIP (RIR CSVs,
/// APNIC delegated list, CIDR overrides), and optional IPv4/IPv6 ASN CSV/TSV datasets directly
/// into a unified 4-in-1 zero-copy `fletch.fgd` (`FGD\x02`) archive.
pub fn compile_fgd_from_raw(opts: &RawBuildOptions) -> Result<FgdCompileStats> {
    let start = Instant::now();

    // 1. GeoSite categories from `domain-list-community/data` + optional custom override directory
    let mut dlc_files: HashMap<String, ParsedDlcFile> = HashMap::new();
    let mut affiliations: HashMap<String, Vec<RawDomainRule>> = HashMap::new();

    if let Some(ref dlc_dir) = opts.dlc_dir {
        load_geosite_dir(dlc_dir, false, &mut dlc_files, &mut affiliations)?;
    }
    if let Some(ref extra_dir) = opts.extra_geosite_dir {
        load_geosite_dir(extra_dir, true, &mut dlc_files, &mut affiliations)?;
    }
    for (aff_cat, rules) in affiliations {
        dlc_files.entry(aff_cat).or_default().rules.extend(rules);
    }

    let mut all_gs_names: Vec<String> = dlc_files.keys().cloned().collect();
    all_gs_names.sort();

    let mut resolved_cache: HashMap<String, Vec<RawDomainRule>> = HashMap::with_capacity(all_gs_names.len());
    let mut visiting = HashSet::new();
    let mut geosites: Vec<(String, FgdGeoSiteV2Input)> = Vec::with_capacity(all_gs_names.len());

    for name in all_gs_names {
        let (rules, _) = resolve_dlc_category(&name, &dlc_files, &mut resolved_cache, &mut visiting);
        if rules.is_empty() {
            continue;
        }
        let v2 = build_geosite_v2_from_raw(&rules);
        geosites.push((name, v2));
    }

    // 2. GeoIP categories from CSVs + APNIC + CIDR override directory
    let mut geoip_map: BTreeMap<String, FgdGeoIpInput> = BTreeMap::new();
    if let Some(ref v4_csv) = opts.country_ipv4_csv {
        parse_country_csv_v4(v4_csv, &mut geoip_map)?;
    }
    if let Some(ref v6_csv) = opts.country_ipv6_csv {
        parse_country_csv_v6(v6_csv, &mut geoip_map)?;
    }
    if let Some(ref apnic) = opts.apnic_file {
        parse_apnic_delegated(apnic, &mut geoip_map)?;
    }
    if let Some(ref geoip_dir) = opts.geoip_dir {
        load_geoip_override_dir(geoip_dir, &mut geoip_map)?;
    }

    let mut geoips: Vec<(String, FgdGeoIpInput)> = Vec::with_capacity(geoip_map.len());
    for (code, mut inp) in geoip_map {
        inp.v4 = merge_u32_ranges(inp.v4);
        inp.v6 = merge_u128_ranges(inp.v6);
        if !inp.v4.is_empty() || !inp.v6.is_empty() {
            geoips.push((code, inp));
        }
    }

    // 3. Optional raw IPv4/IPv6 ASN datasets (4-in-1 embedded FASN section)
    let mut asn_input = FgdAsnInput::default();
    if let Some(ref v4_asn) = opts.asn_ipv4_csv {
        parse_asn_csv_v4(v4_asn, &mut asn_input.v4)?;
    }
    if let Some(ref v6_asn) = opts.asn_ipv6_csv {
        parse_asn_csv_v6(v6_asn, &mut asn_input.v6)?;
    }
    let asn_opt = if !asn_input.v4.is_empty() || !asn_input.v6.is_empty() {
        Some(&asn_input)
    } else {
        None
    };

    if geosites.is_empty() && geoips.is_empty() && asn_opt.is_none() {
        bail!("no raw geodata inputs produced any GeoSite, GeoIP, or ASN data");
    }

    let gs_count = geosites.len();
    let gi_count = geoips.len();
    let (bytes, total_domain_rules, total_ip_ranges, asn_ranges) =
        fgd::compile_fgd_v2_with_asn_bytes(&geosites, &geoips, asn_opt);

    crate::common::write_bytes_atomic(&opts.output_path, &bytes)?;

    Ok(FgdCompileStats {
        output_path: opts.output_path.to_string_lossy().into_owned(),
        file_size: bytes.len() as u64,
        geosite_categories: gs_count,
        geoip_categories: gi_count,
        total_domain_rules,
        total_ip_ranges,
        asn_ranges,
        compile_ms: start.elapsed().as_millis() as u64,
    })
}

/// Verifies ASN resolution on either a 4-in-1 `fletch.fgd` archive (embedded zero-copy `FASN` section)
/// or a legacy `ASN.mmdb` database by probing well-known public IPv4 resolvers (`1.1.1.1` / `8.8.8.8`).
pub fn verify_asn_mmdb(path: &Path) -> Result<serde_json::Value> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("failed to stat ASN database {}", path.display()))?;
    let mut magic = [0u8; 4];
    {
        let mut f = File::open(path)
            .with_context(|| format!("failed to open ASN database {}", path.display()))?;
        let _ = f.read(&mut magic)?;
    }

    if magic == FGD_MAGIC_V2 || magic == FGD_MAGIC_V1 {
        let fgd = FgdFile::open_mmap(path)
            .with_context(|| format!("failed to mmap FGD archive {}", path.display()))?;
        fgd.verify_checksum()?;
        if !fgd.has_asn() {
            bail!(
                "FGD archive {} does not contain an embedded ASN section",
                path.display()
            );
        }
        let cf_asn = fgd.lookup_asn(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        let gg_asn = fgd.lookup_asn(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        if cf_asn.unwrap_or(0) == 0 && gg_asn.unwrap_or(0) == 0 {
            bail!(
                "FGD embedded ASN verification failed: neither 1.1.1.1 nor 8.8.8.8 resolved an ASN"
            );
        }
        return Ok(serde_json::json!({
            "valid": true,
            "format": "fgd",
            "path": path.to_string_lossy(),
            "file_size": meta.len(),
            "asn_ranges": fgd.asn_range_count(),
            "cloudflare_asn": cf_asn,
            "google_asn": gg_asn,
        }));
    }

    let mapped = MmapBuf::open(path)
        .with_context(|| format!("failed to mmap ASN MMDB {}", path.display()))?;
    let reader = maxminddb::Reader::from_source(mapped)
        .map_err(|e| anyhow!("invalid MaxMind ASN MMDB ({}): {e}", path.display()))?;

    let lookup = |ip: Ipv4Addr| -> Option<u32> {
        reader
            .lookup::<maxminddb::geoip2::Asn>(IpAddr::V4(ip))
            .ok()
            .and_then(|a| a.autonomous_system_number)
    };
    let cf_asn = lookup(Ipv4Addr::new(1, 1, 1, 1));
    let gg_asn = lookup(Ipv4Addr::new(8, 8, 8, 8));
    if cf_asn.unwrap_or(0) == 0 && gg_asn.unwrap_or(0) == 0 {
        bail!(
            "ASN MMDB verification failed: neither 1.1.1.1 nor 8.8.8.8 resolved an autonomous_system_number"
        );
    }

    Ok(serde_json::json!({
        "valid": true,
        "format": "mmdb",
        "path": path.to_string_lossy(),
        "file_size": meta.len(),
        "cloudflare_asn": cf_asn,
        "google_asn": gg_asn,
    }))
}
