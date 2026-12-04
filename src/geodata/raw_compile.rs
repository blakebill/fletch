use crate::common::strip_rule_comment;
use crate::geodata::fgd::{
    self, merge_ranges, FgdAsnInput, FgdCompileStats, FgdFile, FgdGeoIpInput, FgdGeoSiteV2Entry,
    FgdGeoSiteV2Input, MmapBuf, FGD_MAGIC_V2,
};
use anyhow::{anyhow, bail, Context, Result};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Instant;

#[derive(Debug, Clone, Default)]
pub struct RawBuildOptions {
    pub dlc_dir: Option<PathBuf>, pub extra_geosite_dir: Option<PathBuf>,
    pub country_ipv4_csv: Option<PathBuf>, pub country_ipv6_csv: Option<PathBuf>,
    pub apnic_file: Option<PathBuf>, pub geoip_dir: Option<PathBuf>,
    pub asn_ipv4_csv: Option<PathBuf>, pub asn_ipv6_csv: Option<PathBuf>,
    pub output_path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RawRuleKind { Keyword, Regex, Suffix, Full, SubOnly }
#[derive(Debug, Clone)]
struct RawDomainRule { kind: RawRuleKind, value: String, attrs: Vec<String> }
#[derive(Debug, Clone)]
struct DlcInclusion { source: String, must_attrs: Vec<String>, ban_attrs: Vec<String> }
#[derive(Debug, Default)]
struct ParsedDlcFile { rules: Vec<RawDomainRule>, inclusions: Vec<DlcInclusion> }

fn clean_dom(s: &str, lead: bool) -> Option<String> {
    let base = if lead { s.trim().trim_start_matches('.') } else { s.trim() };
    let v = base.trim_end_matches('.').to_ascii_lowercase();
    (!v.is_empty()).then_some(v)
}
fn open_buf(path: &Path, cap: usize) -> Result<BufReader<File>> {
    Ok(BufReader::with_capacity(cap, File::open(path).with_context(|| format!("open {}", path.display()))?))
}

fn try_parse_clash_rule(line: &str) -> Option<Option<(RawRuleKind, String)>> {
    let (ks, vs) = line.split_once(',')?;
    let (k, rest) = (ks.trim().to_ascii_uppercase(), vs.trim());
    let body = rest.rsplit_once(',')
        .and_then(|(b, l)| l.trim().eq_ignore_ascii_case("no-resolve").then_some(b.trim()))
        .unwrap_or(rest);
    let first = body.split(',').next().unwrap_or("").trim();
    match k.as_str() {
        "DOMAIN-SUFFIX" => Some(clean_dom(first, true).map(|v| (RawRuleKind::Suffix, v))),
        "DOMAIN" => Some(clean_dom(first, false).map(|v| (RawRuleKind::Full, v))),
        "DOMAIN-KEYWORD" => {
            Some((!first.is_empty()).then(|| (RawRuleKind::Keyword, first.to_ascii_lowercase())))
        }
        "DOMAIN-REGEX" => Some(
            (!body.is_empty() && regex::Regex::new(body).is_ok()).then(|| (RawRuleKind::Regex, body.into())),
        ),
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "GEOIP" | "GEOSITE" | "IP-ASN" | "SRC-IP-ASN"
        | "DST-PORT" | "SRC-PORT" | "PROCESS-NAME" | "PROCESS-PATH" | "NETWORK" | "RULE-SET"
        | "MATCH" | "FINAL" | "AND" | "OR" | "NOT" => Some(None),
        _ => None,
    }
}

fn parse_domain_token(tok: &str) -> Option<(RawRuleKind, String)> {
    let t = tok.trim();
    if t.is_empty() { return None; }
    if let Some(r) = t.strip_prefix("domain:").or_else(|| t.strip_prefix("+.")) {
        return clean_dom(r, true).map(|v| (RawRuleKind::Suffix, v));
    }
    if let Some(r) = t.strip_prefix("full:") { return clean_dom(r, false).map(|v| (RawRuleKind::Full, v)); }
    if let Some(r) = t.strip_prefix("keyword:") {
        let v = r.trim().to_ascii_lowercase();
        return (!v.is_empty()).then_some((RawRuleKind::Keyword, v));
    }
    if let Some(r) = t.strip_prefix("regexp:").or_else(|| t.strip_prefix("regex:")) {
        let v = r.trim();
        return (!v.is_empty()).then(|| (RawRuleKind::Regex, v.into()));
    }
    if let Some(clash) = try_parse_clash_rule(t) { return clash; }
    if let Some(r) = t.strip_prefix('.') { return clean_dom(r, true).map(|v| (RawRuleKind::SubOnly, v)); }
    clean_dom(t, false).filter(|c| !c.starts_with("geosite:")).map(|c| (RawRuleKind::Suffix, c))
}

fn parse_dlc_file_into(
    path: &Path, cat: &str,
    files: &mut HashMap<String, ParsedDlcFile>, affs_map: &mut HashMap<String, Vec<RawDomainRule>>,
) -> Result<()> {
    let (mut rules, mut incs) = (Vec::new(), Vec::new());
    for line_res in open_buf(path, 64 * 1024)?.lines() {
        let raw = line_res?;
        let line = strip_rule_comment(&raw);
        if line.is_empty() { continue; }
        if let Some(clash) = try_parse_clash_rule(line) {
            if let Some((kind, value)) = clash { rules.push(RawDomainRule { kind, value, attrs: Vec::new() }); }
            continue;
        }
        let mut parts = line.split_ascii_whitespace();
        let Some(head) = parts.next() else { continue };
        if let Some(tgt) = head.strip_prefix("include:") {
            let source = tgt.trim().to_ascii_lowercase();
            if source.is_empty() { continue; }
            let (mut must_attrs, mut ban_attrs) = (Vec::new(), Vec::new());
            for tok in parts.filter_map(|p| p.strip_prefix('@')) {
                let (dest, val) = match tok.strip_prefix('-') {
                    Some(b) => (&mut ban_attrs, b), None => (&mut must_attrs, tok),
                };
                let a = val.trim().to_ascii_lowercase();
                if !a.is_empty() { dest.push(a); }
            }
            incs.push(DlcInclusion { source, must_attrs, ban_attrs });
            continue;
        }
        let Some((kind, value)) = parse_domain_token(head) else { continue };
        let (mut attrs, mut affs) = (Vec::new(), Vec::new());
        for tok in parts {
            if let Some(a) = tok.strip_prefix('@') {
                let a = a.trim().to_ascii_lowercase();
                if !a.is_empty() && !attrs.contains(&a) { attrs.push(a); }
            } else if let Some(t) = tok.strip_prefix('&') {
                let t = t.trim().to_ascii_lowercase();
                if !t.is_empty() && t != cat { affs.push(t); }
            }
        }
        let rule = RawDomainRule { kind, value, attrs };
        for a in affs { affs_map.entry(a).or_default().push(rule.clone()); }
        rules.push(rule);
    }
    let e = files.entry(cat.into()).or_default();
    e.rules.extend(rules); e.inclusions.extend(incs);
    Ok(())
}

fn sorted_dir_files(dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    if !dir.is_dir() { return Ok(Vec::new()); }
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .with_context(|| format!("read dir {}", dir.display()))?
        .filter_map(|e| e.ok().map(|x| x.path())).filter(|p| p.is_file()).collect();
    paths.sort();
    Ok(paths.into_iter().filter_map(|p| {
        let n = p.file_name()?.to_str()?.to_string();
        (!n.starts_with('.') && !n.to_ascii_uppercase().starts_with("README")).then_some((n, p))
    }).collect())
}

fn load_geosite_dir(
    dir: &Path, strip_ext: bool,
    files: &mut HashMap<String, ParsedDlcFile>, affs: &mut HashMap<String, Vec<RawDomainRule>>,
) -> Result<()> {
    for (fname, path) in sorted_dir_files(dir)? {
        let base = if strip_ext {
            fname.strip_suffix(".txt").or_else(|| fname.strip_suffix(".list")).unwrap_or(&fname)
        } else { &fname };
        let cat = base.trim().to_ascii_lowercase();
        if !cat.is_empty() { parse_dlc_file_into(&path, &cat, files, affs)?; }
    }
    Ok(())
}

fn resolve_dlc_category(
    cat: &str, files: &HashMap<String, ParsedDlcFile>,
    resolved: &mut HashMap<String, Vec<RawDomainRule>>, visiting: &mut HashSet<String>,
) -> (Vec<RawDomainRule>, bool) {
    if let Some(cached) = resolved.get(cat) { return (cached.clone(), false); }
    if !visiting.insert(cat.into()) { return (Vec::new(), true); }
    let (mut out, mut cyc) = (Vec::new(), false);
    if let Some(p) = files.get(cat) {
        out.extend(p.rules.iter().cloned());
        for inc in &p.inclusions {
            let (child, c) = resolve_dlc_category(&inc.source, files, resolved, visiting);
            cyc |= c;
            if inc.must_attrs.is_empty() && inc.ban_attrs.is_empty() { out.extend(child); }
            else {
                out.extend(child.into_iter().filter(|r| {
                    inc.must_attrs.iter().all(|a| r.attrs.contains(a))
                        && inc.ban_attrs.iter().all(|a| !r.attrs.contains(a))
                }));
            }
        }
    }
    visiting.remove(cat);
    if !cyc { resolved.insert(cat.into(), out.clone()); }
    (out, cyc)
}

fn wildcard_to_regex(pat: &str, kind: RawRuleKind) -> String {
    let mut body = String::with_capacity(pat.len() + 16);
    for ch in pat.chars() {
        match ch {
            '*' => body.push_str(r"[^.]*"), '?' => body.push_str(r"[^.]"),
            o => { let mut t = [0u8; 4]; body.push_str(&regex::escape(o.encode_utf8(&mut t))); }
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
    let attrs: BTreeSet<String> = rules.iter().flat_map(|r| r.attrs.iter().cloned()).collect();
    let mut out = FgdGeoSiteV2Input::with_attrs(attrs);
    for r in rules {
        let mask = out.attr_mask(&r.attrs);
        let partial_wc = || r.value.contains('?') || r.value.split('.').any(|l| l.contains('*') && l != "*");
        let ent = |v: String| FgdGeoSiteV2Entry { value: v, attr_mask: mask };
        match r.kind {
            RawRuleKind::Keyword => out.keywords.push(ent(r.value.clone())),
            RawRuleKind::Regex => out.regexes.push(ent(r.value.clone())),
            RawRuleKind::Suffix | RawRuleKind::Full if partial_wc() => {
                out.regexes.push(ent(wildcard_to_regex(&r.value, r.kind)));
            }
            RawRuleKind::Suffix => out.suffixes.push(ent(r.value.clone())),
            RawRuleKind::Full => out.full.push(ent(r.value.clone())),
            RawRuleKind::SubOnly if !r.attrs.is_empty() || r.value.contains('*') || r.value.contains('?') => {
                out.regexes.push(ent(wildcard_to_regex(&r.value, RawRuleKind::SubOnly)));
            }
            RawRuleKind::SubOnly => out.subonly.push(r.value.clone()),
        }
    }
    out
}

fn parse_country_csv<A: FromStr, T: From<A> + Ord>(
    path: &Path, map: &mut BTreeMap<String, FgdGeoIpInput>, mut push: impl FnMut(&mut FgdGeoIpInput, T, T),
) -> Result<()> {
    fn cl(s: &str) -> &str { s.trim().trim_matches('"').trim() }
    for line in open_buf(path, 128 * 1024)?.lines() {
        let line = line?;
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') { continue; }
        let mut c = t.split(',');
        let (Some(a), Some(b), Some(cc)) = (c.next(), c.next(), c.next()) else { continue };
        let (Ok(sa), Ok(ea)) = (cl(a).parse::<A>(), cl(b).parse::<A>()) else { continue };
        let (cc, s, e) = (cl(cc).to_ascii_lowercase(), T::from(sa), T::from(ea));
        if !cc.is_empty() && cc != "zz" && cc != "-" && s <= e { push(map.entry(cc).or_default(), s, e); }
    }
    Ok(())
}

fn parse_apnic_delegated(path: &Path, map: &mut BTreeMap<String, FgdGeoIpInput>) -> Result<()> {
    let mut apnic: BTreeMap<String, FgdGeoIpInput> = BTreeMap::new();
    for line in open_buf(path, 128 * 1024)?.lines() {
        let line = line?;
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') { continue; }
        let cols: Vec<&str> = t.split('|').collect();
        if cols.len() < 7 { continue; }
        let (cc, kind, st) = (cols[1].trim().to_ascii_lowercase(), cols[2].trim(), cols[6].trim());
        if cc.len() != 2 || (st != "allocated" && st != "assigned") { continue; }
        let (c3, c4) = (cols[3].trim(), cols[4].trim());
        match kind {
            "ipv4" => if let (Ok(st), Ok(cnt)) = (c3.parse::<Ipv4Addr>(), c4.parse::<u32>()) {
                if cnt > 0 {
                    let s = u32::from(st);
                    apnic.entry(cc).or_default().v4.push((s, s.saturating_add(cnt - 1)));
                }
            },
            "ipv6" => if let (Ok(a), Ok(p)) = (c3.parse::<Ipv6Addr>(), c4.parse::<u8>()) {
                if let Ok(n) = Ipv6Net::new(a, p) {
                    apnic.entry(cc).or_default().v6.push((u128::from(n.network()), u128::from(n.broadcast())));
                }
            },
            _ => {}
        }
    }
    for (cc, inp) in apnic {
        let e = map.entry(cc.clone()).or_default();
        if cc == "cn" { e.v4.extend(inp.v4); e.v6.extend(inp.v6); }
        else { if e.v4.is_empty() { e.v4 = inp.v4; } if e.v6.is_empty() { e.v6 = inp.v6; } }
    }
    Ok(())
}

fn parse_cidr_file(path: &Path) -> Result<FgdGeoIpInput> {
    let mut inp = FgdGeoIpInput::default();
    for raw in open_buf(path, 64 * 1024)?.lines() {
        let raw = raw?;
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() { continue; }
        let tok = if line.to_ascii_uppercase().starts_with("IP-CIDR") { line.split(',').nth(1) }
            else { line.split_ascii_whitespace().next() }.unwrap_or("").trim();
        if tok.is_empty() { continue; }
        if let Ok(net) = tok.parse::<IpNet>().or_else(|_| tok.parse::<IpAddr>().map(IpNet::from)) {
            inp.push_net(net);
        } else if let Some((a, b)) = tok.split_once('-') {
            if let (Ok(s), Ok(e)) = (a.trim().parse::<Ipv4Addr>(), b.trim().parse::<Ipv4Addr>()) {
                if u32::from(s) <= u32::from(e) { inp.v4.push((u32::from(s), u32::from(e))); }
            } else if let (Ok(s), Ok(e)) = (a.trim().parse::<Ipv6Addr>(), b.trim().parse::<Ipv6Addr>()) {
                if u128::from(s) <= u128::from(e) { inp.v6.push((u128::from(s), u128::from(e))); }
            }
        }
    }
    inp.v4 = merge_ranges(inp.v4); inp.v6 = merge_ranges(inp.v6);
    Ok(inp)
}

fn parse_asn_csv<A: FromStr, T: From<A> + FromStr + Ord>(
    path: &Path, out: &mut Vec<(T, T, u32)>, parse_cidr: impl Fn(&str) -> Option<(T, T)>,
) -> Result<()> {
    let parse_asn = |raw: &str| -> Option<u32> {
        let c = raw.trim().trim_matches('"').trim();
        let num = c.strip_prefix("AS").or_else(|| c.strip_prefix("as")).unwrap_or(c).trim();
        num.parse::<u32>().ok().filter(|&v| v != 0)
    };
    for raw in open_buf(path, 128 * 1024)?.lines() {
        let raw = raw?;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
        let sep = if line.contains('\t') { '\t' } else { ',' };
        let cols: Vec<&str> = line.split(sep).map(|c| c.trim().trim_matches('"').trim()).collect();
        if cols.len() < 2 { continue; }
        if cols[0].contains('/') {
            if let (Some((s, e)), Some(asn)) = (parse_cidr(cols[0]), parse_asn(cols[1])) {
                out.push((s, e, asn));
            }
            continue;
        }
        if cols.len() < 3 { continue; }
        let Some(asn) = parse_asn(cols[2]) else { continue };
        let pv = |s: &str| s.parse::<A>().map(T::from).ok().or_else(|| s.parse::<T>().ok());
        if let (Some(s), Some(e)) = (pv(cols[0]), pv(cols[1])) { if s <= e { out.push((s, e, asn)); } }
    }
    Ok(())
}

pub fn compile_fgd_from_raw(opts: &RawBuildOptions) -> Result<FgdCompileStats> {
    let start = Instant::now();
    let (mut dlc_files, mut affs) = (HashMap::new(), HashMap::new());
    if let Some(ref d) = opts.dlc_dir { load_geosite_dir(d, false, &mut dlc_files, &mut affs)?; }
    if let Some(ref d) = opts.extra_geosite_dir { load_geosite_dir(d, true, &mut dlc_files, &mut affs)?; }
    for (aff, rules) in affs { dlc_files.entry(aff).or_default().rules.extend(rules); }

    let mut names: Vec<String> = dlc_files.keys().cloned().collect();
    names.sort();
    let (mut resolved, mut visiting) = (HashMap::with_capacity(names.len()), HashSet::new());
    let mut geosites = Vec::with_capacity(names.len());
    for name in names {
        let (rules, _) = resolve_dlc_category(&name, &dlc_files, &mut resolved, &mut visiting);
        if !rules.is_empty() { geosites.push((name, build_geosite_v2_from_raw(&rules))); }
    }

    let mut geoip_map: BTreeMap<String, FgdGeoIpInput> = BTreeMap::new();
    if let Some(ref p) = opts.country_ipv4_csv {
        parse_country_csv::<Ipv4Addr, u32>(p, &mut geoip_map, |g, s, e| g.v4.push((s, e)))?;
    }
    if let Some(ref p) = opts.country_ipv6_csv {
        parse_country_csv::<Ipv6Addr, u128>(p, &mut geoip_map, |g, s, e| g.v6.push((s, e)))?;
    }
    if let Some(ref p) = opts.apnic_file { parse_apnic_delegated(p, &mut geoip_map)?; }
    if let Some(ref d) = opts.geoip_dir {
        for (fname, path) in sorted_dir_files(d)? {
            let code = fname.strip_suffix(".txt").or_else(|| fname.strip_suffix(".cidr"))
                .or_else(|| fname.strip_suffix(".list")).unwrap_or(&fname).trim().to_ascii_lowercase();
            if code.is_empty() { continue; }
            let parsed = parse_cidr_file(&path)?;
            if !parsed.v4.is_empty() || !parsed.v6.is_empty() { geoip_map.insert(code, parsed); }
        }
    }
    let geoips: Vec<_> = geoip_map.into_iter().filter_map(|(c, mut i)| {
        i.v4 = merge_ranges(i.v4); i.v6 = merge_ranges(i.v6);
        (!i.v4.is_empty() || !i.v6.is_empty()).then_some((c, i))
    }).collect();

    let mut asn = FgdAsnInput::default();
    if let Some(ref p) = opts.asn_ipv4_csv {
        parse_asn_csv::<Ipv4Addr, u32>(p, &mut asn.v4, |s| {
            s.parse::<Ipv4Net>().ok().map(|n| (u32::from(n.network()), u32::from(n.broadcast())))
        })?;
    }
    if let Some(ref p) = opts.asn_ipv6_csv {
        parse_asn_csv::<Ipv6Addr, u128>(p, &mut asn.v6, |s| {
            s.parse::<Ipv6Net>().ok().map(|n| (u128::from(n.network()), u128::from(n.broadcast())))
        })?;
    }
    let asn_opt = (!asn.v4.is_empty() || !asn.v6.is_empty()).then_some(&asn);
    if geosites.is_empty() && geoips.is_empty() && asn_opt.is_none() {
        bail!("no raw geodata inputs produced any GeoSite, GeoIP, or ASN data");
    }
    let (gs_cnt, gi_cnt) = (geosites.len(), geoips.len());
    let (bytes, total_domain_rules, total_ip_ranges, asn_ranges) =
        fgd::compile_fgd_v2_with_asn_bytes(&geosites, &geoips, asn_opt);
    crate::common::write_bytes_atomic(&opts.output_path, &bytes)?;
    Ok(FgdCompileStats {
        output_path: opts.output_path.to_string_lossy().into_owned(), file_size: bytes.len() as u64,
        geosite_categories: gs_cnt, geoip_categories: gi_cnt, total_domain_rules, total_ip_ranges,
        asn_ranges, compile_ms: start.elapsed().as_millis() as u64,
    })
}

pub fn verify_asn_mmdb(path: &Path) -> Result<serde_json::Value> {
    let meta = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    let mut magic = [0u8; 4];
    let _ = File::open(path).with_context(|| format!("open {}", path.display()))?.read(&mut magic)?;
    let (cf_ip, gg_ip) = (IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
    let (format, asn_ranges, cf, gg) = if magic == FGD_MAGIC_V2 {
        let fgd = FgdFile::open_mmap(path).with_context(|| format!("mmap FGD {}", path.display()))?;
        fgd.verify_checksum()?;
        if !fgd.has_asn() { bail!("FGD archive {} does not contain an embedded ASN section", path.display()); }
        ("fgd", Some(fgd.asn_range_count()), fgd.lookup_asn(cf_ip), fgd.lookup_asn(gg_ip))
    } else {
        let mapped = MmapBuf::open(path).with_context(|| format!("mmap MMDB {}", path.display()))?;
        let reader = maxminddb::Reader::from_source(mapped)
            .map_err(|e| anyhow!("invalid MaxMind ASN MMDB ({}): {e}", path.display()))?;
        let get = |ip| {
            reader.lookup::<maxminddb::geoip2::Asn>(ip).ok().and_then(|a| a.autonomous_system_number)
        };
        ("mmdb", None, get(cf_ip), get(gg_ip))
    };
    if cf.unwrap_or(0) == 0 && gg.unwrap_or(0) == 0 {
        bail!("ASN verification failed ({format}): neither 1.1.1.1 nor 8.8.8.8 resolved an ASN");
    }
    let mut out = serde_json::json!({
        "valid": true, "format": format, "path": path.to_string_lossy(),
        "file_size": meta.len(), "cloudflare_asn": cf, "google_asn": gg,
    });
    if let Some(ranges) = asn_ranges { out["asn_ranges"] = serde_json::json!(ranges); }
    Ok(out)
}
