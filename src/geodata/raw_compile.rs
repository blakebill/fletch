use crate::common::strip_rule_comment;
use crate::geodata::fgd::{
    self, wildcard_to_regex, FgdAsnInput, FgdCompileStats, FgdFile, FgdGeoIpInput,
    FgdGeoSiteV2Entry, FgdGeoSiteV2Input, MmapBuf, FGD_MAGIC_V2,
};
use anyhow::{anyhow, bail, Context, Result};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use maxminddb::Reader;
use regex::Regex;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs::File,
    io::{BufRead, BufReader, Read},
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    str::FromStr,
    sync::Arc,
    time::Instant,
};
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
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Kw,
    Re,
    Suf,
    Full,
    Sub,
}
type RawRule = (Kind, String, Vec<String>);
type RulesMap = HashMap<String, Vec<RawRule>>;
type CachedRulesMap = HashMap<String, Arc<[RawRule]>>;
type DlcMap = HashMap<String, (Vec<RawRule>, Vec<(String, Vec<String>, Vec<String>)>)>;
type GiMap = BTreeMap<String, FgdGeoIpInput>;
fn lc_ne(s: &str) -> Option<String> {
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_ascii_lowercase())
}
fn cdom(s: &str, l: bool) -> Option<String> {
    lc_ne(
        (if l {
            s.trim().trim_start_matches('.')
        } else {
            s.trim()
        })
        .trim_end_matches('.'),
    )
}
fn sq(s: &str) -> &str {
    s.trim().trim_matches('"').trim()
}
fn strip_exts<'a>(s: &'a str, xs: &[&str]) -> &'a str {
    xs.iter().find_map(|e| s.strip_suffix(e)).unwrap_or(s)
}
fn ip_rng<A: FromStr, T: From<A> + Ord>(a: &str, b: &str) -> Option<(T, T)> {
    a.parse::<A>()
        .ok()
        .zip(b.parse::<A>().ok())
        .map(|(s, e)| (s.into(), e.into()))
        .filter(|x| x.0 <= x.1)
}
fn for_lines(p: &Path, cap: usize, skip_h: bool, mut f: impl FnMut(&str)) -> Result<()> {
    for l in BufReader::with_capacity(cap, File::open(p)?).lines() {
        let l = l?;
        if !skip_h {
            f(&l);
        } else {
            let t = l.trim();
            if !t.is_empty() && !t.starts_with('#') {
                f(t);
            }
        }
    }
    Ok(())
}
fn try_clash(line: &str) -> Option<Option<(Kind, String)>> {
    let (ks, vs) = line.split_once(',')?;
    let (k, rest) = (ks.trim().to_ascii_uppercase(), vs.trim());
    let body = rest
        .rsplit_once(',')
        .filter(|(_, l)| l.trim().eq_ignore_ascii_case("no-resolve"))
        .map_or(rest, |(b, _)| b.trim());
    let f = body.split(',').next().unwrap_or("").trim();
    Some(match k.as_str() {
        "DOMAIN-SUFFIX" => cdom(f, true).map(|v| (Kind::Suf, v)),
        "DOMAIN" => cdom(f, false).map(|v| (Kind::Full, v)),
        "DOMAIN-KEYWORD" => lc_ne(f).map(|v| (Kind::Kw, v)),
        "DOMAIN-WILDCARD" => cdom(f, false).and_then(|v| {
            let (m, p) = if let Some(r) = v.strip_prefix("+.") {
                (1, r.trim_start_matches('.'))
            } else if let Some(r) = v.strip_prefix("**.").or_else(|| v.strip_prefix('.')) {
                (2, r.trim_start_matches('.'))
            } else {
                (0, v.as_str())
            };
            (!p.is_empty()).then(|| (Kind::Re, wildcard_to_regex(p, m)))
        }),
        "DOMAIN-REGEX" => {
            (!body.is_empty() && Regex::new(body).is_ok()).then(|| (Kind::Re, body.into()))
        }
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "GEOIP" | "GEOSITE" | "IP-ASN" | "SRC-IP-ASN"
        | "DST-PORT" | "SRC-PORT" | "PROCESS-NAME" | "PROCESS-PATH" | "NETWORK" | "IN-TYPE"
        | "RULE-SET" | "MATCH" | "FINAL" | "AND" | "OR" | "NOT" => None,
        _ => return None,
    })
}
fn parse_tok(t: &str) -> Option<(Kind, String)> {
    let t = t.trim();
    if let Some(r) = t.strip_prefix("domain:").or_else(|| t.strip_prefix("+.")) {
        cdom(r, true).map(|v| (Kind::Suf, v))
    } else if let Some(r) = t.strip_prefix("full:") {
        cdom(r, false).map(|v| (Kind::Full, v))
    } else if let Some(r) = t.strip_prefix("keyword:") {
        lc_ne(r).map(|v| (Kind::Kw, v))
    } else if let Some(r) = t
        .strip_prefix("regexp:")
        .or_else(|| t.strip_prefix("regex:"))
    {
        let v = r.trim();
        (!v.is_empty()).then(|| (Kind::Re, v.into()))
    } else if let Some(r) = t.strip_prefix('.') {
        cdom(r, true).map(|v| (Kind::Sub, v))
    } else {
        cdom(t, false)
            .filter(|c| !c.starts_with("geosite:"))
            .map(|c| (Kind::Suf, c))
    }
}
fn parse_dlc(p: &Path, cat: &str, files: &mut DlcMap, affs: &mut RulesMap) -> Result<()> {
    let ent = files.entry(cat.into()).or_default();
    for_lines(p, 64 << 10, false, |raw| {
        let line = strip_rule_comment(raw);
        if line.is_empty() {
            return;
        }
        if let Some(cl) = try_clash(line) {
            if let Some(x) = cl {
                ent.0.push((x.0, x.1, vec![]));
            }
            return;
        }
        let mut parts = line.split_ascii_whitespace();
        let Some(head) = parts.next() else { return };
        if let Some(src) = head.strip_prefix("include:").and_then(lc_ne) {
            let (mut m, mut b) = (vec![], vec![]);
            for tok in parts.filter_map(|p| p.strip_prefix('@')) {
                let (dst, v) = tok.strip_prefix('-').map_or((&mut m, tok), |x| (&mut b, x));
                if let Some(a) = lc_ne(v) {
                    dst.push(a);
                }
            }
            ent.1.push((src, m, b));
            return;
        }
        let Some((k, v)) = parse_tok(head) else {
            return;
        };
        let (mut at, mut af) = (vec![], vec![]);
        for tok in parts {
            if let Some(a) = tok.strip_prefix('@').and_then(lc_ne) {
                if !at.contains(&a) {
                    at.push(a);
                }
            } else if let Some(t) = tok.strip_prefix('&').and_then(lc_ne).filter(|s| s != cat) {
                af.push(t);
            }
        }
        let rule = (k, v, at);
        for a in af {
            affs.entry(a).or_default().push(rule.clone());
        }
        ent.0.push(rule);
    })
}
fn dir_files(dir: Option<&Path>) -> Result<Vec<(String, PathBuf)>> {
    let Some(d) = dir.filter(|d| d.is_dir()) else {
        return Ok(vec![]);
    };
    let mut ps: Vec<_> = std::fs::read_dir(d)?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.is_file())
        .collect();
    ps.sort();
    Ok(ps
        .into_iter()
        .filter_map(|p| {
            let n = p.file_name()?.to_str()?.to_string();
            let rm = n.len() >= 6 && n[..6].eq_ignore_ascii_case("readme");
            (!n.starts_with('.') && !rm).then_some((n, p))
        })
        .collect())
}
fn resolve_cat(
    cat: &str,
    fs: &DlcMap,
    res: &mut CachedRulesMap,
    vis: &mut HashSet<String>,
) -> (Arc<[RawRule]>, bool) {
    if let Some(c) = res.get(cat) {
        return (c.clone(), false);
    }
    if !vis.insert(cat.into()) {
        return (Arc::from([]), true);
    }
    let (mut out, mut cyc) = (vec![], false);
    if let Some((rules, incs)) = fs.get(cat) {
        out.extend(rules.iter().cloned());
        for (src, must, ban) in incs {
            let (ch, c) = resolve_cat(src, fs, res, vis);
            cyc |= c;
            if must.is_empty() && ban.is_empty() {
                out.extend(ch.iter().cloned());
            } else {
                out.extend(
                    ch.iter()
                        .filter(|r| {
                            must.iter().all(|a| r.2.contains(a))
                                && ban.iter().all(|a| !r.2.contains(a))
                        })
                        .cloned(),
                );
            }
        }
    }
    vis.remove(cat);
    let arc: Arc<[RawRule]> = Arc::from(out);
    if !cyc {
        res.insert(cat.into(), arc.clone());
    }
    (arc, cyc)
}
fn build_gs_v2(rules: &[RawRule]) -> FgdGeoSiteV2Input {
    let ats: BTreeSet<_> = rules.iter().flat_map(|r| r.2.iter().cloned()).collect();
    let mut out = FgdGeoSiteV2Input::with_attrs(ats);
    for (k, val, attrs) in rules {
        let (mask, wc) = (out.attr_mask(attrs), val.contains(['*', '?']));
        let ent = |value: String| FgdGeoSiteV2Entry {
            value,
            attr_mask: mask,
        };
        match k {
            Kind::Kw => out.keywords.push(ent(val.clone())),
            Kind::Re => out.regexes.push(ent(val.clone())),
            Kind::Full if wc => out.regexes.push(ent(wildcard_to_regex(val, 0))),
            Kind::Suf if wc => out.regexes.push(ent(wildcard_to_regex(val, 1))),
            Kind::Sub if !attrs.is_empty() || wc => {
                out.regexes.push(ent(wildcard_to_regex(val, 2)))
            }
            Kind::Full => out.full.push(ent(val.clone())),
            Kind::Suf => out.suffixes.push(ent(val.clone())),
            Kind::Sub => out.subonly.push(val.clone()),
        }
    }
    out
}
fn add_cc<A: FromStr, T: From<A> + Ord>(
    p: Option<&Path>,
    m: &mut GiMap,
    f: fn(&mut FgdGeoIpInput) -> &mut Vec<(T, T)>,
) -> Result<()> {
    let Some(p) = p else { return Ok(()) };
    for_lines(p, 128 << 10, true, |t| {
        let mut c = t.split(',');
        if let (Some(a), Some(b), Some(cc)) = (c.next(), c.next(), c.next()) {
            if let (Some(r), Some(cc)) = (ip_rng::<A, T>(sq(a), sq(b)), lc_ne(sq(cc))) {
                if cc != "zz" && cc != "-" {
                    f(m.entry(cc).or_default()).push(r);
                }
            }
        }
    })
}
fn parse_apnic(path: Option<&Path>, map: &mut GiMap) -> Result<()> {
    let Some(p) = path else { return Ok(()) };
    let mut ap = GiMap::new();
    for_lines(p, 128 << 10, true, |t| {
        let mut cs = t.split('|').map(str::trim);
        let (Some(_), Some(cc_raw), Some(kind), Some(addr), Some(val), Some(_), Some(status)) = (
            cs.next(),
            cs.next(),
            cs.next(),
            cs.next(),
            cs.next(),
            cs.next(),
            cs.next(),
        ) else {
            return;
        };
        if cc_raw.len() != 2 || !matches!(status, "allocated" | "assigned") {
            return;
        }
        let cc = cc_raw.to_ascii_lowercase();
        match kind {
            "ipv4" => {
                if let Some((ip, n)) = addr
                    .parse::<Ipv4Addr>()
                    .ok()
                    .zip(val.parse::<u32>().ok().filter(|&n| n > 0))
                {
                    let s = u32::from(ip);
                    ap.entry(cc)
                        .or_default()
                        .v4
                        .push((s, s.saturating_add(n - 1)));
                }
            }
            "ipv6" => {
                if let Some(n) = addr
                    .parse::<Ipv6Addr>()
                    .ok()
                    .zip(val.parse::<u8>().ok())
                    .and_then(|(ip, p)| Ipv6Net::new(ip, p).ok())
                {
                    ap.entry(cc).or_default().push_net(IpNet::V6(n));
                }
            }
            _ => {}
        }
    })?;
    for (cc, inp) in ap {
        let e = map.entry(cc.clone()).or_default();
        if cc == "cn" {
            e.v4.extend(inp.v4);
            e.v6.extend(inp.v6);
        } else {
            if e.v4.is_empty() {
                e.v4 = inp.v4;
            }
            if e.v6.is_empty() {
                e.v6 = inp.v6;
            }
        }
    }
    Ok(())
}
fn parse_cidr_file(path: &Path) -> Result<FgdGeoIpInput> {
    let mut inp = FgdGeoIpInput::default();
    for_lines(path, 64 << 10, false, |raw| {
        let l = raw.split('#').next().unwrap_or("").trim();
        let tok = if l.to_ascii_uppercase().starts_with("IP-CIDR") {
            l.split(',').nth(1)
        } else {
            l.split_ascii_whitespace().next()
        }
        .unwrap_or("")
        .trim();
        if let Ok(n) = tok
            .parse::<IpNet>()
            .or_else(|_| tok.parse::<IpAddr>().map(IpNet::from))
        {
            inp.push_net(n);
        } else if let Some((a, b)) = tok.split_once('-') {
            let (a, b) = (a.trim(), b.trim());
            if let Some(r) = ip_rng::<Ipv4Addr, u32>(a, b) {
                inp.v4.push(r);
            } else if let Some(r) = ip_rng::<Ipv6Addr, u128>(a, b) {
                inp.v6.push(r);
            }
        }
    })?;
    Ok(inp)
}
fn parse_asn<A: FromStr, T: From<A> + FromStr + Ord>(
    p: Option<&Path>,
    out: &mut Vec<(T, T, u32)>,
    cidr: fn(&str) -> Option<(T, T)>,
) -> Result<()> {
    let Some(p) = p else { return Ok(()) };
    let pa = |r: &str| {
        let c = sq(r);
        let s = c
            .strip_prefix("AS")
            .or_else(|| c.strip_prefix("as"))
            .unwrap_or(c);
        s.trim().parse::<u32>().ok().filter(|&v| v != 0)
    };
    for_lines(p, 128 << 10, true, |l| {
        let sep = if l.contains('\t') { '\t' } else { ',' };
        let mut cs = l.split(sep).map(sq);
        let (Some(c0), Some(c1)) = (cs.next(), cs.next()) else {
            return;
        };
        if c0.contains('/') {
            if let (Some((s, e)), Some(a)) = (cidr(c0), pa(c1)) {
                out.push((s, e, a));
            }
            return;
        }
        let Some(a) = cs.next().and_then(pa) else {
            return;
        };
        let pv = |s: &str| {
            s.parse::<A>()
                .map(T::from)
                .ok()
                .or_else(|| s.parse::<T>().ok())
        };
        if let (Some(s), Some(e)) = (pv(c0), pv(c1)) {
            if s <= e {
                out.push((s, e, a));
            }
        }
    })
}
pub fn compile_fgd_from_raw(opts: &RawBuildOptions) -> Result<FgdCompileStats> {
    let (start, mut dlc, mut affs) = (Instant::now(), DlcMap::new(), RulesMap::new());
    for (dir, st) in [
        (opts.dlc_dir.as_deref(), false),
        (opts.extra_geosite_dir.as_deref(), true),
    ] {
        for (fnm, p) in dir_files(dir)? {
            let b = if st {
                strip_exts(&fnm, &[".txt", ".list"])
            } else {
                &fnm
            };
            if let Some(cat) = lc_ne(b) {
                parse_dlc(&p, &cat, &mut dlc, &mut affs)?;
            }
        }
    }
    for (aff, rs) in affs {
        dlc.entry(aff).or_default().0.extend(rs);
    }
    let mut names: Vec<String> = dlc.keys().cloned().collect();
    names.sort();
    let (mut res, mut vis, mut gs) = (
        CachedRulesMap::with_capacity(names.len()),
        HashSet::new(),
        vec![],
    );
    for n in names {
        let (rs, _) = resolve_cat(&n, &dlc, &mut res, &mut vis);
        if !rs.is_empty() {
            gs.push((n, build_gs_v2(&rs)));
        }
    }
    let mut gm = GiMap::new();
    add_cc::<Ipv4Addr, u32>(opts.country_ipv4_csv.as_deref(), &mut gm, |g| &mut g.v4)?;
    add_cc::<Ipv6Addr, u128>(opts.country_ipv6_csv.as_deref(), &mut gm, |g| &mut g.v6)?;
    parse_apnic(opts.apnic_file.as_deref(), &mut gm)?;
    for (fnm, p) in dir_files(opts.geoip_dir.as_deref())? {
        if let Some(c) = lc_ne(strip_exts(&fnm, &[".txt", ".cidr", ".list"])) {
            let x = parse_cidr_file(&p)?;
            if !x.v4.is_empty() || !x.v6.is_empty() {
                gm.insert(c, x);
            }
        }
    }
    let gi: Vec<_> = gm
        .into_iter()
        .filter(|(_, i)| !i.v4.is_empty() || !i.v6.is_empty())
        .collect();
    let mut asn = FgdAsnInput::default();
    parse_asn::<Ipv4Addr, u32>(opts.asn_ipv4_csv.as_deref(), &mut asn.v4, |s| {
        s.parse::<Ipv4Net>()
            .ok()
            .map(|n| (n.network().into(), n.broadcast().into()))
    })?;
    parse_asn::<Ipv6Addr, u128>(opts.asn_ipv6_csv.as_deref(), &mut asn.v6, |s| {
        s.parse::<Ipv6Net>()
            .ok()
            .map(|n| (n.network().into(), n.broadcast().into()))
    })?;
    let asn_opt = (!asn.v4.is_empty() || !asn.v6.is_empty()).then_some(&asn);
    if gs.is_empty() && gi.is_empty() && asn_opt.is_none() {
        bail!("no raw geodata inputs");
    }
    let (bytes, total_domain_rules, total_ip_ranges, asn_ranges) =
        fgd::compile_fgd_v2_with_asn_bytes(&gs, &gi, asn_opt);
    FgdCompileStats::write_and_finish(
        &opts.output_path,
        &bytes,
        gs.len(),
        gi.len(),
        total_domain_rules,
        total_ip_ranges,
        asn_ranges,
        start,
    )
}
pub fn verify_asn_mmdb(path: &Path) -> Result<serde_json::Value> {
    let meta = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    let mut magic = [0u8; 4];
    let _ = File::open(path)?.read(&mut magic)?;
    let (cf_ip, gg_ip) = (IpAddr::from([1, 1, 1, 1]), IpAddr::from([8, 8, 8, 8]));
    let (fmt, ranges, cf, gg) = if magic == FGD_MAGIC_V2 {
        let fgd = FgdFile::open_mmap(path)?;
        fgd.verify_checksum()?;
        if !fgd.has_asn() {
            bail!("FGD archive has no embedded ASN section");
        }
        (
            "fgd",
            Some(fgd.asn_range_count()),
            fgd.lookup_asn(cf_ip),
            fgd.lookup_asn(gg_ip),
        )
    } else {
        let r =
            Reader::from_source(MmapBuf::open(path)?).map_err(|e| anyhow!("invalid MMDB: {e}"))?;
        let g = |ip| {
            r.lookup::<maxminddb::geoip2::Asn>(ip)
                .ok()
                .and_then(|a| a.autonomous_system_number)
        };
        ("mmdb", None, g(cf_ip), g(gg_ip))
    };
    if cf.unwrap_or(0) == 0 && gg.unwrap_or(0) == 0 {
        bail!("ASN verify ({fmt}): 1.1.1.1/8.8.8.8");
    }
    let mut out = serde_json::json!({ "valid": true, "format": fmt, "path": path.to_string_lossy(),
    "file_size": meta.len(), "cloudflare_asn": cf, "google_asn": gg });
    if let Some(n) = ranges {
        out["asn_ranges"] = serde_json::json!(n);
    }
    Ok(out)
}
