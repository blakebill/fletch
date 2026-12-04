use super::{path_is_inside, sanitize_provider_filename, ProviderMeta};
use crate::common::{absolutize_path, strip_rule_comment, write_bytes_atomic, Metadata};
use crate::config::RuleProviderConfig;
use crate::dns::fakeip::wildcard_domain_match;
use crate::dns::DnsResolver;
use crate::geodata::fgd::{
    assemble_fgd_v2_bytes, drain_arc, encode_geoip_payload, encode_geosite_v2_from_raw_louds,
    encode_geosite_v2_payload, FgdFile, FgdGeoIpHandle, FgdGeoIpInput, FgdGeoSiteHandle,
    FgdGeoSiteV2Entry, FgdGeoSiteV2Input,
};
use crate::geodata::GeoDatabase;
use crate::provider::mrs::{parse_mrs_raw, MrsBehavior, ParsedMrsRaw};
use crate::rules::{HostLower, RuleEngine, RuleSetLookup};
use anyhow::{anyhow, bail, Context, Result};
use arc_swap::{ArcSwap, Guard};
use ipnet::IpNet;
use parking_lot::Mutex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use std::cell::Cell;
use std::collections::HashMap;
use std::net::IpAddr;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

const SET_NAME: &str = "set";
const IP_NORES_NAME: &str = "__provider_ip_nores__";
const IP_RES_NAME: &str = "__provider_ip_res__";
const FLAG_GS: u8 = 1; const FLAG_GI_NORES: u8 = 2; const FLAG_GI_RES: u8 = 4; const FLAG_NEEDS_IP: u8 = 8;

thread_local! { static RULE_SET_DEPTH: Cell<usize> = const { Cell::new(0) }; }
struct DepthGuard;
impl Drop for DepthGuard { fn drop(&mut self) { RULE_SET_DEPTH.with(|d| d.set(d.get().saturating_sub(1))); } }

fn parse_ip_cidr(s: &str) -> Option<IpNet> {
    s.parse::<IpNet>().ok().or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleBehavior { Domain, IpCidr, Classical }
impl RuleBehavior {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "domain" => Self::Domain, "ipcidr" | "ip-cidr" => Self::IpCidr, _ => Self::Classical,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self { Self::Domain => "Domain", Self::IpCidr => "IPCIDR", Self::Classical => "Classical" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleFormat { Yaml, Text, Mrs }
impl RuleFormat {
    pub fn parse(s: Option<&str>, path: Option<&str>) -> Self {
        if let Some(raw) = s {
            match raw.trim().to_ascii_lowercase().as_str() {
                "mrs" => return Self::Mrs, "text" => return Self::Text,
                "yaml" | "yml" => return Self::Yaml, _ => {}
            }
        }
        if let Some(p) = path {
            let l = p.trim().to_ascii_lowercase();
            if l.ends_with(".mrs") { return Self::Mrs; }
            if l.ends_with(".txt") || l.ends_with(".list") { return Self::Text; }
        }
        Self::Yaml
    }
    pub fn as_str(&self) -> &'static str {
        match self { Self::Yaml => "YamlRule", Self::Text => "TextRule", Self::Mrs => "MrsRule" }
    }
}

pub enum CompiledRuleSetData {
    Empty,
    DomainFgd { fgd: FgdFile, handle: Option<FgdGeoSiteHandle>, wildcards: Vec<String>, count: usize },
    IpCidrFgd { fgd: FgdFile, handle: Option<FgdGeoIpHandle>, count: usize },
    Classical {
        fgd: Option<FgdFile>, gs_handle: Option<FgdGeoSiteHandle>,
        gi_nores_handle: Option<FgdGeoIpHandle>, gi_res_handle: Option<FgdGeoIpHandle>,
        fallback: Option<RuleEngine>, needs_ip: bool, count: usize,
    },
}

impl CompiledRuleSetData {
    pub fn count(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::DomainFgd { count, .. } | Self::IpCidrFgd { count, .. }
            | Self::Classical { count, .. } => *count,
        }
    }
    pub fn is_mmap(&self) -> bool {
        match self {
            Self::Empty => false,
            Self::DomainFgd { fgd, .. } | Self::IpCidrFgd { fgd, .. } => fgd.is_mmap(),
            Self::Classical { fgd, .. } => fgd.as_ref().is_some_and(FgdFile::is_mmap),
        }
    }
    pub fn needs_ip(&self) -> bool {
        match self {
            Self::Empty | Self::DomainFgd { .. } => false,
            Self::IpCidrFgd { .. } => true,
            Self::Classical { needs_ip, .. } => *needs_ip,
        }
    }
    pub fn matches(&self, meta: &Metadata, geo: &GeoDatabase) -> bool {
        self.matches_with_rule_sets(meta, geo, None)
    }
    pub fn matches_with_rule_sets(
        &self, meta: &Metadata, geo: &GeoDatabase, rs: Option<&dyn RuleSetLookup>,
    ) -> bool { self.eval(meta, geo, rs, false) == Some(true) }
    pub fn matches_pre_dns(
        &self, meta: &Metadata, geo: &GeoDatabase, rs: Option<&dyn RuleSetLookup>,
    ) -> Option<bool> { self.eval(meta, geo, rs, true) }

    fn eval(
        &self, meta: &Metadata, geo: &GeoDatabase, rs: Option<&dyn RuleSetLookup>, pre_dns: bool,
    ) -> Option<bool> {
        match self {
            Self::Empty => Some(false),
            Self::DomainFgd { fgd, handle, wildcards, .. } => {
                let hb = HostLower::from_raw(meta.effective_host());
                let h = hb.as_str();
                Some(!h.is_empty() && (
                    handle.is_some_and(|x| fgd.match_geosite_handle(x, h))
                    || wildcards.iter().any(|w| wildcard_domain_match(w, h))
                ))
            }
            Self::IpCidrFgd { fgd, handle, .. } => match meta.dst_ip {
                Some(ip) => Some(handle.is_some_and(|h| fgd.match_geoip_handle(h, ip))),
                None => (!pre_dns).then_some(false),
            },
            Self::Classical { fgd, gs_handle, gi_nores_handle, gi_res_handle, fallback, .. } => {
                let mut unresolved = false;
                if let Some(ref f) = fgd {
                    if let Some(h) = *gs_handle {
                        let hb = HostLower::from_raw(meta.effective_host());
                        if !hb.as_str().is_empty() && f.match_geosite_handle(h, hb.as_str()) {
                            return Some(true);
                        }
                    }
                    if let Some(ip) = meta.dst_ip {
                        if gi_nores_handle.is_some_and(|h| f.match_geoip_handle(h, ip))
                            || gi_res_handle.is_some_and(|h| f.match_geoip_handle(h, ip))
                        { return Some(true); }
                    } else if pre_dns && gi_res_handle.is_some() { unresolved = true; }
                }
                if let Some(ref eng) = fallback {
                    if pre_dns {
                        match eng.matches_any_pre_dns(meta, geo, rs) {
                            Some(true) => return Some(true), None => unresolved = true, Some(false) => {}
                        }
                    } else if eng.matches_any_sync_with_rule_sets(meta, geo, rs) { return Some(true); }
                }
                (!unresolved).then_some(false)
            }
        }
    }
}

pub struct RuleSetDataCell(ArcSwap<CompiledRuleSetData>);
impl RuleSetDataCell {
    pub fn new(v: CompiledRuleSetData) -> Self { Self(ArcSwap::from_pointee(v)) }
    #[inline] pub fn read(&self) -> Guard<Arc<CompiledRuleSetData>> { self.0.load() }
    #[inline] pub fn load(&self) -> Guard<Arc<CompiledRuleSetData>> { self.0.load() }
    pub fn store(&self, v: Arc<CompiledRuleSetData>) { self.0.store(v); }
    pub fn swap(&self, v: Arc<CompiledRuleSetData>) -> Arc<CompiledRuleSetData> { self.0.swap(v) }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct FgdMetaSidecar { src_len: u64, src_mtime_ns: u128, behavior: String, format: String }

struct BuiltRuleSet {
    fgd_bytes: Option<Vec<u8>>, wildcards: Vec<String>, fallback: Option<RuleEngine>,
    flags: u8, count: usize,
}
impl BuiltRuleSet {
    fn single_gs(payload: Vec<u8>, wildcards: Vec<String>, count: usize) -> Self {
        let b = assemble_fgd_v2_bytes(vec![(SET_NAME.into(), payload, count as u64)], Vec::new()).0;
        Self { fgd_bytes: Some(b), wildcards, fallback: None, flags: FLAG_GS, count }
    }
    fn single_gi(payload: Vec<u8>, count: usize) -> Self {
        let b = assemble_fgd_v2_bytes(Vec::new(), vec![(SET_NAME.into(), payload, count as u64)]).0;
        Self { fgd_bytes: Some(b), wildcards: Vec::new(), fallback: None, flags: FLAG_NEEDS_IP, count }
    }
}

pub struct RuleProviderEntry {
    meta: ProviderMeta,
    pub behavior: RuleBehavior, pub format: RuleFormat,
    sidecar_base: PathBuf, pub data: RuleSetDataCell, commit_lock: Mutex<()>,
}

impl Deref for RuleProviderEntry {
    type Target = ProviderMeta;
    fn deref(&self) -> &Self::Target { &self.meta }
}

impl RuleProviderEntry {
    pub fn new(name: String, config: RuleProviderConfig, workdir: &Path) -> Self {
        let behavior = RuleBehavior::parse(&config.behavior);
        let format = RuleFormat::parse(config.format.as_deref(), config.path.as_deref());
        let ext = match format {
            RuleFormat::Mrs => "mrs", RuleFormat::Text => "txt", RuleFormat::Yaml => "yaml",
        };
        let abs_w = absolutize_path(workdir);
        let meta = ProviderMeta::new(
            "rule", "rules", name, &config.provider_type, config.url, config.interval,
            config.path.as_deref(), ext, &abs_w,
        );
        let sidecar_base = if path_is_inside(&meta.cache_path, &abs_w) { meta.cache_path.clone() } else {
            abs_w.join("cache").join("rules").join(format!("{}.{ext}", sanitize_provider_filename(&meta.name)))
        };
        Self {
            meta, behavior, format, sidecar_base,
            data: RuleSetDataCell::new(CompiledRuleSetData::Empty), commit_lock: Mutex::new(()),
        }
    }
    fn sidecar_path(&self, suffix: &str) -> PathBuf {
        let mut os = self.sidecar_base.as_os_str().to_os_string();
        os.push(suffix); PathBuf::from(os)
    }
    pub fn fgd_cache_path(&self) -> PathBuf { self.sidecar_path(".fgd") }
    pub fn is_fgd_mmap(&self) -> bool { self.data.load().is_mmap() }

    fn current_source_meta(&self) -> Option<FgdMetaSidecar> {
        let md = std::fs::metadata(&self.cache_path).ok()?;
        let mtime_ns = md.modified().ok()?.duration_since(UNIX_EPOCH).ok().map_or(0, |d| d.as_nanos());
        Some(FgdMetaSidecar {
            src_len: md.len(), src_mtime_ns: mtime_ns,
            behavior: self.behavior.as_str().into(), format: self.format.as_str().into(),
        })
    }

    pub fn load_from_disk(&self, geo: &Arc<GeoDatabase>) -> Result<usize> {
        self.meta.check_path()?;
        if self.behavior != RuleBehavior::Classical {
            if let Some(cnt) = self.try_mount_fresh_fgd_cache() { return Ok(cnt); }
        }
        self.apply_bytes(&self.meta.read_cached_bytes()?, geo)
    }

    fn try_mount_fresh_fgd_cache(&self) -> Option<usize> {
        let _c = self.commit_lock.lock();
        let expected = self.current_source_meta()?;
        let saved: FgdMetaSidecar = serde_json::from_slice(
            &std::fs::read(self.sidecar_path(".fgd.meta")).ok()?,
        ).ok()?;
        if saved != expected { return None; }
        let fgd = FgdFile::open_mmap(&self.fgd_cache_path()).ok()?;
        let (compiled, count) = match self.behavior {
            RuleBehavior::Domain if fgd.geosite_count() > 0 => {
                let (handle, count) = (fgd.resolve_geosite(SET_NAME), fgd.first_geosite_rule_count() as usize);
                let wc_p = self.sidecar_path(".fgd.wc");
                let wildcards = if wc_p.exists() {
                    std::fs::read_to_string(&wc_p).ok()?
                        .lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()
                } else { Vec::new() };
                (CompiledRuleSetData::DomainFgd { fgd, handle, wildcards, count }, count)
            }
            RuleBehavior::IpCidr if fgd.geoip_count() > 0 => {
                let (handle, count) = (fgd.resolve_geoip(SET_NAME), fgd.first_geoip_rule_count() as usize);
                (CompiledRuleSetData::IpCidrFgd { fgd, handle, count }, count)
            }
            _ => return None,
        };
        self.data.store(Arc::new(compiled));
        self.meta.record_cache_sig();
        self.meta.touch_updated();
        Some(count)
    }

    pub async fn refresh(&self, dns: &Arc<DnsResolver>, geo: &Arc<GeoDatabase>) -> Result<usize> {
        self.meta.check_path()?;
        let _guard = self.refresh_lock.lock().await;
        let (bytes, is_http) = self.meta.fetch_source_bytes(dns).await?;
        let built = self.build_bytes(&bytes, geo)?;
        if is_http && built.count == 0 { bail!("http rule-provider '{}' returned 0 valid rules", self.name); }
        self.commit_built(built, is_http.then_some(bytes.as_slice()))
    }
    pub fn apply_bytes(&self, raw: &[u8], geo: &Arc<GeoDatabase>) -> Result<usize> {
        self.meta.check_path()?;
        self.commit_built(self.build_bytes(raw, geo)?, None)
    }
    fn persist_and_open_fgd_locked(&self, bytes: Vec<u8>) -> Result<(FgdFile, bool)> {
        let p = self.fgd_cache_path();
        if write_bytes_atomic(&p, &bytes).is_ok() {
            if let Ok(m) = FgdFile::open_mmap(&p) { return Ok((m, true)); }
        }
        Ok((FgdFile::from_bytes(bytes)?, false))
    }

    fn commit_built(&self, built: BuiltRuleSet, raw_to_cache: Option<&[u8]>) -> Result<usize> {
        if let Some(bytes) = raw_to_cache { self.meta.persist_raw(bytes); }
        if self.behavior == RuleBehavior::Domain {
            let p = self.sidecar_path(".fgd.wc");
            if built.wildcards.is_empty() {
                if let Err(e) = std::fs::remove_file(&p) {
                    if e.kind() != std::io::ErrorKind::NotFound { return Err(e.into()); }
                }
            } else { write_bytes_atomic(&p, built.wildcards.join("\n").as_bytes())?; }
        }
        let _commit = self.commit_lock.lock();
        drain_arc(self.data.swap(Arc::new(CompiledRuleSetData::Empty)));
        let (fgd_opt, persisted_fgd) = match built.fgd_bytes {
            Some(bytes) => { let (f, ok) = self.persist_and_open_fgd_locked(bytes)?; (Some(f), ok) }
            None => (None, false),
        };
        let compiled = match self.behavior {
            RuleBehavior::Domain => {
                let fgd = fgd_opt.ok_or_else(|| anyhow!("missing domain FGD payload"))?;
                let handle = fgd.resolve_geosite(SET_NAME);
                CompiledRuleSetData::DomainFgd { fgd, handle, wildcards: built.wildcards, count: built.count }
            }
            RuleBehavior::IpCidr => {
                let fgd = fgd_opt.ok_or_else(|| anyhow!("missing ipcidr FGD payload"))?;
                let handle = fgd.resolve_geoip(SET_NAME);
                CompiledRuleSetData::IpCidrFgd { fgd, handle, count: built.count }
            }
            RuleBehavior::Classical => {
                let (gsh, gin, gir) = match &fgd_opt {
                    Some(f) => (
                        ((built.flags & FLAG_GS) != 0).then(|| f.resolve_geosite(SET_NAME)).flatten(),
                        ((built.flags & FLAG_GI_NORES) != 0).then(|| f.resolve_geoip(IP_NORES_NAME)).flatten(),
                        ((built.flags & FLAG_GI_RES) != 0).then(|| f.resolve_geoip(IP_RES_NAME)).flatten(),
                    ),
                    None => (None, None, None),
                };
                CompiledRuleSetData::Classical {
                    fgd: fgd_opt, gs_handle: gsh, gi_nores_handle: gin, gi_res_handle: gir,
                    fallback: built.fallback, needs_ip: (built.flags & FLAG_NEEDS_IP) != 0, count: built.count,
                }
            }
        };
        let count = compiled.count();
        self.data.store(Arc::new(compiled));
        drop(_commit);
        if persisted_fgd {
            if let Some(mb) = self.current_source_meta().and_then(|m| serde_json::to_vec(&m).ok()) {
                let _ = write_bytes_atomic(&self.sidecar_path(".fgd.meta"), &mb);
            }
        }
        self.meta.touch_updated();
        Ok(count)
    }

    fn build_bytes(&self, raw: &[u8], geo: &Arc<GeoDatabase>) -> Result<BuiltRuleSet> {
        if self.format == RuleFormat::Mrs {
            return match self.behavior {
                RuleBehavior::Domain => match parse_mrs_raw(raw, MrsBehavior::Domain)? {
                    ParsedMrsRaw::Domain { leaves, label_bitmap, labels, count } => Ok(BuiltRuleSet::single_gs(
                        encode_geosite_v2_from_raw_louds(&leaves, &label_bitmap, &labels), Vec::new(), count,
                    )),
                    _ => bail!("unexpected MRS set type"),
                },
                RuleBehavior::IpCidr => match parse_mrs_raw(raw, MrsBehavior::IpCidr)? {
                    ParsedMrsRaw::IpCidr { v4, v6, count } => {
                        let (p, _) = encode_geoip_payload(&FgdGeoIpInput { v4, v6, reverse_match: false });
                        Ok(BuiltRuleSet::single_gi(p, count))
                    }
                    _ => bail!("unexpected MRS set type"),
                },
                RuleBehavior::Classical => bail!("MRS format only supports 'domain' or 'ipcidr' behavior"),
            };
        }
        let text = std::str::from_utf8(raw)
            .context("rule-provider payload is not valid UTF-8")?.trim_start_matches('\u{FEFF}');
        self.build_text_rules(&extract_rule_payload_lines(text, self.format)?, geo.clone())
    }

    fn build_text_rules(&self, lines: &[String], geo: Arc<GeoDatabase>) -> Result<BuiltRuleSet> {
        let ent = |value: String| FgdGeoSiteV2Entry { value, attr_mask: 0 };
        match self.behavior {
            RuleBehavior::Domain => {
                let (mut v2, mut wildcards, mut count) = (FgdGeoSiteV2Input::default(), Vec::new(), 0usize);
                for line in lines {
                    let p = strip_rule_comment(line)
                        .trim_matches('\'').trim_matches('"').trim_end_matches('.').to_ascii_lowercase();
                    if p.is_empty() { continue; }
                    count += 1;
                    if p.contains('*') || p.contains('?') { wildcards.push(p); }
                    else if let Some(r) = p.strip_prefix("+.").map(|s| s.trim_start_matches('.'))
                        .filter(|s| !s.is_empty())
                    { v2.suffixes.push(ent(r.into())); }
                    else if let Some(r) = p.strip_prefix('.').map(|s| s.trim_start_matches('.'))
                        .filter(|s| !s.is_empty())
                    { v2.subonly.push(r.into()); }
                    else { v2.full.push(ent(p)); }
                }
                Ok(BuiltRuleSet::single_gs(encode_geosite_v2_payload(&v2).0, wildcards, count))
            }
            RuleBehavior::IpCidr => {
                let cidrs: Vec<IpNet> = lines.iter()
                    .filter_map(|l| parse_ip_cidr(strip_rule_comment(l).trim_matches('\'').trim_matches('"')))
                    .collect();
                let (p, _) = encode_geoip_payload(&FgdGeoIpInput::from_cidrs(&cidrs, false));
                Ok(BuiltRuleSet::single_gi(p, cidrs.len()))
            }
            RuleBehavior::Classical => {
                let (mut gs, mut c_nr, mut c_r, mut fb) =
                    (FgdGeoSiteV2Input::default(), Vec::new(), Vec::new(), Vec::new());
                let (mut has_gs, mut fgd_cnt) = (false, 0usize);
                for line in lines {
                    let t = strip_rule_comment(line);
                    if t.is_empty() { continue; }
                    let mut pushed = false;
                    if let Some((rt, rest)) = t.split_once(',') {
                        let (rtype, rest) = (rt.trim().to_ascii_uppercase(), rest.trim());
                        let (body, no_res) = rest.rsplit_once(',')
                            .filter(|(_, l)| l.trim().eq_ignore_ascii_case("no-resolve"))
                            .map_or((rest, false), |(b, _)| (b.trim(), true));
                        let pl = if rtype == "DOMAIN-REGEX" { body }
                            else { body.split(',').next().unwrap_or("").trim() };
                        pushed = match rtype.as_str() {
                            "DOMAIN" if !pl.is_empty() => {
                                let c = pl.trim_end_matches('.').to_ascii_lowercase();
                                if !c.is_empty() { gs.full.push(ent(c)); has_gs = true; fgd_cnt += 1; } true
                            }
                            "DOMAIN-SUFFIX" if !pl.is_empty() => {
                                let c = pl.trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase();
                                if !c.is_empty() { gs.suffixes.push(ent(c)); has_gs = true; fgd_cnt += 1; } true
                            }
                            "DOMAIN-KEYWORD" if !pl.is_empty() => {
                                gs.keywords.push(ent(pl.to_ascii_lowercase()));
                                has_gs = true; fgd_cnt += 1; true
                            }
                            "DOMAIN-REGEX" if !pl.is_empty() => {
                                if Regex::new(pl).is_ok() {
                                    gs.regexes.push(ent(pl.into())); has_gs = true; fgd_cnt += 1;
                                }
                                true
                            }
                            "IP-CIDR" | "IP-CIDR6" => {
                                if let Some(n) = parse_ip_cidr(pl) {
                                    (if no_res { &mut c_nr } else { &mut c_r }).push(n); fgd_cnt += 1;
                                }
                                true
                            }
                            _ => false,
                        };
                    }
                    if !pushed {
                        let nr = t.rsplit_once(',')
                            .filter(|(_, l)| l.trim().eq_ignore_ascii_case("no-resolve"));
                        fb.push(match nr {
                            Some((pfx, _)) => format!("{},MATCHED,no-resolve", pfx.trim()),
                            None => format!("{t},MATCHED"),
                        });
                    }
                }
                let (has_nr, has_r) = (!c_nr.is_empty(), !c_r.is_empty());
                let fgd_bytes = (has_gs || has_nr || has_r).then(|| {
                    let gs_v = if has_gs {
                        let (p, c) = encode_geosite_v2_payload(&gs); vec![(SET_NAME.into(), p, c)]
                    } else { Vec::new() };
                    let mut gi_v = Vec::new();
                    for (name, cidrs) in [(IP_NORES_NAME, &c_nr), (IP_RES_NAME, &c_r)] {
                        if !cidrs.is_empty() {
                            let (p, c) = encode_geoip_payload(&FgdGeoIpInput::from_cidrs(cidrs, false));
                            gi_v.push((name.into(), p, c));
                        }
                    }
                    assemble_fgd_v2_bytes(gs_v, gi_v).0
                });
                let fallback = (!fb.is_empty()).then(|| RuleEngine::compile(&fb, geo));
                let fb_cnt = fallback.as_ref().map_or(0, RuleEngine::rule_count);
                let needs_ip = has_r || fallback.as_ref().is_some_and(RuleEngine::any_rule_needs_ip);
                let flags = (u8::from(has_gs) * FLAG_GS) | (u8::from(has_nr) * FLAG_GI_NORES)
                    | (u8::from(has_r) * FLAG_GI_RES) | (u8::from(needs_ip) * FLAG_NEEDS_IP);
                Ok(BuiltRuleSet { fgd_bytes, wildcards: Vec::new(), fallback, flags, count: fgd_cnt + fb_cnt })
            }
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let d = self.data.load();
        json!({
            "name": self.name, "type": "Rule", "behavior": self.behavior.as_str(),
            "format": self.format.as_str(), "vehicleType": self.vehicle_type,
            "ruleCount": d.count(), "fgdMmap": d.is_mmap(), "updatedAt": self.updated_at.read().clone(),
        })
    }
}

#[derive(Deserialize)]
struct YamlRulePayload { payload: Option<Vec<String>> }

fn extract_rule_payload_lines(text: &str, format: RuleFormat) -> Result<Vec<String>> {
    let head: String = text.trim_start().chars().take(256).map(|c| c.to_ascii_lowercase()).collect();
    if head.starts_with("<!doctype html") || head.starts_with("<html")
        || (head.contains("<head") && head.contains("<body"))
    { bail!("rule-provider payload appears to be an HTML error page"); }
    if format == RuleFormat::Yaml {
        let val: serde_yaml::Value = serde_yaml::from_str(text).context("invalid YAML in rule-provider")?;
        match val {
            serde_yaml::Value::Mapping(_) => {
                let doc: YamlRulePayload = serde_yaml::from_value(val)
                    .context("YAML mapping missing valid 'payload' list")?;
                return doc.payload.ok_or_else(|| anyhow!("YAML rule-provider missing 'payload' key"));
            }
            serde_yaml::Value::Sequence(_) => return serde_yaml::from_value(val).context("invalid YAML list"),
            serde_yaml::Value::Null => return Ok(Vec::new()),
            serde_yaml::Value::String(_) => {}
            _ => bail!("unexpected YAML root type in rule-provider payload"),
        }
    }
    Ok(text.lines().filter_map(|line| {
        let t = strip_rule_comment(line).trim_matches('\'').trim_matches('"');
        (!t.is_empty() && !t.starts_with('#') && !t.starts_with("//")).then(|| t.to_string())
    }).collect())
}

pub struct RuleProviderRegistry {
    providers: HashMap<String, Arc<RuleProviderEntry>>,
    geo: Arc<GeoDatabase>,
}
impl RuleProviderRegistry {
    pub fn new(
        configs: &HashMap<String, RuleProviderConfig>, workdir: &Path, geo: Arc<GeoDatabase>,
    ) -> Arc<Self> {
        Self::from_previous(configs, workdir, geo, None).0
    }
    pub(crate) fn from_previous(
        configs: &HashMap<String, RuleProviderConfig>, workdir: &Path, geo: Arc<GeoDatabase>,
        prev: Option<(&Self, &HashMap<String, RuleProviderConfig>)>,
    ) -> (Arc<Self>, Vec<Arc<RuleProviderEntry>>, Vec<Arc<RuleProviderEntry>>) {
        let (mut providers, mut fresh, mut reused) = (HashMap::with_capacity(configs.len()), Vec::new(), Vec::new());
        for (n, c) in configs {
            let kept = prev.filter(|(_, cfgs)| cfgs.get(n) == Some(c))
                .and_then(|(p, _)| p.get(n))
                .filter(|e| e.data.load().count() > 0 && e.is_source_unchanged());
            if let Some(old) = kept {
                reused.push(old.clone());
                providers.insert(n.clone(), old);
            } else {
                let ent = Arc::new(RuleProviderEntry::new(n.clone(), c.clone(), workdir));
                fresh.push(ent.clone());
                providers.insert(n.clone(), ent);
            }
        }
        (Arc::new(Self { providers, geo }), fresh, reused)
    }
    pub fn entries(&self) -> Vec<Arc<RuleProviderEntry>> { self.providers.values().cloned().collect() }
    pub fn get(&self, name: &str) -> Option<Arc<RuleProviderEntry>> { self.providers.get(name).cloned() }
    pub fn to_json(&self) -> JsonValue {
        let map: serde_json::Map<_, _> = self.providers.iter().map(|(n, e)| (n.clone(), e.to_json())).collect();
        json!({ "providers": map })
    }
    fn with_entry<R>(&self, name: &str, default: R, f: impl FnOnce(&CompiledRuleSetData) -> R) -> R {
        let depth = RULE_SET_DEPTH.with(Cell::get);
        if depth >= 8 { return default; }
        let Some(entry) = self.providers.get(name) else { return default };
        RULE_SET_DEPTH.with(|d| d.set(depth + 1));
        let _guard = DepthGuard;
        f(&**entry.data.load())
    }
}

impl RuleSetLookup for RuleProviderRegistry {
    fn matches_rule_set(&self, name: &str, meta: &Metadata) -> bool {
        self.with_entry(name, false, |d| d.matches_with_rule_sets(meta, &self.geo, Some(self)))
    }
    fn matches_rule_set_pre_dns(&self, name: &str, meta: &Metadata) -> Option<bool> {
        self.with_entry(name, Some(false), |d| d.matches_pre_dns(meta, &self.geo, Some(self)))
    }
    fn needs_ip_resolution(&self, name: &str) -> bool {
        self.providers.get(name).is_some_and(|e| e.data.load().needs_ip())
    }
}
