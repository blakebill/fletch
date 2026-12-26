use super::{file_sig, path_is_inside, rebuild_registry, sanitize_provider_filename, ProviderMeta};
use crate::common::{absolutize_path, strip_rule_comment, write_bytes_atomic, Metadata};
use crate::config::RuleProviderConfig;
use crate::dns::{fakeip::wildcard_domain_match, DnsResolver};
use crate::geodata::fgd::{
    assemble_fgd_v2_bytes, drain_arc, encode_geoip_payload,
    encode_geosite_v2_from_raw_louds as enc_louds, encode_geosite_v2_payload, FgdFile,
    FgdGeoIpHandle, FgdGeoIpInput, FgdGeoSiteHandle, FgdGeoSiteV2Entry, FgdGeoSiteV2Input,
};
use crate::geodata::GeoDatabase;
use crate::provider::mrs::{parse_mrs_raw, MrsBehavior, ParsedMrsRaw};
use crate::rules::{enter_depth, HostLower, RuleEngine, RuleSetLookup};
use anyhow::{anyhow, bail, Context, Result};
use arc_swap::{ArcSwap, Guard};
use ipnet::IpNet;
use parking_lot::Mutex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Jv};
use std::{
    collections::HashMap,
    ops::Deref,
    path::{Path, PathBuf},
    sync::Arc,
};
const IP_NR: &str = "__provider_ip_nores__";
const IP_R: &str = "__provider_ip_res__";
fn parse_cidr(s: &str) -> Option<IpNet> {
    crate::common::parse_ip_or_cidr(s)
}
fn clean_dom(s: &str, l: bool) -> String {
    crate::common::clean_domain(if l { s.trim_start_matches('.') } else { s })
}
fn one_fgd(gs: bool, p: Vec<u8>, c: usize) -> Vec<u8> {
    let s = vec![("set".into(), p, c as u64)];
    if gs {
        assemble_fgd_v2_bytes(s, vec![]).0
    } else {
        assemble_fgd_v2_bytes(vec![], s).0
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleBehavior {
    Domain,
    IpCidr,
    Classical,
}
impl RuleBehavior {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "domain" => Self::Domain,
            "ipcidr" | "ip-cidr" => Self::IpCidr,
            _ => Self::Classical,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Domain => "Domain",
            Self::IpCidr => "IPCIDR",
            Self::Classical => "Classical",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleFormat {
    Yaml,
    Text,
    Mrs,
}
impl RuleFormat {
    pub fn parse(s: Option<&str>, path: Option<&str>) -> Self {
        let low = |x: &str| x.trim().to_ascii_lowercase();
        match s.map(low).as_deref() {
            Some("mrs") => Self::Mrs,
            Some("text") => Self::Text,
            Some("yaml" | "yml") => Self::Yaml,
            _ => match path.map(low) {
                Some(l) if l.ends_with(".mrs") => Self::Mrs,
                Some(l) if l.ends_with(".txt") || l.ends_with(".list") => Self::Text,
                _ => Self::Yaml,
            },
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Yaml => "YamlRule",
            Self::Text => "TextRule",
            Self::Mrs => "MrsRule",
        }
    }
}
pub enum CompiledRuleSetData {
    Empty,
    DomainFgd {
        fgd: FgdFile,
        handle: Option<FgdGeoSiteHandle>,
        wildcards: Vec<String>,
        count: usize,
    },
    IpCidrFgd {
        fgd: FgdFile,
        handle: Option<FgdGeoIpHandle>,
        count: usize,
    },
    Classical {
        fgd: Option<FgdFile>,
        gs_handle: Option<FgdGeoSiteHandle>,
        gi_nores_handle: Option<FgdGeoIpHandle>,
        gi_res_handle: Option<FgdGeoIpHandle>,
        fallback: Option<Arc<RuleEngine>>,
        needs_ip: bool,
        count: usize,
    },
}
type RsOpt<'a> = Option<&'a dyn RuleSetLookup>;
impl CompiledRuleSetData {
    pub fn count(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::DomainFgd { count: c, .. }
            | Self::IpCidrFgd { count: c, .. }
            | Self::Classical { count: c, .. } => *c,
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
    pub fn matches(&self, m: &Metadata, g: &GeoDatabase) -> bool {
        self.matches_with_rule_sets(m, g, None)
    }
    pub fn matches_with_rule_sets(
        &self,
        m: &Metadata,
        g: &GeoDatabase,
        rs: Option<&dyn RuleSetLookup>,
    ) -> bool {
        self.eval(m, g, rs, false) == Some(true)
    }
    pub fn matches_pre_dns(
        &self,
        m: &Metadata,
        g: &GeoDatabase,
        rs: Option<&dyn RuleSetLookup>,
    ) -> Option<bool> {
        self.eval(m, g, rs, true)
    }
    fn eval(&self, m: &Metadata, g: &GeoDatabase, rs: RsOpt<'_>, pre: bool) -> Option<bool> {
        match self {
            Self::Empty => Some(false),
            Self::DomainFgd {
                fgd,
                handle,
                wildcards,
                ..
            } => {
                let hb = HostLower::from_raw(m.effective_host());
                let h = hb.as_str();
                Some(
                    !h.is_empty()
                        && (handle.is_some_and(|x| fgd.match_geosite_handle(x, h))
                            || wildcards.iter().any(|w| wildcard_domain_match(w, h))),
                )
            }
            Self::IpCidrFgd { fgd, handle, .. } => m.dst_ip.map_or((!pre).then_some(false), |ip| {
                Some(handle.is_some_and(|h| fgd.match_geoip_handle(h, ip)))
            }),
            Self::Classical {
                fgd,
                gs_handle: gs,
                gi_nores_handle: gnr,
                gi_res_handle: gr,
                fallback,
                ..
            } => {
                let mut unres = false;
                if let Some(f) = fgd {
                    if let Some(h) = *gs {
                        let hb = HostLower::from_raw(m.effective_host());
                        if !hb.as_str().is_empty() && f.match_geosite_handle(h, hb.as_str()) {
                            return Some(true);
                        }
                    }
                    if let Some(ip) = m.dst_ip {
                        if (*gnr)
                            .into_iter()
                            .chain(*gr)
                            .any(|h| f.match_geoip_handle(h, ip))
                        {
                            return Some(true);
                        }
                    } else if pre && gr.is_some() {
                        unres = true;
                    }
                }
                if let Some(eng) = fallback {
                    match if pre {
                        eng.matches_any_pre_dns(m, g, rs)
                    } else {
                        Some(eng.matches_any_sync_with_rule_sets(m, g, rs))
                    } {
                        Some(true) => return Some(true),
                        None => unres = true,
                        Some(false) => {}
                    }
                }
                (!unres).then_some(false)
            }
        }
    }
}
#[derive(Clone)]
pub struct RuleSetDataCell(Arc<ArcSwap<CompiledRuleSetData>>);
impl RuleSetDataCell {
    pub fn new(v: CompiledRuleSetData) -> Self {
        Self(Arc::new(ArcSwap::from_pointee(v)))
    }
    pub fn from_arc(v: Arc<CompiledRuleSetData>) -> Self {
        Self(Arc::new(ArcSwap::from(v)))
    }
    #[inline]
    pub fn read(&self) -> Guard<Arc<CompiledRuleSetData>> {
        self.0.load()
    }
    #[inline]
    pub fn load(&self) -> Guard<Arc<CompiledRuleSetData>> {
        self.0.load()
    }
    pub fn store(&self, v: Arc<CompiledRuleSetData>) {
        self.0.store(v);
    }
    pub fn swap(&self, v: Arc<CompiledRuleSetData>) -> Arc<CompiledRuleSetData> {
        self.0.swap(v)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct FgdMetaSidecar {
    src_len: u64,
    src_mtime_ns: u128,
    behavior: String,
    format: String,
}
type BuiltSet = (Option<Vec<u8>>, Vec<String>, Option<Arc<RuleEngine>>, usize);
type CommitResult = (usize, Option<Option<super::FileSig>>);
pub struct RuleProviderEntry {
    meta: ProviderMeta,
    pub behavior: RuleBehavior,
    pub format: RuleFormat,
    sidecar_base: PathBuf,
    pub data: RuleSetDataCell,
    commit_lock: Arc<Mutex<()>>,
}
struct RuleCommitCtx {
    name: String,
    cache_path: PathBuf,
    sidecar_base: PathBuf,
    behavior: RuleBehavior,
    format: RuleFormat,
    data: RuleSetDataCell,
    commit_lock: Arc<Mutex<()>>,
}
impl Deref for RuleProviderEntry {
    type Target = ProviderMeta;
    fn deref(&self) -> &Self::Target {
        &self.meta
    }
}
impl RuleProviderEntry {
    pub fn new(name: String, cfg: RuleProviderConfig, workdir: &Path) -> Self {
        let (behavior, abs_w) = (RuleBehavior::parse(&cfg.behavior), absolutize_path(workdir));
        let hint = cfg
            .path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                cfg.url
                    .as_deref()
                    .map(|u| u.split(['?', '#']).next().unwrap_or(u))
            });
        let format = RuleFormat::parse(cfg.format.as_deref(), hint);
        let ext = match format {
            RuleFormat::Mrs => "mrs",
            RuleFormat::Text => "txt",
            _ => "yaml",
        };
        let meta = ProviderMeta::new(
            "rule",
            name,
            &cfg.provider_type,
            cfg.url,
            cfg.interval,
            cfg.path.as_deref(),
            (ext, &abs_w),
        );
        let sidecar_base = if path_is_inside(&meta.cache_path, &abs_w) {
            meta.cache_path.clone()
        } else {
            abs_w
                .join("cache/rules")
                .join(format!("{}.{ext}", sanitize_provider_filename(&meta.name)))
        };
        Self {
            meta,
            behavior,
            format,
            sidecar_base,
            data: RuleSetDataCell::new(CompiledRuleSetData::Empty),
            commit_lock: Arc::new(Mutex::new(())),
        }
    }
    pub(crate) fn clone_shell(&self) -> Self {
        Self {
            meta: self.meta.clone_shell(),
            behavior: self.behavior,
            format: self.format,
            sidecar_base: self.sidecar_base.clone(),
            data: RuleSetDataCell::from_arc(self.data.0.load_full()),
            commit_lock: Arc::new(Mutex::new(())),
        }
    }
    fn commit_ctx(&self) -> RuleCommitCtx {
        RuleCommitCtx {
            name: self.name.clone(),
            cache_path: self.cache_path.clone(),
            sidecar_base: self.sidecar_base.clone(),
            behavior: self.behavior,
            format: self.format,
            data: self.data.clone(),
            commit_lock: self.commit_lock.clone(),
        }
    }
    fn sidecar(&self, sfx: &str) -> PathBuf {
        let mut os = self.sidecar_base.as_os_str().to_os_string();
        os.push(sfx);
        os.into()
    }
    pub fn fgd_cache_path(&self) -> PathBuf {
        self.sidecar(".fgd")
    }
    pub fn is_fgd_mmap(&self) -> bool {
        self.data.load().is_mmap()
    }
    fn source_meta(&self) -> Option<FgdMetaSidecar> {
        let (src_len, src_mtime_ns) = file_sig(&self.cache_path)?;
        Some(FgdMetaSidecar {
            src_len,
            src_mtime_ns,
            behavior: self.behavior.as_str().into(),
            format: self.format.as_str().into(),
        })
    }
    pub fn load_from_disk(&self, geo: &Arc<GeoDatabase>) -> Result<usize> {
        self.meta.check_path()?;
        if self.behavior != RuleBehavior::Classical {
            if let Some(n) = self.try_mount_fgd() {
                return Ok(n);
            }
        }
        self.apply_bytes(&self.meta.read_cached_bytes()?, geo)
    }
    fn try_mount_fgd(&self) -> Option<usize> {
        let _c = self.commit_lock.lock();
        let mb = std::fs::read(self.sidecar(".fgd.meta")).ok()?;
        if serde_json::from_slice::<FgdMetaSidecar>(&mb).ok()? != self.source_meta()? {
            return None;
        }
        let fgd = FgdFile::open_mmap(&self.fgd_cache_path()).ok()?;
        let (wcs, n) = match self.behavior {
            RuleBehavior::Domain if fgd.geosite_count() > 0 => {
                let wp = self.sidecar(".fgd.wc");
                let w = if wp.exists() {
                    std::fs::read_to_string(&wp)
                        .ok()?
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(Into::into)
                        .collect()
                } else {
                    vec![]
                };
                (w, fgd.first_geosite_rule_count() as usize)
            }
            RuleBehavior::IpCidr if fgd.geoip_count() > 0 => {
                (vec![], fgd.first_geoip_rule_count() as usize)
            }
            _ => return None,
        };
        self.data.store(Arc::new(
            self.build_compiled(Some(fgd), &wcs, &None, n).ok()?,
        ));
        self.meta.record_cache_sig();
        self.meta.touch_updated();
        Some(n)
    }
    pub async fn refresh(&self, dns: &Arc<DnsResolver>, geo: &Arc<GeoDatabase>) -> Result<usize> {
        self.meta.check_path()?;
        let _g = self.refresh_lock.lock().await;
        let (b, http) = self.meta.fetch_source_bytes(dns).await?;
        let ctx = self.commit_ctx();
        let geo = geo.clone();
        let (n, new_sig) = super::run_provider_blocking(move || {
            let built = ctx.build_bytes(&b, &geo)?;
            if http && built.3 == 0 {
                bail!("http rule-provider '{}' returned 0 rules", ctx.name);
            }
            ctx.commit_built(built, http.then_some(b.as_slice()))
        })
        .await??;
        if let Some(sig) = new_sig {
            self.meta.set_cache_sig(sig);
        }
        self.meta.touch_updated();
        Ok(n)
    }
    pub fn apply_bytes(&self, raw: &[u8], geo: &Arc<GeoDatabase>) -> Result<usize> {
        self.meta.check_path()?;
        let ctx = self.commit_ctx();
        let built = ctx.build_bytes(raw, geo)?;
        let (n, new_sig) = ctx.commit_built(built, None)?;
        if let Some(sig) = new_sig {
            self.meta.set_cache_sig(sig);
        }
        self.meta.touch_updated();
        Ok(n)
    }
    fn build_compiled(
        &self,
        fgd: Option<FgdFile>,
        wcs: &[String],
        fb: &Option<Arc<RuleEngine>>,
        count: usize,
    ) -> Result<CompiledRuleSetData> {
        build_compiled_for_behavior(self.behavior, fgd, wcs, fb, count)
    }
    pub fn to_json(&self) -> Jv {
        let d = self.data.load();
        json!({ "name": self.name, "type": "Rule",
    "behavior": self.behavior.as_str(), "format": self.format.as_str(), "vehicleType": self.vehicle_type,
    "ruleCount": d.count(), "fgdMmap": d.is_mmap(), "updatedAt": self.updated_at.read().clone() })
    }
}
fn build_compiled_for_behavior(
    behavior: RuleBehavior,
    fgd: Option<FgdFile>,
    wcs: &[String],
    fb: &Option<Arc<RuleEngine>>,
    count: usize,
) -> Result<CompiledRuleSetData> {
    use {CompiledRuleSetData as C, RuleBehavior::*};
    Ok(match behavior {
        Domain => {
            let fgd = fgd.ok_or_else(|| anyhow!("missing FGD"))?;
            C::DomainFgd {
                handle: fgd.resolve_geosite("set"),
                fgd,
                wildcards: wcs.to_vec(),
                count,
            }
        }
        IpCidr => {
            let fgd = fgd.ok_or_else(|| anyhow!("missing FGD"))?;
            C::IpCidrFgd {
                handle: fgd.resolve_geoip("set"),
                fgd,
                count,
            }
        }
        Classical => {
            let (gs, gnr, gr) = fgd.as_ref().map_or((None, None, None), |f| {
                (
                    f.resolve_geosite("set"),
                    f.resolve_geoip(IP_NR),
                    f.resolve_geoip(IP_R),
                )
            });
            let needs_ip = gr.is_some() || fb.as_deref().is_some_and(RuleEngine::any_rule_needs_ip);
            C::Classical {
                fgd,
                gs_handle: gs,
                gi_nores_handle: gnr,
                gi_res_handle: gr,
                fallback: fb.clone(),
                needs_ip,
                count,
            }
        }
    })
}
impl RuleCommitCtx {
    fn sidecar(&self, sfx: &str) -> PathBuf {
        let mut os = self.sidecar_base.as_os_str().to_os_string();
        os.push(sfx);
        os.into()
    }
    fn fgd_cache_path(&self) -> PathBuf {
        self.sidecar(".fgd")
    }
    fn source_meta(&self) -> Option<FgdMetaSidecar> {
        let (src_len, src_mtime_ns) = file_sig(&self.cache_path)?;
        Some(FgdMetaSidecar {
            src_len,
            src_mtime_ns,
            behavior: self.behavior.as_str().into(),
            format: self.format.as_str().into(),
        })
    }
    fn build_compiled(
        &self,
        fgd: Option<FgdFile>,
        wcs: &[String],
        fb: &Option<Arc<RuleEngine>>,
        count: usize,
    ) -> Result<CompiledRuleSetData> {
        build_compiled_for_behavior(self.behavior, fgd, wcs, fb, count)
    }
    fn commit_built(
        &self,
        (fgd, wcs, fb, count): BuiltSet,
        raw: Option<&[u8]>,
    ) -> Result<CommitResult> {
        let new_sig = raw.and_then(|bytes| {
            ProviderMeta::persist_raw_to_path("rule", &self.name, &self.cache_path, bytes)
        });
        if self.behavior == RuleBehavior::Domain {
            let p = self.sidecar(".fgd.wc");
            if !wcs.is_empty() {
                write_bytes_atomic(&p, wcs.join("\n").as_bytes())?;
            } else if let Err(e) = std::fs::remove_file(&p) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    return Err(e.into());
                }
            }
        }
        let _c = self.commit_lock.lock();
        let fgd_arc: Option<Arc<[u8]>> = fgd.map(Arc::from);
        let mem_f = fgd_arc
            .as_ref()
            .map(|a| FgdFile::from_arc(a.clone()))
            .transpose()?;
        let mem_c = self.build_compiled(mem_f, &wcs, &fb, count)?;
        let n = mem_c.count();
        drain_arc(self.data.swap(Arc::new(mem_c)));
        let ok = fgd_arc.as_deref().is_some_and(|bytes| {
            let p = self.fgd_cache_path();
            write_bytes_atomic(&p, bytes)
                .ok()
                .and_then(|_| FgdFile::open_mmap(&p).ok())
                .and_then(|m| self.build_compiled(Some(m), &wcs, &fb, count).ok())
                .is_some_and(|mc| {
                    self.data.store(Arc::new(mc));
                    true
                })
        });
        drop(_c);
        if ok {
            if let Some(mb) = self.source_meta().and_then(|m| serde_json::to_vec(&m).ok()) {
                let _ = write_bytes_atomic(&self.sidecar(".fgd.meta"), &mb);
            }
        }
        Ok((n, new_sig))
    }
    fn build_bytes(&self, raw: &[u8], geo: &Arc<GeoDatabase>) -> Result<BuiltSet> {
        if self.format == RuleFormat::Mrs {
            let b = match self.behavior {
                RuleBehavior::Domain => MrsBehavior::Domain,
                RuleBehavior::IpCidr => MrsBehavior::IpCidr,
                _ => bail!("MRS only supports domain/ipcidr"),
            };
            return Ok(match parse_mrs_raw(raw, b)? {
                ParsedMrsRaw::Domain {
                    leaves,
                    label_bitmap: bm,
                    labels,
                    count,
                } => (
                    Some(one_fgd(true, enc_louds(&leaves, &bm, &labels), count)),
                    vec![],
                    None,
                    count,
                ),
                ParsedMrsRaw::IpCidr { v4, v6, count } => (
                    Some(one_fgd(
                        false,
                        encode_geoip_payload(&FgdGeoIpInput {
                            v4,
                            v6,
                            reverse_match: false,
                        })
                        .0,
                        count,
                    )),
                    vec![],
                    None,
                    count,
                ),
            });
        }
        let text = std::str::from_utf8(raw)
            .context("not UTF-8")?
            .trim_start_matches('\u{FEFF}');
        self.build_text(&extract_lines(text, self.format)?, geo.clone())
    }
    fn build_text(&self, lines: &[String], geo: Arc<GeoDatabase>) -> Result<BuiltSet> {
        let ent = |value: String| FgdGeoSiteV2Entry {
            value,
            attr_mask: 0,
        };
        match self.behavior {
            RuleBehavior::Domain => {
                let (mut v2, mut wcs, mut n) = (FgdGeoSiteV2Input::default(), vec![], 0);
                for l in lines {
                    let p = clean_dom(strip_rule_comment(l).trim_matches(['\'', '"']), false);
                    if p.is_empty() {
                        continue;
                    }
                    n += 1;
                    if p.contains(['*', '?']) {
                        wcs.push(p);
                    } else if let Some(r) = p.strip_prefix("+.").or_else(|| p.strip_prefix('.')) {
                        let r = r.trim_start_matches('.');
                        if !r.is_empty() {
                            if p.starts_with('+') {
                                v2.suffixes.push(ent(r.into()));
                            } else {
                                v2.subonly.push(r.into());
                            }
                        }
                    } else {
                        v2.full.push(ent(p));
                    }
                }
                Ok((
                    Some(one_fgd(true, encode_geosite_v2_payload(&v2).0, n)),
                    wcs,
                    None,
                    n,
                ))
            }
            RuleBehavior::IpCidr => {
                let cs: Vec<IpNet> = lines
                    .iter()
                    .filter_map(|l| parse_cidr(strip_rule_comment(l).trim_matches(['\'', '"'])))
                    .collect();
                let p = encode_geoip_payload(&FgdGeoIpInput::from_cidrs(&cs, false)).0;
                Ok((Some(one_fgd(false, p, cs.len())), vec![], None, cs.len()))
            }
            RuleBehavior::Classical => {
                let (mut gs, mut c_nr, mut c_r, mut fb) =
                    (FgdGeoSiteV2Input::default(), vec![], vec![], vec![]);
                let push_d = |v: &mut Vec<_>, s: &str, l: bool| {
                    let c = clean_dom(s, l);
                    if !c.is_empty() {
                        v.push(ent(c));
                    }
                };
                for line in lines {
                    let t = strip_rule_comment(line);
                    if t.is_empty() {
                        continue;
                    }
                    let (c, nr) = t
                        .rsplit_once(',')
                        .filter(|(_, l)| l.trim().eq_ignore_ascii_case("no-resolve"))
                        .map_or((t, false), |(b, _)| (b.trim(), true));
                    let ok = c.split_once(',').is_some_and(|(rt, body)| {
                        let (rt, b) = (rt.trim().to_ascii_uppercase(), body.trim());
                        let pl = if rt == "DOMAIN-REGEX" {
                            b
                        } else {
                            b.split(',').next().unwrap_or("").trim()
                        };
                        match rt.as_str() {
                            "DOMAIN" if !pl.is_empty() => {
                                push_d(&mut gs.full, pl, false);
                                true
                            }
                            "DOMAIN-SUFFIX" if !pl.is_empty() => {
                                push_d(&mut gs.suffixes, pl, true);
                                true
                            }
                            "DOMAIN-KEYWORD" if !pl.is_empty() => {
                                gs.keywords.push(ent(pl.to_ascii_lowercase()));
                                true
                            }
                            "DOMAIN-REGEX" if !pl.is_empty() => {
                                if Regex::new(pl).is_ok() {
                                    gs.regexes.push(ent(pl.into()));
                                }
                                true
                            }
                            "IP-CIDR" | "IP-CIDR6" => {
                                if let Some(n) = parse_cidr(pl) {
                                    if nr {
                                        c_nr.push(n);
                                    } else {
                                        c_r.push(n);
                                    }
                                }
                                true
                            }
                            _ => false,
                        }
                    });
                    if !ok {
                        fb.push(format!(
                            "{c},MATCHED{}",
                            if nr { ",no-resolve" } else { "" }
                        ));
                    }
                }
                let gn = gs.full.len() + gs.suffixes.len() + gs.keywords.len() + gs.regexes.len();
                let fgd = (gn > 0 || !c_nr.is_empty() || !c_r.is_empty()).then(|| {
                    let gsv = (gn > 0)
                        .then(|| {
                            let (p, c) = encode_geosite_v2_payload(&gs);
                            ("set".into(), p, c)
                        })
                        .into_iter()
                        .collect();
                    let giv = [(IP_NR, &c_nr), (IP_R, &c_r)]
                        .into_iter()
                        .filter(|(_, cs)| !cs.is_empty())
                        .map(|(n, cs)| {
                            let (p, c) =
                                encode_geoip_payload(&FgdGeoIpInput::from_cidrs(cs, false));
                            (n.into(), p, c)
                        })
                        .collect();
                    assemble_fgd_v2_bytes(gsv, giv).0
                });
                let fb = (!fb.is_empty()).then(|| Arc::new(RuleEngine::compile(&fb, geo)));
                let n =
                    gn + c_nr.len() + c_r.len() + fb.as_deref().map_or(0, RuleEngine::rule_count);
                Ok((fgd, vec![], fb, n))
            }
        }
    }
}
fn extract_lines(text: &str, format: RuleFormat) -> Result<Vec<String>> {
    use serde_yaml::Value as Yv;
    let head: String = text
        .trim_start()
        .chars()
        .take(256)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if head.starts_with("<!doctype html")
        || head.starts_with("<html")
        || (head.contains("<head") && head.contains("<body"))
    {
        bail!("rule-provider payload is HTML");
    }
    if format == RuleFormat::Yaml {
        let seq_lines = |seq: &[Yv]| -> Result<Vec<String>> {
            seq.iter()
                .filter_map(|it| match it {
                    Yv::String(s) => Some(Ok(s.clone())),
                    Yv::Number(n) => Some(Ok(n.to_string())),
                    Yv::Bool(b) => Some(Ok(b.to_string())),
                    Yv::Null => None,
                    _ => Some(Err(anyhow!("non-scalar item in YAML rule-provider"))),
                })
                .collect()
        };
        let mut val: Yv = serde_yaml::from_str(text).context("invalid YAML in rule-provider")?;
        let _ = val.apply_merge();
        match &val {
            Yv::Mapping(m) => {
                return match m.get("payload") {
                    Some(Yv::Sequence(s)) => seq_lines(s),
                    Some(Yv::Null) => Ok(vec![]),
                    Some(_) => bail!("YAML 'payload' must be a list"),
                    None => bail!("YAML missing 'payload'"),
                }
            }
            Yv::Sequence(s) => return seq_lines(s),
            Yv::Null => return Ok(vec![]),
            Yv::String(_) => {}
            _ => bail!("unexpected YAML root in rule-provider"),
        }
    }
    Ok(text
        .lines()
        .filter_map(|l| {
            let t = strip_rule_comment(l).trim_matches(['\'', '"']);
            (!t.is_empty() && !t.starts_with('#') && !t.starts_with("//")).then(|| t.to_string())
        })
        .collect())
}
pub struct RuleProviderRegistry {
    providers: HashMap<String, Arc<RuleProviderEntry>>,
    geo: Arc<GeoDatabase>,
}
impl RuleProviderRegistry {
    pub fn new(
        cfgs: &HashMap<String, RuleProviderConfig>,
        w: &Path,
        geo: Arc<GeoDatabase>,
    ) -> Arc<Self> {
        Self::from_previous(cfgs, w, geo, None).0
    }
    pub(crate) fn from_previous(
        cfgs: &HashMap<String, RuleProviderConfig>,
        w: &Path,
        geo: Arc<GeoDatabase>,
        prev: Option<(&Self, &HashMap<String, RuleProviderConfig>)>,
    ) -> (
        Arc<Self>,
        Vec<Arc<RuleProviderEntry>>,
        Vec<Arc<RuleProviderEntry>>,
    ) {
        let (providers, fresh, reused) = rebuild_registry(
            cfgs,
            |n, c| {
                prev.filter(|(_, cf)| cf.get(n) == Some(c))
                    .and_then(|(p, _)| p.get(n))
                    .filter(|e| e.data.load().count() > 0)
                    .map(|old| Arc::new(old.clone_shell()))
            },
            |n, c| Arc::new(RuleProviderEntry::new(n, c.clone(), w)),
        );
        (Arc::new(Self { providers, geo }), fresh, reused)
    }
    pub fn entries(&self) -> Vec<Arc<RuleProviderEntry>> {
        self.providers.values().cloned().collect()
    }
    pub fn get(&self, name: &str) -> Option<Arc<RuleProviderEntry>> {
        self.providers.get(name).cloned()
    }
    pub fn to_json(&self) -> Jv {
        json!({ "providers": self.providers.iter()
    .map(|(n, e)| (n.clone(), e.to_json())).collect::<serde_json::Map<_, _>>() })
    }
    fn with_entry<R>(&self, name: &str, def: R, f: impl FnOnce(&CompiledRuleSetData) -> R) -> R {
        let Some(_g) = enter_depth() else {
            return def;
        };
        let Some(entry) = self.providers.get(name) else {
            return def;
        };
        f(&entry.data.load())
    }
}
impl RuleSetLookup for RuleProviderRegistry {
    fn matches_rule_set(&self, n: &str, m: &Metadata) -> bool {
        self.with_entry(n, false, |d| {
            d.matches_with_rule_sets(m, &self.geo, Some(self))
        })
    }
    fn matches_rule_set_pre_dns(&self, n: &str, m: &Metadata) -> Option<bool> {
        self.with_entry(n, Some(false), |d| {
            d.matches_pre_dns(m, &self.geo, Some(self))
        })
    }
    fn needs_ip_resolution(&self, n: &str) -> bool {
        self.providers
            .get(n)
            .is_some_and(|e| e.data.load().needs_ip())
    }
}
