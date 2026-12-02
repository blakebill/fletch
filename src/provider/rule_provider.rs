use crate::common::{absolutize_path, write_bytes_atomic, Metadata};
use crate::config::RuleProviderConfig;
use crate::dns::fakeip::wildcard_domain_match;
use crate::dns::DnsResolver;
use crate::geodata::fgd::{
    assemble_fgd_v2_bytes, encode_geoip_payload, encode_geosite_v2_from_raw_louds,
    encode_geosite_v2_payload, FgdFile, FgdGeoIpHandle, FgdGeoIpInput, FgdGeoSiteHandle,
    FgdGeoSiteV2Entry, FgdGeoSiteV2Input,
};
use crate::geodata::GeoDatabase;
use crate::provider::http_fetch::fetch_url_bytes;
use crate::provider::mrs::{parse_mrs_raw, MrsBehavior, ParsedMrsRaw};
use crate::provider::proxy_provider::{
    path_is_inside, resolve_provider_path, resolve_provider_path_checked,
    sanitize_provider_filename,
};
use crate::rules::{HostLower, RuleEngine, RuleSetLookup};
use anyhow::{anyhow, bail, Context, Result};
use ipnet::IpNet;
use parking_lot::RwLock;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use std::cell::Cell;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

const PROVIDER_SET_NAME: &str = "set";
const PROVIDER_IP_NORES_NAME: &str = "__provider_ip_nores__";
const PROVIDER_IP_RES_NAME: &str = "__provider_ip_res__";
const MAX_RULE_SET_RECURSION: usize = 8;

thread_local! {
    static RULE_SET_DEPTH: Cell<usize> = const { Cell::new(0) };
}

fn strip_inline_comment(line: &str) -> &str {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
        return "";
    }
    // Preserve `#` inside `DOMAIN-REGEX,...` patterns.
    if let Some((rtype, _)) = trimmed.split_once(',') {
        if rtype.trim().eq_ignore_ascii_case("DOMAIN-REGEX") {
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
        if let Some(raw) = s {
            match raw.trim().to_ascii_lowercase().as_str() {
                "mrs" => return Self::Mrs,
                "text" => return Self::Text,
                "yaml" | "yml" => return Self::Yaml,
                _ => {}
            }
        }
        if let Some(p) = path {
            let lower = p.trim().to_ascii_lowercase();
            if lower.ends_with(".mrs") {
                return Self::Mrs;
            }
            if lower.ends_with(".txt") || lower.ends_with(".list") {
                return Self::Text;
            }
        }
        Self::Yaml
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Yaml => "YamlRule",
            Self::Text => "TextRule",
            Self::Mrs => "MrsRule",
        }
    }
}

/// Zero-copy mmap `.fgd`-backed rule-provider storage (0 bytes of Rust heap for domains & IP CIDRs).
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
        fallback: Option<RuleEngine>,
        needs_ip: bool,
        count: usize,
    },
}

impl CompiledRuleSetData {
    pub fn count(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::DomainFgd { count, .. } => *count,
            Self::IpCidrFgd { count, .. } => *count,
            Self::Classical { count, .. } => *count,
        }
    }

    pub fn is_mmap(&self) -> bool {
        match self {
            Self::Empty => false,
            Self::DomainFgd { fgd, .. } => fgd.is_mmap(),
            Self::IpCidrFgd { fgd, .. } => fgd.is_mmap(),
            Self::Classical { fgd, .. } => fgd.as_ref().map(|f| f.is_mmap()).unwrap_or(false),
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
        &self,
        meta: &Metadata,
        geo: &GeoDatabase,
        rule_sets: Option<&dyn RuleSetLookup>,
    ) -> bool {
        match self {
            Self::Empty => false,
            Self::DomainFgd {
                fgd,
                handle,
                wildcards,
                ..
            } => {
                let host_buf = HostLower::from_raw(meta.effective_host());
                let host = host_buf.as_str();
                if host.is_empty() {
                    return false;
                }
                if let Some(h) = *handle {
                    if fgd.match_geosite_handle(h, host) {
                        return true;
                    }
                }
                wildcards.iter().any(|w| wildcard_domain_match(w, host))
            }
            Self::IpCidrFgd { fgd, handle, .. } => match (meta.dst_ip, *handle) {
                (Some(ip), Some(h)) => fgd.match_geoip_handle(h, ip),
                _ => false,
            },
            Self::Classical {
                fgd,
                gs_handle,
                gi_nores_handle,
                gi_res_handle,
                fallback,
                ..
            } => {
                if let Some(ref f) = fgd {
                    if let Some(h) = *gs_handle {
                        let host_buf = HostLower::from_raw(meta.effective_host());
                        let host = host_buf.as_str();
                        if !host.is_empty() && f.match_geosite_handle(h, host) {
                            return true;
                        }
                    }
                    if let Some(ip) = meta.dst_ip {
                        if let Some(h) = *gi_nores_handle {
                            if f.match_geoip_handle(h, ip) {
                                return true;
                            }
                        }
                        if let Some(h) = *gi_res_handle {
                            if f.match_geoip_handle(h, ip) {
                                return true;
                            }
                        }
                    }
                }
                if let Some(ref eng) = fallback {
                    if eng.matches_any_sync_with_rule_sets(meta, geo, rule_sets) {
                        return true;
                    }
                }
                false
            }
        }
    }

    /// Tri-state pre-DNS matcher for a rule-set:
    /// - `Some(true)` if matched without needing DNS (domain / no-resolve IP / non-IP fallback)
    /// - `Some(false)` if definitively non-matching without DNS
    /// - `None` if an IP-dependent rule (e.g. resolving IP-CIDR or `NOT,((IP-CIDR,...))`) needs DNS
    pub fn matches_pre_dns(
        &self,
        meta: &Metadata,
        geo: &GeoDatabase,
        rule_sets: Option<&dyn RuleSetLookup>,
    ) -> Option<bool> {
        match self {
            Self::Empty => Some(false),
            Self::DomainFgd { .. } => Some(self.matches_with_rule_sets(meta, geo, rule_sets)),
            Self::IpCidrFgd { .. } => {
                if meta.dst_ip.is_some() {
                    Some(self.matches_with_rule_sets(meta, geo, rule_sets))
                } else {
                    None
                }
            }
            Self::Classical {
                fgd,
                gs_handle,
                gi_nores_handle,
                gi_res_handle,
                fallback,
                ..
            } => {
                let mut unresolved = false;
                if let Some(ref f) = fgd {
                    if let Some(h) = *gs_handle {
                        let host_buf = HostLower::from_raw(meta.effective_host());
                        let host = host_buf.as_str();
                        if !host.is_empty() && f.match_geosite_handle(h, host) {
                            return Some(true);
                        }
                    }
                    if let Some(ip) = meta.dst_ip {
                        if let Some(h) = *gi_nores_handle {
                            if f.match_geoip_handle(h, ip) {
                                return true.into();
                            }
                        }
                        if let Some(h) = *gi_res_handle {
                            if f.match_geoip_handle(h, ip) {
                                return Some(true);
                            }
                        }
                    } else if gi_res_handle.is_some() {
                        unresolved = true;
                    }
                }
                if let Some(ref eng) = fallback {
                    match eng.matches_any_pre_dns(meta, geo, rule_sets) {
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
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct FgdMetaSidecar {
    src_len: u64,
    src_mtime_ns: u128,
    behavior: String,
    format: String,
}

pub struct RuleProviderEntry {
    pub name: String,
    pub config: RuleProviderConfig,
    pub behavior: RuleBehavior,
    pub format: RuleFormat,
    pub vehicle_type: String,
    pub cache_path: PathBuf,
    sidecar_base: PathBuf,
    path_error: Option<String>,
    pub data: RwLock<CompiledRuleSetData>,
    pub updated_at: RwLock<String>,
    refresh_lock: tokio::sync::Mutex<()>,
}

enum PreparedRuleSet {
    Domain {
        fgd_bytes: Vec<u8>,
        wildcards: Vec<String>,
        count: usize,
    },
    IpCidr {
        fgd_bytes: Vec<u8>,
        count: usize,
    },
    Classical {
        fgd_bytes: Option<Vec<u8>>,
        has_domain_rules: bool,
        has_ip_nores_rules: bool,
        has_ip_res_rules: bool,
        fallback: Option<RuleEngine>,
        needs_ip: bool,
        count: usize,
    },
}

impl RuleProviderEntry {
    pub fn new(name: String, config: RuleProviderConfig, workdir: &Path) -> Self {
        let behavior = RuleBehavior::parse(&config.behavior);
        let format = RuleFormat::parse(config.format.as_deref(), config.path.as_deref());
        let is_http = config.provider_type.trim().eq_ignore_ascii_case("http");
        let vehicle_type = if is_http {
            "HTTP".to_string()
        } else {
            "File".to_string()
        };
        let ext = match format {
            RuleFormat::Mrs => "mrs",
            RuleFormat::Text => "txt",
            RuleFormat::Yaml => "yaml",
        };
        let abs_workdir = absolutize_path(workdir);
        let (cache_path, path_error) = match resolve_provider_path_checked(
            &abs_workdir,
            "rules",
            &name,
            config.path.as_deref(),
            ext,
            is_http,
        ) {
            Ok(p) => (p, None),
            Err(err) => {
                crate::klog_warn!("rule-provider '{}' invalid path: {err:#}", name);
                let safe_fallback =
                    resolve_provider_path(&abs_workdir, "rules", &name, None, ext);
                (safe_fallback, Some(err.to_string()))
            }
        };
        let sidecar_base = if path_is_inside(&cache_path, &abs_workdir) {
            cache_path.clone()
        } else {
            // Keep compiled sidecars for external read-only File providers inside workdir/cache/.
            let safe = sanitize_provider_filename(&name);
            abs_workdir
                .join("cache")
                .join("rules")
                .join(format!("{safe}.{ext}"))
        };
        Self {
            name,
            config,
            behavior,
            format,
            vehicle_type,
            cache_path,
            sidecar_base,
            path_error,
            data: RwLock::new(CompiledRuleSetData::Empty),
            updated_at: RwLock::new(chrono::Utc::now().to_rfc3339()),
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Sibling zero-copy `.fgd` compiled cache path (e.g. `rules/anti-ad.mrs.fgd`).
    pub fn fgd_cache_path(&self) -> PathBuf {
        let mut os = self.sidecar_base.as_os_str().to_os_string();
        os.push(".fgd");
        PathBuf::from(os)
    }

    fn wildcard_sidecar_path(&self) -> PathBuf {
        let mut os = self.sidecar_base.as_os_str().to_os_string();
        os.push(".fgd.wc");
        PathBuf::from(os)
    }

    fn meta_sidecar_path(&self) -> PathBuf {
        let mut os = self.sidecar_base.as_os_str().to_os_string();
        os.push(".fgd.meta");
        PathBuf::from(os)
    }

    fn current_source_meta(&self) -> Option<FgdMetaSidecar> {
        let md = std::fs::metadata(&self.cache_path).ok()?;
        let mtime_ns = md
            .modified()
            .ok()?
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Some(FgdMetaSidecar {
            src_len: md.len(),
            src_mtime_ns: mtime_ns,
            behavior: self.behavior.as_str().to_string(),
            format: self.format.as_str().to_string(),
        })
    }

    pub fn is_fgd_mmap(&self) -> bool {
        self.data.read().is_mmap()
    }

    /// Cold-loads from disk, preferring an up-to-date compiled `.fgd` mmap cache (< 0.1 ms, 0 heap).
    pub fn load_from_disk(&self, geo: &Arc<GeoDatabase>) -> Result<usize> {
        if let Some(ref err) = self.path_error {
            bail!("rule-provider '{}' rejected unsafe path: {err}", self.name);
        }
        if self.behavior != RuleBehavior::Classical {
            if let Some(count) = self.try_mount_fresh_fgd_cache() {
                return Ok(count);
            }
        }
        let raw = std::fs::read(&self.cache_path).with_context(|| {
            format!("failed to read rule-provider file {}", self.cache_path.display())
        })?;
        self.apply_bytes(&raw, geo)
    }

    fn try_mount_fresh_fgd_cache(&self) -> Option<usize> {
        let fgd_path = self.fgd_cache_path();
        let expected_meta = self.current_source_meta()?;
        let meta_raw = std::fs::read(&self.meta_sidecar_path()).ok()?;
        let saved_meta: FgdMetaSidecar = serde_json::from_slice(&meta_raw).ok()?;
        if saved_meta != expected_meta {
            return None;
        }
        let fgd = FgdFile::open_mmap(&fgd_path).ok()?;
        match self.behavior {
            RuleBehavior::Domain => {
                if fgd.geosite_count() == 0 {
                    return None;
                }
                let handle = fgd.resolve_geosite(PROVIDER_SET_NAME);
                let count = fgd.first_geosite_rule_count() as usize;
                let wc_path = self.wildcard_sidecar_path();
                let wildcards = if wc_path.exists() {
                    let s = std::fs::read_to_string(&wc_path).ok()?;
                    s.lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(str::to_string)
                        .collect()
                } else {
                    Vec::new()
                };
                *self.data.write() = CompiledRuleSetData::DomainFgd {
                    fgd,
                    handle,
                    wildcards,
                    count,
                };
                *self.updated_at.write() = chrono::Utc::now().to_rfc3339();
                Some(count)
            }
            RuleBehavior::IpCidr => {
                if fgd.geoip_count() == 0 {
                    return None;
                }
                let handle = fgd.resolve_geoip(PROVIDER_SET_NAME);
                let count = fgd.first_geoip_rule_count() as usize;
                *self.data.write() = CompiledRuleSetData::IpCidrFgd { fgd, handle, count };
                *self.updated_at.write() = chrono::Utc::now().to_rfc3339();
                Some(count)
            }
            RuleBehavior::Classical => None,
        }
    }

    pub async fn refresh(&self, dns: &Arc<DnsResolver>, geo: &Arc<GeoDatabase>) -> Result<usize> {
        if let Some(ref err) = self.path_error {
            bail!("rule-provider '{}' rejected unsafe path: {err}", self.name);
        }
        let _guard = self.refresh_lock.lock().await;
        if self.vehicle_type == "HTTP" {
            let url = self
                .config
                .url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow!("http rule-provider '{}' missing url", self.name))?;
            let bytes = fetch_url_bytes(url, dns, Duration::from_secs(20)).await?;
            // Validate and compile completely BEFORE touching disk cache or live in-memory rules.
            let prepared = self.prepare_bytes(&bytes, geo)?;
            if prepared.count() == 0 {
                bail!("http rule-provider '{}' returned 0 valid rules", self.name);
            }
            self.commit_prepared(prepared, Some(&bytes))
        } else {
            let raw = std::fs::read(&self.cache_path).with_context(|| {
                format!("failed to read rule-provider file {}", self.cache_path.display())
            })?;
            let prepared = self.prepare_bytes(&raw, geo)?;
            self.commit_prepared(prepared, None)
        }
    }

    fn persist_and_open_fgd_locked(&self, fgd_bytes: Vec<u8>) -> Result<(FgdFile, bool)> {
        let fgd_path = self.fgd_cache_path();
        if write_bytes_atomic(&fgd_path, &fgd_bytes).is_ok() {
            if let Ok(mapped) = FgdFile::open_mmap(&fgd_path) {
                return Ok((mapped, true));
            }
        }
        // Fallback for read-only / non-existent directories in synthetic tests:
        // never fails when `fgd_bytes` is valid, ensuring `self.data` is never left `Empty`.
        Ok((FgdFile::from_bytes(fgd_bytes)?, false))
    }

    fn write_wildcard_sidecar(&self, wildcards: &[String]) -> Result<()> {
        let wc_path = self.wildcard_sidecar_path();
        if wildcards.is_empty() {
            match std::fs::remove_file(&wc_path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e).with_context(|| {
                    format!("failed to remove stale wildcard sidecar {}", wc_path.display())
                }),
            }
        } else {
            write_bytes_atomic(&wc_path, wildcards.join("\n").as_bytes()).with_context(|| {
                format!("failed to write wildcard sidecar {}", wc_path.display())
            })
        }
    }

    pub fn apply_bytes(&self, raw: &[u8], geo: &Arc<GeoDatabase>) -> Result<usize> {
        if let Some(ref err) = self.path_error {
            bail!("rule-provider '{}' rejected unsafe path: {err}", self.name);
        }
        let prepared = self.prepare_bytes(raw, geo)?;
        self.commit_prepared(prepared, None)
    }

    fn commit_prepared(
        &self,
        prepared: PreparedRuleSet,
        raw_to_cache: Option<&[u8]>,
    ) -> Result<usize> {
        // Persist raw payload cache and non-mmapped wildcard sidecar BEFORE taking the write lock
        // so failures leave existing live rules untouched and minimize lock hold time.
        if let Some(bytes) = raw_to_cache {
            if let Err(err) = write_bytes_atomic(&self.cache_path, bytes) {
                crate::klog_warn!(
                    "rule-provider '{}' failed to persist raw cache {}: {err}",
                    self.name,
                    self.cache_path.display()
                );
            }
        }
        if let PreparedRuleSet::Domain { ref wildcards, .. } = prepared {
            self.write_wildcard_sidecar(wildcards)?;
        }

        // Validate fallback bytes before unmapping previous Windows mmap handle so we can never
        // leave `self.data` in `CompiledRuleSetData::Empty` on error.
        let mut persisted_fgd = false;
        let count = {
            let mut data_guard = self.data.write();
            let prev = std::mem::replace(&mut *data_guard, CompiledRuleSetData::Empty);

            let compiled_res: Result<CompiledRuleSetData> = match prepared {
                PreparedRuleSet::Domain {
                    fgd_bytes,
                    wildcards,
                    count,
                } => {
                    drop(prev);
                    let (fgd, on_disk) = self.persist_and_open_fgd_locked(fgd_bytes)?;
                    persisted_fgd = on_disk;
                    let handle = fgd.resolve_geosite(PROVIDER_SET_NAME);
                    Ok(CompiledRuleSetData::DomainFgd {
                        fgd,
                        handle,
                        wildcards,
                        count,
                    })
                }
                PreparedRuleSet::IpCidr { fgd_bytes, count } => {
                    drop(prev);
                    let (fgd, on_disk) = self.persist_and_open_fgd_locked(fgd_bytes)?;
                    persisted_fgd = on_disk;
                    let handle = fgd.resolve_geoip(PROVIDER_SET_NAME);
                    Ok(CompiledRuleSetData::IpCidrFgd { fgd, handle, count })
                }
                PreparedRuleSet::Classical {
                    fgd_bytes,
                    has_domain_rules,
                    has_ip_nores_rules,
                    has_ip_res_rules,
                    fallback,
                    needs_ip,
                    count,
                } => {
                    drop(prev);
                    let (fgd, gs_handle, gi_nores_handle, gi_res_handle) =
                        if let Some(bytes) = fgd_bytes {
                            let (f, on_disk) = self.persist_and_open_fgd_locked(bytes)?;
                            persisted_fgd = on_disk;
                            let gsh = if has_domain_rules {
                                f.resolve_geosite(PROVIDER_SET_NAME)
                            } else {
                                None
                            };
                            let gin = if has_ip_nores_rules {
                                f.resolve_geoip(PROVIDER_IP_NORES_NAME)
                            } else {
                                None
                            };
                            let gir = if has_ip_res_rules {
                                f.resolve_geoip(PROVIDER_IP_RES_NAME)
                            } else {
                                None
                            };
                            (Some(f), gsh, gin, gir)
                        } else {
                            (None, None, None, None)
                        };
                    Ok(CompiledRuleSetData::Classical {
                        fgd,
                        gs_handle,
                        gi_nores_handle,
                        gi_res_handle,
                        fallback,
                        needs_ip,
                        count,
                    })
                }
            };
            let compiled = compiled_res?;
            let count = compiled.count();
            *data_guard = compiled;
            count
        };

        if persisted_fgd {
            if let Some(meta) = self.current_source_meta() {
                if let Ok(meta_bytes) = serde_json::to_vec(&meta) {
                    let _ = write_bytes_atomic(&self.meta_sidecar_path(), &meta_bytes);
                }
            }
        }
        *self.updated_at.write() = chrono::Utc::now().to_rfc3339();
        Ok(count)
    }

    fn prepare_bytes(&self, raw: &[u8], geo: &Arc<GeoDatabase>) -> Result<PreparedRuleSet> {
        match self.format {
            RuleFormat::Mrs => match self.behavior {
                RuleBehavior::Domain => match parse_mrs_raw(raw, MrsBehavior::Domain)? {
                    ParsedMrsRaw::Domain {
                        leaves,
                        label_bitmap,
                        labels,
                        count,
                    } => {
                        let payload =
                            encode_geosite_v2_from_raw_louds(&leaves, &label_bitmap, &labels);
                        let (fgd_bytes, _, _) = assemble_fgd_v2_bytes(
                            vec![(PROVIDER_SET_NAME.to_string(), payload, count as u64)],
                            Vec::new(),
                        );
                        Ok(PreparedRuleSet::Domain {
                            fgd_bytes,
                            wildcards: Vec::new(),
                            count,
                        })
                    }
                    _ => bail!("unexpected MRS set type"),
                },
                RuleBehavior::IpCidr => match parse_mrs_raw(raw, MrsBehavior::IpCidr)? {
                    ParsedMrsRaw::IpCidr { v4, v6, count } => {
                        let (payload, _) = encode_geoip_payload(&FgdGeoIpInput {
                            v4,
                            v6,
                            reverse_match: false,
                        });
                        let (fgd_bytes, _, _) = assemble_fgd_v2_bytes(
                            Vec::new(),
                            vec![(PROVIDER_SET_NAME.to_string(), payload, count as u64)],
                        );
                        Ok(PreparedRuleSet::IpCidr { fgd_bytes, count })
                    }
                    _ => bail!("unexpected MRS set type"),
                },
                RuleBehavior::Classical => {
                    bail!("MRS format only supports 'domain' or 'ipcidr' behavior")
                }
            },
            RuleFormat::Yaml | RuleFormat::Text => {
                let text = std::str::from_utf8(raw)
                    .context("rule-provider payload is not valid UTF-8")?
                    .trim_start_matches('\u{FEFF}');
                let lines = extract_rule_payload_lines(text, self.format)?;
                self.prepare_text_rules(&lines, geo.clone())
            }
        }
    }

    fn prepare_text_rules(
        &self,
        lines: &[String],
        geo: Arc<GeoDatabase>,
    ) -> Result<PreparedRuleSet> {
        match self.behavior {
            RuleBehavior::Domain => {
                let mut v2 = FgdGeoSiteV2Input::default();
                let mut wildcards = Vec::new();
                let mut count = 0usize;
                for line in lines {
                    let p = strip_inline_comment(line)
                        .trim_matches('\'')
                        .trim_matches('"')
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    if p.is_empty() {
                        continue;
                    }
                    count += 1;
                    if p.contains('*') || p.contains('?') {
                        wildcards.push(p);
                    } else if let Some(root) = p.strip_prefix("+.") {
                        if !root.is_empty() {
                            v2.suffixes.push(FgdGeoSiteV2Entry {
                                value: root.to_string(),
                                attr_mask: 0,
                            });
                        }
                    } else if let Some(rest) = p.strip_prefix('.') {
                        if !rest.is_empty() {
                            v2.subonly.push(rest.to_string());
                        }
                    } else {
                        v2.full.push(FgdGeoSiteV2Entry {
                            value: p,
                            attr_mask: 0,
                        });
                    }
                }
                let (payload, _) = encode_geosite_v2_payload(&v2);
                let (fgd_bytes, _, _) = assemble_fgd_v2_bytes(
                    vec![(PROVIDER_SET_NAME.to_string(), payload, count as u64)],
                    Vec::new(),
                );
                Ok(PreparedRuleSet::Domain {
                    fgd_bytes,
                    wildcards,
                    count,
                })
            }
            RuleBehavior::IpCidr => {
                let mut cidrs = Vec::new();
                for line in lines {
                    let t = strip_inline_comment(line)
                        .trim_matches('\'')
                        .trim_matches('"');
                    if let Ok(net) = t.parse::<IpNet>() {
                        cidrs.push(net);
                    } else if let Ok(ip) = t.parse::<IpAddr>() {
                        cidrs.push(IpNet::from(ip));
                    }
                }
                let count = cidrs.len();
                let input = FgdGeoIpInput::from_cidrs(&cidrs, false);
                let (payload, _) = encode_geoip_payload(&input);
                let (fgd_bytes, _, _) = assemble_fgd_v2_bytes(
                    Vec::new(),
                    vec![(PROVIDER_SET_NAME.to_string(), payload, count as u64)],
                );
                Ok(PreparedRuleSet::IpCidr { fgd_bytes, count })
            }
            RuleBehavior::Classical => {
                let mut gs_input = FgdGeoSiteV2Input::default();
                let mut cidrs_nores: Vec<IpNet> = Vec::new();
                let mut cidrs_res: Vec<IpNet> = Vec::new();
                let mut fallback_lines: Vec<String> = Vec::new();
                let mut has_domain_rules = false;
                let mut fgd_rule_count = 0usize;

                for line in lines {
                    let t = strip_inline_comment(line);
                    if t.is_empty() {
                        continue;
                    }
                    let mut pushed_to_fgd = false;
                    if let Some((raw_type, rest)) = t.split_once(',') {
                        let rtype = raw_type.trim().to_ascii_uppercase();
                        let rest_trimmed = rest.trim();
                        let (rest_no_flag, no_resolve) =
                            if let Some((before, last)) = rest_trimmed.rsplit_once(',') {
                                if last.trim().eq_ignore_ascii_case("no-resolve") {
                                    (before.trim(), true)
                                } else {
                                    (rest_trimmed, false)
                                }
                            } else {
                                (rest_trimmed, false)
                            };
                        let payload = if rtype == "DOMAIN-REGEX" {
                            rest_no_flag
                        } else {
                            rest_no_flag.split(',').next().unwrap_or("").trim()
                        };
                        match rtype.as_str() {
                            "DOMAIN" if !payload.is_empty() => {
                                let clean = payload.trim_end_matches('.').to_ascii_lowercase();
                                if !clean.is_empty() {
                                    gs_input.full.push(FgdGeoSiteV2Entry {
                                        value: clean,
                                        attr_mask: 0,
                                    });
                                    has_domain_rules = true;
                                    fgd_rule_count += 1;
                                }
                                pushed_to_fgd = true;
                            }
                            "DOMAIN-SUFFIX" if !payload.is_empty() => {
                                let clean = payload
                                    .trim_start_matches('.')
                                    .trim_end_matches('.')
                                    .to_ascii_lowercase();
                                if !clean.is_empty() {
                                    gs_input.suffixes.push(FgdGeoSiteV2Entry {
                                        value: clean,
                                        attr_mask: 0,
                                    });
                                    has_domain_rules = true;
                                    fgd_rule_count += 1;
                                }
                                pushed_to_fgd = true;
                            }
                            "DOMAIN-KEYWORD" if !payload.is_empty() => {
                                gs_input.keywords.push(FgdGeoSiteV2Entry {
                                    value: payload.to_ascii_lowercase(),
                                    attr_mask: 0,
                                });
                                has_domain_rules = true;
                                fgd_rule_count += 1;
                                pushed_to_fgd = true;
                            }
                            "DOMAIN-REGEX" if !payload.is_empty() => {
                                if Regex::new(payload).is_ok() {
                                    gs_input.regexes.push(FgdGeoSiteV2Entry {
                                        value: payload.to_string(),
                                        attr_mask: 0,
                                    });
                                    has_domain_rules = true;
                                    fgd_rule_count += 1;
                                }
                                pushed_to_fgd = true;
                            }
                            "IP-CIDR" | "IP-CIDR6" => {
                                let parsed_net = payload
                                    .parse::<IpNet>()
                                    .or_else(|_| payload.parse::<IpAddr>().map(IpNet::from));
                                if let Ok(net) = parsed_net {
                                    if no_resolve {
                                        cidrs_nores.push(net);
                                    } else {
                                        cidrs_res.push(net);
                                    }
                                    fgd_rule_count += 1;
                                }
                                pushed_to_fgd = true;
                            }
                            _ => {}
                        }
                    }
                    if !pushed_to_fgd {
                        if let Some((prefix, last)) = t.rsplit_once(',') {
                            if last.trim().eq_ignore_ascii_case("no-resolve") {
                                fallback_lines.push(format!("{},MATCHED,no-resolve", prefix.trim()));
                                continue;
                            }
                        }
                        fallback_lines.push(format!("{t},MATCHED"));
                    }
                }

                let has_ip_nores_rules = !cidrs_nores.is_empty();
                let has_ip_res_rules = !cidrs_res.is_empty();
                let fgd_bytes = if has_domain_rules || has_ip_nores_rules || has_ip_res_rules {
                    let gs_vec = if has_domain_rules {
                        let (p, cnt) = encode_geosite_v2_payload(&gs_input);
                        vec![(PROVIDER_SET_NAME.to_string(), p, cnt)]
                    } else {
                        Vec::new()
                    };
                    let mut gi_vec = Vec::new();
                    if has_ip_nores_rules {
                        let ip_in = FgdGeoIpInput::from_cidrs(&cidrs_nores, false);
                        let (p, cnt) = encode_geoip_payload(&ip_in);
                        gi_vec.push((PROVIDER_IP_NORES_NAME.to_string(), p, cnt));
                    }
                    if has_ip_res_rules {
                        let ip_in = FgdGeoIpInput::from_cidrs(&cidrs_res, false);
                        let (p, cnt) = encode_geoip_payload(&ip_in);
                        gi_vec.push((PROVIDER_IP_RES_NAME.to_string(), p, cnt));
                    }
                    let (bytes, _, _) = assemble_fgd_v2_bytes(gs_vec, gi_vec);
                    Some(bytes)
                } else {
                    None
                };

                let fallback = if !fallback_lines.is_empty() {
                    Some(RuleEngine::compile(&fallback_lines, geo))
                } else {
                    None
                };
                let fallback_count = fallback.as_ref().map(|e| e.rule_count()).unwrap_or(0);
                let needs_ip = has_ip_res_rules
                    || fallback
                        .as_ref()
                        .map(|e| e.any_rule_needs_ip())
                        .unwrap_or(false);

                Ok(PreparedRuleSet::Classical {
                    fgd_bytes,
                    has_domain_rules,
                    has_ip_nores_rules,
                    has_ip_res_rules,
                    fallback,
                    needs_ip,
                    count: fgd_rule_count + fallback_count,
                })
            }
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let guard = self.data.read();
        let count = guard.count();
        let fgd_mmap = guard.is_mmap();
        drop(guard);
        json!({
            "name": self.name,
            "type": "Rule",
            "behavior": self.behavior.as_str(),
            "format": self.format.as_str(),
            "vehicleType": self.vehicle_type,
            "ruleCount": count,
            "fgdMmap": fgd_mmap,
            "updatedAt": self.updated_at.read().clone(),
        })
    }
}

impl PreparedRuleSet {
    fn count(&self) -> usize {
        match self {
            Self::Domain { count, .. } => *count,
            Self::IpCidr { count, .. } => *count,
            Self::Classical { count, .. } => *count,
        }
    }
}

#[derive(Deserialize)]
struct YamlRulePayload {
    payload: Option<Vec<String>>,
}

fn looks_like_html_error_page(text: &str) -> bool {
    let head: String = text
        .trim_start()
        .chars()
        .take(256)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    head.starts_with("<!doctype html")
        || head.starts_with("<html")
        || (head.contains("<head") && head.contains("<body"))
}

fn extract_rule_payload_lines(text: &str, format: RuleFormat) -> Result<Vec<String>> {
    if looks_like_html_error_page(text) {
        bail!("rule-provider payload appears to be an HTML error page");
    }
    if format == RuleFormat::Yaml {
        let val: serde_yaml::Value =
            serde_yaml::from_str(text).context("invalid YAML in rule-provider payload")?;
        match val {
            serde_yaml::Value::Mapping(_) => {
                let doc: YamlRulePayload = serde_yaml::from_value(val)
                    .context("YAML rule-provider mapping missing valid 'payload' list")?;
                let payload = doc
                    .payload
                    .ok_or_else(|| anyhow!("YAML rule-provider mapping missing 'payload' key"))?;
                return Ok(payload);
            }
            serde_yaml::Value::Sequence(_) => {
                let vec: Vec<String> = serde_yaml::from_value(val)
                    .context("invalid YAML sequence in rule-provider payload")?;
                return Ok(vec);
            }
            serde_yaml::Value::Null => return Ok(Vec::new()),
            serde_yaml::Value::String(_) => {
                // Fall through to plain-text line parsing for line-delimited lists lacking `format: text`
            }
            _ => bail!("unexpected YAML root type in rule-provider payload"),
        }
    }
    let mut out = Vec::new();
    for line in text.lines() {
        let t = strip_inline_comment(line)
            .trim_matches('\'')
            .trim_matches('"');
        if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
            continue;
        }
        out.push(t.to_string());
    }
    Ok(out)
}

pub struct RuleProviderRegistry {
    providers: RwLock<HashMap<String, Arc<RuleProviderEntry>>>,
    geo: Arc<GeoDatabase>,
}

impl RuleProviderRegistry {
    pub fn new(
        configs: &HashMap<String, RuleProviderConfig>,
        workdir: &Path,
        geo: Arc<GeoDatabase>,
    ) -> Arc<Self> {
        let mut map = HashMap::new();
        for (name, cfg) in configs {
            map.insert(
                name.clone(),
                Arc::new(RuleProviderEntry::new(name.clone(), cfg.clone(), workdir)),
            );
        }
        Arc::new(Self {
            providers: RwLock::new(map),
            geo,
        })
    }

    pub fn entries(&self) -> Vec<Arc<RuleProviderEntry>> {
        self.providers.read().values().cloned().collect()
    }

    pub fn get(&self, name: &str) -> Option<Arc<RuleProviderEntry>> {
        self.providers.read().get(name).cloned()
    }

    pub fn to_json(&self) -> JsonValue {
        let mut map = serde_json::Map::new();
        for (name, entry) in self.providers.read().iter() {
            map.insert(name.clone(), entry.to_json());
        }
        json!({ "providers": map })
    }
}

impl RuleSetLookup for RuleProviderRegistry {
    fn matches_rule_set(&self, name: &str, meta: &Metadata) -> bool {
        let depth = RULE_SET_DEPTH.with(|d| d.get());
        if depth >= MAX_RULE_SET_RECURSION {
            return false;
        }
        let Some(entry) = self.providers.read().get(name).cloned() else {
            return false;
        };
        RULE_SET_DEPTH.with(|d| d.set(depth + 1));
        let matched = entry
            .data
            .read()
            .matches_with_rule_sets(meta, &self.geo, Some(self));
        RULE_SET_DEPTH.with(|d| d.set(depth));
        matched
    }

    fn matches_rule_set_pre_dns(&self, name: &str, meta: &Metadata) -> Option<bool> {
        let depth = RULE_SET_DEPTH.with(|d| d.get());
        if depth >= MAX_RULE_SET_RECURSION {
            return Some(false);
        }
        let Some(entry) = self.providers.read().get(name).cloned() else {
            return Some(false);
        };
        RULE_SET_DEPTH.with(|d| d.set(depth + 1));
        let res = entry
            .data
            .read()
            .matches_pre_dns(meta, &self.geo, Some(self));
        RULE_SET_DEPTH.with(|d| d.set(depth));
        res
    }

    fn needs_ip_resolution(&self, name: &str) -> bool {
        let Some(entry) = self.providers.read().get(name).cloned() else {
            return false;
        };
        let needs = entry.data.read().needs_ip();
        needs
    }
}
