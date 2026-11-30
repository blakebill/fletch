use crate::common::Metadata;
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
use crate::provider::proxy_provider::resolve_provider_path;
use crate::rules::{HostLower, RuleEngine, RuleSetLookup};
use anyhow::{anyhow, bail, Context, Result};
use ipnet::IpNet;
use parking_lot::RwLock;
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value as JsonValue};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const PROVIDER_SET_NAME: &str = "set";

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
        gi_handle: Option<FgdGeoIpHandle>,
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
                gi_handle,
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
                    if let (Some(h), Some(ip)) = (*gi_handle, meta.dst_ip) {
                        if f.match_geoip_handle(h, ip) {
                            return true;
                        }
                    }
                }
                if let Some(ref eng) = fallback {
                    if eng.matches_any_sync(meta, geo) {
                        return true;
                    }
                }
                false
            }
        }
    }
}

pub struct RuleProviderEntry {
    pub name: String,
    pub config: RuleProviderConfig,
    pub behavior: RuleBehavior,
    pub format: RuleFormat,
    pub vehicle_type: String,
    pub cache_path: PathBuf,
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
        has_ip_rules: bool,
        fallback: Option<RuleEngine>,
        needs_ip: bool,
        count: usize,
    },
}

fn write_bytes_atomic(path: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp_path = PathBuf::from(tmp_os);
    std::fs::write(&tmp_path, content)?;
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

impl RuleProviderEntry {
    pub fn new(name: String, config: RuleProviderConfig, workdir: &Path) -> Self {
        let behavior = RuleBehavior::parse(&config.behavior);
        let format = RuleFormat::parse(config.format.as_deref(), config.path.as_deref());
        let vehicle_type = match config.provider_type.trim().to_ascii_lowercase().as_str() {
            "http" => "HTTP".to_string(),
            _ => "File".to_string(),
        };
        let ext = match format {
            RuleFormat::Mrs => "mrs",
            RuleFormat::Text => "txt",
            RuleFormat::Yaml => "yaml",
        };
        let cache_path = resolve_provider_path(workdir, "rules", &name, config.path.as_deref(), ext);
        Self {
            name,
            config,
            behavior,
            format,
            vehicle_type,
            cache_path,
            data: RwLock::new(CompiledRuleSetData::Empty),
            updated_at: RwLock::new(chrono::Utc::now().to_rfc3339()),
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Sibling zero-copy `.fgd` compiled cache path (e.g. `rules/anti-ad.mrs.fgd`).
    pub fn fgd_cache_path(&self) -> PathBuf {
        let mut os = self.cache_path.as_os_str().to_os_string();
        os.push(".fgd");
        PathBuf::from(os)
    }

    fn wildcard_sidecar_path(&self) -> PathBuf {
        let mut os = self.cache_path.as_os_str().to_os_string();
        os.push(".fgd.wc");
        PathBuf::from(os)
    }

    pub fn is_fgd_mmap(&self) -> bool {
        self.data.read().is_mmap()
    }

    /// Cold-loads from disk, preferring an up-to-date compiled `.fgd` mmap cache (< 0.1 ms, 0 heap).
    pub fn load_from_disk(&self, geo: &Arc<GeoDatabase>) -> Result<usize> {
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
        let src_mtime = std::fs::metadata(&self.cache_path).ok()?.modified().ok()?;
        let fgd_mtime = std::fs::metadata(&fgd_path).ok()?.modified().ok()?;
        if fgd_mtime < src_mtime {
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
                    std::fs::read_to_string(&wc_path)
                        .ok()
                        .map(|s| {
                            s.lines()
                                .map(str::trim)
                                .filter(|l| !l.is_empty())
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default()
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

    fn persist_and_open_fgd_locked(&self, fgd_bytes: Vec<u8>) -> Result<FgdFile> {
        let fgd_path = self.fgd_cache_path();
        if let Some(parent) = fgd_path.parent() {
            if !parent.as_os_str().is_empty() {
                if std::fs::create_dir_all(parent).is_ok() {
                    let tmp_path = fgd_path.with_extension("fgd.tmp");
                    if std::fs::write(&tmp_path, &fgd_bytes).is_ok() {
                        if fgd_path.exists() {
                            let _ = std::fs::remove_file(&fgd_path);
                        }
                        if std::fs::rename(&tmp_path, &fgd_path).is_ok() {
                            if let Ok(mapped) = FgdFile::open_mmap(&fgd_path) {
                                return Ok(mapped);
                            }
                        } else {
                            let _ = std::fs::remove_file(&tmp_path);
                        }
                    }
                }
            }
        }
        // Fallback for read-only / non-existent directories in synthetic tests
        FgdFile::from_bytes(fgd_bytes)
    }

    fn write_wildcard_sidecar(&self, wildcards: &[String]) {
        let wc_path = self.wildcard_sidecar_path();
        if wildcards.is_empty() {
            let _ = std::fs::remove_file(&wc_path);
        } else {
            let _ = write_bytes_atomic(&wc_path, wildcards.join("\n").as_bytes());
        }
    }

    pub fn apply_bytes(&self, raw: &[u8], geo: &Arc<GeoDatabase>) -> Result<usize> {
        let prepared = self.prepare_bytes(raw, geo)?;
        self.commit_prepared(prepared, None)
    }

    fn commit_prepared(
        &self,
        prepared: PreparedRuleSet,
        raw_to_cache: Option<&[u8]>,
    ) -> Result<usize> {
        // Persist raw payload cache atomically before swapping the active mmap image.
        if let Some(bytes) = raw_to_cache {
            let _ = write_bytes_atomic(&self.cache_path, bytes);
        }

        // Hold `self.data.write()` across releasing the old Windows mmap handle, updating
        // `<cache>.fgd`, and mounting the new image so readers never observe an Empty window.
        let mut data_guard = self.data.write();
        *data_guard = CompiledRuleSetData::Empty;

        let compiled = match prepared {
            PreparedRuleSet::Domain {
                fgd_bytes,
                wildcards,
                count,
            } => {
                self.write_wildcard_sidecar(&wildcards);
                let fgd = self.persist_and_open_fgd_locked(fgd_bytes)?;
                let handle = fgd.resolve_geosite(PROVIDER_SET_NAME);
                CompiledRuleSetData::DomainFgd {
                    fgd,
                    handle,
                    wildcards,
                    count,
                }
            }
            PreparedRuleSet::IpCidr { fgd_bytes, count } => {
                let fgd = self.persist_and_open_fgd_locked(fgd_bytes)?;
                let handle = fgd.resolve_geoip(PROVIDER_SET_NAME);
                CompiledRuleSetData::IpCidrFgd { fgd, handle, count }
            }
            PreparedRuleSet::Classical {
                fgd_bytes,
                has_domain_rules,
                has_ip_rules,
                fallback,
                needs_ip,
                count,
            } => {
                let (fgd, gs_handle, gi_handle) = if let Some(bytes) = fgd_bytes {
                    let f = self.persist_and_open_fgd_locked(bytes)?;
                    let gsh = if has_domain_rules {
                        f.resolve_geosite(PROVIDER_SET_NAME)
                    } else {
                        None
                    };
                    let gih = if has_ip_rules {
                        f.resolve_geoip(PROVIDER_SET_NAME)
                    } else {
                        None
                    };
                    (Some(f), gsh, gih)
                } else {
                    (None, None, None)
                };
                CompiledRuleSetData::Classical {
                    fgd,
                    gs_handle,
                    gi_handle,
                    fallback,
                    needs_ip,
                    count,
                }
            }
        };
        let count = compiled.count();
        *data_guard = compiled;
        drop(data_guard);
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
                    let p = line
                        .trim()
                        .trim_matches('\'')
                        .trim_matches('"')
                        .to_ascii_lowercase();
                    if p.is_empty() || p.starts_with('#') {
                        continue;
                    }
                    count += 1;
                    if p.contains('*') || p.contains('?') {
                        wildcards.push(p);
                    } else if let Some(root) = p.strip_prefix("+.") {
                        v2.suffixes.push(FgdGeoSiteV2Entry {
                            value: root.to_string(),
                            attr_mask: 0,
                        });
                    } else if let Some(rest) = p.strip_prefix('.') {
                        v2.subonly.push(rest.to_string());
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
                    let t = line.trim().trim_matches('\'').trim_matches('"');
                    if let Ok(net) = t.parse::<IpNet>() {
                        cidrs.push(net);
                    } else if let Ok(ip) = t.parse::<std::net::IpAddr>() {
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
                let mut cidrs: Vec<IpNet> = Vec::new();
                let mut fallback_lines: Vec<String> = Vec::new();
                let mut has_domain_rules = false;
                let mut ip_needs_resolve = false;
                let mut fgd_rule_count = 0usize;

                for line in lines {
                    let t = line.trim();
                    if t.is_empty() || t.starts_with('#') {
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
                                gs_input.full.push(FgdGeoSiteV2Entry {
                                    value: payload.to_ascii_lowercase(),
                                    attr_mask: 0,
                                });
                                has_domain_rules = true;
                                fgd_rule_count += 1;
                                pushed_to_fgd = true;
                            }
                            "DOMAIN-SUFFIX" if !payload.is_empty() => {
                                gs_input.suffixes.push(FgdGeoSiteV2Entry {
                                    value: payload.trim_start_matches('.').to_ascii_lowercase(),
                                    attr_mask: 0,
                                });
                                has_domain_rules = true;
                                fgd_rule_count += 1;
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
                                if let Ok(net) = payload.parse::<IpNet>() {
                                    cidrs.push(net);
                                    if !no_resolve {
                                        ip_needs_resolve = true;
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

                let has_ip_rules = !cidrs.is_empty();
                let fgd_bytes = if has_domain_rules || has_ip_rules {
                    let gs_vec = if has_domain_rules {
                        let (p, cnt) = encode_geosite_v2_payload(&gs_input);
                        vec![(PROVIDER_SET_NAME.to_string(), p, cnt)]
                    } else {
                        Vec::new()
                    };
                    let gi_vec = if has_ip_rules {
                        let ip_in = FgdGeoIpInput::from_cidrs(&cidrs, false);
                        let (p, cnt) = encode_geoip_payload(&ip_in);
                        vec![(PROVIDER_SET_NAME.to_string(), p, cnt)]
                    } else {
                        Vec::new()
                    };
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
                let needs_ip = ip_needs_resolve
                    || fallback
                        .as_ref()
                        .map(|e| e.any_rule_needs_ip())
                        .unwrap_or(false);

                Ok(PreparedRuleSet::Classical {
                    fgd_bytes,
                    has_domain_rules,
                    has_ip_rules,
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
        let t = line.trim().trim_matches('\'').trim_matches('"');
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
        let Some(entry) = self.providers.read().get(name).cloned() else {
            return false;
        };
        let matched = entry.data.read().matches(meta, &self.geo);
        matched
    }

    fn needs_ip_resolution(&self, name: &str) -> bool {
        let Some(entry) = self.providers.read().get(name).cloned() else {
            return false;
        };
        let needs = entry.data.read().needs_ip();
        needs
    }
}
