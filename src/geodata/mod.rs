pub mod fgd;
pub mod raw_compile;

pub use raw_compile::{compile_fgd_from_raw, verify_asn_mmdb, RawBuildOptions};

use anyhow::{bail, Result};
use fgd::{
    FgdCompileStats, FgdFile, FgdGeoIpHandle, FgdGeoIpInput, FgdGeoSiteHandle, FgdGeoSiteInput,
    FgdGeoSiteOwned, FgdGeoSiteV2Entry, FgdGeoSiteV2Input, MmapBuf,
};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use parking_lot::{Mutex, RwLock};
use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// Memory-efficient GeoSite matcher backed by Fletch's compact `.fgd v2` LOUDS succinct binary trie
/// (used only when falling back to raw `.dat` files without a precompiled `fletch.fgd`).
pub struct GeoSiteMatcher {
    inner: FgdGeoSiteOwned,
}

impl Default for GeoSiteMatcher {
    fn default() -> Self {
        Self {
            inner: FgdGeoSiteOwned::build(&FgdGeoSiteInput::default()),
        }
    }
}

impl GeoSiteMatcher {
    pub fn from_input(input: &FgdGeoSiteInput) -> Self {
        Self {
            inner: FgdGeoSiteOwned::build(input),
        }
    }

    pub fn heap_bytes(&self) -> usize {
        self.inner.heap_bytes()
    }

    pub fn matches(&self, domain: &str) -> bool {
        self.inner.matches(domain)
    }
}

#[derive(Debug, Default)]
pub struct GeoIpMatcher {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    reverse_match: bool,
}

impl GeoIpMatcher {
    pub fn from_cidrs(cidrs: Vec<IpNet>, reverse_match: bool) -> Self {
        let input = FgdGeoIpInput::from_cidrs(&cidrs, reverse_match);
        Self {
            v4: input.v4,
            v6: input.v6,
            reverse_match: input.reverse_match,
        }
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        let hit = match ip {
            IpAddr::V4(v4) => contains_u32(&self.v4, u32::from(v4)),
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    contains_u32(&self.v4, u32::from(mapped))
                } else {
                    contains_u128(&self.v6, u128::from(v6))
                }
            }
        };
        if self.reverse_match {
            !hit
        } else {
            hit
        }
    }
}

#[inline]
fn contains_u32(ranges: &[(u32, u32)], val: u32) -> bool {
    let idx = ranges.partition_point(|&(s, _)| s <= val);
    idx > 0 && val <= ranges[idx - 1].1
}

#[inline]
fn contains_u128(ranges: &[(u128, u128)], val: u128) -> bool {
    let idx = ranges.partition_point(|&(s, _)| s <= val);
    idx > 0 && val <= ranges[idx - 1].1
}

/// Generation-tagged `O(1)` GeoSite handle cache used by `RuleEngine` rules.
#[derive(Debug, Default, Clone, Copy)]
pub struct CachedGeoSiteBinding {
    pub gen: u64,
    pub handle: Option<FgdGeoSiteHandle>,
}

/// Generation-tagged `O(1)` GeoIP handle cache used by `RuleEngine` rules.
#[derive(Debug, Default, Clone, Copy)]
pub struct CachedGeoIpBinding {
    pub gen: u64,
    pub handle: Option<FgdGeoIpHandle>,
}

/// On-demand mmap state for MaxMind `.mmdb` databases (`country.mmdb` & `ASN.mmdb`).
/// Keeps startup at 0 file handles and 0 mapped pages until an actual rule falls through to `.mmdb`.
enum LazyMmdbState {
    Unloaded,
    Loaded(Option<Arc<maxminddb::Reader<MmapBuf>>>),
}

pub struct GeoDatabase {
    workdir: PathBuf,
    fgd_path: PathBuf,
    fgd: RwLock<Option<(u64, Arc<FgdFile>)>>,
    reload_lock: Mutex<()>,
    next_fgd_gen: AtomicU64,
    geoip_path: PathBuf,
    geosite_path: PathBuf,
    /// Lazy zero-heap mmap fallback `country.mmdb` (never opened unless a GeoIP query misses `.fgd` & `.dat`).
    country_mmdb: RwLock<LazyMmdbState>,
    /// Lazy zero-heap mmap `ASN.mmdb` (never opened unless an `IP-ASN` rule actually runs).
    asn_mmdb: RwLock<LazyMmdbState>,
    geosite_cache: RwLock<HashMap<String, Option<Arc<GeoSiteMatcher>>>>,
    geoip_cache: RwLock<HashMap<String, Option<Arc<GeoIpMatcher>>>>,
}

impl GeoDatabase {
    pub fn open(workdir: &Path) -> Self {
        let fgd_path = workdir.join("fletch.fgd");
        let fgd = if fgd_path.exists() {
            match FgdFile::open_mmap(&fgd_path) {
                Ok(f) => {
                    crate::klog_info!(
                        "Mounted Fletch GeoData v{} mmap: {} (geosite={}, geoip={}, size={}B)",
                        f.version(),
                        fgd_path.display(),
                        f.geosite_count(),
                        f.geoip_count(),
                        f.file_size()
                    );
                    Some((1u64, Arc::new(f)))
                }
                Err(err) => {
                    crate::klog_warn!(
                        "Ignoring invalid fletch.fgd ({}): {err:#}",
                        fgd_path.display()
                    );
                    None
                }
            }
        } else {
            None
        };
        let geoip_path = workdir.join("geoip.dat");
        let geosite_path = workdir.join("geosite.dat");
        Self {
            workdir: workdir.to_path_buf(),
            fgd_path,
            fgd: RwLock::new(fgd),
            reload_lock: Mutex::new(()),
            next_fgd_gen: AtomicU64::new(2),
            geoip_path,
            geosite_path,
            // Defer both `.mmdb` files until first actual demand (0 handles, 0 Working Set at startup!)
            country_mmdb: RwLock::new(LazyMmdbState::Unloaded),
            asn_mmdb: RwLock::new(LazyMmdbState::Unloaded),
            geosite_cache: RwLock::new(HashMap::new()),
            geoip_cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn workdir(&self) -> &Path {
        &self.workdir
    }

    pub fn fgd_generation(&self) -> u64 {
        self.fgd.read().as_ref().map(|(g, _)| *g).unwrap_or(0)
    }

    pub fn has_country_mmdb_loaded(&self) -> bool {
        matches!(*self.country_mmdb.read(), LazyMmdbState::Loaded(Some(_)))
    }

    pub fn has_asn_mmdb_loaded(&self) -> bool {
        matches!(*self.asn_mmdb.read(), LazyMmdbState::Loaded(Some(_)))
    }

    fn get_or_load_country_mmdb(&self) -> Option<Arc<maxminddb::Reader<MmapBuf>>> {
        {
            let guard = self.country_mmdb.read();
            if let LazyMmdbState::Loaded(ref reader) = *guard {
                return reader.clone();
            }
        }
        let mut wguard = self.country_mmdb.write();
        if let LazyMmdbState::Loaded(ref reader) = *wguard {
            return reader.clone();
        }
        let loaded = load_mmdb_mmap(&self.workdir.join("country.mmdb"))
            .or_else(|| load_mmdb_mmap(&self.workdir.join("Country.mmdb")))
            .map(Arc::new);
        if loaded.is_some() {
            crate::klog_info!("Dynamically mounted fallback country.mmdb (mmap)");
        }
        *wguard = LazyMmdbState::Loaded(loaded.clone());
        loaded
    }

    fn get_or_load_asn_mmdb(&self) -> Option<Arc<maxminddb::Reader<MmapBuf>>> {
        {
            let guard = self.asn_mmdb.read();
            if let LazyMmdbState::Loaded(ref reader) = *guard {
                return reader.clone();
            }
        }
        let mut wguard = self.asn_mmdb.write();
        if let LazyMmdbState::Loaded(ref reader) = *wguard {
            return reader.clone();
        }
        let loaded = load_mmdb_mmap(&self.workdir.join("ASN.mmdb"))
            .or_else(|| load_mmdb_mmap(&self.workdir.join("GeoLite2-ASN.mmdb")))
            .map(Arc::new);
        if loaded.is_some() {
            crate::klog_info!("Dynamically mounted ASN.mmdb (mmap)");
        }
        *wguard = LazyMmdbState::Loaded(loaded.clone());
        loaded
    }

    pub fn backend_info(&self) -> (&'static str, usize, usize) {
        if let Some((_, ref f)) = *self.fgd.read() {
            let label = if f.is_mmap() { "fgd-mmap" } else { "fgd-mem" };
            return (label, f.geosite_count(), f.geoip_count());
        }
        if self.geosite_path.exists() || self.geoip_path.exists() {
            return ("dat-lazy", 0, 0);
        }
        if self.has_country_mmdb_loaded()
            || self.workdir.join("country.mmdb").exists()
            || self.workdir.join("Country.mmdb").exists()
        {
            return ("mmdb", 0, 0);
        }
        ("none", 0, 0)
    }

    pub fn backend_asn_info(&self) -> (bool, u64) {
        if let Some((_, ref f)) = *self.fgd.read() {
            return (f.has_asn(), f.asn_range_count());
        }
        (false, 0)
    }

    /// Compiles `geoip.dat` + `geosite.dat` in `workdir` into `fletch.fgd` (or `output`)
    /// and hot-mounts the memory-mapped `.fgd v2` image while clearing legacy heap caches
    /// and releasing any previously mapped `country.mmdb` view.
    /// Compiles into a staging file first so compilation errors NEVER destroy an active `fletch.fgd`.
    pub fn compile_and_activate_fgd(&self, output: Option<&Path>) -> Result<FgdCompileStats> {
        let _reload_guard = self.reload_lock.lock();
        let out_path = output
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.fgd_path.clone());
        let replacing_active = out_path == self.fgd_path;
        if !replacing_active {
            return compile_fgd_from_dat(&self.geoip_path, &self.geosite_path, &out_path);
        }

        let stage_path = out_path.with_extension("fgd.stage");
        let mut stats = compile_fgd_from_dat(&self.geoip_path, &self.geosite_path, &stage_path)?;
        // Verify staged file parses cleanly before touching the live mapping.
        let staged_bytes = std::fs::read(&stage_path)?;
        let _ = FgdFile::from_bytes(staged_bytes.clone())?;

        // Hold write lock across Windows mmap release + atomic replace + remap so concurrent lookups
        // never lose GeoData mid-swap.
        let mut fgd_guard = self.fgd.write();
        let old = fgd_guard.take();
        drop(old);

        let mapped = match crate::common::atomic_replace_file(&stage_path, &out_path)
            .ok()
            .and_then(|_| FgdFile::open_mmap(&out_path).ok())
        {
            Some(m) => Arc::new(m),
            None => {
                let _ = std::fs::remove_file(&stage_path);
                Arc::new(FgdFile::from_bytes(staged_bytes)?)
            }
        };
        let has_geoip = mapped.geoip_count() > 0;
        let new_gen = self.next_fgd_gen.fetch_add(1, Ordering::AcqRel);
        *fgd_guard = Some((new_gen, mapped));
        drop(fgd_guard);

        self.geosite_cache.write().clear();
        self.geoip_cache.write().clear();
        if has_geoip {
            *self.country_mmdb.write() = LazyMmdbState::Unloaded;
        }
        stats.output_path = out_path.to_string_lossy().into_owned();
        Ok(stats)
    }

    /// Atomically activates staged `fletch.fgd.stage` (or `fletch.fgd.zst.stage`) and optional
    /// `ASN.mmdb.stage` in `workdir`, releasing active Windows memory-mapped views before renaming
    /// and hot-remapping the new `.fgd` image with zero downtime.
    pub fn reload_staged_or_active_fgd(&self) -> Result<fgd::FgdInspectReport> {
        let _reload_guard = self.reload_lock.lock();
        let zst_stage = self.workdir.join("fletch.fgd.zst.stage");
        let fgd_stage = self.workdir.join("fletch.fgd.stage");
        let asn_stage = self.workdir.join("ASN.mmdb.stage");

        if zst_stage.exists() {
            fgd::unpack_fgd_zst(&zst_stage, &fgd_stage)?;
            let _ = std::fs::remove_file(&zst_stage);
        }

        let staged_fgd_bytes = if fgd_stage.exists() {
            let bytes = std::fs::read(&fgd_stage)?;
            let check = FgdFile::from_bytes(bytes.clone())?;
            check.verify_checksum()?;
            Some(bytes)
        } else {
            None
        };

        let has_asn_stage = if asn_stage.exists() {
            if load_mmdb_mmap(&asn_stage).is_none() {
                bail!("invalid staged ASN.mmdb at {}", asn_stage.display());
            }
            true
        } else {
            false
        };

        if staged_fgd_bytes.is_none() && !self.fgd_path.exists() && !has_asn_stage {
            bail!(
                "no fletch.fgd, fletch.fgd.stage, or ASN.mmdb.stage found in {}",
                self.workdir.display()
            );
        }

        // If reloading existing `fletch.fgd` without a staged replacement, validate/open it BEFORE
        // dropping the currently mounted `self.fgd` so a corrupt file never wipes active GeoData.
        let preopened_active = if staged_fgd_bytes.is_none() && self.fgd_path.exists() {
            Some(Arc::new(FgdFile::open_mmap(&self.fgd_path)?))
        } else {
            None
        };

        // Hold both write locks across Windows mmap release + atomic replace + remap so concurrent
        // lookups never lose GeoData or encounter sharing violations mid-swap.
        let mut fgd_guard = self.fgd.write();
        let mut asn_guard = self.asn_mmdb.write();

        if has_asn_stage {
            *asn_guard = LazyMmdbState::Unloaded;
            let asn_dest = self.workdir.join("ASN.mmdb");
            crate::common::atomic_replace_file(&asn_stage, &asn_dest)?;
        }

        let report = if let Some(bytes) = staged_fgd_bytes {
            let old_fgd = fgd_guard.take();
            drop(old_fgd);
            let mapped = match crate::common::atomic_replace_file(&fgd_stage, &self.fgd_path)
                .ok()
                .and_then(|_| FgdFile::open_mmap(&self.fgd_path).ok())
            {
                Some(m) => Arc::new(m),
                None => {
                    let _ = std::fs::remove_file(&fgd_stage);
                    Arc::new(FgdFile::from_bytes(bytes)?)
                }
            };
            let rep = mapped.inspect();
            let new_gen = self.next_fgd_gen.fetch_add(1, Ordering::AcqRel);
            *fgd_guard = Some((new_gen, mapped));
            rep
        } else if let Some(mapped) = preopened_active {
            let rep = mapped.inspect();
            let new_gen = self.next_fgd_gen.fetch_add(1, Ordering::AcqRel);
            *fgd_guard = Some((new_gen, mapped));
            rep
        } else {
            // Standalone ASN.mmdb.stage hot-reload without fletch.fgd
            fgd::FgdInspectReport {
                format_version: 0,
                file_size: 0,
                is_mmap: false,
                crc32_ok: true,
                build_unix_sec: 0,
                geosite_categories: 0,
                geoip_categories: 0,
                has_asn: true,
                asn_ranges: 0,
                sample_geosites: Vec::new(),
                sample_geoips: Vec::new(),
            }
        };

        let has_geoip = report.geoip_categories > 0;
        drop(asn_guard);
        drop(fgd_guard);

        self.geosite_cache.write().clear();
        self.geoip_cache.write().clear();
        if has_geoip {
            *self.country_mmdb.write() = LazyMmdbState::Unloaded;
        }
        crate::klog_info!(
            "Hot-reloaded Fletch GeoData v{} (geosite={}, geoip={}, size={}B, asn_swapped={})",
            report.format_version,
            report.geosite_categories,
            report.geoip_categories,
            report.file_size,
            has_asn_stage
        );
        Ok(report)
    }

    /// Pre-binds a GeoSite rule code (including `@attr` / `@!attr`) to an `O(1)` `.fgd` handle.
    pub fn bind_geosite(&self, code: &str) -> CachedGeoSiteBinding {
        let trimmed = code.trim();
        if trimmed.is_empty() {
            return CachedGeoSiteBinding::default();
        }
        if let Some((gen, ref fgd_file)) = *self.fgd.read() {
            return CachedGeoSiteBinding {
                gen,
                handle: fgd_file.resolve_geosite(trimmed),
            };
        }
        CachedGeoSiteBinding::default()
    }

    /// Pre-binds a GeoIP rule code to an `O(1)` `.fgd` handle.
    pub fn bind_geoip(&self, code: &str) -> CachedGeoIpBinding {
        let trimmed = code.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("PRIVATE") {
            return CachedGeoIpBinding::default();
        }
        if let Some((gen, ref fgd_file)) = *self.fgd.read() {
            return CachedGeoIpBinding {
                gen,
                handle: fgd_file.resolve_geoip(trimmed),
            };
        }
        CachedGeoIpBinding::default()
    }

    /// `O(1)` hot-path GeoSite match for `RuleEngine` rules with automatic generation-based rebind on `.fgd` reload.
    /// `domain_lower` must already be trimmed lowercase (no trailing dot).
    #[inline]
    pub fn match_geosite_bound(
        &self,
        code: &str,
        domain_lower: &str,
        binding: &RwLock<CachedGeoSiteBinding>,
    ) -> bool {
        if domain_lower.is_empty() {
            return false;
        }
        if let Some((file_gen, ref fgd_file)) = *self.fgd.read() {
            let cached = *binding.read();
            if cached.gen == file_gen {
                if let Some(handle) = cached.handle {
                    return fgd_file.match_geosite_handle(handle, domain_lower);
                }
            } else {
                let handle = fgd_file.resolve_geosite(code);
                *binding.write() = CachedGeoSiteBinding {
                    gen: file_gen,
                    handle,
                };
                if let Some(h) = handle {
                    return fgd_file.match_geosite_handle(h, domain_lower);
                }
            }
        }
        self.match_geosite_legacy(code, domain_lower)
    }

    /// `O(1)` hot-path GeoIP match for `RuleEngine` rules with automatic generation-based rebind on `.fgd` reload.
    #[inline]
    pub fn match_geoip_bound(
        &self,
        code: &str,
        is_private: bool,
        ip: IpAddr,
        binding: &RwLock<CachedGeoIpBinding>,
    ) -> bool {
        if is_private {
            return is_private_ip(ip);
        }
        if let Some((file_gen, ref fgd_file)) = *self.fgd.read() {
            let cached = *binding.read();
            if cached.gen == file_gen {
                if let Some(handle) = cached.handle {
                    return fgd_file.match_geoip_handle(handle, ip);
                }
            } else {
                let handle = fgd_file.resolve_geoip(code);
                *binding.write() = CachedGeoIpBinding {
                    gen: file_gen,
                    handle,
                };
                if let Some(h) = handle {
                    return fgd_file.match_geoip_handle(h, ip);
                }
            }
        }
        self.match_geoip_legacy(code, ip)
    }

    pub fn match_geosite(&self, code: &str, domain: &str) -> bool {
        let trimmed = code.trim();
        if trimmed.is_empty() {
            return false;
        }
        // Fast path: zero-copy OS memory-mapped `.fgd` lookup (0 heap allocations)
        if let Some((_, ref fgd_file)) = *self.fgd.read() {
            if let Some(hit) = fgd_file.match_geosite(trimmed, domain) {
                return hit;
            }
        }
        self.match_geosite_legacy(trimmed, domain)
    }

    fn match_geosite_legacy(&self, code: &str, domain: &str) -> bool {
        let key = code.trim().to_ascii_lowercase();
        if key.is_empty() {
            return false;
        }
        if let Some(cached) = self.geosite_cache.read().get(&key) {
            return cached.as_ref().map(|m| m.matches(domain)).unwrap_or(false);
        }
        let loaded = self.load_geosite_category(&key).ok().map(Arc::new);
        let result = loaded.as_ref().map(|m| m.matches(domain)).unwrap_or(false);
        self.geosite_cache.write().insert(key, loaded);
        result
    }

    pub fn match_geoip(&self, code: &str, ip: IpAddr) -> bool {
        let trimmed = code.trim();
        if trimmed.is_empty() {
            return false;
        }
        if trimmed.eq_ignore_ascii_case("PRIVATE") {
            return is_private_ip(ip);
        }
        // Fast path: zero-copy OS memory-mapped `.fgd` lookup (0 heap allocations)
        if let Some((_, ref fgd_file)) = *self.fgd.read() {
            if let Some(hit) = fgd_file.match_geoip(trimmed, ip) {
                return hit;
            }
        }
        self.match_geoip_legacy(trimmed, ip)
    }

    fn match_geoip_legacy(&self, code: &str, ip: IpAddr) -> bool {
        let key = code.trim().to_ascii_uppercase();
        if key.is_empty() {
            return false;
        }
        if self.geoip_path.exists() {
            let cached_entry = self.geoip_cache.read().get(&key).cloned();
            match cached_entry {
                Some(Some(matcher)) => return matcher.matches(ip),
                Some(None) => {}
                None => {
                    let loaded = self.load_geoip_category(&key).ok().map(Arc::new);
                    let hit = loaded.as_ref().map(|m| m.matches(ip));
                    self.geoip_cache.write().insert(key.clone(), loaded);
                    if let Some(res) = hit {
                        return res;
                    }
                }
            }
        }
        if let Some(reader) = self.get_or_load_country_mmdb() {
            let lookup_ip = match ip {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
                v4 => v4,
            };
            if let Ok(country) = reader.lookup::<maxminddb::geoip2::Country>(lookup_ip) {
                if let Some(iso) = country.country.and_then(|c| c.iso_code) {
                    return iso.eq_ignore_ascii_case(&key);
                }
            }
        }
        false
    }

    pub fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
        if let Some((_, ref fgd_file)) = *self.fgd.read() {
            if fgd_file.has_asn() {
                return fgd_file.lookup_asn(ip);
            }
        }
        let lookup_ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        let reader = self.get_or_load_asn_mmdb()?;
        let asn: maxminddb::geoip2::Asn = reader.lookup(lookup_ip).ok()?;
        asn.autonomous_system_number
    }

    fn load_geosite_category(&self, code_with_attrs: &str) -> Result<GeoSiteMatcher> {
        let mut parts = code_with_attrs.split('@');
        let base_code = parts.next().unwrap_or("").trim();
        let attrs: Vec<&str> = parts.map(str::trim).filter(|s| !s.is_empty()).collect();
        let raw = emit_geodata_entry(&self.geosite_path, base_code)?;
        decode_geosite_entry(&raw, &attrs)
    }

    fn load_geoip_category(&self, code: &str) -> Result<GeoIpMatcher> {
        let raw = emit_geodata_entry(&self.geoip_path, code)?;
        decode_geoip_entry(&raw)
    }
}

fn load_mmdb_mmap(path: &Path) -> Option<maxminddb::Reader<MmapBuf>> {
    if !path.exists() {
        return None;
    }
    let mapped = MmapBuf::open(path).ok()?;
    maxminddb::Reader::from_source(mapped).ok()
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    let norm = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    match norm {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

// ==================== `.dat` -> `.fgd v2` Compiler ====================

/// Compiles legacy `geoip.dat` + `geosite.dat` into a unified zero-copy `fletch.fgd` (v2) image.
/// All `@attr` / `@!attr` variants are merged into each category's single base Trie via compact bitsets.
pub fn compile_fgd_from_dat(
    geoip_path: &Path,
    geosite_path: &Path,
    output_path: &Path,
) -> Result<FgdCompileStats> {
    let start = Instant::now();
    let mut geosites: Vec<(String, FgdGeoSiteV2Input)> = Vec::new();
    let mut geoips: Vec<(String, FgdGeoIpInput)> = Vec::new();

    if geosite_path.exists() {
        for_each_geodata_entry(geosite_path, |code, raw| {
            let base = code.trim().to_ascii_lowercase();
            if base.is_empty() {
                return Ok(());
            }
            let (all_items, distinct_attrs) = parse_geosite_items(raw)?;
            let v2_input = items_to_geosite_v2_input(&all_items, &distinct_attrs);
            geosites.push((base, v2_input));
            Ok(())
        })?;
    }

    if geoip_path.exists() {
        for_each_geodata_entry(geoip_path, |code, raw| {
            let key = code.trim().to_ascii_lowercase();
            if key.is_empty() {
                return Ok(());
            }
            let input = decode_geoip_to_fgd_input(raw)?;
            geoips.push((key, input));
            Ok(())
        })?;
    }

    if geosites.is_empty() && geoips.is_empty() {
        bail!(
            "no geodata inputs found (checked {} and {})",
            geosite_path.display(),
            geoip_path.display()
        );
    }

    let gs_count = geosites.len();
    let gi_count = geoips.len();
    let (bytes, total_domain_rules, total_ip_ranges) =
        fgd::compile_fgd_v2_bytes(&geosites, &geoips);

    crate::common::write_bytes_atomic(output_path, &bytes)?;

    Ok(FgdCompileStats {
        output_path: output_path.to_string_lossy().into_owned(),
        file_size: bytes.len() as u64,
        geosite_categories: gs_count,
        geoip_categories: gi_count,
        total_domain_rules,
        total_ip_ranges,
        asn_ranges: 0,
        compile_ms: start.elapsed().as_millis() as u64,
    })
}

fn items_to_geosite_v2_input(
    items: &[ParsedDomainItem],
    distinct_attrs: &BTreeSet<String>,
) -> FgdGeoSiteV2Input {
    let attr_names: Vec<String> = distinct_attrs.iter().take(64).cloned().collect();
    let mut out = FgdGeoSiteV2Input {
        attr_names,
        ..Default::default()
    };
    for item in items {
        let mut mask = 0u64;
        for a in &item.attrs {
            if let Ok(idx) = out.attr_names.binary_search_by(|k| k.as_str().cmp(a.as_str())) {
                mask |= 1u64 << idx;
            }
        }
        let entry = FgdGeoSiteV2Entry {
            value: item.value.clone(),
            attr_mask: mask,
        };
        match item.dtype {
            0 => out.keywords.push(entry),
            1 => out.regexes.push(entry),
            2 => out.suffixes.push(entry),
            3 => out.full.push(entry),
            _ => {}
        }
    }
    out
}

const MAX_GEODATA_ENTRY_LEN: u64 = 64 * 1024 * 1024;
const MAX_GEODATA_CODE_LEN: u64 = 1024;

fn for_each_geodata_entry<F>(path: &Path, mut cb: F) -> Result<()>
where
    F: FnMut(&str, &[u8]) -> Result<()>,
{
    let file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    loop {
        let mut tag = [0u8; 1];
        if reader.read(&mut tag)? == 0 {
            break;
        }
        if tag[0] != 0x0a {
            bail!("invalid geodata top-level tag 0x{:02x}", tag[0]);
        }
        let (entry_len, _) = read_varint_reader(&mut reader)?;
        let pos_now = reader.stream_position()?;
        let remaining = file_len.saturating_sub(pos_now);
        if entry_len > MAX_GEODATA_ENTRY_LEN || entry_len > remaining {
            bail!(
                "geodata entry length {entry_len} exceeds bounds (remaining={remaining}, max={MAX_GEODATA_ENTRY_LEN})"
            );
        }
        let mut raw = vec![0u8; entry_len as usize];
        reader.read_exact(&mut raw)?;
        if let Some(code) = extract_entry_code(&raw)? {
            cb(&code, &raw)?;
        }
    }
    Ok(())
}

fn checked_pb_slice<'a>(buf: &'a [u8], pos: &mut usize, len_u64: u64, what: &str) -> Result<&'a [u8]> {
    let len = usize::try_from(len_u64).map_err(|_| anyhow::anyhow!("{what} length overflow"))?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| anyhow::anyhow!("{what} offset overflow"))?;
    if end > buf.len() {
        bail!("truncated {what}");
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn extract_entry_code(buf: &[u8]) -> Result<Option<String>> {
    let mut pos = 0;
    while pos < buf.len() {
        let tag = read_varint_slice(buf, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num == 1 && wire_type == 2 {
            let len = read_varint_slice(buf, &mut pos)?;
            let slice = checked_pb_slice(buf, &mut pos, len, "geodata code")?;
            return Ok(Some(String::from_utf8_lossy(slice).into_owned()));
        }
        skip_pb_field(buf, &mut pos, wire_type)?;
    }
    Ok(None)
}

// ==================== Lazy Protobuf Scanner (memconservative) ====================

fn read_varint_reader<R: Read>(r: &mut R) -> Result<(u64, usize)> {
    let mut val: u64 = 0;
    let mut shift = 0u32;
    let mut count = 0usize;
    loop {
        let mut b = [0u8; 1];
        r.read_exact(&mut b)?;
        count += 1;
        val |= ((b[0] & 0x7f) as u64) << shift;
        if (b[0] & 0x80) == 0 {
            return Ok((val, count));
        }
        shift += 7;
        if shift >= 64 {
            bail!("varint overflow in geodata");
        }
    }
}

fn read_varint_slice(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val: u64 = 0;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            bail!("unexpected EOF reading protobuf varint");
        }
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 64 {
            bail!("varint overflow");
        }
    }
}

fn skip_pb_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Result<()> {
    match wire_type {
        0 => {
            let _ = read_varint_slice(buf, pos)?;
        }
        1 => {
            let end = pos
                .checked_add(8)
                .ok_or_else(|| anyhow::anyhow!("64-bit field offset overflow"))?;
            if end > buf.len() {
                bail!("truncated 64-bit field");
            }
            *pos = end;
        }
        2 => {
            let len = read_varint_slice(buf, pos)?;
            let _ = checked_pb_slice(buf, pos, len, "length-delimited field")?;
        }
        5 => {
            let end = pos
                .checked_add(4)
                .ok_or_else(|| anyhow::anyhow!("32-bit field offset overflow"))?;
            if end > buf.len() {
                bail!("truncated 32-bit field");
            }
            *pos = end;
        }
        other => bail!("unsupported protobuf wire type {other}"),
    }
    Ok(())
}

/// Lazy-seeks a legacy protobuf `.dat` file (`GeoIPList` or `GeoSiteList`) and extracts
/// the exact serialized bytes of the entry matching `code` without loading the full file.
pub fn emit_geodata_entry(path: &Path, code: &str) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut reader = BufReader::with_capacity(16 * 1024, file);
    loop {
        let mut tag = [0u8; 1];
        if reader.read(&mut tag)? == 0 {
            bail!("geodata code '{code}' not found");
        }
        if tag[0] != 0x0a {
            bail!("invalid geodata top-level tag 0x{:02x}", tag[0]);
        }
        let (entry_len, _) = read_varint_reader(&mut reader)?;
        let entry_start = reader.stream_position()?;
        let Some(entry_end) = entry_start.checked_add(entry_len) else {
            bail!("geodata entry offset overflow");
        };
        if entry_len > MAX_GEODATA_ENTRY_LEN || entry_end > file_len {
            bail!("geodata entry length {entry_len} exceeds file size {file_len}");
        }

        // Scan protobuf fields within `[entry_start, entry_end)` to locate field 1 (`code`)
        // even if field 1 is not the very first field in the serialized message.
        let mut matched = false;
        while reader.stream_position()? < entry_end {
            let (ftag, _) = read_varint_reader(&mut reader)?;
            let field_num = ftag >> 3;
            let wire_type = ftag & 0x07;
            if field_num == 1 && wire_type == 2 {
                let (name_len, _) = read_varint_reader(&mut reader)?;
                let pos_now = reader.stream_position()?;
                if name_len > MAX_GEODATA_CODE_LEN
                    || pos_now.checked_add(name_len).map(|e| e > entry_end).unwrap_or(true)
                {
                    bail!("geodata entry code length {name_len} out of bounds");
                }
                let mut name_bytes = vec![0u8; name_len as usize];
                reader.read_exact(&mut name_bytes)?;
                let name = String::from_utf8_lossy(&name_bytes);
                matched = name.eq_ignore_ascii_case(code);
                break;
            }
            match wire_type {
                0 => {
                    let _ = read_varint_reader(&mut reader)?;
                }
                1 => {
                    let next = reader
                        .stream_position()?
                        .checked_add(8)
                        .ok_or_else(|| anyhow::anyhow!("geodata seek overflow"))?;
                    if next > entry_end {
                        bail!("truncated 64-bit geodata field");
                    }
                    reader.seek(SeekFrom::Start(next))?;
                }
                2 => {
                    let (slen, _) = read_varint_reader(&mut reader)?;
                    let next = reader
                        .stream_position()?
                        .checked_add(slen)
                        .ok_or_else(|| anyhow::anyhow!("geodata seek overflow"))?;
                    if next > entry_end {
                        bail!("truncated length-delimited geodata field");
                    }
                    reader.seek(SeekFrom::Start(next))?;
                }
                5 => {
                    let next = reader
                        .stream_position()?
                        .checked_add(4)
                        .ok_or_else(|| anyhow::anyhow!("geodata seek overflow"))?;
                    if next > entry_end {
                        bail!("truncated 32-bit geodata field");
                    }
                    reader.seek(SeekFrom::Start(next))?;
                }
                other => bail!("unsupported protobuf wire type {other} in geodata"),
            }
        }

        if matched {
            reader.seek(SeekFrom::Start(entry_start))?;
            let mut result = vec![0u8; entry_len as usize];
            reader.read_exact(&mut result)?;
            return Ok(result);
        }

        reader.seek(SeekFrom::Start(entry_end))?;
    }
}

fn decode_geoip_to_fgd_input(buf: &[u8]) -> Result<FgdGeoIpInput> {
    let mut pos = 0;
    let mut cidrs = Vec::new();
    let mut reverse_match = false;
    while pos < buf.len() {
        let tag = read_varint_slice(buf, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (2, 2) => {
                let len = read_varint_slice(buf, &mut pos)?;
                let slice = checked_pb_slice(buf, &mut pos, len, "CIDR message")?;
                if let Some(net) = decode_cidr(slice)? {
                    cidrs.push(net);
                }
            }
            (3, 0) => {
                reverse_match = read_varint_slice(buf, &mut pos)? != 0;
            }
            _ => skip_pb_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok(FgdGeoIpInput::from_cidrs(&cidrs, reverse_match))
}

pub fn decode_geoip_entry(buf: &[u8]) -> Result<GeoIpMatcher> {
    let input = decode_geoip_to_fgd_input(buf)?;
    Ok(GeoIpMatcher {
        v4: input.v4,
        v6: input.v6,
        reverse_match: input.reverse_match,
    })
}

fn decode_cidr(buf: &[u8]) -> Result<Option<IpNet>> {
    let mut pos = 0;
    let mut ip_bytes: &[u8] = &[];
    let mut prefix_u64: u64 = 0;
    while pos < buf.len() {
        let tag = read_varint_slice(buf, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (1, 2) => {
                let len = read_varint_slice(buf, &mut pos)?;
                ip_bytes = checked_pb_slice(buf, &mut pos, len, "CIDR ip bytes")?;
            }
            (2, 0) => {
                prefix_u64 = read_varint_slice(buf, &mut pos)?;
            }
            _ => skip_pb_field(buf, &mut pos, wire_type)?,
        }
    }
    match ip_bytes.len() {
        4 => {
            if prefix_u64 > 32 {
                return Ok(None);
            }
            let ip = Ipv4Addr::new(ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]);
            Ok(Ipv4Net::new(ip, prefix_u64 as u8).ok().map(IpNet::V4))
        }
        16 => {
            if prefix_u64 > 128 {
                return Ok(None);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(ip_bytes);
            let ip = Ipv6Addr::from(octets);
            Ok(Ipv6Net::new(ip, prefix_u64 as u8).ok().map(IpNet::V6))
        }
        _ => Ok(None),
    }
}

struct ParsedDomainItem {
    dtype: u64,
    value: String,
    attrs: Vec<String>,
}

fn parse_geosite_items(buf: &[u8]) -> Result<(Vec<ParsedDomainItem>, BTreeSet<String>)> {
    let mut items = Vec::new();
    let mut distinct_attrs = BTreeSet::new();
    let mut pos = 0;
    while pos < buf.len() {
        let tag = read_varint_slice(buf, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (2, 2) => {
                let len = read_varint_slice(buf, &mut pos)?;
                let slice = checked_pb_slice(buf, &mut pos, len, "Domain message")?;
                if let Some(item) = decode_domain_item(slice)? {
                    for a in &item.attrs {
                        distinct_attrs.insert(a.clone());
                    }
                    items.push(item);
                }
            }
            _ => skip_pb_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok((items, distinct_attrs))
}

fn items_to_geosite_input(items: &[ParsedDomainItem], attr_filters: &[&str]) -> FgdGeoSiteInput {
    let mut out = FgdGeoSiteInput::default();
    for item in items {
        if !attr_filters.is_empty() {
            let mut matched = true;
            for filter in attr_filters {
                if let Some(neg) = filter.strip_prefix('!') {
                    if item.attrs.iter().any(|a| a.eq_ignore_ascii_case(neg)) {
                        matched = false;
                        break;
                    }
                } else if !item.attrs.iter().any(|a| a.eq_ignore_ascii_case(filter)) {
                    matched = false;
                    break;
                }
            }
            if !matched {
                continue;
            }
        }
        match item.dtype {
            0 => out.keywords.push(item.value.clone()),
            1 => out.regexes.push(item.value.clone()),
            2 => out.suffixes.push(item.value.clone()),
            3 => out.full.push(item.value.clone()),
            _ => {}
        }
    }
    out
}

pub fn decode_geosite_entry(buf: &[u8], attr_filters: &[&str]) -> Result<GeoSiteMatcher> {
    let (items, _) = parse_geosite_items(buf)?;
    let input = items_to_geosite_input(&items, attr_filters);
    Ok(GeoSiteMatcher::from_input(&input))
}

fn decode_domain_item(buf: &[u8]) -> Result<Option<ParsedDomainItem>> {
    let mut pos = 0;
    let mut dtype: u64 = 0;
    let mut raw_value = String::new();
    let mut attrs: Vec<String> = Vec::new();
    while pos < buf.len() {
        let tag = read_varint_slice(buf, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (1, 0) => {
                dtype = read_varint_slice(buf, &mut pos)?;
            }
            (2, 2) => {
                let len = read_varint_slice(buf, &mut pos)?;
                let slice = checked_pb_slice(buf, &mut pos, len, "domain value")?;
                raw_value = String::from_utf8_lossy(slice).into_owned();
            }
            (3, 2) => {
                let len = read_varint_slice(buf, &mut pos)?;
                let slice = checked_pb_slice(buf, &mut pos, len, "attribute message")?;
                if let Some(k) = decode_attr_key(slice)? {
                    attrs.push(k);
                }
            }
            _ => skip_pb_field(buf, &mut pos, wire_type)?,
        }
    }
    if raw_value.is_empty() {
        return Ok(None);
    }
    // Preserve exact case for `Regex` (`dtype == 1`) so `\D`, `\W`, `\S`, `\B`, `\A`, `[A-Z]` stay valid.
    let value = if dtype == 1 {
        raw_value
    } else {
        raw_value.to_ascii_lowercase()
    };
    Ok(Some(ParsedDomainItem {
        dtype,
        value,
        attrs,
    }))
}

fn decode_attr_key(buf: &[u8]) -> Result<Option<String>> {
    let mut pos = 0;
    while pos < buf.len() {
        let tag = read_varint_slice(buf, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num == 1 && wire_type == 2 {
            let len = read_varint_slice(buf, &mut pos)?;
            let slice = checked_pb_slice(buf, &mut pos, len, "attr key")?;
            return Ok(Some(String::from_utf8_lossy(slice).to_ascii_lowercase()));
        }
        skip_pb_field(buf, &mut pos, wire_type)?;
    }
    Ok(None)
}
