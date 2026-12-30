pub mod fgd;
pub mod raw_compile;
use anyhow::{anyhow, bail, Result};
use arc_swap::{ArcSwap, ArcSwapOption};
use fgd::{
    compile_fgd_v2_bytes, drain_arc, normalize_ip, FgdCompileStats, FgdFile, FgdGeoIpHandle,
    FgdGeoIpInput, FgdGeoSiteHandle, FgdGeoSiteV2Entry, FgdGeoSiteV2Input, FgdInspectReport,
    MmapBuf,
};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use parking_lot::{Mutex, RwLock};
pub use raw_compile::{compile_fgd_from_raw, verify_asn_mmdb, RawBuildOptions};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
};
use std::{
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    sync::{Arc, OnceLock},
    time::Instant,
};
const MISSING: u32 = u32::MAX;
const DAT_CACHE_CAPACITY: usize = 512;
type Mmdb = maxminddb::Reader<MmapBuf>;
type DatCacheEntry = Arc<OnceLock<Option<Arc<FgdFile>>>>;

#[inline]
fn run_blocking_if_multithread<R>(f: impl FnOnce() -> R) -> R {
    if matches!(
        tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()),
        Ok(tokio::runtime::RuntimeFlavor::MultiThread)
    ) {
        tokio::task::block_in_place(f)
    } else {
        f()
    }
}

struct MmdbSlot {
    reader: ArcSwapOption<Mmdb>,
    probed: AtomicBool,
    load_lock: Mutex<()>,
}

impl MmdbSlot {
    fn new(reader: Option<Arc<Mmdb>>, probed: bool) -> Self {
        Self {
            reader: ArcSwapOption::new(reader),
            probed: AtomicBool::new(probed),
            load_lock: Mutex::new(()),
        }
    }

    #[inline]
    fn is_loaded(&self) -> bool {
        self.reader.load().is_some()
    }

    fn swap_and_drain(&self, next: Option<Arc<Mmdb>>, probed: bool) {
        let old = self.reader.swap(next);
        self.probed.store(probed, Ordering::Release);
        if let Some(a) = old {
            drain_arc(a);
        }
    }

    fn get_or_load(&self, workdir: &Path, a: &str, b: &str, lbl: &str) -> Option<Arc<Mmdb>> {
        if let Some(r) = self.reader.load_full() {
            return Some(r);
        }
        if self.probed.load(Ordering::Acquire) {
            return None;
        }
        run_blocking_if_multithread(|| {
            let _g = self.load_lock.lock();
            if let Some(r) = self.reader.load_full() {
                return Some(r);
            }
            if self.probed.load(Ordering::Acquire) {
                return None;
            }
            let ld = load_mmdb_pair(workdir, a, b);
            if ld.is_some() {
                crate::klog_info!("Dynamically mounted {lbl} (mmap)");
            }
            self.reader.store(ld.clone());
            self.probed.store(true, Ordering::Release);
            ld
        })
    }
}

#[derive(Default)]
struct DatCacheTable {
    entries: RwLock<HashMap<String, DatCacheEntry>>,
}

impl DatCacheTable {
    fn from_prewarmed(entries: HashMap<String, DatCacheEntry>) -> Self {
        Self {
            entries: RwLock::new(entries),
        }
    }
}
#[inline]
fn pack_gi(g: u32, idx: u32) -> u64 {
    ((g as u64) << 32) | (idx as u64)
}
#[inline]
fn resolve_packed(slot: &AtomicU64, g: u32, f: impl FnOnce() -> Option<u32>) -> Option<u32> {
    let p = slot.load(Ordering::Acquire);
    let idx = if (p >> 32) as u32 == g {
        p as u32
    } else {
        let i = f().unwrap_or(MISSING);
        slot.store(pack_gi(g, i), Ordering::Release);
        i
    };
    (idx != MISSING).then_some(idx)
}
#[derive(Default, Debug)]
pub struct CachedGeoIpBinding(AtomicU64);
#[derive(Debug, Clone, Copy)]
struct AttrGeoSiteHandle {
    g: u32,
    handle: Option<FgdGeoSiteHandle>,
}
#[derive(Debug)]
pub struct CachedGeoSiteBinding {
    packed: AtomicU64,
    attr: Option<ArcSwapOption<AttrGeoSiteHandle>>,
}
impl CachedGeoSiteBinding {
    pub fn new(a: bool) -> Self {
        Self {
            packed: AtomicU64::new(0),
            attr: a.then(ArcSwapOption::empty),
        }
    }
    #[inline]
    fn store(&self, g: u32, h: Option<FgdGeoSiteHandle>) {
        if let Some(ref a) = self.attr {
            a.store(Some(Arc::new(AttrGeoSiteHandle { g, handle: h })));
        } else {
            self.packed.store(
                pack_gi(g, h.map_or(MISSING, |x| x.entry_idx)),
                Ordering::Release,
            );
        }
    }
    #[inline]
    fn resolve(&self, f: &FgdFile, code: &str) -> Option<FgdGeoSiteHandle> {
        if let Some(ref a) = self.attr {
            if let Some(c) = &*a.load() {
                if c.g == f.generation {
                    return c.handle;
                }
            }
            let h = f.resolve_geosite(code);
            self.store(f.generation, h);
            h
        } else {
            resolve_packed(&self.packed, f.generation, || {
                f.resolve_geosite(code).map(|h| h.entry_idx)
            })
            .map(|entry_idx| FgdGeoSiteHandle {
                entry_idx,
                req_pos: 0,
                req_neg: 0,
                always_false: false,
            })
        }
    }
}
impl Default for CachedGeoSiteBinding {
    fn default() -> Self {
        Self::new(false)
    }
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoCapabilities {
    pub geosite: bool,
    pub geoip: bool,
    pub asn: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoDependencyCounts {
    pub geosite_rules: usize,
    pub geoip_rules: usize,
    pub asn_rules: usize,
    pub dns_nameserver_policy_geosite: usize,
    pub dns_fallback_filter_geoip: bool,
    pub dns_fake_ip_filter_geosite: usize,
}

impl GeoDependencyCounts {
    pub fn from_parts(
        rule_deps: (usize, usize, usize),
        dns_cfg: &crate::config::DnsConfig,
    ) -> Self {
        let (dns_nameserver_policy_geosite, dns_fallback_filter_geoip, dns_fake_ip_filter_geosite) =
            crate::dns::count_dns_geodata_dependencies(dns_cfg);
        Self {
            geosite_rules: rule_deps.0,
            geoip_rules: rule_deps.1,
            asn_rules: rule_deps.2,
            dns_nameserver_policy_geosite,
            dns_fallback_filter_geoip,
            dns_fake_ip_filter_geosite,
        }
    }

    pub fn from_config(cfg: &crate::config::RawConfig) -> Self {
        let rule_deps = crate::rules::count_rule_geodata_dependencies(&cfg.rules);
        Self::from_parts(rule_deps, &cfg.dns)
    }

    pub fn audit(&self, geo: &GeoDatabase) -> GeoDependencyAudit {
        geo.audit(*self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoDependencyAudit {
    pub backend: &'static str,
    pub workdir: PathBuf,
    pub capabilities: GeoCapabilities,
    pub dependencies: GeoDependencyCounts,
    pub degraded_geosite_rules: usize,
    pub degraded_geoip_rules: usize,
    pub degraded_asn_rules: usize,
    pub degraded_dns_nameserver_policy_geosite: usize,
    pub degraded_dns_fallback_filter_geoip: bool,
    pub degraded_dns_fake_ip_filter_geosite: usize,
}

impl GeoDependencyAudit {
    pub fn degraded_rule_count(&self) -> usize {
        self.degraded_geosite_rules + self.degraded_geoip_rules + self.degraded_asn_rules
    }

    pub fn degraded_dns_policy_count(&self) -> usize {
        self.degraded_dns_nameserver_policy_geosite
            + usize::from(self.degraded_dns_fallback_filter_geoip)
            + self.degraded_dns_fake_ip_filter_geosite
    }

    pub fn degraded_total_count(&self) -> usize {
        self.degraded_rule_count() + self.degraded_dns_policy_count()
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded_total_count() > 0
    }

    pub fn format_warning(&self) -> Option<String> {
        if !self.is_degraded() {
            return None;
        }
        let cap_rows = [
            (
                "GeoSite",
                "geosite.dat",
                self.degraded_geosite_rules > 0
                    || self.degraded_dns_nameserver_policy_geosite > 0
                    || self.degraded_dns_fake_ip_filter_geosite > 0,
            ),
            (
                "GeoIP",
                "geoip.dat/country.mmdb",
                self.degraded_geoip_rules > 0 || self.degraded_dns_fallback_filter_geoip,
            ),
            (
                "ASN",
                "ASN.mmdb/GeoLite2-ASN.mmdb",
                self.degraded_asn_rules > 0,
            ),
        ];
        let missing_caps: Vec<&str> = cap_rows
            .iter()
            .filter_map(|&(c, _, m)| m.then_some(c))
            .collect();
        let legacy_files: Vec<&str> = cap_rows
            .iter()
            .filter_map(|&(_, f, m)| m.then_some(f))
            .collect();
        let details: Vec<String> = [
            ("GEOSITE rules", self.degraded_geosite_rules),
            ("GEOIP rules", self.degraded_geoip_rules),
            ("IP-ASN/SRC-IP-ASN rules", self.degraded_asn_rules),
            (
                "DNS nameserver-policy geosite",
                self.degraded_dns_nameserver_policy_geosite,
            ),
            (
                "DNS fallback-filter.geoip",
                usize::from(self.degraded_dns_fallback_filter_geoip),
            ),
            (
                "DNS fake-ip-filter geosite",
                self.degraded_dns_fake_ip_filter_geosite,
            ),
        ]
        .into_iter()
        .filter(|&(_, n)| n > 0)
        .map(|(lbl, n)| format!("{lbl}={n}"))
        .collect();

        Some(format!(
            "Geodata backend '{}' is missing required capabilities ({}); {} rule(s) and {} DNS policy/filter(s) are inactive ({}). Place fletch.fgd (or legacy {}) in {}.",
            self.backend,
            missing_caps.join(", "),
            self.degraded_rule_count(),
            self.degraded_dns_policy_count(),
            details.join(", "),
            legacy_files.join(", "),
            self.workdir.display(),
        ))
    }
}

pub fn audit_config(cfg: &crate::config::RawConfig, geo: &GeoDatabase) -> GeoDependencyAudit {
    GeoDependencyCounts::from_config(cfg).audit(geo)
}

pub struct GeoDatabase {
    workdir: PathBuf,
    fgd_path: PathBuf,
    fgd: ArcSwapOption<FgdFile>,
    reload_lock: Mutex<()>,
    next_fgd_gen: AtomicU32,
    geoip_path: PathBuf,
    geosite_path: PathBuf,
    country_mmdb: MmdbSlot,
    asn_mmdb: MmdbSlot,
    geosite_cache: ArcSwap<DatCacheTable>,
    geoip_cache: ArcSwap<DatCacheTable>,
    bound_geosite_codes: Mutex<BTreeSet<String>>,
    bound_geoip_codes: Mutex<BTreeSet<String>>,
    dat_scan_count: AtomicU64,
    dat_compile_count: AtomicU64,
}
impl GeoDatabase {
    pub fn open(workdir: &Path) -> Self {
        let fgd_path = workdir.join("fletch.fgd");
        let fgd = fgd_path
            .exists()
            .then(|| match FgdFile::open_mmap(&fgd_path) {
                Ok(f) => {
                    crate::klog_info!(
                        "Mounted FGD v{} mmap: {} (gs={}, gi={}, {}B)",
                        f.version(),
                        fgd_path.display(),
                        f.geosite_count(),
                        f.geoip_count(),
                        f.file_size()
                    );
                    Some(Arc::new(f.with_generation(1)))
                }
                Err(e) => {
                    crate::klog_warn!("Invalid {}: {e:#}", fgd_path.display());
                    None
                }
            })
            .flatten();
        let fgd_has_geoip = fgd.as_ref().is_some_and(|f| f.geoip_count() > 0);
        let fgd_has_asn = fgd.as_ref().is_some_and(|f| f.has_asn());
        let country_mmdb = if fgd_has_geoip {
            MmdbSlot::new(None, false)
        } else {
            let ld = load_mmdb_pair(workdir, "country.mmdb", "Country.mmdb");
            if ld.is_some() {
                crate::klog_info!("Mounted country.mmdb (mmap)");
            }
            MmdbSlot::new(ld, true)
        };
        let asn_mmdb = if fgd_has_asn {
            MmdbSlot::new(None, false)
        } else {
            let ld = load_mmdb_pair(workdir, "ASN.mmdb", "GeoLite2-ASN.mmdb");
            if ld.is_some() {
                crate::klog_info!("Mounted ASN.mmdb (mmap)");
            }
            MmdbSlot::new(ld, true)
        };
        Self {
            workdir: workdir.to_path_buf(),
            fgd_path,
            fgd: ArcSwapOption::new(fgd),
            reload_lock: Mutex::new(()),
            next_fgd_gen: AtomicU32::new(2),
            geoip_path: workdir.join("geoip.dat"),
            geosite_path: workdir.join("geosite.dat"),
            country_mmdb,
            asn_mmdb,
            geosite_cache: ArcSwap::from_pointee(DatCacheTable::default()),
            geoip_cache: ArcSwap::from_pointee(DatCacheTable::default()),
            bound_geosite_codes: Mutex::new(BTreeSet::new()),
            bound_geoip_codes: Mutex::new(BTreeSet::new()),
            dat_scan_count: AtomicU64::new(0),
            dat_compile_count: AtomicU64::new(0),
        }
    }
    pub fn workdir(&self) -> &Path {
        &self.workdir
    }
    pub fn fgd_generation(&self) -> u64 {
        self.fgd.load().as_ref().map_or(0, |f| f.generation as u64)
    }
    pub fn has_country_mmdb_loaded(&self) -> bool {
        self.country_mmdb.is_loaded()
    }
    pub fn has_asn_mmdb_loaded(&self) -> bool {
        self.asn_mmdb.is_loaded()
    }
    pub fn dat_scan_count(&self) -> u64 {
        self.dat_scan_count.load(Ordering::Relaxed)
    }
    pub fn dat_compile_count(&self) -> u64 {
        self.dat_compile_count.load(Ordering::Relaxed)
    }
    pub fn backend_asn_info(&self) -> (bool, u64) {
        self.fgd
            .load()
            .as_ref()
            .map_or((false, 0), |f| (f.has_asn(), f.asn_range_count()))
    }
    pub fn capabilities(&self) -> GeoCapabilities {
        let fgd_guard = self.fgd.load();
        let (fgd_gs, fgd_gi, fgd_asn) = fgd_guard.as_ref().map_or((false, false, false), |f| {
            (f.geosite_count() > 0, f.geoip_count() > 0, f.has_asn())
        });
        let geosite = fgd_gs || self.geosite_path.exists();
        let geoip = fgd_gi
            || self.geoip_path.exists()
            || self.has_country_mmdb_loaded()
            || self.workdir.join("country.mmdb").exists()
            || self.workdir.join("Country.mmdb").exists();
        let asn = fgd_asn
            || self.has_asn_mmdb_loaded()
            || self.workdir.join("ASN.mmdb").exists()
            || self.workdir.join("GeoLite2-ASN.mmdb").exists();
        GeoCapabilities {
            geosite,
            geoip,
            asn,
        }
    }
    pub fn audit(&self, dependencies: GeoDependencyCounts) -> GeoDependencyAudit {
        let capabilities = self.capabilities();
        let (backend, _, _) = self.backend_info();
        let gate = |ok: bool, n: usize| if ok { 0 } else { n };
        GeoDependencyAudit {
            backend,
            workdir: self.workdir.clone(),
            capabilities,
            dependencies,
            degraded_geosite_rules: gate(capabilities.geosite, dependencies.geosite_rules),
            degraded_geoip_rules: gate(capabilities.geoip, dependencies.geoip_rules),
            degraded_asn_rules: gate(capabilities.asn, dependencies.asn_rules),
            degraded_dns_nameserver_policy_geosite: gate(
                capabilities.geosite,
                dependencies.dns_nameserver_policy_geosite,
            ),
            degraded_dns_fallback_filter_geoip: !capabilities.geoip
                && dependencies.dns_fallback_filter_geoip,
            degraded_dns_fake_ip_filter_geosite: gate(
                capabilities.geosite,
                dependencies.dns_fake_ip_filter_geosite,
            ),
        }
    }
    fn get_mmdb(&self, slot: &MmdbSlot, a: &str, b: &str, lbl: &str) -> Option<Arc<Mmdb>> {
        slot.get_or_load(&self.workdir, a, b, lbl)
    }
    pub fn backend_info(&self) -> (&'static str, usize, usize) {
        if let Some(f) = &*self.fgd.load() {
            return (
                if f.is_mmap() { "fgd-mmap" } else { "fgd-mem" },
                f.geosite_count(),
                f.geoip_count(),
            );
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
    fn alloc_gen(&self) -> u32 {
        let g = self.next_fgd_gen.fetch_add(1, Ordering::AcqRel);
        if g == 0 {
            self.next_fgd_gen.fetch_add(1, Ordering::AcqRel)
        } else {
            g
        }
    }
    fn replace_and_mount_fgd(&self, stage: &Path, mem_file: FgdFile) -> Result<Arc<FgdFile>> {
        let mem = Arc::new(mem_file.with_generation(self.alloc_gen()));
        if let Some(old) = self.fgd.swap(Some(mem.clone())) {
            drain_arc(old);
        }
        if crate::common::atomic_replace_file(stage, &self.fgd_path).is_ok() {
            if let Ok(m) = FgdFile::open_mmap(&self.fgd_path) {
                let mmap = Arc::new(m.with_generation(self.alloc_gen()));
                self.fgd.store(Some(mmap.clone()));
                return Ok(mmap);
            }
        }
        let _ = std::fs::remove_file(stage);
        Ok(mem)
    }
    fn refresh_mmdbs_for_fgd(&self, fgd: Option<&FgdFile>) {
        let fgd_has_geoip = fgd.is_some_and(|f| f.geoip_count() > 0);
        let fgd_has_asn = fgd.is_some_and(|f| f.has_asn());
        if fgd_has_geoip {
            self.country_mmdb.swap_and_drain(None, false);
        } else {
            let ld = load_mmdb_pair(&self.workdir, "country.mmdb", "Country.mmdb");
            self.country_mmdb.swap_and_drain(ld, true);
        }
        if fgd_has_asn {
            self.asn_mmdb.swap_and_drain(None, false);
        } else {
            let ld = load_mmdb_pair(&self.workdir, "ASN.mmdb", "GeoLite2-ASN.mmdb");
            self.asn_mmdb.swap_and_drain(ld, true);
        }
    }
    fn prewarm_geosite_entries(
        &self,
        targets: &BTreeSet<String>,
    ) -> HashMap<String, DatCacheEntry> {
        let mut out = HashMap::with_capacity(targets.len());
        if targets.is_empty() {
            return out;
        }
        let mut found: HashMap<String, Option<Arc<FgdFile>>> =
            HashMap::with_capacity(targets.len());
        if self.geosite_path.exists() {
            self.dat_scan_count.fetch_add(1, Ordering::Relaxed);
            let _ = scan_dat_batch(&self.geosite_path, targets, |code, raw| {
                self.dat_compile_count.fetch_add(1, Ordering::Relaxed);
                let compiled = decode_geosite(raw)
                    .ok()
                    .and_then(|d| {
                        FgdFile::from_bytes(compile_fgd_v2_bytes(&[(code.to_string(), d)], &[]).0)
                            .ok()
                    })
                    .map(Arc::new);
                found.insert(code.to_string(), compiled);
                Ok(())
            });
        }
        for key in targets {
            let val = found.remove(key).flatten();
            let cell = OnceLock::new();
            let _ = cell.set(val);
            out.insert(key.clone(), Arc::new(cell));
        }
        out
    }
    fn prewarm_geoip_entries(&self, targets: &BTreeSet<String>) -> HashMap<String, DatCacheEntry> {
        let mut out = HashMap::with_capacity(targets.len());
        if targets.is_empty() {
            return out;
        }
        let mut found: HashMap<String, Option<Arc<FgdFile>>> =
            HashMap::with_capacity(targets.len());
        if self.geoip_path.exists() {
            self.dat_scan_count.fetch_add(1, Ordering::Relaxed);
            let _ = scan_dat_batch(&self.geoip_path, targets, |code, raw| {
                self.dat_compile_count.fetch_add(1, Ordering::Relaxed);
                let compiled = decode_geoip(raw)
                    .ok()
                    .and_then(|d| {
                        FgdFile::from_bytes(compile_fgd_v2_bytes(&[], &[(code.to_string(), d)]).0)
                            .ok()
                    })
                    .map(Arc::new);
                found.insert(code.to_string(), compiled);
                Ok(())
            });
        }
        for key in targets {
            let val = found.remove(key).flatten();
            let cell = OnceLock::new();
            let _ = cell.set(val);
            out.insert(key.clone(), Arc::new(cell));
        }
        out
    }
    fn rebuild_prewarmed_dat_caches(&self, fgd: Option<&FgdFile>) {
        let needed_gs: BTreeSet<String> = self
            .bound_geosite_codes
            .lock()
            .iter()
            .filter(|code| fgd.is_none_or(|f| f.resolve_geosite(code).is_none()))
            .take(DAT_CACHE_CAPACITY)
            .cloned()
            .collect();
        let needed_gi: BTreeSet<String> = self
            .bound_geoip_codes
            .lock()
            .iter()
            .filter(|code| fgd.is_none_or(|f| f.resolve_geoip(code).is_none()))
            .take(DAT_CACHE_CAPACITY)
            .cloned()
            .collect();
        let gs_entries = self.prewarm_geosite_entries(&needed_gs);
        let gi_entries = self.prewarm_geoip_entries(&needed_gi);
        self.geosite_cache
            .store(Arc::new(DatCacheTable::from_prewarmed(gs_entries)));
        self.geoip_cache
            .store(Arc::new(DatCacheTable::from_prewarmed(gi_entries)));
    }
    pub fn prewarm_bound_dat(&self) {
        let fgd = self.fgd.load_full();
        let fgd_ref = fgd.as_deref();

        let gs_table = self.geosite_cache.load_full();
        let missing_gs: BTreeSet<String> = {
            let existing = gs_table.entries.read();
            self.bound_geosite_codes
                .lock()
                .iter()
                .filter(|code| {
                    fgd_ref.is_none_or(|f| f.resolve_geosite(code).is_none())
                        && !existing.contains_key(code.as_str())
                })
                .take(DAT_CACHE_CAPACITY)
                .cloned()
                .collect()
        };
        if !missing_gs.is_empty() {
            let warmed = self.prewarm_geosite_entries(&missing_gs);
            let mut w = gs_table.entries.write();
            for (k, cell) in warmed {
                if w.len() >= DAT_CACHE_CAPACITY && !w.contains_key(&k) {
                    if let Some(ev) = w.keys().next().cloned() {
                        w.remove(&ev);
                    }
                }
                w.entry(k).or_insert(cell);
            }
        }

        let gi_table = self.geoip_cache.load_full();
        let missing_gi: BTreeSet<String> = {
            let existing = gi_table.entries.read();
            self.bound_geoip_codes
                .lock()
                .iter()
                .filter(|code| {
                    fgd_ref.is_none_or(|f| f.resolve_geoip(code).is_none())
                        && !existing.contains_key(code.as_str())
                })
                .take(DAT_CACHE_CAPACITY)
                .cloned()
                .collect()
        };
        if !missing_gi.is_empty() {
            let warmed = self.prewarm_geoip_entries(&missing_gi);
            let mut w = gi_table.entries.write();
            for (k, cell) in warmed {
                if w.len() >= DAT_CACHE_CAPACITY && !w.contains_key(&k) {
                    if let Some(ev) = w.keys().next().cloned() {
                        w.remove(&ev);
                    }
                }
                w.entry(k).or_insert(cell);
            }
        }
    }
    pub fn compile_and_activate_fgd(&self, output: Option<&Path>) -> Result<FgdCompileStats> {
        let _g = self.reload_lock.lock();
        let out = output
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.fgd_path.clone());
        if out != self.fgd_path {
            return compile_fgd_from_dat(&self.geoip_path, &self.geosite_path, &out);
        }
        let stage = out.with_extension("fgd.stage");
        let mut stats = compile_fgd_from_dat(&self.geoip_path, &self.geosite_path, &stage)?;
        let staged_file = FgdFile::from_bytes(std::fs::read(&stage)?)?;
        let mapped = self.replace_and_mount_fgd(&stage, staged_file)?;
        self.refresh_mmdbs_for_fgd(Some(&mapped));
        self.rebuild_prewarmed_dat_caches(Some(&mapped));
        stats.output_path = out.to_string_lossy().into_owned();
        Ok(stats)
    }
    pub fn reload_staged_or_active_fgd(&self) -> Result<FgdInspectReport> {
        let _g = self.reload_lock.lock();
        let w = &self.workdir;
        let (zst_s, fgd_s, asn_s) = (
            w.join("fletch.fgd.zst.stage"),
            w.join("fletch.fgd.stage"),
            w.join("ASN.mmdb.stage"),
        );
        if zst_s.exists() {
            fgd::unpack_fgd_zst(&zst_s, &fgd_s)?;
            let _ = std::fs::remove_file(&zst_s);
        }
        let staged = if fgd_s.exists() {
            let f = FgdFile::from_bytes(std::fs::read(&fgd_s)?)?;
            f.verify_checksum()?;
            Some(f)
        } else {
            None
        };
        let has_asn = asn_s.exists();
        let staged_asn_mem = if has_asn {
            let bytes = std::fs::read(&asn_s)?;
            let reader = Mmdb::from_source(MmapBuf::from_vec(bytes))
                .map_err(|_| anyhow!("invalid staged ASN.mmdb"))?;
            Some(Arc::new(reader))
        } else {
            None
        };
        if staged.is_none() && !self.fgd_path.exists() && !has_asn {
            bail!(
                "no fletch.fgd, fletch.fgd.stage, or ASN.mmdb.stage in {}",
                w.display()
            );
        }
        let pre = (staged.is_none() && self.fgd_path.exists())
            .then(|| FgdFile::open_mmap(&self.fgd_path))
            .transpose()?;
        if let Some(ref f) = pre {
            f.verify_checksum()?;
        }
        if let Some(mem_asn) = staged_asn_mem {
            // Swap in the owned in-memory reader and drain any old mmap before replacing on disk
            // so Windows file replacement succeeds with zero stall or None gap for concurrent readers.
            self.asn_mmdb.swap_and_drain(Some(mem_asn), true);
            if let Err(e) = crate::common::atomic_replace_file(&asn_s, &w.join("ASN.mmdb")) {
                let restored = load_mmdb_pair(w, "ASN.mmdb", "GeoLite2-ASN.mmdb");
                self.asn_mmdb.swap_and_drain(restored, true);
                return Err(e.into());
            }
        }
        let rep = if let Some(staged_file) = staged {
            self.replace_and_mount_fgd(&fgd_s, staged_file)?.inspect()
        } else if let Some(file) = pre {
            let arc = Arc::new(file.with_generation(self.alloc_gen()));
            let r = arc.inspect();
            self.fgd.store(Some(arc));
            r
        } else {
            FgdInspectReport {
                crc32_ok: true,
                has_asn: true,
                ..Default::default()
            }
        };
        let active_fgd = self.fgd.load_full();
        self.refresh_mmdbs_for_fgd(active_fgd.as_deref());
        self.rebuild_prewarmed_dat_caches(active_fgd.as_deref());
        crate::klog_info!(
            "Hot-reloaded FGD v{} (gs={}, gi={}, {}B, asn={has_asn})",
            rep.format_version,
            rep.geosite_categories,
            rep.geoip_categories,
            rep.file_size
        );
        Ok(rep)
    }
    pub fn bind_geosite_into(&self, code: &str, b: &CachedGeoSiteBinding) {
        let t = code.trim();
        if !t.is_empty() {
            let full = t.to_ascii_lowercase();
            let base = full.split('@').next().unwrap_or("").trim();
            if !base.is_empty() {
                self.bound_geosite_codes.lock().insert(base.to_string());
            }
            if let Some(f) = &*self.fgd.load() {
                b.store(f.generation, f.resolve_geosite(t));
            }
        }
    }
    pub fn bind_geoip_into(&self, code: &str, b: &CachedGeoIpBinding) {
        let t = code.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("PRIVATE") {
            return;
        }
        self.bound_geoip_codes.lock().insert(t.to_ascii_lowercase());
        if let Some(f) = &*self.fgd.load() {
            let i = f.resolve_geoip(t).map_or(MISSING, |h| h.entry_idx);
            b.0.store(pack_gi(f.generation, i), Ordering::Release);
        }
    }
    #[inline]
    pub fn match_geosite_bound(&self, code: &str, dom: &str, b: &CachedGeoSiteBinding) -> bool {
        if dom.is_empty() {
            return false;
        }
        if let Some(f) = &*self.fgd.load() {
            if let Some(h) = b.resolve(f, code) {
                return f.match_geosite_handle(h, dom);
            }
        }
        self.match_geosite_legacy(code, dom)
    }
    #[inline]
    pub fn match_geoip_bound(
        &self,
        c: &str,
        priv_f: bool,
        ip: IpAddr,
        b: &CachedGeoIpBinding,
    ) -> bool {
        if priv_f {
            return is_private_ip(ip);
        }
        if let Some(f) = &*self.fgd.load() {
            let idx = resolve_packed(&b.0, f.generation, || {
                f.resolve_geoip(c).map(|h| h.entry_idx)
            });
            if let Some(entry_idx) = idx {
                return f.match_geoip_handle(FgdGeoIpHandle { entry_idx }, ip);
            }
        }
        self.match_geoip_legacy(c, ip)
    }
    pub fn match_geosite(&self, code: &str, domain: &str) -> bool {
        let t = code.trim();
        if t.is_empty() {
            return false;
        }
        if let Some(f) = &*self.fgd.load() {
            if let Some(hit) = f.match_geosite(t, domain) {
                return hit;
            }
        }
        self.match_geosite_legacy(t, domain)
    }
    fn init_dat_cell(
        &self,
        cell: &OnceLock<Option<Arc<FgdFile>>>,
        path: &Path,
        key: &str,
        build: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Option<Arc<FgdFile>> {
        if let Some(cached) = cell.get() {
            return cached.clone();
        }
        run_blocking_if_multithread(|| {
            cell.get_or_init(|| {
                let mut loaded = None;
                if path.exists() {
                    self.dat_scan_count.fetch_add(1, Ordering::Relaxed);
                    let mut f = Some(build);
                    let _ = scan_dat(path, Some(key), |_, raw| {
                        if let Some(b) = f.take() {
                            self.dat_compile_count.fetch_add(1, Ordering::Relaxed);
                            loaded = FgdFile::from_bytes(b(raw)?).ok().map(Arc::new);
                        }
                        Ok(())
                    });
                }
                loaded
            })
            .clone()
        })
    }
    fn load_dat_cached(
        &self,
        cache: &ArcSwap<DatCacheTable>,
        path: &Path,
        key: &str,
        build: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Option<Arc<FgdFile>> {
        let table = cache.load();
        if let Some(cell) = table.entries.read().get(key).cloned() {
            return self.init_dat_cell(&cell, path, key, build);
        }
        let cell = {
            let mut w = table.entries.write();
            if let Some(existing) = w.get(key) {
                Arc::clone(existing)
            } else {
                if w.len() >= DAT_CACHE_CAPACITY {
                    if let Some(ev) = w.keys().next().cloned() {
                        w.remove(&ev);
                    }
                }
                let entry = Arc::new(OnceLock::new());
                w.insert(key.into(), Arc::clone(&entry));
                entry
            }
        };
        self.init_dat_cell(&cell, path, key, build)
    }
    fn match_geosite_legacy(&self, code: &str, domain: &str) -> bool {
        let full = code.trim().to_ascii_lowercase();
        let base = full.split('@').next().unwrap_or("").trim();
        if base.is_empty() {
            return false;
        }
        self.load_dat_cached(&self.geosite_cache, &self.geosite_path, base, |raw| {
            Ok(compile_fgd_v2_bytes(&[(base.into(), decode_geosite(raw)?)], &[]).0)
        })
        .and_then(|f| f.match_geosite(&full, domain))
        .unwrap_or(false)
    }
    pub fn match_geoip(&self, code: &str, ip: IpAddr) -> bool {
        let t = code.trim();
        if t.is_empty() {
            return false;
        }
        if t.eq_ignore_ascii_case("PRIVATE") {
            return is_private_ip(ip);
        }
        if let Some(f) = &*self.fgd.load() {
            if let Some(hit) = f.match_geoip(t, ip) {
                return hit;
            }
        }
        self.match_geoip_legacy(t, ip)
    }
    fn match_geoip_legacy(&self, code: &str, ip: IpAddr) -> bool {
        let key = code.trim().to_ascii_lowercase();
        if key.is_empty() {
            return false;
        }
        if let Some(res) = self
            .load_dat_cached(&self.geoip_cache, &self.geoip_path, &key, |raw| {
                Ok(compile_fgd_v2_bytes(&[], &[(key.clone(), decode_geoip(raw)?)]).0)
            })
            .and_then(|f| f.match_geoip(&key, ip))
        {
            return res;
        }
        self.get_mmdb(
            &self.country_mmdb,
            "country.mmdb",
            "Country.mmdb",
            "country.mmdb",
        )
        .is_some_and(|r| {
            r.lookup(normalize_ip(ip))
                .and_then(|res| res.decode::<maxminddb::geoip2::Country>())
                .ok()
                .flatten()
                .and_then(|c| c.country.iso_code)
                .is_some_and(|i| i.eq_ignore_ascii_case(&key))
        })
    }
    pub fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
        if let Some(f) = &*self.fgd.load() {
            if f.has_asn() {
                return f.lookup_asn(ip);
            }
        }
        let r = self.get_mmdb(&self.asn_mmdb, "ASN.mmdb", "GeoLite2-ASN.mmdb", "ASN.mmdb")?;
        mmdb_lookup_asn(&r, ip)
    }
}
pub(crate) fn mmdb_lookup_asn(r: &Mmdb, ip: IpAddr) -> Option<u32> {
    r.lookup(normalize_ip(ip))
        .and_then(|res| res.decode::<maxminddb::geoip2::Asn>())
        .ok()
        .flatten()
        .and_then(|a| a.autonomous_system_number)
}
fn load_mmdb(p: &Path) -> Option<Mmdb> {
    p.exists()
        .then(|| {
            MmapBuf::open(p)
                .ok()
                .and_then(|b| Mmdb::from_source(b).ok())
        })
        .flatten()
}
fn load_mmdb_pair(workdir: &Path, a: &str, b: &str) -> Option<Arc<Mmdb>> {
    load_mmdb(&workdir.join(a))
        .or_else(|| load_mmdb(&workdir.join(b)))
        .map(Arc::new)
}
fn is_non_global_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 0
        || v4.is_private()
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || v4.is_loopback()
        || v4.is_link_local()
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || v4.is_documentation()
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || v4.is_multicast()
        || o[0] >= 240
}
pub fn is_private_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => is_non_global_v4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            match s {
                // ::/96 (covers ::/128, ::1/128, and deprecated IPv4-compatible ::a.b.c.d)
                [0, 0, 0, 0, 0, 0, _, _] => true,
                // ::ffff:0:0:0/96 (SIIT IPv4-translated)
                [0, 0, 0, 0, 0xffff, 0, _, _] => true,
                // 64:ff9b::/96 (well-known NAT64): inspect embedded IPv4 in last 32 bits
                [0x0064, 0xff9b, 0, 0, 0, 0, hi, lo] => {
                    is_non_global_v4(Ipv4Addr::from(((hi as u32) << 16) | (lo as u32)))
                }
                // 64:ff9b:1::/48 (local-use NAT64)
                [0x0064, 0xff9b, 0x0001, ..] => true,
                // 100::/64 (Discard-Only)
                [0x0100, 0, 0, 0, ..] => true,
                // 2001::/32 (Teredo)
                [0x2001, 0, ..] => true,
                // 2001:2::/48 (Benchmarking)
                [0x2001, 0x0002, 0, ..] => true,
                // 2001:db8::/32 (Documentation)
                [0x2001, 0x0db8, ..] => true,
                // 2002::/16 (6to4): inspect embedded IPv4 in segments 1 and 2
                [0x2002, hi, lo, ..] => {
                    is_non_global_v4(Ipv4Addr::from(((hi as u32) << 16) | (lo as u32)))
                }
                _ => {
                    v6.is_multicast()
                        || (s[0] & 0xfe00) == 0xfc00
                        || (s[0] & 0xffc0) == 0xfe80
                        || (s[0] & 0xffc0) == 0xfec0
                }
            }
        }
    }
}
fn collect_dat<T>(p: &Path, dec: fn(&[u8]) -> Result<T>) -> Result<Vec<(String, T)>> {
    let mut out = vec![];
    if p.exists() {
        scan_dat(p, None, |code, raw| {
            let k = code.trim().to_ascii_lowercase();
            if !k.is_empty() {
                out.push((k, dec(raw)?));
            }
            Ok(())
        })?;
    }
    Ok(out)
}
pub fn compile_fgd_from_dat(gi_p: &Path, gs_p: &Path, out_p: &Path) -> Result<FgdCompileStats> {
    let start = Instant::now();
    let (gs, gi) = (
        collect_dat(gs_p, decode_geosite)?,
        collect_dat(gi_p, decode_geoip)?,
    );
    if gs.is_empty() && gi.is_empty() {
        bail!("no geodata .dat inputs found");
    }
    let (bytes, total_domain_rules, total_ip_ranges) = compile_fgd_v2_bytes(&gs, &gi);
    FgdCompileStats::write_and_finish(
        out_p,
        &bytes,
        gs.len(),
        gi.len(),
        total_domain_rules,
        total_ip_ranges,
        0,
        start,
    )
}
fn rd_varint(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let (mut val, mut sh) = (0u64, 0u32);
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << sh;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        sh += 7;
        if sh >= 64 {
            bail!("varint ov");
        }
    }
    bail!("EOF reading varint")
}
fn pb_slice<'a>(buf: &'a [u8], pos: &mut usize, n: u64) -> Result<&'a [u8]> {
    let len = usize::try_from(n).map_err(|_| anyhow!("pb len ov"))?;
    let end = pos
        .checked_add(len)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| anyhow!("pb EOF"))?;
    let s = &buf[*pos..end];
    *pos = end;
    Ok(s)
}
fn pb_bytes<'a>(b: &'a [u8], p: &mut usize) -> Result<&'a [u8]> {
    let l = rd_varint(b, p)?;
    pb_slice(b, p, l)
}
fn skip_pb(b: &[u8], p: &mut usize, w: u64) -> Result<()> {
    match w {
        0 => {
            rd_varint(b, p)?;
        }
        1 => {
            pb_slice(b, p, 8)?;
        }
        2 => {
            pb_bytes(b, p)?;
        }
        5 => {
            pb_slice(b, p, 4)?;
        }
        _ => bail!("unsupported pb wire {w}"),
    }
    Ok(())
}
fn pb_field1<'a>(buf: &'a [u8]) -> Result<Option<std::borrow::Cow<'a, str>>> {
    let mut pos = 0;
    while pos < buf.len() {
        let tag = rd_varint(buf, &mut pos)?;
        if tag == 0x0a {
            return Ok(Some(String::from_utf8_lossy(pb_bytes(buf, &mut pos)?)));
        }
        skip_pb(buf, &mut pos, tag & 7)?;
    }
    Ok(None)
}
fn scan_dat(
    p: &Path,
    flt: Option<&str>,
    mut cb: impl FnMut(&str, &[u8]) -> Result<()>,
) -> Result<()> {
    if std::fs::metadata(p)?.len() == 0 {
        return Ok(());
    }
    let (mapped, mut pos) = (MmapBuf::open(p)?, 0usize);
    let data = mapped.as_slice();
    while pos < data.len() {
        if data[pos] != 0x0a {
            bail!("invalid geodata tag 0x{:02x}", data[pos]);
        }
        pos += 1;
        let len = rd_varint(data, &mut pos)?;
        if len > 64 << 20 {
            bail!("entry too large: {len}");
        }
        let entry = pb_slice(data, &mut pos, len)?;
        if let Some(code) = pb_field1(entry)? {
            match flt {
                Some(t) if code.eq_ignore_ascii_case(t) => {
                    cb(&code, entry)?;
                    return Ok(());
                }
                Some(_) => {}
                None => cb(&code, entry)?,
            }
        }
    }
    Ok(())
}
fn scan_dat_batch(
    p: &Path,
    targets: &BTreeSet<String>,
    mut cb: impl FnMut(&str, &[u8]) -> Result<()>,
) -> Result<()> {
    if targets.is_empty() || std::fs::metadata(p)?.len() == 0 {
        return Ok(());
    }
    let mut remaining: HashSet<&str> = targets.iter().map(String::as_str).collect();
    let (mapped, mut pos) = (MmapBuf::open(p)?, 0usize);
    let data = mapped.as_slice();
    while pos < data.len() {
        if data[pos] != 0x0a {
            bail!("invalid geodata tag 0x{:02x}", data[pos]);
        }
        pos += 1;
        let len = rd_varint(data, &mut pos)?;
        if len > 64 << 20 {
            bail!("entry too large: {len}");
        }
        let entry = pb_slice(data, &mut pos, len)?;
        if let Some(code) = pb_field1(entry)? {
            let low = code.trim().to_ascii_lowercase();
            if remaining.remove(low.as_str()) {
                cb(&low, entry)?;
                if remaining.is_empty() {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}
fn decode_geoip(buf: &[u8]) -> Result<FgdGeoIpInput> {
    let (mut pos, mut cidrs, mut rev) = (0, vec![], false);
    while pos < buf.len() {
        let tag = rd_varint(buf, &mut pos)?;
        match (tag >> 3, tag & 7) {
            (2, 2) => {
                let (cb, mut cp, mut ip_b, mut pfx) = (pb_bytes(buf, &mut pos)?, 0, &[][..], 0u64);
                while cp < cb.len() {
                    let ct = rd_varint(cb, &mut cp)?;
                    match (ct >> 3, ct & 7) {
                        (1, 2) => ip_b = pb_bytes(cb, &mut cp)?,
                        (2, 0) => pfx = rd_varint(cb, &mut cp)?,
                        _ => skip_pb(cb, &mut cp, ct & 7)?,
                    }
                }
                if let (Ok(a), true) = (<[u8; 4]>::try_from(ip_b), pfx <= 32) {
                    if let Ok(n) = Ipv4Net::new(Ipv4Addr::from(a), pfx as u8) {
                        cidrs.push(IpNet::V4(n));
                    }
                } else if let (Ok(a), true) = (<[u8; 16]>::try_from(ip_b), pfx <= 128) {
                    if let Ok(n) = Ipv6Net::new(Ipv6Addr::from(a), pfx as u8) {
                        cidrs.push(IpNet::V6(n));
                    }
                }
            }
            (3, 0) => rev = rd_varint(buf, &mut pos)? != 0,
            _ => skip_pb(buf, &mut pos, tag & 7)?,
        }
    }
    Ok(FgdGeoIpInput::from_cidrs(&cidrs, rev))
}
fn decode_geosite(buf: &[u8]) -> Result<FgdGeoSiteV2Input> {
    let (mut items, mut distinct, mut pos) = (vec![], BTreeSet::new(), 0);
    while pos < buf.len() {
        let tag = rd_varint(buf, &mut pos)?;
        if tag == 0x12 {
            let (db, mut dp, mut dt) = (pb_bytes(buf, &mut pos)?, 0, 0u64);
            let (mut val, mut at) = (String::new(), vec![]);
            while dp < db.len() {
                let t = rd_varint(db, &mut dp)?;
                match (t >> 3, t & 7) {
                    (1, 0) => dt = rd_varint(db, &mut dp)?,
                    (2, 2) => val = String::from_utf8_lossy(pb_bytes(db, &mut dp)?).into_owned(),
                    (3, 2) => {
                        if let Some(k) = pb_field1(pb_bytes(db, &mut dp)?)? {
                            let low = k.to_ascii_lowercase();
                            distinct.insert(low.clone());
                            at.push(low);
                        }
                    }
                    _ => skip_pb(db, &mut dp, t & 7)?,
                }
            }
            if !val.is_empty() {
                items.push((
                    dt,
                    if dt == 1 {
                        val
                    } else {
                        val.to_ascii_lowercase()
                    },
                    at,
                ));
            }
        } else {
            skip_pb(buf, &mut pos, tag & 7)?;
        }
    }
    let mut out = FgdGeoSiteV2Input::with_attrs(distinct);
    for (dt, value, at) in items {
        let e = FgdGeoSiteV2Entry {
            value,
            attr_mask: out.attr_mask(&at),
        };
        match dt {
            0 => out.keywords.push(e),
            1 => out.regexes.push(e),
            2 => out.suffixes.push(e),
            3 => out.full.push(e),
            _ => {}
        }
    }
    Ok(out)
}
