pub mod fgd;
pub mod raw_compile;
pub use raw_compile::{compile_fgd_from_raw, verify_asn_mmdb, RawBuildOptions};

use anyhow::{anyhow, bail, Result};
use arc_swap::ArcSwapOption;
use fgd::{
    compile_fgd_v2_bytes, drain_arc, normalize_ip, FgdCompileStats, FgdFile, FgdGeoIpHandle,
    FgdGeoIpInput, FgdGeoSiteHandle, FgdGeoSiteV2Entry, FgdGeoSiteV2Input, FgdInspectReport, MmapBuf,
};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use parking_lot::{Mutex, RwLock};
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

const MISSING_HANDLE: u32 = u32::MAX;
const MAX_GEODATA_ENTRY_LEN: u64 = 64 * 1024 * 1024;

#[inline] fn pack_gen_idx(gen: u32, idx: u32) -> u64 { ((gen as u64) << 32) | (idx as u64) }
#[inline] fn resolve_packed(slot: &AtomicU64, gen: u32, f: impl FnOnce() -> Option<u32>) -> Option<u32> {
    let p = slot.load(Ordering::Acquire);
    let idx = if (p >> 32) as u32 == gen { p as u32 } else {
        let i = f().unwrap_or(MISSING_HANDLE);
        slot.store(pack_gen_idx(gen, i), Ordering::Release);
        i
    };
    (idx != MISSING_HANDLE).then_some(idx)
}

#[derive(Default)]
pub struct CachedGeoIpBinding(AtomicU64);
impl fmt::Debug for CachedGeoIpBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CachedGeoIpBinding").field(&self.0.load(Ordering::Relaxed)).finish()
    }
}

#[derive(Debug, Clone, Copy)]
struct AttrGeoSiteHandle { gen: u32, handle: Option<FgdGeoSiteHandle> }
pub struct CachedGeoSiteBinding { packed: AtomicU64, attr: Option<ArcSwapOption<AttrGeoSiteHandle>> }
impl CachedGeoSiteBinding {
    pub fn new(has_attr: bool) -> Self {
        Self { packed: AtomicU64::new(0), attr: has_attr.then(ArcSwapOption::empty) }
    }
}
impl Default for CachedGeoSiteBinding { fn default() -> Self { Self::new(false) } }
impl fmt::Debug for CachedGeoSiteBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CachedGeoSiteBinding").field(&self.packed.load(Ordering::Relaxed)).finish()
    }
}

enum LazyMmdbState { Unloaded, Loaded(Option<Arc<maxminddb::Reader<MmapBuf>>>) }

pub struct GeoDatabase {
    workdir: PathBuf, fgd_path: PathBuf,
    fgd: ArcSwapOption<FgdFile>, reload_lock: Mutex<()>, next_fgd_gen: AtomicU32,
    geoip_path: PathBuf, geosite_path: PathBuf,
    country_mmdb: RwLock<LazyMmdbState>, asn_mmdb: RwLock<LazyMmdbState>,
    geosite_cache: RwLock<HashMap<String, Option<Arc<FgdFile>>>>,
    geoip_cache: RwLock<HashMap<String, Option<Arc<FgdFile>>>>,
}

impl GeoDatabase {
    pub fn open(workdir: &Path) -> Self {
        let fgd_path = workdir.join("fletch.fgd");
        let fgd = fgd_path.exists().then(|| match FgdFile::open_mmap(&fgd_path) {
            Ok(f) => {
                crate::klog_info!(
                    "Mounted Fletch GeoData v{} mmap: {} (geosite={}, geoip={}, size={}B)",
                    f.version(), fgd_path.display(), f.geosite_count(), f.geoip_count(), f.file_size()
                );
                Some(Arc::new(f.with_generation(1)))
            }
            Err(e) => {
                crate::klog_warn!("Ignoring invalid fletch.fgd ({}): {e:#}", fgd_path.display());
                None
            }
        }).flatten();
        Self {
            workdir: workdir.to_path_buf(), fgd_path, fgd: ArcSwapOption::new(fgd),
            reload_lock: Mutex::new(()), next_fgd_gen: AtomicU32::new(2),
            geoip_path: workdir.join("geoip.dat"), geosite_path: workdir.join("geosite.dat"),
            country_mmdb: RwLock::new(LazyMmdbState::Unloaded),
            asn_mmdb: RwLock::new(LazyMmdbState::Unloaded),
            geosite_cache: RwLock::new(HashMap::new()), geoip_cache: RwLock::new(HashMap::new()),
        }
    }
    pub fn workdir(&self) -> &Path { &self.workdir }
    pub fn fgd_generation(&self) -> u64 {
        match &*self.fgd.load() { Some(f) => f.generation as u64, None => 0 }
    }
    pub fn has_country_mmdb_loaded(&self) -> bool {
        matches!(*self.country_mmdb.read(), LazyMmdbState::Loaded(Some(_)))
    }
    pub fn has_asn_mmdb_loaded(&self) -> bool {
        matches!(*self.asn_mmdb.read(), LazyMmdbState::Loaded(Some(_)))
    }
    pub fn backend_asn_info(&self) -> (bool, u64) {
        match &*self.fgd.load() { Some(f) => (f.has_asn(), f.asn_range_count()), None => (false, 0) }
    }
    fn get_or_load_mmdb(
        slot: &RwLock<LazyMmdbState>, paths: [PathBuf; 2], label: &str,
    ) -> Option<Arc<maxminddb::Reader<MmapBuf>>> {
        if let LazyMmdbState::Loaded(ref r) = *slot.read() { return r.clone(); }
        let mut wg = slot.write();
        if let LazyMmdbState::Loaded(ref r) = *wg { return r.clone(); }
        let loaded = load_mmdb_mmap(&paths[0]).or_else(|| load_mmdb_mmap(&paths[1])).map(Arc::new);
        if loaded.is_some() { crate::klog_info!("Dynamically mounted {label} (mmap)"); }
        *wg = LazyMmdbState::Loaded(loaded.clone());
        loaded
    }
    pub fn backend_info(&self) -> (&'static str, usize, usize) {
        if let Some(f) = &*self.fgd.load() {
            return (if f.is_mmap() { "fgd-mmap" } else { "fgd-mem" }, f.geosite_count(), f.geoip_count());
        }
        if self.geosite_path.exists() || self.geoip_path.exists() { return ("dat-lazy", 0, 0); }
        if self.has_country_mmdb_loaded()
            || self.workdir.join("country.mmdb").exists()
            || self.workdir.join("Country.mmdb").exists()
        { return ("mmdb", 0, 0); }
        ("none", 0, 0)
    }
    fn alloc_gen(&self) -> u32 {
        let g = self.next_fgd_gen.fetch_add(1, Ordering::AcqRel);
        if g == 0 { self.next_fgd_gen.fetch_add(1, Ordering::AcqRel) } else { g }
    }
    fn replace_and_mount_fgd(&self, stage: &Path, bytes: Vec<u8>) -> Result<Arc<FgdFile>> {
        if let Some(old) = self.fgd.swap(None) { drain_arc(old); }
        let file = match crate::common::atomic_replace_file(stage, &self.fgd_path)
            .ok().and_then(|_| FgdFile::open_mmap(&self.fgd_path).ok())
        {
            Some(m) => m,
            None => { let _ = std::fs::remove_file(stage); FgdFile::from_bytes(bytes)? }
        };
        let arc = Arc::new(file.with_generation(self.alloc_gen()));
        self.fgd.store(Some(arc.clone()));
        Ok(arc)
    }
    fn clear_legacy_caches(&self, has_geoip: bool) {
        self.geosite_cache.write().clear();
        self.geoip_cache.write().clear();
        if has_geoip { *self.country_mmdb.write() = LazyMmdbState::Unloaded; }
    }

    pub fn compile_and_activate_fgd(&self, output: Option<&Path>) -> Result<FgdCompileStats> {
        let _guard = self.reload_lock.lock();
        let out_path = output.map_or_else(|| self.fgd_path.clone(), Path::to_path_buf);
        if out_path != self.fgd_path {
            return compile_fgd_from_dat(&self.geoip_path, &self.geosite_path, &out_path);
        }
        let stage = out_path.with_extension("fgd.stage");
        let mut stats = compile_fgd_from_dat(&self.geoip_path, &self.geosite_path, &stage)?;
        let staged_bytes = std::fs::read(&stage)?;
        let _ = FgdFile::from_bytes(staged_bytes.clone())?;
        let mapped = self.replace_and_mount_fgd(&stage, staged_bytes)?;
        self.clear_legacy_caches(mapped.geoip_count() > 0);
        stats.output_path = out_path.to_string_lossy().into_owned();
        Ok(stats)
    }

    pub fn reload_staged_or_active_fgd(&self) -> Result<FgdInspectReport> {
        let _guard = self.reload_lock.lock();
        let (zst_stage, fgd_stage, asn_stage) = (
            self.workdir.join("fletch.fgd.zst.stage"),
            self.workdir.join("fletch.fgd.stage"),
            self.workdir.join("ASN.mmdb.stage"),
        );
        if zst_stage.exists() {
            fgd::unpack_fgd_zst(&zst_stage, &fgd_stage)?;
            let _ = std::fs::remove_file(&zst_stage);
        }
        let staged_bytes = if fgd_stage.exists() {
            let b = std::fs::read(&fgd_stage)?;
            FgdFile::from_bytes(b.clone())?.verify_checksum()?;
            Some(b)
        } else { None };
        let has_asn = asn_stage.exists();
        if has_asn && load_mmdb_mmap(&asn_stage).is_none() {
            bail!("invalid staged ASN.mmdb at {}", asn_stage.display());
        }
        if staged_bytes.is_none() && !self.fgd_path.exists() && !has_asn {
            bail!("no fletch.fgd, fletch.fgd.stage, or ASN.mmdb.stage in {}", self.workdir.display());
        }
        let preopened = (staged_bytes.is_none() && self.fgd_path.exists())
            .then(|| FgdFile::open_mmap(&self.fgd_path)).transpose()?;
        if has_asn {
            let old = std::mem::replace(&mut *self.asn_mmdb.write(), LazyMmdbState::Unloaded);
            if let LazyMmdbState::Loaded(Some(a)) = old { drain_arc(a); }
            crate::common::atomic_replace_file(&asn_stage, &self.workdir.join("ASN.mmdb"))?;
        }
        let report = if let Some(bytes) = staged_bytes {
            self.replace_and_mount_fgd(&fgd_stage, bytes)?.inspect()
        } else if let Some(file) = preopened {
            let arc = Arc::new(file.with_generation(self.alloc_gen()));
            let rep = arc.inspect();
            self.fgd.store(Some(arc));
            rep
        } else {
            FgdInspectReport {
                format_version: 0, file_size: 0, is_mmap: false, crc32_ok: true, build_unix_sec: 0,
                geosite_categories: 0, geoip_categories: 0, has_asn: true, asn_ranges: 0,
                sample_geosites: Vec::new(), sample_geoips: Vec::new(),
            }
        };
        self.clear_legacy_caches(report.geoip_categories > 0);
        crate::klog_info!(
            "Hot-reloaded FGD v{} (gs={}, gi={}, {}B, asn={})", report.format_version,
            report.geosite_categories, report.geoip_categories, report.file_size, has_asn
        );
        Ok(report)
    }

    pub fn bind_geosite_into(&self, code: &str, binding: &CachedGeoSiteBinding) {
        let trimmed = code.trim();
        if trimmed.is_empty() { return; }
        if let Some(f) = &*self.fgd.load() {
            let handle = f.resolve_geosite(trimmed);
            if let Some(ref attr) = binding.attr {
                attr.store(Some(Arc::new(AttrGeoSiteHandle { gen: f.generation, handle })));
            } else {
                let idx = handle.map_or(MISSING_HANDLE, |h| h.entry_idx);
                binding.packed.store(pack_gen_idx(f.generation, idx), Ordering::Release);
            }
        }
    }
    pub fn bind_geoip_into(&self, code: &str, binding: &CachedGeoIpBinding) {
        let trimmed = code.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("PRIVATE") { return; }
        if let Some(f) = &*self.fgd.load() {
            let idx = f.resolve_geoip(trimmed).map_or(MISSING_HANDLE, |h| h.entry_idx);
            binding.0.store(pack_gen_idx(f.generation, idx), Ordering::Release);
        }
    }

    #[inline]
    pub fn match_geosite_bound(&self, code: &str, domain_lower: &str, b: &CachedGeoSiteBinding) -> bool {
        if domain_lower.is_empty() { return false; }
        if let Some(f) = &*self.fgd.load() {
            let gen = f.generation;
            let handle = if let Some(ref attr) = b.attr {
                match &*attr.load() {
                    Some(c) if c.gen == gen => c.handle,
                    _ => {
                        let h = f.resolve_geosite(code);
                        attr.store(Some(Arc::new(AttrGeoSiteHandle { gen, handle: h })));
                        h
                    }
                }
            } else {
                resolve_packed(&b.packed, gen, || f.resolve_geosite(code).map(|h| h.entry_idx))
                    .map(|idx| FgdGeoSiteHandle { entry_idx: idx, req_pos: 0, req_neg: 0, always_false: false })
            };
            if let Some(h) = handle { return f.match_geosite_handle(h, domain_lower); }
        }
        self.match_geosite_legacy(code, domain_lower)
    }

    #[inline]
    pub fn match_geoip_bound(&self, code: &str, is_priv: bool, ip: IpAddr, b: &CachedGeoIpBinding) -> bool {
        if is_priv { return is_private_ip(ip); }
        if let Some(f) = &*self.fgd.load() {
            let hit = resolve_packed(&b.0, f.generation, || f.resolve_geoip(code).map(|h| h.entry_idx));
            if let Some(idx) = hit { return f.match_geoip_handle(FgdGeoIpHandle { entry_idx: idx }, ip); }
        }
        self.match_geoip_legacy(code, ip)
    }

    pub fn match_geosite(&self, code: &str, domain: &str) -> bool {
        let trimmed = code.trim();
        if trimmed.is_empty() { return false; }
        if let Some(f) = &*self.fgd.load() {
            if let Some(hit) = f.match_geosite(trimmed, domain) { return hit; }
        }
        self.match_geosite_legacy(trimmed, domain)
    }

    fn load_dat_cached(
        cache: &RwLock<HashMap<String, Option<Arc<FgdFile>>>>, path: &Path, key: &str,
        build: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Option<Arc<FgdFile>> {
        if let Some(c) = cache.read().get(key) { return c.clone(); }
        let mut loaded = None;
        if path.exists() {
            let mut build_opt = Some(build);
            let _ = scan_dat_entries(path, Some(key), |_, raw| {
                if let Some(b) = build_opt.take() { loaded = FgdFile::from_bytes(b(raw)?).ok().map(Arc::new); }
                Ok(())
            });
        }
        cache.write().insert(key.into(), loaded.clone());
        loaded
    }

    fn match_geosite_legacy(&self, code: &str, domain: &str) -> bool {
        let full = code.trim().to_ascii_lowercase();
        let base = full.split('@').next().unwrap_or("").trim();
        if base.is_empty() { return false; }
        Self::load_dat_cached(&self.geosite_cache, &self.geosite_path, base, |raw| {
            let (items, attrs) = parse_geosite_items(raw)?;
            Ok(compile_fgd_v2_bytes(&[(base.into(), items_to_geosite_v2_input(&items, &attrs))], &[]).0)
        }).and_then(|f| f.match_geosite(&full, domain)).unwrap_or(false)
    }

    pub fn match_geoip(&self, code: &str, ip: IpAddr) -> bool {
        let trimmed = code.trim();
        if trimmed.is_empty() { return false; }
        if trimmed.eq_ignore_ascii_case("PRIVATE") { return is_private_ip(ip); }
        if let Some(f) = &*self.fgd.load() {
            if let Some(hit) = f.match_geoip(trimmed, ip) { return hit; }
        }
        self.match_geoip_legacy(trimmed, ip)
    }

    fn match_geoip_legacy(&self, code: &str, ip: IpAddr) -> bool {
        let key = code.trim().to_ascii_lowercase();
        if key.is_empty() { return false; }
        if self.geoip_path.exists() {
            let hit = Self::load_dat_cached(&self.geoip_cache, &self.geoip_path, &key, |raw| {
                Ok(compile_fgd_v2_bytes(&[], &[(key.clone(), decode_geoip_to_fgd_input(raw)?)]).0)
            }).and_then(|f| f.match_geoip(&key, ip));
            if let Some(res) = hit { return res; }
        }
        let reader = Self::get_or_load_mmdb(
            &self.country_mmdb,
            [self.workdir.join("country.mmdb"), self.workdir.join("Country.mmdb")],
            "fallback country.mmdb",
        );
        reader.is_some_and(|r| {
            r.lookup::<maxminddb::geoip2::Country>(normalize_ip(ip)).ok()
                .and_then(|c| c.country.and_then(|x| x.iso_code))
                .is_some_and(|iso| iso.eq_ignore_ascii_case(&key))
        })
    }

    pub fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
        if let Some(f) = &*self.fgd.load() { if f.has_asn() { return f.lookup_asn(ip); } }
        let reader = Self::get_or_load_mmdb(
            &self.asn_mmdb,
            [self.workdir.join("ASN.mmdb"), self.workdir.join("GeoLite2-ASN.mmdb")],
            "ASN.mmdb",
        )?;
        reader.lookup::<maxminddb::geoip2::Asn>(normalize_ip(ip)).ok()?.autonomous_system_number
    }
}

fn load_mmdb_mmap(path: &Path) -> Option<maxminddb::Reader<MmapBuf>> {
    if !path.exists() { return None; }
    maxminddb::Reader::from_source(MmapBuf::open(path).ok()?).ok()
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_broadcast()
            || v4.is_unspecified() || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified()
            || (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

// ==================== `.dat` -> `.fgd v2` Compiler & Zero-Copy Protobuf Scanner ====================

pub fn compile_fgd_from_dat(
    geoip_path: &Path, geosite_path: &Path, output_path: &Path,
) -> Result<FgdCompileStats> {
    let start = Instant::now();
    let (mut geosites, mut geoips) = (Vec::new(), Vec::new());
    if geosite_path.exists() {
        scan_dat_entries(geosite_path, None, |code, raw| {
            let base = code.trim().to_ascii_lowercase();
            if !base.is_empty() {
                let (items, attrs) = parse_geosite_items(raw)?;
                geosites.push((base, items_to_geosite_v2_input(&items, &attrs)));
            }
            Ok(())
        })?;
    }
    if geoip_path.exists() {
        scan_dat_entries(geoip_path, None, |code, raw| {
            let key = code.trim().to_ascii_lowercase();
            if !key.is_empty() { geoips.push((key, decode_geoip_to_fgd_input(raw)?)); }
            Ok(())
        })?;
    }
    if geosites.is_empty() && geoips.is_empty() {
        bail!("no geodata inputs found ({} / {})", geosite_path.display(), geoip_path.display());
    }
    let (gs_cnt, gi_cnt) = (geosites.len(), geoips.len());
    let (bytes, total_domain_rules, total_ip_ranges) = compile_fgd_v2_bytes(&geosites, &geoips);
    crate::common::write_bytes_atomic(output_path, &bytes)?;
    Ok(FgdCompileStats {
        output_path: output_path.to_string_lossy().into_owned(), file_size: bytes.len() as u64,
        geosite_categories: gs_cnt, geoip_categories: gi_cnt, total_domain_rules, total_ip_ranges,
        asn_ranges: 0, compile_ms: start.elapsed().as_millis() as u64,
    })
}

fn items_to_geosite_v2_input(
    items: &[(u64, String, Vec<String>)], distinct: &BTreeSet<String>,
) -> FgdGeoSiteV2Input {
    let mut out = FgdGeoSiteV2Input::with_attrs(distinct.iter().cloned());
    for (dtype, value, attrs) in items {
        let e = FgdGeoSiteV2Entry { value: value.clone(), attr_mask: out.attr_mask(attrs) };
        match dtype {
            0 => out.keywords.push(e), 1 => out.regexes.push(e),
            2 => out.suffixes.push(e), 3 => out.full.push(e), _ => {}
        }
    }
    out
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let (mut val, mut shift) = (0u64, 0u32);
    loop {
        if *pos >= buf.len() { bail!("unexpected EOF reading protobuf varint"); }
        let b = buf[*pos]; *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 { return Ok(val); }
        shift += 7;
        if shift >= 64 { bail!("varint overflow"); }
    }
}
fn pb_slice<'a>(buf: &'a [u8], pos: &mut usize, len_u64: u64) -> Result<&'a [u8]> {
    let len = usize::try_from(len_u64).map_err(|_| anyhow!("pb length overflow"))?;
    let end = pos.checked_add(len).filter(|&e| e <= buf.len()).ok_or_else(|| anyhow!("truncated pb slice"))?;
    let s = &buf[*pos..end]; *pos = end; Ok(s)
}
fn pb_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let l = read_varint(buf, pos)?;
    pb_slice(buf, pos, l)
}
fn skip_pb(buf: &[u8], pos: &mut usize, wire: u64) -> Result<()> {
    match wire {
        0 => { let _ = read_varint(buf, pos)?; }
        1 => { let _ = pb_slice(buf, pos, 8)?; }
        2 => { let _ = pb_bytes(buf, pos)?; }
        5 => { let _ = pb_slice(buf, pos, 4)?; }
        w => bail!("unsupported protobuf wire type {w}"),
    }
    Ok(())
}
fn pb_field1_str<'a>(buf: &'a [u8]) -> Result<Option<std::borrow::Cow<'a, str>>> {
    let mut pos = 0;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        if (tag >> 3) == 1 && (tag & 7) == 2 {
            return Ok(Some(String::from_utf8_lossy(pb_bytes(buf, &mut pos)?)));
        }
        skip_pb(buf, &mut pos, tag & 7)?;
    }
    Ok(None)
}

fn scan_dat_entries<F: FnMut(&str, &[u8]) -> Result<()>>(
    path: &Path, filter: Option<&str>, mut cb: F,
) -> Result<()> {
    if std::fs::metadata(path)?.len() == 0 { return Ok(()); }
    let mapped = MmapBuf::open(path)?;
    let (data, mut pos) = (mapped.as_slice(), 0usize);
    while pos < data.len() {
        if data[pos] != 0x0a { bail!("invalid geodata top-level tag 0x{:02x}", data[pos]); }
        pos += 1;
        let len = read_varint(data, &mut pos)?;
        if len > MAX_GEODATA_ENTRY_LEN { bail!("geodata entry length {len} exceeds bounds"); }
        let entry = pb_slice(data, &mut pos, len)?;
        if let Some(code) = pb_field1_str(entry)? {
            match filter {
                Some(t) if code.eq_ignore_ascii_case(t) => { cb(code.as_ref(), entry)?; return Ok(()); }
                Some(_) => {}
                None => cb(code.as_ref(), entry)?,
            }
        }
    }
    Ok(())
}

fn decode_geoip_to_fgd_input(buf: &[u8]) -> Result<FgdGeoIpInput> {
    let (mut pos, mut cidrs, mut rev) = (0, Vec::new(), false);
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        match (tag >> 3, tag & 7) {
            (2, 2) => {
                let (cbuf, mut cp, mut ip_b, mut pfx) = (pb_bytes(buf, &mut pos)?, 0, &[][..], 0u64);
                while cp < cbuf.len() {
                    let ct = read_varint(cbuf, &mut cp)?;
                    match (ct >> 3, ct & 7) {
                        (1, 2) => ip_b = pb_bytes(cbuf, &mut cp)?,
                        (2, 0) => pfx = read_varint(cbuf, &mut cp)?,
                        _ => skip_pb(cbuf, &mut cp, ct & 7)?,
                    }
                }
                if let (Ok(a), true) = (<[u8; 4]>::try_from(ip_b), pfx <= 32) {
                    if let Ok(n) = Ipv4Net::new(Ipv4Addr::from(a), pfx as u8) { cidrs.push(IpNet::V4(n)); }
                } else if let (Ok(a), true) = (<[u8; 16]>::try_from(ip_b), pfx <= 128) {
                    if let Ok(n) = Ipv6Net::new(Ipv6Addr::from(a), pfx as u8) { cidrs.push(IpNet::V6(n)); }
                }
            }
            (3, 0) => rev = read_varint(buf, &mut pos)? != 0,
            _ => skip_pb(buf, &mut pos, tag & 7)?,
        }
    }
    Ok(FgdGeoIpInput::from_cidrs(&cidrs, rev))
}

fn parse_geosite_items(buf: &[u8]) -> Result<(Vec<(u64, String, Vec<String>)>, BTreeSet<String>)> {
    let (mut items, mut distinct, mut pos) = (Vec::new(), BTreeSet::new(), 0);
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        if (tag >> 3) == 2 && (tag & 7) == 2 {
            let (dbuf, mut dp, mut dtype, mut val, mut attrs) =
                (pb_bytes(buf, &mut pos)?, 0, 0u64, String::new(), Vec::new());
            while dp < dbuf.len() {
                let dt = read_varint(dbuf, &mut dp)?;
                match (dt >> 3, dt & 7) {
                    (1, 0) => dtype = read_varint(dbuf, &mut dp)?,
                    (2, 2) => val = String::from_utf8_lossy(pb_bytes(dbuf, &mut dp)?).into_owned(),
                    (3, 2) => if let Some(k) = pb_field1_str(pb_bytes(dbuf, &mut dp)?)? {
                        let low = k.to_ascii_lowercase();
                        distinct.insert(low.clone()); attrs.push(low);
                    },
                    _ => skip_pb(dbuf, &mut dp, dt & 7)?,
                }
            }
            if !val.is_empty() {
                items.push((dtype, if dtype == 1 { val } else { val.to_ascii_lowercase() }, attrs));
            }
        } else { skip_pb(buf, &mut pos, tag & 7)?; }
    }
    Ok((items, distinct))
}
