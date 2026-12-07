//! Fletch GeoData v2 (`.fgd`): 8-byte aligned, zero-copy memory-mapped GeoSite + GeoIP + ASN engine.

use crate::rules::HostLower;
use anyhow::{anyhow, bail, Result};
use ipnet::IpNet;
use parking_lot::RwLock;
use regex::Regex;
use ruzstd::decoding::StreamingDecoder;
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::fs::File;
use std::io::{BufReader, Read};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const FGD_MAGIC_V2: [u8; 4] = *b"FGD\x02";
pub const FGD_MAGIC: [u8; 4] = FGD_MAGIC_V2;
pub const FGD_FLAG_HAS_ASN: u32 = 1 << 0;
pub const FASN_MAGIC: [u8; 4] = *b"FASN";

const HEADER_LEN: usize = 64;
const DIR_ENTRY_LEN: usize = 32;
const GEOSITE_HDR_LEN_V2: usize = 128;
const GEOIP_HDR_LEN: usize = 16;
const FASN_HDR_LEN: usize = 32;
const FASN_V4_L1_COUNT: usize = 65_537;
const FASN_V4_REC_LEN: usize = 12;
const FASN_V6_REC_LEN: usize = 36;
const KIND_GEOSITE: u16 = 1;
const KIND_GEOIP: u16 = 2;
const GS_V2_FLAG_LEGACY_PLUS: u32 = 1;

// GeoSite v2 128-byte header word indices (30 active u32 words + total_len + reserved)
const H_EX_W: usize = 0; const H_SU_W: usize = 1; const H_SUB_W: usize = 2; const H_BM_W: usize = 3;
const H_RANK_W: usize = 4; const H_SEL_W: usize = 5; const H_LBL_L: usize = 6; const H_KW_C: usize = 7;
const H_RE_C: usize = 8; const H_ATTR_C: usize = 9; const H_MASK_B: usize = 10; const H_EX_OV_C: usize = 11;
const H_SU_OV_C: usize = 12; const H_FLAGS: usize = 13; const H_EX_O: usize = 14; const H_SU_O: usize = 15;
const H_SUB_O: usize = 16; const H_BM_O: usize = 17; const H_RANK_O: usize = 18; const H_SEL_O: usize = 19;
const H_LBL_O: usize = 20; const H_ATTR_O: usize = 21; const H_EX_RK_O: usize = 22; const H_EX_MK_O: usize = 23;
const H_EX_OV_O: usize = 24; const H_SU_RK_O: usize = 25; const H_SU_MK_O: usize = 26;
const H_SU_OV_O: usize = 27; const H_KW_O: usize = 28; const H_RE_O: usize = 29;

const HOT_GEOSITES: &[&str] = &[
    "cn", "private", "gfw", "geolocation-!cn", "category-ads-all", "google", "apple", "openai",
    "microsoft", "github", "youtube", "telegram", "cloudflare", "netflix", "bilibili", "tiktok",
    "steam", "discord",
];
const HOT_GEOIPS: &[&str] = &[
    "cn", "private", "us", "jp", "hk", "sg", "tw", "kr", "gb", "de", "cloudflare", "google",
    "telegram",
];

// ==================== Generic IP Integer & Range Helpers ====================

#[inline] pub(crate) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip { IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4), v4 => v4 }
}
pub(crate) fn drain_arc<T>(arc: Arc<T>) {
    for _ in 0..500 { if Arc::strong_count(&arc) == 1 { break; } std::thread::yield_now(); }
    drop(arc);
}

pub(crate) trait IpUint: Copy + Ord + Eq {
    const MAX: Self;
    const BYTES: usize;
    fn sat_add_one(self) -> Self;
    fn add_one(self) -> Self;
    fn sub_one(self) -> Self;
    fn sub(self, rhs: Self) -> Self;
    fn read_le(b: &[u8], o: usize) -> Self;
    fn write_le(self, out: &mut Vec<u8>);
}
macro_rules! impl_ip_uint {
    ($t:ty, $bytes:expr, $rd:ident) => {
        impl IpUint for $t {
            const MAX: Self = <$t>::MAX;
            const BYTES: usize = $bytes;
            #[inline] fn sat_add_one(self) -> Self { self.saturating_add(1) }
            #[inline] fn add_one(self) -> Self { self + 1 }
            #[inline] fn sub_one(self) -> Self { self - 1 }
            #[inline] fn sub(self, rhs: Self) -> Self { self - rhs }
            #[inline] fn read_le(b: &[u8], o: usize) -> Self { $rd(b, o) }
            #[inline] fn write_le(self, out: &mut Vec<u8>) { out.extend_from_slice(&self.to_le_bytes()); }
        }
    };
}
impl_ip_uint!(u32, 4, rd_u32);
impl_ip_uint!(u128, 16, rd_u128);

pub(crate) fn merge_ranges<T: IpUint>(mut ranges: Vec<(T, T)>) -> Vec<(T, T)> {
    ranges.retain(|&(s, e)| s <= e);
    if ranges.is_empty() { return ranges; }
    ranges.sort_unstable();
    let (mut out, mut cur) = (Vec::with_capacity(ranges.len()), ranges[0]);
    for (s, e) in ranges.into_iter().skip(1) {
        if s <= cur.1.sat_add_one() { if e > cur.1 { cur.1 = e; } }
        else { out.push(cur); cur = (s, e); }
    }
    out.push(cur);
    out
}

fn push_asn_seg<T: IpUint>(out: &mut Vec<(T, T, u32)>, s: T, e: T, asn: u32) {
    if let Some(last) = out.last_mut() {
        if last.2 == asn && last.1 < T::MAX && last.1.add_one() == s { last.1 = e; return; }
    }
    out.push((s, e, asn));
}

pub(crate) fn normalize_asn_ranges<T: IpUint>(mut ranges: Vec<(T, T, u32)>) -> Vec<(T, T, u32)> {
    ranges.retain(|&(s, e, asn)| s <= e && asn != 0);
    if ranges.is_empty() { return Vec::new(); }
    ranges.sort_unstable_by(|a, b| {
        a.0.cmp(&b.0).then_with(|| a.1.sub(a.0).cmp(&b.1.sub(b.0))).then_with(|| a.2.cmp(&b.2))
    });
    let mut out = Vec::with_capacity(ranges.len());
    if !ranges.windows(2).any(|w| w[1].0 <= w[0].1) {
        for (s, e, asn) in ranges { push_asn_seg(&mut out, s, e, asn); }
        return out;
    }
    let mut heap = BinaryHeap::<Reverse<(T, T, usize, u32)>>::new();
    let (mut idx, mut cursor) = (0usize, ranges[0].0);
    while idx < ranges.len() || !heap.is_empty() {
        while heap.peek().is_some_and(|&Reverse((_, end, _, _))| end < cursor) { heap.pop(); }
        if heap.is_empty() { if idx >= ranges.len() { break; } cursor = ranges[idx].0; }
        while idx < ranges.len() && ranges[idx].0 <= cursor {
            let (s, e, asn) = ranges[idx];
            heap.push(Reverse((e.sub(s), e, idx, asn)));
            idx += 1;
        }
        while heap.peek().is_some_and(|&Reverse((_, end, _, _))| end < cursor) { heap.pop(); }
        let Some(&Reverse((_, top_end, _, top_asn))) = heap.peek() else { continue };
        let seg_end = if idx < ranges.len() && ranges[idx].0.sub_one() < top_end {
            ranges[idx].0.sub_one()
        } else { top_end };
        push_asn_seg(&mut out, cursor, seg_end, top_asn);
        if seg_end == T::MAX { break; }
        cursor = seg_end.add_one();
    }
    out
}

// ==================== Backing Storage (Win32 Read-Only Mmap / Owned Slice) ====================

#[cfg(windows)]
mod win_mmap {
    use anyhow::{bail, Result};
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileMappingW(
            h: HANDLE, a: *const c_void, p: u32, hi: u32, lo: u32, n: *const u16,
        ) -> HANDLE;
        fn MapViewOfFile(h: HANDLE, access: u32, hi: u32, lo: u32, bytes: usize) -> *mut c_void;
        fn UnmapViewOfFile(base: *const c_void) -> i32;
    }

    pub struct WinMmap { _file: File, mapping: HANDLE, ptr: *const u8, len: usize }
    unsafe impl Send for WinMmap {}
    unsafe impl Sync for WinMmap {}
    impl WinMmap {
        pub fn open(path: &Path) -> Result<Self> {
            let file = File::open(path)?;
            let len_u64 = file.metadata()?.len();
            if len_u64 == 0 { bail!("cannot memory-map empty file {}", path.display()); }
            let len = usize::try_from(len_u64).map_err(|_| anyhow::anyhow!("file too large: {len_u64}B"))?;
            unsafe {
                let mapping = CreateFileMappingW(
                    file.as_raw_handle() as HANDLE, ptr::null(), 0x02, 0, 0, ptr::null(),
                );
                if mapping.is_null() {
                    bail!("CreateFileMappingW {}: {}", path.display(), std::io::Error::last_os_error());
                }
                let view = MapViewOfFile(mapping, 0x0004, 0, 0, 0);
                if view.is_null() {
                    CloseHandle(mapping);
                    bail!("MapViewOfFile {}: {}", path.display(), std::io::Error::last_os_error());
                }
                Ok(Self { _file: file, mapping, ptr: view as *const u8, len })
            }
        }
        #[inline] pub fn as_slice(&self) -> &[u8] {
            unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
        }
    }
    impl Drop for WinMmap {
        fn drop(&mut self) {
            unsafe {
                if !self.ptr.is_null() { let _ = UnmapViewOfFile(self.ptr as *const c_void); }
                if !self.mapping.is_null() { let _ = CloseHandle(self.mapping); }
            }
        }
    }
}

pub enum MmapBuf { #[cfg(windows)] Mmap(win_mmap::WinMmap), Owned(Arc<[u8]>) }
impl MmapBuf {
    pub fn open(path: &Path) -> Result<Self> {
        #[cfg(windows)] { Ok(Self::Mmap(win_mmap::WinMmap::open(path)?)) }
        #[cfg(not(windows))] { Ok(Self::Owned(Arc::from(std::fs::read(path)?))) }
    }
    pub fn from_vec(bytes: Vec<u8>) -> Self { Self::Owned(Arc::from(bytes)) }
    #[inline] pub fn as_slice(&self) -> &[u8] {
        match self { #[cfg(windows)] Self::Mmap(m) => m.as_slice(), Self::Owned(v) => v.as_ref() }
    }
    pub fn is_mmap(&self) -> bool {
        #[cfg(windows)] { matches!(self, Self::Mmap(_)) }
        #[cfg(not(windows))] { false }
    }
}
impl AsRef<[u8]> for MmapBuf { #[inline] fn as_ref(&self) -> &[u8] { self.as_slice() } }

// ==================== Little-Endian Readers & Succinct Primitives ====================

#[inline] fn rd_u16(b: &[u8], o: usize) -> u16 { u16::from_le_bytes(b[o..o + 2].try_into().unwrap()) }
#[inline] fn rd_u32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
#[inline] fn rd_u64(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }
#[inline] fn rd_u128(b: &[u8], o: usize) -> u128 { u128::from_le_bytes(b[o..o + 16].try_into().unwrap()) }
#[inline] fn align8(n: usize) -> usize { (n + 7) & !7 }
#[inline] fn align4096(n: usize) -> usize { (n + 4095) & !4095 }
#[inline] fn pad_to_8(buf: &mut Vec<u8>) {
    let r = buf.len() & 7;
    if r != 0 { buf.resize(buf.len() + 8 - r, 0); }
}

#[inline] fn select_in_u64(mut word: u64, mut rem: usize) -> usize {
    if rem >= word.count_ones() as usize { return 64; }
    let mut bit_off = 0usize;
    for shift in [32usize, 16, 8] {
        let lo = (word & ((1u64 << shift) - 1)).count_ones() as usize;
        if rem >= lo { rem -= lo; word >>= shift; bit_off += shift; }
    }
    while rem > 0 { word &= word - 1; rem -= 1; }
    bit_off + word.trailing_zeros() as usize
}

fn build_superblock_rank_select(bitmap: &[u64], with_select: bool) -> (Vec<u32>, Vec<u32>) {
    let num_sb = (bitmap.len() + 3) >> 2;
    let (mut rank_l1, mut sel, mut acc, mut next_s) = (Vec::with_capacity(num_sb + 1), Vec::new(), 0u32, 0u32);
    for sb in 0..num_sb {
        rank_l1.push(acc);
        let s = sb << 2;
        let ones: u32 = bitmap[s..(s + 4).min(bitmap.len())].iter().map(|w| w.count_ones()).sum();
        if with_select {
            while next_s < acc + ones { sel.push(sb as u32); next_s = next_s.saturating_add(256); }
        }
        acc += ones;
    }
    rank_l1.push(acc);
    (rank_l1, sel)
}

#[inline]
fn superblock_rank1(data: &[u8], bm_off: usize, bm_words: usize, rank_off: usize, bit_idx: usize) -> usize {
    let w = bit_idx >> 6;
    if w >= bm_words { return rd_u32(data, rank_off + (((bm_words + 3) >> 2) << 2)) as usize; }
    let sb = w >> 2;
    let mut cnt = rd_u32(data, rank_off + (sb << 2)) as usize;
    for kw in (sb << 2)..w { cnt += rd_u64(data, bm_off + (kw << 3)).count_ones() as usize; }
    cnt + (rd_u64(data, bm_off + (w << 3)) & ((1u64 << (bit_idx & 63)) - 1)).count_ones() as usize
}

// ==================== Input Models & v2 Encoders ====================

#[derive(Debug, Default, Clone)]
pub struct FgdGeoSiteInput {
    pub full: Vec<String>, pub suffixes: Vec<String>, pub keywords: Vec<String>, pub regexes: Vec<String>,
}
#[derive(Debug, Default, Clone)]
pub struct FgdGeoSiteV2Entry { pub value: String, pub attr_mask: u64 }
#[derive(Debug, Default, Clone)]
pub struct FgdGeoSiteV2Input {
    pub attr_names: Vec<String>, pub full: Vec<FgdGeoSiteV2Entry>, pub suffixes: Vec<FgdGeoSiteV2Entry>,
    pub subonly: Vec<String>, pub keywords: Vec<FgdGeoSiteV2Entry>, pub regexes: Vec<FgdGeoSiteV2Entry>,
}
impl FgdGeoSiteV2Input {
    pub(crate) fn with_attrs(attrs: impl IntoIterator<Item = String>) -> Self {
        Self { attr_names: attrs.into_iter().take(64).collect(), ..Default::default() }
    }
    pub(crate) fn attr_mask(&self, attrs: &[String]) -> u64 {
        attrs.iter().fold(0u64, |m, a| {
            self.attr_names.binary_search_by(|k| k.as_str().cmp(a)).map_or(m, |i| m | (1u64 << i))
        })
    }
}
impl From<&FgdGeoSiteInput> for FgdGeoSiteV2Input {
    fn from(v: &FgdGeoSiteInput) -> Self {
        let wrap = |xs: &[String]| {
            xs.iter().map(|s| FgdGeoSiteV2Entry { value: s.clone(), attr_mask: 0 }).collect()
        };
        Self {
            attr_names: Vec::new(), full: wrap(&v.full), suffixes: wrap(&v.suffixes),
            subonly: Vec::new(), keywords: wrap(&v.keywords), regexes: wrap(&v.regexes),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct FgdGeoIpInput { pub v4: Vec<(u32, u32)>, pub v6: Vec<(u128, u128)>, pub reverse_match: bool }
impl FgdGeoIpInput {
    pub(crate) fn push_net(&mut self, net: IpNet) {
        match net {
            IpNet::V4(n) => self.v4.push((u32::from(n.network()), u32::from(n.broadcast()))),
            IpNet::V6(n) => self.v6.push((u128::from(n.network()), u128::from(n.broadcast()))),
        }
    }
    pub fn from_cidrs(cidrs: &[IpNet], reverse_match: bool) -> Self {
        let mut inp = Self { reverse_match, ..Default::default() };
        for &net in cidrs { inp.push_net(net); }
        inp.v4 = merge_ranges(inp.v4); inp.v6 = merge_ranges(inp.v6);
        inp
    }
}

#[derive(Debug, Clone, Default)]
pub struct FgdAsnInput { pub v4: Vec<(u32, u32, u32)>, pub v6: Vec<(u128, u128, u32)> }

fn write_mask(buf: &mut Vec<u8>, mask: u64, mask_bytes: usize) {
    match mask_bytes {
        1 => buf.push(mask as u8),
        2 => buf.extend_from_slice(&(mask as u16).to_le_bytes()),
        4 => buf.extend_from_slice(&(mask as u32).to_le_bytes()),
        8 => buf.extend_from_slice(&mask.to_le_bytes()),
        _ => {}
    }
}

fn pack_tagged_strings(
    entries: &[FgdGeoSiteV2Entry], lower: bool, valid_mask: u64, attr_count: usize, mask_bytes: usize,
) -> (usize, Vec<u8>) {
    let mut items: Vec<(String, u64)> = entries.iter().map(|e| {
        let s = e.value.trim();
        (if lower { s.to_ascii_lowercase() } else { s.into() }, e.attr_mask & valid_mask)
    }).filter(|(s, _)| !s.is_empty() && s.len() <= u16::MAX as usize).collect();
    items.sort_unstable(); items.dedup();
    let mut blob = Vec::new();
    for (s, m) in &items {
        if attr_count > 0 { write_mask(&mut blob, *m, mask_bytes); }
        blob.extend_from_slice(&(s.len() as u16).to_le_bytes());
        blob.extend_from_slice(s.as_bytes());
    }
    (items.len(), blob)
}

#[derive(Default)]
struct GeoSiteV2Sections<'a> {
    flags: u32, exact_leaves: &'a [u64], suffix_leaves: &'a [u64], subonly_leaves: &'a [u64],
    label_bitmap: &'a [u64], rank_l1: &'a [u32], select_samples: &'a [u32], labels: &'a [u8],
    attr_count: usize, mask_bytes: usize, attr_names_blob: &'a [u8],
    exact_rank_l1: &'a [u32], exact_masks_blob: &'a [u8], exact_overflow: &'a [(u32, u64)],
    suffix_rank_l1: &'a [u32], suffix_masks_blob: &'a [u8], suffix_overflow: &'a [(u32, u64)],
    kw_count: usize, kw_blob: &'a [u8], re_count: usize, re_blob: &'a [u8],
}

fn pack_geosite_v2_sections(s: &GeoSiteV2Sections<'_>) -> Vec<u8> {
    fn emit(out: &mut Vec<u8>, f: impl FnOnce(&mut Vec<u8>)) -> u32 {
        let o = out.len() as u32; f(out); pad_to_8(out); o
    }
    let mut out = vec![0u8; GEOSITE_HDR_LEN_V2];
    let e64 = |o: &mut Vec<u8>, xs: &[u64]| {
        emit(o, |b| for &w in xs { b.extend_from_slice(&w.to_le_bytes()); })
    };
    let e32 = |o: &mut Vec<u8>, xs: &[u32]| {
        emit(o, |b| for &w in xs { b.extend_from_slice(&w.to_le_bytes()); })
    };
    let eov = |o: &mut Vec<u8>, xs: &[(u32, u64)]| emit(o, |b| for &(r, m) in xs {
        b.extend_from_slice(&r.to_le_bytes()); b.extend_from_slice(&m.to_le_bytes());
    });
    let eb = |o: &mut Vec<u8>, xs: &[u8]| emit(o, |b| b.extend_from_slice(xs));
    let offs = [
        e64(&mut out, s.exact_leaves), e64(&mut out, s.suffix_leaves), e64(&mut out, s.subonly_leaves),
        e64(&mut out, s.label_bitmap), e32(&mut out, s.rank_l1), e32(&mut out, s.select_samples),
        eb(&mut out, s.labels), eb(&mut out, s.attr_names_blob), e32(&mut out, s.exact_rank_l1),
        eb(&mut out, s.exact_masks_blob), eov(&mut out, s.exact_overflow), e32(&mut out, s.suffix_rank_l1),
        eb(&mut out, s.suffix_masks_blob), eov(&mut out, s.suffix_overflow), eb(&mut out, s.kw_blob),
        eb(&mut out, s.re_blob),
    ];
    let total_len = out.len() as u32;
    let hdr = [
        s.exact_leaves.len() as u32, s.suffix_leaves.len() as u32, s.subonly_leaves.len() as u32,
        s.label_bitmap.len() as u32, s.rank_l1.len() as u32, s.select_samples.len() as u32,
        s.labels.len() as u32, s.kw_count as u32, s.re_count as u32, s.attr_count as u32,
        s.mask_bytes as u32, s.exact_overflow.len() as u32, s.suffix_overflow.len() as u32, s.flags,
        offs[0], offs[1], offs[2], offs[3], offs[4], offs[5], offs[6], offs[7],
        offs[8], offs[9], offs[10], offs[11], offs[12], offs[13], offs[14], offs[15], total_len, 0,
    ];
    for (i, f) in hdr.into_iter().enumerate() { out[i * 4..i * 4 + 4].copy_from_slice(&f.to_le_bytes()); }
    out
}

pub fn encode_geosite_v2_payload(input: &FgdGeoSiteV2Input) -> (Vec<u8>, u64) {
    let attr_count = input.attr_names.len().min(64);
    let mask_bytes = match attr_count { 0 => 0, 1..=8 => 1, 9..=16 => 2, 17..=32 => 4, _ => 8 };
    let valid_mask = match attr_count { 0 => 0, 64 => u64::MAX, n => (1u64 << n) - 1 };

    let cap = input.full.len() + input.suffixes.len() + input.subonly.len();
    let (mut raw, mut rule_count) = (Vec::<(Vec<u8>, u8, u64)>::with_capacity(cap), 0u64);
    let mut push_dom = |s: &str, trim_lead: bool, kind: u8, mask: u64| {
        let base = if trim_lead { s.trim().trim_start_matches('.') } else { s.trim() };
        let t = base.trim_end_matches('.');
        if !t.is_empty() {
            raw.push((t.bytes().rev().map(|b| b.to_ascii_lowercase()).collect(), kind, mask & valid_mask));
            rule_count += 1;
        }
    };
    for e in &input.full { push_dom(&e.value, false, 0, e.attr_mask); }
    for e in &input.suffixes { push_dom(&e.value, true, 1, e.attr_mask); }
    for s in &input.subonly { push_dom(s, true, 2, 0); }
    raw.sort_unstable(); raw.dedup();

    let (mut keys, mut key_meta) = (Vec::with_capacity(raw.len()), Vec::with_capacity(raw.len()));
    for (rev, kind, mask) in raw {
        if keys.last() != Some(&rev) { keys.push(rev); key_meta.push((Vec::new(), Vec::new(), false)); }
        let m = key_meta.last_mut().unwrap();
        match kind { 0 => m.0.push(mask), 1 => m.1.push(mask), _ => m.2 = true }
    }

    let (mut exact_leaves, mut suffix_leaves, mut subonly_leaves) = (Vec::new(), Vec::new(), Vec::new());
    let (mut label_bitmap, mut labels) = (Vec::new(), Vec::new());
    let (mut exact_prim, mut exact_ov, mut suffix_prim, mut suffix_ov) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    if !keys.is_empty() {
        let set_bit = |bm: &mut Vec<u64>, idx: usize| {
            let w = idx >> 6;
            if w >= bm.len() { bm.resize(w + 1, 0); }
            bm[w] |= 1u64 << (idx & 63);
        };
        let (mut l_idx, mut node_id, mut col) = (0usize, 0usize, 0usize);
        let (mut queue, mut next) = (vec![(0usize, keys.len())], Vec::new());
        while !queue.is_empty() {
            for (mut s, e) in queue.drain(..) {
                if col == keys[s].len() {
                    let (ref ex, ref su, is_sub) = key_meta[s];
                    for (masks, bm, prim, ov) in [
                        (ex, &mut exact_leaves, &mut exact_prim, &mut exact_ov),
                        (su, &mut suffix_leaves, &mut suffix_prim, &mut suffix_ov),
                    ] {
                        if !masks.is_empty() {
                            set_bit(bm, node_id);
                            if attr_count > 0 {
                                let rank = prim.len() as u32;
                                prim.push(masks[0]);
                                ov.extend(masks[1..].iter().map(|&x| (rank, x)));
                            }
                        }
                    }
                    if is_sub { set_bit(&mut subonly_leaves, node_id); }
                    s += 1;
                }
                let mut j = s;
                while j < e {
                    let (frm, ch) = (j, keys[j][col]);
                    while j < e && keys[j][col] == ch { j += 1; }
                    next.push((frm, j)); labels.push(ch); l_idx += 1;
                }
                set_bit(&mut label_bitmap, l_idx);
                l_idx += 1; node_id += 1;
            }
            std::mem::swap(&mut queue, &mut next); col += 1;
        }
    }

    let (rank_l1, select_samples) = build_superblock_rank_select(&label_bitmap, true);
    let (exact_rank_l1, suffix_rank_l1) = if attr_count > 0 {
        (
            build_superblock_rank_select(&exact_leaves, false).0,
            build_superblock_rank_select(&suffix_leaves, false).0,
        )
    } else { (Vec::new(), Vec::new()) };

    let mut attr_names_blob = Vec::new();
    for name in input.attr_names.iter().take(attr_count) {
        let lower = name.trim().to_ascii_lowercase();
        let nlen = lower.len().min(255);
        attr_names_blob.push(nlen as u8);
        attr_names_blob.extend_from_slice(&lower.as_bytes()[..nlen]);
    }
    let (kw_count, kw_blob) = pack_tagged_strings(&input.keywords, true, valid_mask, attr_count, mask_bytes);
    let (re_count, re_blob) = pack_tagged_strings(&input.regexes, false, valid_mask, attr_count, mask_bytes);
    rule_count += (kw_count + re_count) as u64;

    let pack_m = |ms: &[u64]| {
        let mut b = Vec::with_capacity(ms.len() * mask_bytes);
        for &m in ms { write_mask(&mut b, m, mask_bytes); }
        b
    };
    let (exact_masks_blob, suffix_masks_blob) = (pack_m(&exact_prim), pack_m(&suffix_prim));
    let out = pack_geosite_v2_sections(&GeoSiteV2Sections {
        flags: 0, exact_leaves: &exact_leaves, suffix_leaves: &suffix_leaves, subonly_leaves: &subonly_leaves,
        label_bitmap: &label_bitmap, rank_l1: &rank_l1, select_samples: &select_samples, labels: &labels,
        attr_count, mask_bytes, attr_names_blob: &attr_names_blob, exact_rank_l1: &exact_rank_l1,
        exact_masks_blob: &exact_masks_blob, exact_overflow: &exact_ov, suffix_rank_l1: &suffix_rank_l1,
        suffix_masks_blob: &suffix_masks_blob, suffix_overflow: &suffix_ov, kw_count, kw_blob: &kw_blob,
        re_count, re_blob: &re_blob,
    });
    (out, rule_count)
}

pub fn encode_geosite_v2_from_raw_louds(leaves: &[u64], label_bitmap: &[u64], labels: &[u8]) -> Vec<u8> {
    let (rank_l1, select_samples) = build_superblock_rank_select(label_bitmap, true);
    pack_geosite_v2_sections(&GeoSiteV2Sections {
        flags: GS_V2_FLAG_LEGACY_PLUS, exact_leaves: leaves, label_bitmap, rank_l1: &rank_l1,
        select_samples: &select_samples, labels, ..Default::default()
    })
}

fn write_ip_ranges<T: IpUint>(ranges: &[(T, T)], out: &mut Vec<u8>) {
    for &(s, e) in ranges { s.write_le(out); e.write_le(out); }
    pad_to_8(out);
}
fn write_asn_ranges<T: IpUint>(ranges: &[(T, T, u32)], out: &mut Vec<u8>) {
    for &(s, e, a) in ranges { s.write_le(out); e.write_le(out); a.write_le(out); }
}

pub fn encode_geoip_payload(input: &FgdGeoIpInput) -> (Vec<u8>, u64) {
    let (v4, v6) = (merge_ranges(input.v4.clone()), merge_ranges(input.v6.clone()));
    let v6_off = align8(GEOIP_HDR_LEN + v4.len() * 8);
    let mut out = Vec::with_capacity(align8(v6_off + v6.len() * 32));
    for w in [v4.len() as u32, v6.len() as u32, u32::from(input.reverse_match), v6_off as u32] {
        w.write_le(&mut out);
    }
    write_ip_ranges(&v4, &mut out);
    write_ip_ranges(&v6, &mut out);
    (out, (v4.len() + v6.len()) as u64)
}

pub fn encode_asn_section(input: &FgdAsnInput) -> (Vec<u8>, u64) {
    let (v4, v6) = (normalize_asn_ranges(input.v4.clone()), normalize_asn_ranges(input.v6.clone()));
    if v4.is_empty() && v6.is_empty() { return (Vec::new(), 0); }
    let v4_rel = align8(FASN_HDR_LEN + FASN_V4_L1_COUNT * 4);
    let v6_rel = align8(v4_rel + v4.len() * FASN_V4_REC_LEN);
    let mut buf = Vec::with_capacity(align8(v6_rel + v6.len() * FASN_V6_REC_LEN));
    buf.extend_from_slice(&FASN_MAGIC);
    for w in [1u32, v4.len() as u32, v6.len() as u32] { w.write_le(&mut buf); }
    for o in [v4_rel as u64, v6_rel as u64] { buf.extend_from_slice(&o.to_le_bytes()); }
    let mut scan = 0usize;
    for b in 0..65_536usize {
        while scan < v4.len() && v4[scan].1 < ((b as u32) << 16) { scan += 1; }
        (scan as u32).write_le(&mut buf);
    }
    (v4.len() as u32).write_le(&mut buf);
    buf.resize(v4_rel, 0);
    write_asn_ranges(&v4, &mut buf);
    buf.resize(v6_rel, 0);
    write_asn_ranges(&v6, &mut buf);
    pad_to_8(&mut buf);
    (buf, (v4.len() + v6.len()) as u64)
}

// ==================== Zero-Copy GeoSite v2 & GeoIP Views ====================

#[derive(Clone, Copy)]
pub struct FgdGeoSiteViewV2<'a> {
    data: &'a [u8], h: [usize; 30], num_sb: usize, exact_ones: usize, suffix_ones: usize,
}
impl<'a> FgdGeoSiteViewV2<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if data.len() < GEOSITE_HDR_LEN_V2 { bail!("truncated FGD v2 geosite payload"); }
        let mut h = [0usize; 30];
        for (i, slot) in h.iter_mut().enumerate() { *slot = rd_u32(data, i * 4) as usize; }
        let num_sb = (h[H_BM_W] + 3) >> 2;
        if h[H_RANK_W] != num_sb + 1 || h[H_ATTR_C] > 64
            || (h[H_ATTR_C] > 0 && !matches!(h[H_MASK_B], 1 | 2 | 4 | 8))
        { bail!("invalid FGD v2 geosite header"); }
        let chk = |off: usize, bytes: Option<usize>| -> Result<()> {
            let len = bytes.ok_or_else(|| anyhow!("FGD v2 geosite size overflow"))?;
            off.checked_add(len).filter(|&e| e <= data.len())
                .ok_or_else(|| anyhow!("FGD v2 geosite section out of bounds"))?;
            Ok(())
        };
        for (off, cnt, m) in [
            (h[H_EX_O], h[H_EX_W], 8), (h[H_SU_O], h[H_SU_W], 8), (h[H_SUB_O], h[H_SUB_W], 8),
            (h[H_BM_O], h[H_BM_W], 8), (h[H_RANK_O], h[H_RANK_W], 4), (h[H_SEL_O], h[H_SEL_W], 4),
            (h[H_LBL_O], h[H_LBL_L], 1), (h[H_ATTR_O], 0, 1), (h[H_KW_O], 0, 1), (h[H_RE_O], 0, 1),
        ] { chk(off, cnt.checked_mul(m))?; }
        let (mut exact_ones, mut suffix_ones) = (0usize, 0usize);
        if h[H_ATTR_C] > 0 {
            let (ex_sb, su_sb) = ((h[H_EX_W] + 3) >> 2, (h[H_SU_W] + 3) >> 2);
            chk(h[H_EX_RK_O], (ex_sb + 1).checked_mul(4))?;
            chk(h[H_SU_RK_O], (su_sb + 1).checked_mul(4))?;
            exact_ones = rd_u32(data, h[H_EX_RK_O] + (ex_sb << 2)) as usize;
            suffix_ones = rd_u32(data, h[H_SU_RK_O] + (su_sb << 2)) as usize;
            chk(h[H_EX_MK_O], exact_ones.checked_mul(h[H_MASK_B]))?;
            chk(h[H_SU_MK_O], suffix_ones.checked_mul(h[H_MASK_B]))?;
            chk(h[H_EX_OV_O], h[H_EX_OV_C].checked_mul(12))?;
            chk(h[H_SU_OV_O], h[H_SU_OV_C].checked_mul(12))?;
        }
        Ok(Self { data, h, num_sb, exact_ones, suffix_ones })
    }

    pub fn find_attr_bit(&self, attr_lower: &[u8]) -> Option<u8> {
        let mut pos = self.h[H_ATTR_O];
        for idx in 0..self.h[H_ATTR_C] {
            if pos >= self.data.len() { break; }
            let nlen = self.data[pos] as usize;
            pos += 1;
            if pos + nlen > self.data.len() { break; }
            if &self.data[pos..pos + nlen] == attr_lower { return Some(idx as u8); }
            pos += nlen;
        }
        None
    }

    #[inline] fn bit_at(&self, base: usize, words: usize, bit: usize) -> bool {
        let w = bit >> 6;
        w < words && (rd_u64(self.data, base + (w << 3)) & (1u64 << (bit & 63))) != 0
    }
    #[inline] fn read_mask_at(&self, off: usize) -> u64 {
        match self.h[H_MASK_B] {
            1 => self.data[off] as u64, 2 => rd_u16(self.data, off) as u64,
            4 => rd_u32(self.data, off) as u64, 8 => rd_u64(self.data, off), _ => 0,
        }
    }
    #[inline] fn bm_word(&self, w: usize) -> u64 { rd_u64(self.data, self.h[H_BM_O] + (w << 3)) }
    #[inline] fn bm_bit(&self, bit: usize) -> bool {
        let w = bit >> 6;
        w >= self.h[H_BM_W] || (self.bm_word(w) & (1u64 << (bit & 63))) != 0
    }
    #[inline] fn rank_sb(&self, sb: usize) -> usize { rd_u32(self.data, self.h[H_RANK_O] + (sb << 2)) as usize }
    #[inline] fn rank0(&self, bit: usize) -> usize {
        bit.saturating_sub(superblock_rank1(self.data, self.h[H_BM_O], self.h[H_BM_W], self.h[H_RANK_O], bit))
    }
    #[inline] fn label_at(&self, idx: usize) -> Option<u8> {
        (idx < self.h[H_LBL_L]).then(|| self.data[self.h[H_LBL_O] + idx])
    }
    #[inline] fn legacy_plus(&self) -> bool { (self.h[H_FLAGS] as u32 & GS_V2_FLAG_LEGACY_PLUS) != 0 }

    #[inline]
    fn check_overflow(&self, ov_off: usize, ov_cnt: usize, rank: u32, req_pos: u64, req_neg: u64) -> bool {
        let (mut lo, mut hi) = (0usize, ov_cnt);
        while lo < hi {
            let mid = (lo + hi) >> 1;
            if rd_u32(self.data, ov_off + mid * 12) < rank { lo = mid + 1; } else { hi = mid; }
        }
        while lo < ov_cnt {
            let off = ov_off + lo * 12;
            if rd_u32(self.data, off) != rank { break; }
            let m = rd_u64(self.data, off + 4);
            if (m & req_pos) == req_pos && (m & req_neg) == 0 { return true; }
            lo += 1;
        }
        false
    }

    #[inline]
    fn matches_leaf_node(&self, is_suffix: bool, node_id: usize, req_pos: u64, req_neg: u64) -> bool {
        let (bm_o, bm_w, rk_o, ones, mk_o, ov_o, ov_c) = if is_suffix {
            (self.h[H_SU_O], self.h[H_SU_W], self.h[H_SU_RK_O], self.suffix_ones,
             self.h[H_SU_MK_O], self.h[H_SU_OV_O], self.h[H_SU_OV_C])
        } else {
            (self.h[H_EX_O], self.h[H_EX_W], self.h[H_EX_RK_O], self.exact_ones,
             self.h[H_EX_MK_O], self.h[H_EX_OV_O], self.h[H_EX_OV_C])
        };
        if !self.bit_at(bm_o, bm_w, node_id) { return false; }
        if self.h[H_ATTR_C] == 0 || (req_pos == 0 && req_neg == 0) { return true; }
        let rank = superblock_rank1(self.data, bm_o, bm_w, rk_o, node_id);
        if rank >= ones { return false; }
        let m = self.read_mask_at(mk_o + rank * self.h[H_MASK_B]);
        ((m & req_pos) == req_pos && (m & req_neg) == 0)
            || (ov_c > 0 && self.check_overflow(ov_o, ov_c, rank as u32, req_pos, req_neg))
    }

    #[inline] fn select1(&self, k: usize) -> Option<usize> {
        if self.h[H_BM_W] == 0 || self.num_sb == 0 || k >= self.rank_sb(self.num_sb) { return None; }
        let (si, sel_w, sel_o) = (k >> 8, self.h[H_SEL_W], self.h[H_SEL_O]);
        let mut lo = if si < sel_w {
            (rd_u32(self.data, sel_o + (si << 2)) as usize).min(self.num_sb - 1)
        } else { 0 };
        let hi = if si + 1 < sel_w {
            (rd_u32(self.data, sel_o + ((si + 1) << 2)) as usize).saturating_add(1).clamp(lo + 1, self.num_sb)
        } else { self.num_sb };
        let sb = if hi.saturating_sub(lo) <= 8 {
            while lo + 1 < hi && self.rank_sb(lo + 1) <= k { lo += 1; }
            lo
        } else {
            let (mut l, mut r) = (lo, hi);
            while l + 1 < r { let m = (l + r) >> 1; if self.rank_sb(m) <= k { l = m; } else { r = m; } }
            l
        };
        let (mut rem, mut w) = (k.checked_sub(self.rank_sb(sb))?, sb << 2);
        let end_w = ((sb << 2) + 4).min(self.h[H_BM_W]);
        while w < end_w {
            let word = self.bm_word(w);
            let ones = word.count_ones() as usize;
            if rem < ones { return Some((w << 6) + select_in_u64(word, rem)); }
            rem -= ones; w += 1;
        }
        None
    }

    pub fn matches_trie_and_keywords_filtered(&self, domain_lower: &str, req_pos: u64, req_neg: u64) -> bool {
        if domain_lower.is_empty() { return false; }
        let b = domain_lower.as_bytes();
        (self.h[H_BM_W] > 0 && self.matches_louds_bytes(b, req_pos, req_neg))
            || (self.h[H_KW_C] > 0 && self.matches_keywords(b, req_pos, req_neg))
    }

    #[inline] fn matches_louds_bytes(&self, key: &[u8], req_pos: u64, req_neg: u64) -> bool {
        let (len, lp) = (key.len(), self.legacy_plus());
        let (mut node_id, mut bm_idx, mut wc_len, mut i) = (0usize, 0usize, 0usize, 0usize);
        let mut wc_stack = [(0usize, 0usize); 16];
        let hit_leaf = |nid| {
            self.matches_leaf_node(false, nid, req_pos, req_neg)
                || self.matches_leaf_node(true, nid, req_pos, req_neg)
        };
        let matches_sub = |nid| {
            self.matches_leaf_node(true, nid, req_pos, req_neg)
                || (req_pos == 0 && self.bit_at(self.h[H_SUB_O], self.h[H_SUB_W], nid))
        };
        while i < len {
            let mut restart = true;
            while restart {
                restart = false;
                let c = key[len - 1 - i];
                loop {
                    if self.bm_bit(bm_idx) {
                        let mut resumed = false;
                        while wc_len > 0 {
                            wc_len -= 1;
                            let (wc_bm, wc_i) = wc_stack[wc_len];
                            let next_nid = self.rank0(wc_bm + 1);
                            let mut j = wc_i;
                            while j < len && key[len - 1 - j] != b'.' { j += 1; }
                            if j == len { if hit_leaf(next_nid) { return true; } continue; }
                            if matches_sub(next_nid) { return true; }
                            let Some(sel) = next_nid.checked_sub(1).and_then(|k| self.select1(k)) else {
                                continue;
                            };
                            let mut nbm = sel + 1;
                            while !self.bm_bit(nbm) {
                                if self.label_at(nbm.saturating_sub(next_nid)) == Some(b'.') {
                                    bm_idx = nbm; node_id = next_nid; i = j; resumed = true; break;
                                }
                                nbm += 1;
                            }
                            if resumed { break; }
                        }
                        if resumed { restart = true; break; }
                        return false;
                    }
                    let Some(lbl) = self.label_at(bm_idx.saturating_sub(node_id)) else { return false };
                    if lp && lbl == b'+' { return true; }
                    if lbl == b'*' {
                        if wc_len < wc_stack.len() { wc_stack[wc_len] = (bm_idx, i); wc_len += 1; }
                    } else if lbl == c {
                        if c <= b'+' {
                            let mut scan = bm_idx + 1;
                            while !self.bm_bit(scan) {
                                let Some(sl) = self.label_at(scan.saturating_sub(node_id)) else { break };
                                if lp && sl == b'+' { return true; }
                                if sl == b'*' && wc_len < wc_stack.len() {
                                    wc_stack[wc_len] = (scan, i); wc_len += 1;
                                } else if sl > b'+' { break; }
                                scan += 1;
                            }
                        }
                        break;
                    }
                    bm_idx += 1;
                }
                if restart { continue; }
                node_id = bm_idx.saturating_sub(node_id) + 1;
                if i == len - 1 {
                    if hit_leaf(node_id) { return true; }
                    if wc_len == 0 { return false; }
                    let Some(sel) = self.select1(node_id) else { return false };
                    bm_idx = sel; restart = true; continue;
                }
                if !lp && key[len - 2 - i] == b'.' && matches_sub(node_id) { return true; }
                let Some(sel) = node_id.checked_sub(1).and_then(|k| self.select1(k)) else { return false };
                bm_idx = sel + 1;
            }
            i += 1;
        }
        hit_leaf(node_id)
    }

    #[inline] fn next_tagged_slice(&self, pos: &mut usize) -> Option<(u64, &'a [u8])> {
        let mask = if self.h[H_ATTR_C] > 0 {
            if *pos + self.h[H_MASK_B] > self.data.len() { return None; }
            let m = self.read_mask_at(*pos); *pos += self.h[H_MASK_B]; m
        } else { 0 };
        if *pos + 2 > self.data.len() { return None; }
        let len = rd_u16(self.data, *pos) as usize;
        *pos += 2;
        if *pos + len > self.data.len() { return None; }
        let slice = &self.data[*pos..*pos + len];
        *pos += len;
        Some((mask, slice))
    }

    fn matches_keywords(&self, host: &[u8], req_pos: u64, req_neg: u64) -> bool {
        let mut pos = self.h[H_KW_O];
        for _ in 0..self.h[H_KW_C] {
            let Some((mask, kw)) = self.next_tagged_slice(&mut pos) else { break };
            if (mask & req_pos) == req_pos && (mask & req_neg) == 0
                && !kw.is_empty() && host.windows(kw.len()).any(|w| w == kw)
            { return true; }
        }
        false
    }

    fn compile_regexes_with_masks(&self) -> Vec<(u64, Regex)> {
        let (mut out, mut pos) = (Vec::with_capacity(self.h[H_RE_C]), self.h[H_RE_O]);
        for _ in 0..self.h[H_RE_C] {
            let Some((mask, raw)) = self.next_tagged_slice(&mut pos) else { break };
            if let Some(re) = std::str::from_utf8(raw).ok().and_then(|p| Regex::new(p).ok()) {
                out.push((mask, re));
            }
        }
        out
    }
}

#[derive(Clone, Copy)]
pub struct FgdGeoIpView<'a> {
    data: &'a [u8], v4_count: usize, v6_count: usize, reverse_match: bool, v6_off: usize,
}
impl<'a> FgdGeoIpView<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if data.len() < GEOIP_HDR_LEN { bail!("truncated FGD geoip payload"); }
        let (v4_count, v6_count, flags, v6_off) = (
            rd_u32(data, 0) as usize, rd_u32(data, 4) as usize, rd_u32(data, 8), rd_u32(data, 12) as usize,
        );
        let v4_end = GEOIP_HDR_LEN.checked_add(v4_count.checked_mul(8).ok_or_else(|| anyhow!("v4 ov"))?)
            .ok_or_else(|| anyhow!("v4 end ov"))?;
        let v6_end = v6_off.checked_add(v6_count.checked_mul(32).ok_or_else(|| anyhow!("v6 ov"))?)
            .ok_or_else(|| anyhow!("v6 end ov"))?;
        if v4_end > data.len() || v6_off < v4_end || v6_end > data.len() {
            bail!("FGD geoip payload bounds invalid");
        }
        Ok(Self { data, v4_count, v6_count, reverse_match: (flags & 1) != 0, v6_off })
    }
    #[inline] pub fn matches(&self, ip: IpAddr) -> bool {
        let hit = match normalize_ip(ip) {
            IpAddr::V4(v4) => bsearch_ip_table(self.data, GEOIP_HDR_LEN, self.v4_count, u32::from(v4)),
            IpAddr::V6(v6) => bsearch_ip_table(self.data, self.v6_off, self.v6_count, u128::from(v6)),
        };
        hit ^ self.reverse_match
    }
}

#[inline] fn bsearch_ip_table<T: IpUint>(data: &[u8], base: usize, count: usize, target: T) -> bool {
    if count == 0 { return false; }
    let stride = T::BYTES * 2;
    let (mut lo, mut hi) = (0usize, count);
    while lo < hi {
        let mid = (lo + hi) >> 1;
        if T::read_le(data, base + mid * stride) <= target { lo = mid + 1; } else { hi = mid; }
    }
    lo > 0 && target <= T::read_le(data, base + (lo - 1) * stride + T::BYTES)
}
#[inline] fn bsearch_asn_table<T: IpUint>(
    sec: &[u8], base: usize, mut lo: usize, mut hi: usize, q: T,
) -> Option<u32> {
    let stride = T::BYTES * 2 + 4;
    while lo < hi {
        let mid = (lo + hi) >> 1;
        let o = base + mid * stride;
        let (s, e) = (T::read_le(sec, o), T::read_le(sec, o + T::BYTES));
        if q < s { hi = mid; } else if q > e { lo = mid + 1; } else { return Some(rd_u32(sec, o + T::BYTES * 2)); }
    }
    None
}

// ==================== CategoryId Handles, Stats & Archive Compiler ====================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FgdGeoSiteHandle { pub entry_idx: u32, pub req_pos: u64, pub req_neg: u64, pub always_false: bool }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FgdGeoIpHandle { pub entry_idx: u32 }
#[derive(Debug, Clone, Serialize)]
pub struct FgdCompileStats {
    pub output_path: String, pub file_size: u64, pub geosite_categories: usize, pub geoip_categories: usize,
    pub total_domain_rules: u64, pub total_ip_ranges: u64, pub asn_ranges: u64, pub compile_ms: u64,
}
#[derive(Debug, Clone, Serialize)]
pub struct FgdInspectReport {
    pub format_version: u8, pub file_size: u64, pub is_mmap: bool, pub crc32_ok: bool,
    pub build_unix_sec: u64, pub geosite_categories: usize, pub geoip_categories: usize,
    pub has_asn: bool, pub asn_ranges: u64,
    pub sample_geosites: Vec<(String, u64)>, pub sample_geoips: Vec<(String, u64)>,
}

pub fn assemble_fgd_v2_bytes(
    gs: Vec<(String, Vec<u8>, u64)>, gi: Vec<(String, Vec<u8>, u64)>,
) -> (Vec<u8>, u64, u64) {
    let (b, d, i, _) = assemble_fgd_v2_bytes_with_asn(gs, gi, None);
    (b, d, i)
}

pub fn assemble_fgd_v2_bytes_with_asn(
    mut gs: Vec<(String, Vec<u8>, u64)>, mut gi: Vec<(String, Vec<u8>, u64)>, asn_input: Option<&FgdAsnInput>,
) -> (Vec<u8>, u64, u64, u64) {
    gs.sort_by(|a, b| a.0.cmp(&b.0)); gs.dedup_by(|a, b| a.0 == b.0);
    gi.sort_by(|a, b| a.0.cmp(&b.0)); gi.dedup_by(|a, b| a.0 == b.0);
    let (gs_dir_off, gi_dir_off) = (HEADER_LEN, HEADER_LEN + gs.len() * DIR_ENTRY_LEN);
    let str_pool_off = gi_dir_off + gi.len() * DIR_ENTRY_LEN;
    let mut str_pool = Vec::new();
    let mut intern = |es: &[(String, Vec<u8>, u64)]| -> Vec<(u32, u16)> {
        es.iter().map(|(n, _, _)| {
            let off = (str_pool_off + str_pool.len()) as u32;
            str_pool.extend_from_slice(n.as_bytes());
            (off, n.len() as u16)
        }).collect()
    };
    let (gs_names, gi_names) = (intern(&gs), intern(&gi));
    let data_start = align8(str_pool_off + str_pool.len());

    let split_hot = |es: &[(String, Vec<u8>, u64)], hots: &[&str]| {
        let (mut hot, mut cold) = (Vec::new(), Vec::new());
        for (i, (n, _, _)) in es.iter().enumerate() {
            if let Some(p) = hots.iter().position(|&h| h == n) { hot.push((p, i)); } else { cold.push(i); }
        }
        hot.sort_unstable_by_key(|&(p, _)| p);
        (hot.into_iter().map(|(_, i)| i).collect::<Vec<_>>(), cold)
    };
    let ((hot_gs, cold_gs), (hot_gi, cold_gi)) = (split_hot(&gs, HOT_GEOSITES), split_hot(&gi, HOT_GEOIPS));

    let (mut gs_offs, mut gi_offs, mut blob) =
        (vec![(0u64, 0u64); gs.len()], vec![(0u64, 0u64); gi.len()], Vec::new());
    let mut emit_p = |idxs: &[usize], es: &[(String, Vec<u8>, u64)], offs: &mut [(u64, u64)]| {
        for &i in idxs {
            pad_to_8(&mut blob);
            let p = &es[i].1;
            offs[i] = ((data_start + blob.len()) as u64, p.len() as u64);
            blob.extend_from_slice(p);
        }
    };
    emit_p(&hot_gs, &gs, &mut gs_offs); emit_p(&hot_gi, &gi, &mut gi_offs);
    emit_p(&cold_gs, &gs, &mut gs_offs); emit_p(&cold_gi, &gi, &mut gi_offs);
    pad_to_8(&mut blob);

    let build_dir = |es: &[(String, Vec<u8>, u64)], ns: &[(u32, u16)], os: &[(u64, u64)], kind: u16| {
        let (mut d, mut tot) = (Vec::with_capacity(es.len() * DIR_ENTRY_LEN), 0u64);
        for (i, (_, _, cnt)) in es.iter().enumerate() {
            tot += *cnt;
            d.extend_from_slice(&ns[i].0.to_le_bytes()); d.extend_from_slice(&ns[i].1.to_le_bytes());
            d.extend_from_slice(&kind.to_le_bytes()); d.extend_from_slice(&os[i].0.to_le_bytes());
            d.extend_from_slice(&os[i].1.to_le_bytes()); d.extend_from_slice(&cnt.to_le_bytes());
        }
        (d, tot)
    };
    let (gs_dir, tot_dom) = build_dir(&gs, &gs_names, &gs_offs, KIND_GEOSITE);
    let (gi_dir, tot_ip) = build_dir(&gi, &gi_names, &gi_offs, KIND_GEOIP);
    let (asn_bytes, asn_ranges) = asn_input.map(encode_asn_section).unwrap_or_default();
    let base_end = data_start + blob.len();
    let (asn_off, asn_len, file_size, flags) = if !asn_bytes.is_empty() {
        let off = align4096(base_end);
        (off as u64, asn_bytes.len() as u32, (off + asn_bytes.len()) as u64, FGD_FLAG_HAS_ASN)
    } else { (0, 0, base_end as u64, 0) };
    let build_ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();

    let mut file = Vec::with_capacity(file_size as usize);
    file.resize(HEADER_LEN, 0);
    file.extend_from_slice(&gs_dir); file.extend_from_slice(&gi_dir); file.extend_from_slice(&str_pool);
    file.resize(data_start, 0); file.extend_from_slice(&blob);
    if !asn_bytes.is_empty() { file.resize(asn_off as usize, 0); file.extend_from_slice(&asn_bytes); }

    let crc = crc32fast::hash(&file[HEADER_LEN..]);
    let mut hdr = Vec::with_capacity(HEADER_LEN);
    hdr.extend_from_slice(&FGD_MAGIC_V2);
    for w in [flags, gs.len() as u32, gi.len() as u32] { hdr.extend_from_slice(&w.to_le_bytes()); }
    for w in [gs_dir_off as u64, gi_dir_off as u64, file_size, build_ts] {
        hdr.extend_from_slice(&w.to_le_bytes());
    }
    hdr.extend_from_slice(&crc.to_le_bytes());
    hdr.extend_from_slice(&asn_off.to_le_bytes());
    hdr.extend_from_slice(&asn_len.to_le_bytes());
    file[..HEADER_LEN].copy_from_slice(&hdr);
    (file, tot_dom, tot_ip, asn_ranges)
}

fn merge_geosite_v2_inputs(dst: &mut FgdGeoSiteV2Input, src: &FgdGeoSiteV2Input) {
    let new_names: Vec<String> = dst.attr_names.iter().chain(&src.attr_names)
        .map(|a| a.trim().to_ascii_lowercase()).collect::<BTreeSet<_>>().into_iter().take(64).collect();
    let mk_remap = |old: &[String]| -> Vec<Option<u8>> {
        old.iter().take(64).map(|n| {
            let l = n.trim().to_ascii_lowercase();
            new_names.binary_search_by(|k| k.as_str().cmp(l.as_str())).ok().map(|i| i as u8)
        }).collect()
    };
    let remap = |mask: u64, rm: &[Option<u8>]| rm.iter().enumerate().fold(0u64, |acc, (b, m)| {
        if (mask & (1u64 << b)) != 0 { m.map_or(acc, |nb| acc | (1u64 << nb)) } else { acc }
    });
    let src_rm = mk_remap(&src.attr_names);
    if new_names != dst.attr_names {
        let dst_rm = mk_remap(&dst.attr_names);
        for list in [&mut dst.full, &mut dst.suffixes, &mut dst.keywords, &mut dst.regexes] {
            for e in list.iter_mut() { e.attr_mask = remap(e.attr_mask, &dst_rm); }
        }
        dst.attr_names = new_names;
    }
    for (d, s) in [
        (&mut dst.full, &src.full), (&mut dst.suffixes, &src.suffixes),
        (&mut dst.keywords, &src.keywords), (&mut dst.regexes, &src.regexes),
    ] {
        d.extend(s.iter().map(|e| FgdGeoSiteV2Entry {
            value: e.value.clone(), attr_mask: remap(e.attr_mask, &src_rm),
        }));
    }
    dst.subonly.extend(src.subonly.iter().cloned());
}

pub fn compile_fgd_v2_with_asn_bytes(
    geosites: &[(String, FgdGeoSiteV2Input)], geoips: &[(String, FgdGeoIpInput)], asn: Option<&FgdAsnInput>,
) -> (Vec<u8>, u64, u64, u64) {
    let mut m_gs = BTreeMap::<String, FgdGeoSiteV2Input>::new();
    for (k, v) in geosites {
        let key = k.trim().to_ascii_lowercase();
        if key.is_empty() { continue; }
        match m_gs.get_mut(&key) {
            Some(ex) => merge_geosite_v2_inputs(ex, v),
            None => { m_gs.insert(key, v.clone()); }
        }
    }
    let gs = m_gs.into_iter().map(|(k, v)| { let (p, c) = encode_geosite_v2_payload(&v); (k, p, c) }).collect();
    let mut m_gi = BTreeMap::<String, FgdGeoIpInput>::new();
    for (k, v) in geoips {
        let key = k.trim().to_ascii_lowercase();
        if key.is_empty() { continue; }
        let e = m_gi.entry(key).or_default();
        e.v4.extend_from_slice(&v.v4); e.v6.extend_from_slice(&v.v6); e.reverse_match |= v.reverse_match;
    }
    let gi = m_gi.into_iter().map(|(k, v)| { let (p, c) = encode_geoip_payload(&v); (k, p, c) }).collect();
    assemble_fgd_v2_bytes_with_asn(gs, gi, asn)
}

pub fn compile_fgd_v2_bytes(
    gs: &[(String, FgdGeoSiteV2Input)], gi: &[(String, FgdGeoIpInput)],
) -> (Vec<u8>, u64, u64) {
    let (b, d, i, _) = compile_fgd_v2_with_asn_bytes(gs, gi, None);
    (b, d, i)
}

pub fn compile_fgd_bytes(
    gs: &[(String, FgdGeoSiteInput)], gi: &[(String, FgdGeoIpInput)],
) -> (Vec<u8>, u64, u64) {
    let v2: Vec<_> = gs.iter().map(|(k, v)| (k.clone(), FgdGeoSiteV2Input::from(v))).collect();
    compile_fgd_v2_bytes(&v2, gi)
}

pub fn unpack_fgd_zst(zst_path: &Path, output_path: &Path) -> Result<FgdInspectReport> {
    const MAX_UNPACK: usize = 256 * 1024 * 1024;
    let mut magic = [0u8; 4];
    File::open(zst_path)?.read_exact(&mut magic)?;
    if magic != [0x28, 0xB5, 0x2F, 0xFD] {
        bail!("input file {} is not a valid zstd frame", zst_path.display());
    }
    let dec = StreamingDecoder::new(BufReader::with_capacity(64 * 1024, File::open(zst_path)?))
        .map_err(|e| anyhow!("zstd decoder init failed: {e}"))?;
    let mut decoded = Vec::new();
    dec.take((MAX_UNPACK + 1) as u64).read_to_end(&mut decoded)?;
    if decoded.len() > MAX_UNPACK { bail!("decompressed FGD payload exceeds limit ({MAX_UNPACK}B)"); }
    FgdFile::from_bytes(decoded.clone())?.verify_checksum()?;
    crate::common::write_bytes_atomic(output_path, &decoded)?;
    Ok(FgdFile::open_mmap(output_path)?.inspect())
}

// ==================== Zero-Copy Memory-Mapped FgdFile ====================

#[derive(Clone, Copy)]
struct DirEntry { name_off: usize, name_len: usize, payload_off: usize, payload_len: usize, rule_count: u64 }
#[derive(Debug, Clone, Copy)]
struct FgdAsnMeta {
    section_off: usize, section_len: usize, v4_count: usize, v6_count: usize,
    v4_rel_off: usize, v6_rel_off: usize,
}
fn rd_usz64(b: &[u8], o: usize) -> Result<usize> {
    usize::try_from(rd_u64(b, o)).map_err(|_| anyhow!("FGD 64-bit offset overflow"))
}

pub struct FgdFile {
    backing: MmapBuf, pub(crate) generation: u32,
    gs_dir: Vec<DirEntry>, gi_dir: Vec<DirEntry>,
    build_unix_sec: u64, body_crc32: u32, asn_meta: Option<FgdAsnMeta>,
    regex_cache: RwLock<HashMap<usize, Arc<Vec<(u64, Regex)>>>>,
}

impl FgdFile {
    pub fn open_mmap(path: &Path) -> Result<Self> { Self::from_backing(MmapBuf::open(path)?) }
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> { Self::from_backing(MmapBuf::from_vec(bytes)) }
    pub fn from_vec(bytes: Vec<u8>) -> Result<Self> { Self::from_bytes(bytes) }
    pub(crate) fn with_generation(mut self, generation: u32) -> Self { self.generation = generation; self }

    fn parse_dir(data: &[u8], dir_off: usize, count: usize) -> Result<Vec<DirEntry>> {
        let end = dir_off.checked_add(count.checked_mul(DIR_ENTRY_LEN).ok_or_else(|| anyhow!("dir ov"))?)
            .ok_or_else(|| anyhow!("dir end ov"))?;
        if end > data.len() { bail!("FGD directory tables out of bounds"); }
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let o = dir_off + i * DIR_ENTRY_LEN;
            let (name_off, name_len) = (rd_u32(data, o) as usize, rd_u16(data, o + 4) as usize);
            let (payload_off, payload_len) = (rd_usz64(data, o + 8)?, rd_usz64(data, o + 16)?);
            if name_off.checked_add(name_len).is_none_or(|e| e > data.len())
                || payload_off.checked_add(payload_len).is_none_or(|e| e > data.len())
            { bail!("FGD directory entry {i} out of bounds"); }
            let rule_count = rd_u64(data, o + 24);
            out.push(DirEntry { name_off, name_len, payload_off, payload_len, rule_count });
        }
        Ok(out)
    }

    fn from_backing(backing: MmapBuf) -> Result<Self> {
        let data = backing.as_slice();
        if data.len() < HEADER_LEN || data[0..4] != FGD_MAGIC_V2 { bail!("invalid FGD header"); }
        let (flags, gs_cnt, gi_cnt) = (rd_u32(data, 4), rd_u32(data, 8) as usize, rd_u32(data, 12) as usize);
        let gs_dir_off = rd_usz64(data, 16)?;
        let gi_dir_off = rd_usz64(data, 24)?;
        let file_size = rd_usz64(data, 32)?;
        if file_size != data.len() {
            bail!("FGD file size mismatch: header {file_size}, actual {}", data.len());
        }
        let gs_dir = Self::parse_dir(data, gs_dir_off, gs_cnt)?;
        let gi_dir = Self::parse_dir(data, gi_dir_off, gi_cnt)?;
        let asn_meta = if (flags & FGD_FLAG_HAS_ASN) != 0 {
            let (section_off, section_len) = (rd_usz64(data, 52)?, rd_u32(data, 60) as usize);
            let section_end = section_off.checked_add(section_len).ok_or_else(|| anyhow!("ASN ov"))?;
            if section_off < HEADER_LEN || section_len < FASN_HDR_LEN || section_end > data.len() {
                bail!("FGD ASN section out of bounds");
            }
            let sec = &data[section_off..section_end];
            if sec[0..4] != FASN_MAGIC || rd_u32(sec, 4) != 1 { bail!("invalid FASN section header"); }
            let (v4_count, v6_count) = (rd_u32(sec, 8) as usize, rd_u32(sec, 12) as usize);
            let (v4_rel_off, v6_rel_off) = (rd_usz64(sec, 16)?, rd_usz64(sec, 24)?);
            let l1_end = FASN_HDR_LEN + FASN_V4_L1_COUNT * 4;
            let v4_b = v4_count.checked_mul(FASN_V4_REC_LEN).ok_or_else(|| anyhow!("v4"))?;
            let v4_end = v4_rel_off.checked_add(v4_b).ok_or_else(|| anyhow!("v4 end"))?;
            let v6_b = v6_count.checked_mul(FASN_V6_REC_LEN).ok_or_else(|| anyhow!("v6"))?;
            let v6_end = v6_rel_off.checked_add(v6_b).ok_or_else(|| anyhow!("v6 end"))?;
            if l1_end > sec.len() || v4_rel_off < l1_end || v4_end > sec.len() || v6_end > sec.len() {
                bail!("FASN internal tables out of bounds");
            }
            Some(FgdAsnMeta { section_off, section_len, v4_count, v6_count, v4_rel_off, v6_rel_off })
        } else { None };
        let (build_unix_sec, body_crc32) = (rd_u64(data, 40), rd_u32(data, 48));
        Ok(Self {
            backing, generation: 0, gs_dir, gi_dir, build_unix_sec,
            body_crc32, asn_meta, regex_cache: RwLock::new(HashMap::new()),
        })
    }

    pub fn version(&self) -> u8 { 2 }
    pub fn is_mmap(&self) -> bool { self.backing.is_mmap() }
    pub fn file_size(&self) -> u64 { self.backing.as_slice().len() as u64 }
    pub fn geosite_count(&self) -> usize { self.gs_dir.len() }
    pub fn geoip_count(&self) -> usize { self.gi_dir.len() }
    pub fn first_geosite_rule_count(&self) -> u64 { self.gs_dir.first().map_or(0, |e| e.rule_count) }
    pub fn first_geoip_rule_count(&self) -> u64 { self.gi_dir.first().map_or(0, |e| e.rule_count) }
    #[inline] pub fn has_asn(&self) -> bool { self.asn_meta.is_some() }
    #[inline] pub fn asn_range_count(&self) -> u64 {
        self.asn_meta.map_or(0, |m| (m.v4_count + m.v6_count) as u64)
    }
    pub fn verify_checksum(&self) -> Result<()> {
        let actual = crc32fast::hash(&self.backing.as_slice()[HEADER_LEN..]);
        if actual != self.body_crc32 {
            bail!("FGD CRC32 mismatch: expected 0x{:08x}, got 0x{:08x}", self.body_crc32, actual);
        }
        Ok(())
    }

    #[inline] fn find_entry(&self, dir: &[DirEntry], code_lower: &[u8]) -> Option<usize> {
        let data = self.backing.as_slice();
        dir.binary_search_by(|e| data[e.name_off..e.name_off + e.name_len].cmp(code_lower)).ok()
    }
    #[inline] fn entry_payload(&self, e: DirEntry) -> &[u8] {
        &self.backing.as_slice()[e.payload_off..e.payload_off + e.payload_len]
    }

    pub fn resolve_geosite(&self, code: &str) -> Option<FgdGeoSiteHandle> {
        let cb = HostLower::from_raw(code);
        let mut parts = cb.as_str().split('@');
        let base = parts.next()?.trim();
        if base.is_empty() { return None; }
        let idx = self.find_entry(&self.gs_dir, base.as_bytes())?;
        let (mut req_pos, mut req_neg, mut always_false, mut parsed) = (0u64, 0u64, false, None);
        for raw_attr in parts {
            let attr = raw_attr.trim();
            if attr.is_empty() { continue; }
            let view = match parsed {
                Some(v) => v,
                None => {
                    let v = FgdGeoSiteViewV2::parse(self.entry_payload(self.gs_dir[idx])).ok()?;
                    parsed = Some(v); v
                }
            };
            if let Some(neg) = attr.strip_prefix('!') {
                if !neg.is_empty() {
                    if let Some(bit) = view.find_attr_bit(neg.as_bytes()) { req_neg |= 1u64 << bit; }
                }
            } else if let Some(bit) = view.find_attr_bit(attr.as_bytes()) {
                req_pos |= 1u64 << bit;
            } else { always_false = true; }
        }
        Some(FgdGeoSiteHandle {
            entry_idx: idx as u32, req_pos, req_neg, always_false: always_false || (req_pos & req_neg) != 0,
        })
    }

    #[inline] pub fn match_geosite_handle(&self, handle: FgdGeoSiteHandle, domain_lower: &str) -> bool {
        if handle.always_false || domain_lower.is_empty() { return false; }
        let idx = handle.entry_idx as usize;
        let Some(&entry) = self.gs_dir.get(idx) else { return false };
        let Ok(view) = FgdGeoSiteViewV2::parse(self.entry_payload(entry)) else { return false };
        if view.matches_trie_and_keywords_filtered(domain_lower, handle.req_pos, handle.req_neg) {
            return true;
        }
        if view.h[H_RE_C] > 0 {
            let cached = self.regex_cache.read().get(&idx).cloned();
            let compiled = match cached {
                Some(c) => c,
                None => {
                    let fresh = Arc::new(view.compile_regexes_with_masks());
                    self.regex_cache.write().insert(idx, fresh.clone());
                    fresh
                }
            };
            return compiled.iter().any(|(m, re)| {
                (*m & handle.req_pos) == handle.req_pos
                    && (*m & handle.req_neg) == 0 && re.is_match(domain_lower)
            });
        }
        false
    }
    pub fn match_geosite(&self, code: &str, domain: &str) -> Option<bool> {
        Some(self.match_geosite_handle(self.resolve_geosite(code)?, HostLower::from_raw(domain).as_str()))
    }
    pub fn resolve_geoip(&self, code: &str) -> Option<FgdGeoIpHandle> {
        let cb = HostLower::from_raw(code);
        let b = cb.as_str().as_bytes();
        (!b.is_empty())
            .then(|| self.find_entry(&self.gi_dir, b).map(|i| FgdGeoIpHandle { entry_idx: i as u32 }))
            .flatten()
    }
    #[inline] pub fn match_geoip_handle(&self, handle: FgdGeoIpHandle, ip: IpAddr) -> bool {
        self.gi_dir.get(handle.entry_idx as usize)
            .is_some_and(|&e| FgdGeoIpView::parse(self.entry_payload(e)).is_ok_and(|v| v.matches(ip)))
    }
    pub fn match_geoip(&self, code: &str, ip: IpAddr) -> Option<bool> {
        Some(self.match_geoip_handle(self.resolve_geoip(code)?, ip))
    }

    #[inline] pub fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
        let meta = self.asn_meta?;
        let sec = &self.backing.as_slice()[meta.section_off..meta.section_off + meta.section_len];
        match normalize_ip(ip) {
            IpAddr::V4(v4) if meta.v4_count > 0 => {
                let (q, bkt) = (u32::from(v4), (u32::from(v4) >> 16) as usize);
                let lo = rd_u32(sec, FASN_HDR_LEN + bkt * 4) as usize;
                let hi = (rd_u32(sec, FASN_HDR_LEN + (bkt + 1) * 4) as usize).saturating_add(1).min(meta.v4_count);
                (lo <= hi).then(|| bsearch_asn_table(sec, meta.v4_rel_off, lo, hi, q)).flatten()
            }
            IpAddr::V6(v6) if meta.v6_count > 0 => bsearch_asn_table(sec, meta.v6_rel_off, 0, meta.v6_count, u128::from(v6)),
            _ => None,
        }
    }

    pub fn inspect(&self) -> FgdInspectReport {
        let data = self.backing.as_slice();
        let sample = |dir: &[DirEntry]| dir.iter().take(12).map(|e| {
            let name = String::from_utf8_lossy(&data[e.name_off..e.name_off + e.name_len]).into_owned();
            (name, e.rule_count)
        }).collect();
        FgdInspectReport {
            format_version: 2, file_size: self.file_size(), is_mmap: self.is_mmap(),
            crc32_ok: self.verify_checksum().is_ok(), build_unix_sec: self.build_unix_sec,
            geosite_categories: self.gs_dir.len(), geoip_categories: self.gi_dir.len(),
            has_asn: self.has_asn(), asn_ranges: self.asn_range_count(),
            sample_geosites: sample(&self.gs_dir), sample_geoips: sample(&self.gi_dir),
        }
    }
}
