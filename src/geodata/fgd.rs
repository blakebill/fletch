//! Fletch GeoData v2 (`.fgd`): unified, 8-byte aligned, zero-copy memory-mapped GeoSite + GeoIP binary engine.
//!
//! # Key Optimizations in v2 (`FGD\x02`, backward-compatible reader with `FGD\x01`)
//! - **2-bit leaf flags (`exact` / `suffix` / optional `subonly`)**: eliminates `.+` double-key trie node bloat.
//! - **Merged `@attr` bitsets inside the single base Trie**: eliminates 3x Trie duplication for `base`, `base@attr`,
//!   and `base@!attr` while supporting arbitrary single/multi-attribute queries (`google@cn`, `google@!cn`, `a@x@!y`).
//! - **Superblock `rank_l1` (1 `u32` per 4 `u64` words = 256 bits) + 256-bit `select_samples`**: 4x smaller index tables
//!   using hardware `POPCNT`.
//! - **Physical hot-category clustering**: places hot GeoSite/GeoIP payloads (`cn`, `private`, `gfw`, `google`, `us`, ...)
//!   contiguously at the front of the payload blob to minimize OS page faults and TLB misses, while keeping directories
//!   lexicographically sorted for `O(log C)` lookup and `O(1)` `CategoryId` handle binding.
//! - **Shared `MmapBuf`**: exposes zero-heap Win32 read-only memory mapping for `.fgd`, `ASN.mmdb`, `country.mmdb`,
//!   and compiled `rule-providers` `.fgd` caches.
//!
//! - **File Header Layout (64 bytes, Little-Endian, identical offsets across v1 & v2)**
//! - `[0..4]`   magic = `b"FGD\x02"` (v1: `b"FGD\x01"`)
//! - `[4..8]`   flags (`u32`, bit 0 `FGD_FLAG_HAS_ASN` = embedded zero-copy ASN section present)
//! - `[8..12]`  geosite_count (`u32`)
//! - `[12..16]` geoip_count (`u32`)
//! - `[16..24]` geosite_dir_off (`u64`)
//! - `[24..32]` geoip_dir_off (`u64`)
//! - `[32..40]` file_size (`u64`)
//! - `[40..48]` build_unix_sec (`u64`)
//! - `[48..52]` body_crc32 (`u32`, CRC32 of `[64..file_size]`)
//! - `[52..60]` asn_section_off (`u64`, 4096-byte page-aligned offset, 0 if absent)
//! - `[60..64]` asn_section_len (`u32`, byte length of ASN section, 0 if absent)

use anyhow::{anyhow, bail, Result};
use ipnet::IpNet;
use parking_lot::RwLock;
use regex::Regex;
use ruzstd::StreamingDecoder;
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fs::File;
use std::io::{BufReader, Read};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const FGD_MAGIC_V1: [u8; 4] = *b"FGD\x01";
pub const FGD_MAGIC_V2: [u8; 4] = *b"FGD\x02";
pub const FGD_MAGIC: [u8; 4] = FGD_MAGIC_V2;
pub const FGD_FLAG_HAS_ASN: u32 = 1 << 0;
pub const FASN_MAGIC: [u8; 4] = *b"FASN";

const HEADER_LEN: usize = 64;
const DIR_ENTRY_LEN: usize = 32;
const GEOSITE_HDR_LEN_V1: usize = 64;
const GEOSITE_HDR_LEN_V2: usize = 128;
const GEOIP_HDR_LEN: usize = 16;
const FASN_HDR_LEN: usize = 32;
const FASN_V4_L1_COUNT: usize = 65_537;
const FASN_V4_REC_LEN: usize = 12;
const FASN_V6_REC_LEN: usize = 36;

const KIND_GEOSITE: u16 = 1;
const KIND_GEOIP: u16 = 2;

/// GeoSite v2 payload flag: LOUDS trie uses legacy MRS/v1 `+` wildcard label semantics.
const GS_V2_FLAG_LEGACY_PLUS: u32 = 1;

const HOT_GEOSITES: &[&str] = &[
    "cn",
    "private",
    "gfw",
    "geolocation-!cn",
    "category-ads-all",
    "google",
    "apple",
    "openai",
    "microsoft",
    "github",
    "youtube",
    "telegram",
    "cloudflare",
    "netflix",
    "bilibili",
    "tiktok",
    "steam",
    "discord",
];

const HOT_GEOIPS: &[&str] = &[
    "cn",
    "private",
    "us",
    "jp",
    "hk",
    "sg",
    "tw",
    "kr",
    "gb",
    "de",
    "cloudflare",
    "google",
    "telegram",
];

// ==================== Backing Storage (Win32 Read-Only Mmap / Owned Slice) ====================

#[cfg(windows)]
mod win_mmap {
    use anyhow::{bail, Result};
    use std::fs::File;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};

    const PAGE_READONLY: u32 = 0x02;
    const FILE_MAP_READ: u32 = 0x0004;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileMappingW(
            hFile: HANDLE,
            lpFileMappingAttributes: *const std::ffi::c_void,
            flProtect: u32,
            dwMaximumSizeHigh: u32,
            dwMaximumSizeLow: u32,
            lpName: *const u16,
        ) -> HANDLE;
        fn MapViewOfFile(
            hFileMappingObject: HANDLE,
            dwDesiredAccess: u32,
            dwFileOffsetHigh: u32,
            dwFileOffsetLow: u32,
            dwNumberOfBytesToMap: usize,
        ) -> *mut std::ffi::c_void;
        fn UnmapViewOfFile(lpBaseAddress: *const std::ffi::c_void) -> i32;
    }

    pub struct WinMmap {
        _file: File,
        mapping: HANDLE,
        ptr: *const u8,
        len: usize,
    }

    // SAFETY: `WinMmap` maps a read-only immutable view of a file; concurrent reads across threads are safe.
    unsafe impl Send for WinMmap {}
    unsafe impl Sync for WinMmap {}

    impl WinMmap {
        pub fn open(path: &Path) -> Result<Self> {
            let file = File::open(path)?;
            let meta = file.metadata()?;
            let len_u64 = meta.len();
            if len_u64 == 0 {
                bail!("cannot memory-map empty file {}", path.display());
            }
            let len = usize::try_from(len_u64)
                .map_err(|_| anyhow::anyhow!("file too large to mmap: {len_u64} bytes"))?;
            unsafe {
                let mapping = CreateFileMappingW(
                    file.as_raw_handle() as HANDLE,
                    ptr::null(),
                    PAGE_READONLY,
                    0,
                    0,
                    ptr::null(),
                );
                if mapping.is_null() {
                    bail!(
                        "CreateFileMappingW failed for {}: {}",
                        path.display(),
                        std::io::Error::last_os_error()
                    );
                }
                let view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
                if view.is_null() {
                    CloseHandle(mapping);
                    bail!(
                        "MapViewOfFile failed for {}: {}",
                        path.display(),
                        std::io::Error::last_os_error()
                    );
                }
                Ok(Self {
                    _file: file,
                    mapping,
                    ptr: view as *const u8,
                    len,
                })
            }
        }

        #[inline]
        pub fn as_slice(&self) -> &[u8] {
            unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
        }
    }

    impl Drop for WinMmap {
        fn drop(&mut self) {
            unsafe {
                if !self.ptr.is_null() {
                    let _ = UnmapViewOfFile(self.ptr as *const std::ffi::c_void);
                }
                if !self.mapping.is_null() {
                    let _ = CloseHandle(self.mapping);
                }
            }
        }
    }
}

/// Zero-copy read-only backing buffer (Win32 mmap on Windows, owned byte slice fallback elsewhere).
/// Implements `AsRef<[u8]>` so `maxminddb::Reader<MmapBuf>` can also map `ASN.mmdb` / `country.mmdb`
/// with zero heap allocation.
pub enum MmapBuf {
    #[cfg(windows)]
    Mmap(win_mmap::WinMmap),
    Owned(Arc<[u8]>),
}

impl MmapBuf {
    pub fn open(path: &Path) -> Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self::Mmap(win_mmap::WinMmap::open(path)?))
        }
        #[cfg(not(windows))]
        {
            Ok(Self::Owned(Arc::from(std::fs::read(path)?)))
        }
    }

    pub fn from_vec(bytes: Vec<u8>) -> Self {
        Self::Owned(Arc::from(bytes))
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            #[cfg(windows)]
            Self::Mmap(m) => m.as_slice(),
            Self::Owned(v) => v.as_ref(),
        }
    }

    pub fn is_mmap(&self) -> bool {
        #[cfg(windows)]
        {
            matches!(self, Self::Mmap(_))
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
}

impl AsRef<[u8]> for MmapBuf {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

// ==================== Little-Endian Safe Slice Readers ====================

#[inline]
fn rd_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn rd_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn rd_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[inline]
fn rd_u128(buf: &[u8], off: usize) -> u128 {
    let mut b = [0u8; 16];
    b.copy_from_slice(&buf[off..off + 16]);
    u128::from_le_bytes(b)
}

#[inline]
fn align8(n: usize) -> usize {
    (n + 7) & !7
}

#[inline]
fn align4096(n: usize) -> usize {
    (n + 4095) & !4095
}

fn pad_to_8(buf: &mut Vec<u8>) {
    let rem = buf.len() & 7;
    if rem != 0 {
        buf.resize(buf.len() + (8 - rem), 0);
    }
}

#[inline]
fn select_in_u64(mut word: u64, mut rem: usize) -> usize {
    if rem >= word.count_ones() as usize {
        return 64;
    }
    let mut bit_off = 0usize;
    let lo32 = (word as u32).count_ones() as usize;
    if rem >= lo32 {
        rem -= lo32;
        word >>= 32;
        bit_off += 32;
    }
    let lo16 = (word as u16).count_ones() as usize;
    if rem >= lo16 {
        rem -= lo16;
        word >>= 16;
        bit_off += 16;
    }
    let lo8 = (word as u8).count_ones() as usize;
    if rem >= lo8 {
        rem -= lo8;
        word >>= 8;
        bit_off += 8;
    }
    while rem > 0 {
        word &= word - 1;
        rem -= 1;
    }
    bit_off + word.trailing_zeros() as usize
}

/// Builds a compact superblock `rank_l1` table (1 `u32` per 4 `u64` words = 256 bits)
/// and optional `select_samples` (superblock index of every 256th 1-bit).
fn build_superblock_rank_select(bitmap: &[u64], with_select: bool) -> (Vec<u32>, Vec<u32>) {
    let bm_words = bitmap.len();
    let num_sb = (bm_words + 3) >> 2;
    let mut rank_l1: Vec<u32> = Vec::with_capacity(num_sb + 1);
    let mut select_samples: Vec<u32> = Vec::new();
    let mut acc: u32 = 0;
    let mut next_sample_one: u32 = 0;
    for sb in 0..num_sb {
        rank_l1.push(acc);
        let start_w = sb << 2;
        let end_w = (start_w + 4).min(bm_words);
        let mut sb_ones = 0u32;
        for &word in &bitmap[start_w..end_w] {
            sb_ones += word.count_ones();
        }
        if with_select {
            while next_sample_one < acc + sb_ones {
                select_samples.push(sb as u32);
                next_sample_one = next_sample_one.saturating_add(256);
            }
        }
        acc += sb_ones;
    }
    rank_l1.push(acc);
    (rank_l1, select_samples)
}

#[inline]
fn superblock_rank1(
    data: &[u8],
    bm_off: usize,
    bm_words: usize,
    rank_off: usize,
    bit_idx: usize,
) -> usize {
    let w = bit_idx >> 6;
    if w >= bm_words {
        let num_sb = (bm_words + 3) >> 2;
        return rd_u32(data, rank_off + (num_sb << 2)) as usize;
    }
    let sb = w >> 2;
    let mut cnt = rd_u32(data, rank_off + (sb << 2)) as usize;
    let start_w = sb << 2;
    for kw in start_w..w {
        cnt += rd_u64(data, bm_off + (kw << 3)).count_ones() as usize;
    }
    let b = bit_idx & 63;
    let mask = (1u64 << b) - 1;
    cnt + (rd_u64(data, bm_off + (w << 3)) & mask).count_ones() as usize
}

// ==================== Domain Input Models & v2 Encoder ====================

#[derive(Debug, Default, Clone)]
pub struct FgdGeoSiteInput {
    pub full: Vec<String>,
    pub suffixes: Vec<String>,
    pub keywords: Vec<String>,
    pub regexes: Vec<String>,
}

#[derive(Debug, Default, Clone)]
pub struct FgdGeoSiteV2Entry {
    pub value: String,
    /// Bitmask of attributes attached to this entry (bit `i` -> `attr_names[i]`).
    pub attr_mask: u64,
}

#[derive(Debug, Default, Clone)]
pub struct FgdGeoSiteV2Input {
    /// Sorted unique lowercase attribute names (up to 64).
    pub attr_names: Vec<String>,
    /// Exact domain matches (`DOMAIN` / `full:`) and `*` wildcards.
    pub full: Vec<FgdGeoSiteV2Entry>,
    /// Inclusive suffix matches (`DOMAIN-SUFFIX` / `+.example.com`: matches apex AND subdomains).
    pub suffixes: Vec<FgdGeoSiteV2Entry>,
    /// Subdomain-only matches (`.example.com`: matches subdomains strictly below apex; used by rule-providers).
    pub subonly: Vec<String>,
    /// Substring keywords (`DOMAIN-KEYWORD`).
    pub keywords: Vec<FgdGeoSiteV2Entry>,
    /// Regex patterns (`DOMAIN-REGEX`).
    pub regexes: Vec<FgdGeoSiteV2Entry>,
}

impl From<&FgdGeoSiteInput> for FgdGeoSiteV2Input {
    fn from(v: &FgdGeoSiteInput) -> Self {
        Self {
            attr_names: Vec::new(),
            full: v
                .full
                .iter()
                .map(|s| FgdGeoSiteV2Entry {
                    value: s.clone(),
                    attr_mask: 0,
                })
                .collect(),
            suffixes: v
                .suffixes
                .iter()
                .map(|s| FgdGeoSiteV2Entry {
                    value: s.clone(),
                    attr_mask: 0,
                })
                .collect(),
            subonly: Vec::new(),
            keywords: v
                .keywords
                .iter()
                .map(|s| FgdGeoSiteV2Entry {
                    value: s.clone(),
                    attr_mask: 0,
                })
                .collect(),
            regexes: v
                .regexes
                .iter()
                .map(|s| FgdGeoSiteV2Entry {
                    value: s.clone(),
                    attr_mask: 0,
                })
                .collect(),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct FgdGeoIpInput {
    pub v4: Vec<(u32, u32)>,
    pub v6: Vec<(u128, u128)>,
    pub reverse_match: bool,
}

impl FgdGeoIpInput {
    pub fn from_cidrs(cidrs: &[IpNet], reverse_match: bool) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for net in cidrs {
            match net {
                IpNet::V4(n) => v4.push((u32::from(n.network()), u32::from(n.broadcast()))),
                IpNet::V6(n) => v6.push((u128::from(n.network()), u128::from(n.broadcast()))),
            }
        }
        Self {
            v4: merge_u32_ranges(v4),
            v6: merge_u128_ranges(v6),
            reverse_match,
        }
    }
}

pub fn merge_u32_ranges(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged = Vec::with_capacity(ranges.len());
    let mut cur = ranges[0];
    for (s, e) in ranges.into_iter().skip(1) {
        if s <= cur.1.saturating_add(1) {
            cur.1 = cur.1.max(e);
        } else {
            merged.push(cur);
            cur = (s, e);
        }
    }
    merged.push(cur);
    merged
}

pub fn merge_u128_ranges(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged = Vec::with_capacity(ranges.len());
    let mut cur = ranges[0];
    for (s, e) in ranges.into_iter().skip(1) {
        if s <= cur.1.saturating_add(1) {
            cur.1 = cur.1.max(e);
        } else {
            merged.push(cur);
            cur = (s, e);
        }
    }
    merged.push(cur);
    merged
}

fn write_mask(buf: &mut Vec<u8>, mask: u64, mask_bytes: usize) {
    match mask_bytes {
        1 => buf.push(mask as u8),
        2 => buf.extend_from_slice(&(mask as u16).to_le_bytes()),
        4 => buf.extend_from_slice(&(mask as u32).to_le_bytes()),
        8 => buf.extend_from_slice(&mask.to_le_bytes()),
        _ => {}
    }
}

/// Encodes a simple `FgdGeoSiteInput` into the `.fgd v2` payload format.
pub fn encode_geosite_payload(input: &FgdGeoSiteInput) -> (Vec<u8>, u64) {
    let v2 = FgdGeoSiteV2Input::from(input);
    encode_geosite_v2_payload(&v2)
}

/// Encodes a full v2 GeoSite category (with 2-bit exact/suffix/subonly leaves, superblock rank,
/// and merged `@attr` bitsets) into the zero-copy `.fgd v2` payload format.
pub fn encode_geosite_v2_payload(input: &FgdGeoSiteV2Input) -> (Vec<u8>, u64) {
    let attr_count = input.attr_names.len().min(64);
    let mask_bytes: usize = match attr_count {
        0 => 0,
        1..=8 => 1,
        9..=16 => 2,
        17..=32 => 4,
        _ => 8,
    };
    let valid_attr_mask: u64 = if attr_count == 64 {
        u64::MAX
    } else if attr_count == 0 {
        0
    } else {
        (1u64 << attr_count) - 1
    };

    // Collect (reversed_key, kind: 0=exact, 1=suffix, 2=subonly, attr_mask)
    let mut raw_entries: Vec<(Vec<u8>, u8, u64)> =
        Vec::with_capacity(input.full.len() + input.suffixes.len() + input.subonly.len());
    let mut rule_count = 0u64;

    for e in &input.full {
        let s = e.value.trim().trim_end_matches('.');
        if s.is_empty() {
            continue;
        }
        let rev: Vec<u8> = s.bytes().rev().map(|b| b.to_ascii_lowercase()).collect();
        raw_entries.push((rev, 0, e.attr_mask & valid_attr_mask));
        rule_count += 1;
    }
    for e in &input.suffixes {
        let s = e.value.trim().trim_start_matches('.').trim_end_matches('.');
        if s.is_empty() {
            continue;
        }
        let rev: Vec<u8> = s.bytes().rev().map(|b| b.to_ascii_lowercase()).collect();
        raw_entries.push((rev, 1, e.attr_mask & valid_attr_mask));
        rule_count += 1;
    }
    for s_raw in &input.subonly {
        let s = s_raw.trim().trim_start_matches('.').trim_end_matches('.');
        if s.is_empty() {
            continue;
        }
        let rev: Vec<u8> = s.bytes().rev().map(|b| b.to_ascii_lowercase()).collect();
        raw_entries.push((rev, 2, 0));
        rule_count += 1;
    }

    raw_entries.sort_unstable();
    raw_entries.dedup();

    // Group into unique sorted keys with their exact/suffix mask lists and subonly flag
    struct KeyLeafMeta {
        exact_masks: Vec<u64>,
        suffix_masks: Vec<u64>,
        is_subonly: bool,
    }
    let mut keys: Vec<Vec<u8>> = Vec::with_capacity(raw_entries.len());
    let mut key_meta: Vec<KeyLeafMeta> = Vec::with_capacity(raw_entries.len());
    for (rev, kind, mask) in raw_entries {
        let same = keys.last().map(|prev| prev == &rev).unwrap_or(false);
        if !same {
            keys.push(rev);
            key_meta.push(KeyLeafMeta {
                exact_masks: Vec::new(),
                suffix_masks: Vec::new(),
                is_subonly: false,
            });
        }
        let meta = key_meta.last_mut().unwrap();
        match kind {
            0 => meta.exact_masks.push(mask),
            1 => meta.suffix_masks.push(mask),
            2 => meta.is_subonly = true,
            _ => {}
        }
    }

    let mut exact_leaves: Vec<u64> = Vec::new();
    let mut suffix_leaves: Vec<u64> = Vec::new();
    let mut subonly_leaves: Vec<u64> = Vec::new();
    let mut exact_primary_masks: Vec<u64> = Vec::new();
    let mut exact_overflow: Vec<(u32, u64)> = Vec::new();
    let mut suffix_primary_masks: Vec<u64> = Vec::new();
    let mut suffix_overflow: Vec<(u32, u64)> = Vec::new();
    let mut label_bitmap: Vec<u64> = Vec::new();
    let mut labels: Vec<u8> = Vec::new();

    if !keys.is_empty() {
        let set_bit = |bm: &mut Vec<u64>, idx: usize| {
            let w = idx >> 6;
            if w >= bm.len() {
                bm.resize(w + 1, 0);
            }
            bm[w] |= 1u64 << (idx & 63);
        };

        let mut l_idx = 0usize;
        let mut node_id = 0usize;
        let mut queue = vec![(0usize, keys.len())];
        let mut next = Vec::new();
        let mut col = 0usize;

        while !queue.is_empty() {
            for (mut s, e) in queue.drain(..) {
                if col == keys[s].len() {
                    let meta = &key_meta[s];
                    if !meta.exact_masks.is_empty() {
                        set_bit(&mut exact_leaves, node_id);
                        if attr_count > 0 {
                            let rank = exact_primary_masks.len() as u32;
                            exact_primary_masks.push(meta.exact_masks[0]);
                            for &extra in &meta.exact_masks[1..] {
                                exact_overflow.push((rank, extra));
                            }
                        }
                    }
                    if !meta.suffix_masks.is_empty() {
                        set_bit(&mut suffix_leaves, node_id);
                        if attr_count > 0 {
                            let rank = suffix_primary_masks.len() as u32;
                            suffix_primary_masks.push(meta.suffix_masks[0]);
                            for &extra in &meta.suffix_masks[1..] {
                                suffix_overflow.push((rank, extra));
                            }
                        }
                    }
                    if meta.is_subonly {
                        set_bit(&mut subonly_leaves, node_id);
                    }
                    s += 1;
                }
                let mut j = s;
                while j < e {
                    let frm = j;
                    let ch = keys[frm][col];
                    while j < e && keys[j][col] == ch {
                        j += 1;
                    }
                    next.push((frm, j));
                    labels.push(ch);
                    l_idx += 1;
                }
                set_bit(&mut label_bitmap, l_idx);
                l_idx += 1;
                node_id += 1;
            }
            std::mem::swap(&mut queue, &mut next);
            col += 1;
        }
    }

    let (rank_l1, select_samples) = build_superblock_rank_select(&label_bitmap, true);

    let (exact_rank_l1, suffix_rank_l1) = if attr_count > 0 {
        let (er, _) = build_superblock_rank_select(&exact_leaves, false);
        let (sr, _) = build_superblock_rank_select(&suffix_leaves, false);
        (er, sr)
    } else {
        (Vec::new(), Vec::new())
    };

    // Pack attribute names table
    let mut attr_names_blob = Vec::new();
    for name in input.attr_names.iter().take(attr_count) {
        let lower = name.trim().to_ascii_lowercase();
        let nb = lower.as_bytes();
        let nlen = nb.len().min(255);
        attr_names_blob.push(nlen as u8);
        attr_names_blob.extend_from_slice(&nb[..nlen]);
    }

    // Deduplicate & pack keywords and regexes
    let mut kws: Vec<(String, u64)> = input
        .keywords
        .iter()
        .map(|e| (e.value.trim().to_ascii_lowercase(), e.attr_mask & valid_attr_mask))
        .filter(|(s, _)| !s.is_empty() && s.len() <= u16::MAX as usize)
        .collect();
    kws.sort_unstable();
    kws.dedup();
    rule_count += kws.len() as u64;

    let mut res: Vec<(String, u64)> = input
        .regexes
        .iter()
        .map(|e| (e.value.trim().to_string(), e.attr_mask & valid_attr_mask))
        .filter(|(s, _)| !s.is_empty() && s.len() <= u16::MAX as usize)
        .collect();
    res.sort_unstable();
    res.dedup();
    rule_count += res.len() as u64;

    let mut kw_blob = Vec::new();
    for (k, m) in &kws {
        if attr_count > 0 {
            write_mask(&mut kw_blob, *m, mask_bytes);
        }
        kw_blob.extend_from_slice(&(k.len() as u16).to_le_bytes());
        kw_blob.extend_from_slice(k.as_bytes());
    }
    let mut re_blob = Vec::new();
    for (r, m) in &res {
        if attr_count > 0 {
            write_mask(&mut re_blob, *m, mask_bytes);
        }
        re_blob.extend_from_slice(&(r.len() as u16).to_le_bytes());
        re_blob.extend_from_slice(r.as_bytes());
    }

    let mut exact_masks_blob = Vec::with_capacity(exact_primary_masks.len() * mask_bytes);
    for &m in &exact_primary_masks {
        write_mask(&mut exact_masks_blob, m, mask_bytes);
    }
    let mut suffix_masks_blob = Vec::with_capacity(suffix_primary_masks.len() * mask_bytes);
    for &m in &suffix_primary_masks {
        write_mask(&mut suffix_masks_blob, m, mask_bytes);
    }

    let out = pack_geosite_v2_sections(
        0,
        &exact_leaves,
        &suffix_leaves,
        &subonly_leaves,
        &label_bitmap,
        &rank_l1,
        &select_samples,
        &labels,
        attr_count,
        mask_bytes,
        &attr_names_blob,
        &exact_rank_l1,
        &exact_masks_blob,
        &exact_overflow,
        &suffix_rank_l1,
        &suffix_masks_blob,
        &suffix_overflow,
        kws.len(),
        &kw_blob,
        res.len(),
        &re_blob,
    );
    (out, rule_count)
}

/// Converts a pre-built MRSv1 LOUDS trie (`leaves`, `label_bitmap`, `labels`) directly into
/// a zero-copy `.fgd v2` payload with superblock `rank_l1` and `GS_V2_FLAG_LEGACY_PLUS`
/// in O(N) time without decoding domain strings or retaining 8-byte/node `one_positions`.
pub fn encode_geosite_v2_from_raw_louds(
    leaves: &[u64],
    label_bitmap: &[u64],
    labels: &[u8],
) -> Vec<u8> {
    let (rank_l1, select_samples) = build_superblock_rank_select(label_bitmap, true);
    pack_geosite_v2_sections(
        GS_V2_FLAG_LEGACY_PLUS,
        leaves,
        &[],
        &[],
        label_bitmap,
        &rank_l1,
        &select_samples,
        labels,
        0,
        0,
        &[],
        &[],
        &[],
        &[],
        &[],
        &[],
        &[],
        0,
        &[],
        0,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
fn pack_geosite_v2_sections(
    flags: u32,
    exact_leaves: &[u64],
    suffix_leaves: &[u64],
    subonly_leaves: &[u64],
    label_bitmap: &[u64],
    rank_l1: &[u32],
    select_samples: &[u32],
    labels: &[u8],
    attr_count: usize,
    mask_bytes: usize,
    attr_names_blob: &[u8],
    exact_rank_l1: &[u32],
    exact_masks_blob: &[u8],
    exact_overflow: &[(u32, u64)],
    suffix_rank_l1: &[u32],
    suffix_masks_blob: &[u8],
    suffix_overflow: &[(u32, u64)],
    kw_count: usize,
    kw_blob: &[u8],
    re_count: usize,
    re_blob: &[u8],
) -> Vec<u8> {
    let exact_off = GEOSITE_HDR_LEN_V2;
    let suffix_off = align8(exact_off + exact_leaves.len() * 8);
    let subonly_off = align8(suffix_off + suffix_leaves.len() * 8);
    let bm_off = align8(subonly_off + subonly_leaves.len() * 8);
    let rank_off = align8(bm_off + label_bitmap.len() * 8);
    let select_off = align8(rank_off + rank_l1.len() * 4);
    let labels_off = align8(select_off + select_samples.len() * 4);
    let attr_names_off = align8(labels_off + labels.len());
    let exact_rank_off = align8(attr_names_off + attr_names_blob.len());
    let exact_masks_off = align8(exact_rank_off + exact_rank_l1.len() * 4);
    let exact_overflow_off = align8(exact_masks_off + exact_masks_blob.len());
    let suffix_rank_off = align8(exact_overflow_off + exact_overflow.len() * 12);
    let suffix_masks_off = align8(suffix_rank_off + suffix_rank_l1.len() * 4);
    let suffix_overflow_off = align8(suffix_masks_off + suffix_masks_blob.len());
    let kw_off = align8(suffix_overflow_off + suffix_overflow.len() * 12);
    let re_off = align8(kw_off + kw_blob.len());
    let total_len = align8(re_off + re_blob.len());

    let mut out = Vec::with_capacity(total_len);
    // 128-byte GeoSite v2 payload header (32 x u32 LE)
    let hdr_fields: [u32; 32] = [
        exact_leaves.len() as u32,       // 0
        suffix_leaves.len() as u32,      // 4
        subonly_leaves.len() as u32,     // 8
        label_bitmap.len() as u32,       // 12
        rank_l1.len() as u32,            // 16
        select_samples.len() as u32,     // 20
        labels.len() as u32,             // 24
        kw_count as u32,                 // 28
        re_count as u32,                 // 32
        attr_count as u32,               // 36
        mask_bytes as u32,               // 40
        exact_overflow.len() as u32,     // 44
        suffix_overflow.len() as u32,    // 48
        flags,                           // 52
        exact_off as u32,                // 56
        suffix_off as u32,               // 60
        subonly_off as u32,              // 64
        bm_off as u32,                   // 68
        rank_off as u32,                 // 72
        select_off as u32,               // 76
        labels_off as u32,               // 80
        attr_names_off as u32,           // 84
        exact_rank_off as u32,           // 88
        exact_masks_off as u32,          // 92
        exact_overflow_off as u32,       // 96
        suffix_rank_off as u32,          // 100
        suffix_masks_off as u32,         // 104
        suffix_overflow_off as u32,      // 108
        kw_off as u32,                   // 112
        re_off as u32,                   // 116
        total_len as u32,                // 120
        0,                               // 124 reserved
    ];
    for f in hdr_fields {
        out.extend_from_slice(&f.to_le_bytes());
    }
    debug_assert_eq!(out.len(), GEOSITE_HDR_LEN_V2);

    for &w in exact_leaves {
        out.extend_from_slice(&w.to_le_bytes());
    }
    pad_to_8(&mut out);
    debug_assert_eq!(out.len(), suffix_off);

    for &w in suffix_leaves {
        out.extend_from_slice(&w.to_le_bytes());
    }
    pad_to_8(&mut out);
    debug_assert_eq!(out.len(), subonly_off);

    for &w in subonly_leaves {
        out.extend_from_slice(&w.to_le_bytes());
    }
    pad_to_8(&mut out);
    debug_assert_eq!(out.len(), bm_off);

    for &w in label_bitmap {
        out.extend_from_slice(&w.to_le_bytes());
    }
    pad_to_8(&mut out);
    debug_assert_eq!(out.len(), rank_off);

    for &r in rank_l1 {
        out.extend_from_slice(&r.to_le_bytes());
    }
    pad_to_8(&mut out);
    debug_assert_eq!(out.len(), select_off);

    for &s in select_samples {
        out.extend_from_slice(&s.to_le_bytes());
    }
    pad_to_8(&mut out);
    debug_assert_eq!(out.len(), labels_off);

    out.extend_from_slice(labels);
    pad_to_8(&mut out);
    debug_assert_eq!(out.len(), attr_names_off);

    out.extend_from_slice(attr_names_blob);
    pad_to_8(&mut out);
    debug_assert_eq!(out.len(), exact_rank_off);

    for &r in exact_rank_l1 {
        out.extend_from_slice(&r.to_le_bytes());
    }
    pad_to_8(&mut out);
    debug_assert_eq!(out.len(), exact_masks_off);

    out.extend_from_slice(exact_masks_blob);
    pad_to_8(&mut out);
    debug_assert_eq!(out.len(), exact_overflow_off);

    for &(rank, mask) in exact_overflow {
        out.extend_from_slice(&rank.to_le_bytes());
        out.extend_from_slice(&mask.to_le_bytes());
    }
    pad_to_8(&mut out);
    debug_assert_eq!(out.len(), suffix_rank_off);

    for &r in suffix_rank_l1 {
        out.extend_from_slice(&r.to_le_bytes());
    }
    pad_to_8(&mut out);
    debug_assert_eq!(out.len(), suffix_masks_off);

    out.extend_from_slice(suffix_masks_blob);
    pad_to_8(&mut out);
    debug_assert_eq!(out.len(), suffix_overflow_off);

    for &(rank, mask) in suffix_overflow {
        out.extend_from_slice(&rank.to_le_bytes());
        out.extend_from_slice(&mask.to_le_bytes());
    }
    pad_to_8(&mut out);
    debug_assert_eq!(out.len(), kw_off);

    out.extend_from_slice(kw_blob);
    pad_to_8(&mut out);
    debug_assert_eq!(out.len(), re_off);

    out.extend_from_slice(re_blob);
    pad_to_8(&mut out);
    debug_assert_eq!(out.len(), total_len);
    out
}

/// Encodes a single GeoIP category into the zero-copy `.fgd` payload format.
pub fn encode_geoip_payload(input: &FgdGeoIpInput) -> (Vec<u8>, u64) {
    let v4 = merge_u32_ranges(input.v4.clone());
    let v6 = merge_u128_ranges(input.v6.clone());
    let flags: u32 = if input.reverse_match { 1 } else { 0 };
    let v4_off = GEOIP_HDR_LEN;
    let v6_off = align8(v4_off + v4.len() * 8);
    let total = align8(v6_off + v6.len() * 32);

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(v4.len() as u32).to_le_bytes()); // 0
    out.extend_from_slice(&(v6.len() as u32).to_le_bytes()); // 4
    out.extend_from_slice(&flags.to_le_bytes()); // 8
    out.extend_from_slice(&(v6_off as u32).to_le_bytes()); // 12
    debug_assert_eq!(out.len(), GEOIP_HDR_LEN);

    for (s, e) in &v4 {
        out.extend_from_slice(&s.to_le_bytes());
        out.extend_from_slice(&e.to_le_bytes());
    }
    pad_to_8(&mut out);
    debug_assert_eq!(out.len(), v6_off);

    for (s, e) in &v6 {
        out.extend_from_slice(&s.to_le_bytes());
        out.extend_from_slice(&e.to_le_bytes());
    }
    pad_to_8(&mut out);
    let count = (v4.len() + v6.len()) as u64;
    (out, count)
}

// ==================== Zero-Copy GeoSite View (v1 + v2) ====================

#[derive(Clone, Copy)]
pub struct FgdGeoSiteViewV1<'a> {
    data: &'a [u8],
    leaves_words: usize,
    bm_words: usize,
    select_words: usize,
    labels_len: usize,
    kw_count: usize,
    re_count: usize,
    leaves_off: usize,
    bm_off: usize,
    rank_off: usize,
    select_off: usize,
    labels_off: usize,
    kw_off: usize,
    re_off: usize,
}

impl<'a> FgdGeoSiteViewV1<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if data.len() < GEOSITE_HDR_LEN_V1 {
            bail!("truncated FGD v1 geosite payload");
        }
        let leaves_words = rd_u32(data, 0) as usize;
        let bm_words = rd_u32(data, 4) as usize;
        let rank_words = rd_u32(data, 8) as usize;
        let select_words = rd_u32(data, 12) as usize;
        let labels_len = rd_u32(data, 16) as usize;
        let kw_count = rd_u32(data, 20) as usize;
        let re_count = rd_u32(data, 24) as usize;
        let leaves_off = rd_u32(data, 32) as usize;
        let bm_off = rd_u32(data, 36) as usize;
        let rank_off = rd_u32(data, 40) as usize;
        let select_off = rd_u32(data, 44) as usize;
        let labels_off = rd_u32(data, 48) as usize;
        let kw_off = rd_u32(data, 52) as usize;
        let re_off = rd_u32(data, 56) as usize;

        if rank_words != bm_words + 1 {
            bail!("invalid FGD v1 geosite rank table length");
        }
        let check_range = |off: usize, bytes: Option<usize>| -> Result<()> {
            let len = bytes.ok_or_else(|| anyhow!("FGD v1 geosite size overflow"))?;
            off.checked_add(len)
                .filter(|&end| end <= data.len())
                .ok_or_else(|| anyhow!("FGD v1 geosite section out of bounds"))?;
            Ok(())
        };
        check_range(leaves_off, leaves_words.checked_mul(8))?;
        check_range(bm_off, bm_words.checked_mul(8))?;
        check_range(rank_off, rank_words.checked_mul(4))?;
        check_range(select_off, select_words.checked_mul(4))?;
        check_range(labels_off, Some(labels_len))?;
        check_range(kw_off, Some(0))?;
        check_range(re_off, Some(0))?;

        Ok(Self {
            data,
            leaves_words,
            bm_words,
            select_words,
            labels_len,
            kw_count,
            re_count,
            leaves_off,
            bm_off,
            rank_off,
            select_off,
            labels_off,
            kw_off,
            re_off,
        })
    }

    #[inline]
    fn leaf_bit(&self, bit_idx: usize) -> bool {
        let w = bit_idx >> 6;
        if w >= self.leaves_words {
            return false;
        }
        (rd_u64(self.data, self.leaves_off + (w << 3)) & (1u64 << (bit_idx & 63))) != 0
    }

    #[inline]
    fn bm_word(&self, w: usize) -> u64 {
        rd_u64(self.data, self.bm_off + (w << 3))
    }

    #[inline]
    fn bm_bit(&self, bit_idx: usize) -> bool {
        let w = bit_idx >> 6;
        if w >= self.bm_words {
            return true;
        }
        (self.bm_word(w) & (1u64 << (bit_idx & 63))) != 0
    }

    #[inline]
    fn rank_word(&self, w: usize) -> usize {
        rd_u32(self.data, self.rank_off + (w << 2)) as usize
    }

    #[inline]
    fn rank1(&self, bit_idx: usize) -> usize {
        let w = bit_idx >> 6;
        if w >= self.bm_words {
            return self.rank_word(self.bm_words);
        }
        let b = bit_idx & 63;
        let mask = (1u64 << b) - 1;
        self.rank_word(w) + (self.bm_word(w) & mask).count_ones() as usize
    }

    #[inline]
    fn rank0(&self, bit_idx: usize) -> usize {
        bit_idx.saturating_sub(self.rank1(bit_idx))
    }

    #[inline]
    fn select1(&self, k: usize) -> Option<usize> {
        if self.bm_words == 0 {
            return None;
        }
        let total_ones = self.rank_word(self.bm_words);
        if k >= total_ones {
            return None;
        }
        let sample_idx = k >> 6;
        let mut lo = if sample_idx < self.select_words {
            (rd_u32(self.data, self.select_off + (sample_idx << 2)) as usize)
                .min(self.bm_words - 1)
        } else {
            0
        };
        let hi = if sample_idx + 1 < self.select_words {
            (rd_u32(self.data, self.select_off + ((sample_idx + 1) << 2)) as usize)
                .saturating_add(1)
                .clamp(lo + 1, self.bm_words)
        } else {
            self.bm_words
        };

        let w = if hi.saturating_sub(lo) <= 8 {
            while lo + 1 < hi && self.rank_word(lo + 1) <= k {
                lo += 1;
            }
            lo
        } else {
            let mut l = lo;
            let mut r = hi;
            while l + 1 < r {
                let mid = (l + r) >> 1;
                if self.rank_word(mid) <= k {
                    l = mid;
                } else {
                    r = mid;
                }
            }
            l
        };

        let rem = k.checked_sub(self.rank_word(w))?;
        let word = self.bm_word(w);
        if rem >= word.count_ones() as usize {
            return None;
        }
        Some((w << 6) + select_in_u64(word, rem))
    }

    #[inline]
    fn label_at(&self, idx: usize) -> Option<u8> {
        if idx >= self.labels_len {
            return None;
        }
        Some(self.data[self.labels_off + idx])
    }

    fn matches_trie_and_keywords(&self, domain_lower: &str) -> bool {
        if domain_lower.is_empty() {
            return false;
        }
        if self.bm_words > 0 && self.matches_louds_bytes(domain_lower.as_bytes()) {
            return true;
        }
        if self.kw_count > 0 && self.matches_keywords(domain_lower.as_bytes()) {
            return true;
        }
        false
    }

    fn matches_louds_bytes(&self, key_bytes: &[u8]) -> bool {
        let len = key_bytes.len();
        let mut node_id: usize = 0;
        let mut bm_idx: usize = 0;
        let mut wc_stack: [(usize, usize); 16] = [(0, 0); 16];
        let mut wc_len: usize = 0;
        let mut i: usize = 0;

        while i < len {
            let mut restart = true;
            while restart {
                restart = false;
                let c = key_bytes[len - 1 - i];
                loop {
                    if self.bm_bit(bm_idx) {
                        let mut resumed = false;
                        while wc_len > 0 {
                            wc_len -= 1;
                            let (wc_bm_idx, wc_index) = wc_stack[wc_len];
                            let next_node_id = self.rank0(wc_bm_idx + 1);
                            let mut j = wc_index;
                            while j < len && key_bytes[len - 1 - j] != b'.' {
                                j += 1;
                            }
                            if j == len {
                                if self.leaf_bit(next_node_id) {
                                    return true;
                                }
                                continue;
                            }
                            let Some(sel) = next_node_id
                                .checked_sub(1)
                                .and_then(|k| self.select1(k))
                            else {
                                continue;
                            };
                            let mut next_bm_idx = sel + 1;
                            while !self.bm_bit(next_bm_idx) {
                                let label_pos = next_bm_idx.saturating_sub(next_node_id);
                                if self.label_at(label_pos) == Some(b'.') {
                                    bm_idx = next_bm_idx;
                                    node_id = next_node_id;
                                    i = j;
                                    resumed = true;
                                    break;
                                }
                                next_bm_idx += 1;
                            }
                            if resumed {
                                break;
                            }
                        }
                        if resumed {
                            restart = true;
                            break;
                        }
                        return false;
                    }

                    let label_idx = bm_idx.saturating_sub(node_id);
                    let Some(lbl) = self.label_at(label_idx) else {
                        return false;
                    };
                    if lbl == b'+' {
                        return true;
                    } else if lbl == b'*' {
                        if wc_len < wc_stack.len() {
                            wc_stack[wc_len] = (bm_idx, i);
                            wc_len += 1;
                        }
                    } else if lbl == c {
                        if c < b'+' {
                            let mut scan = bm_idx + 1;
                            while !self.bm_bit(scan) {
                                let Some(slbl) = self.label_at(scan.saturating_sub(node_id)) else {
                                    break;
                                };
                                if slbl == b'+' {
                                    return true;
                                } else if slbl == b'*' {
                                    if wc_len < wc_stack.len() {
                                        wc_stack[wc_len] = (scan, i);
                                        wc_len += 1;
                                    }
                                } else if slbl > b'+' {
                                    break;
                                }
                                scan += 1;
                            }
                        }
                        break;
                    }
                    bm_idx += 1;
                }
                if restart {
                    continue;
                }

                node_id = bm_idx.saturating_sub(node_id) + 1;
                if i == len - 1 {
                    if self.leaf_bit(node_id) {
                        return true;
                    }
                    if wc_len == 0 {
                        return false;
                    }
                    let Some(sel) = self.select1(node_id) else {
                        return false;
                    };
                    bm_idx = sel;
                    restart = true;
                    continue;
                }
                let Some(sel) = node_id.checked_sub(1).and_then(|k| self.select1(k)) else {
                    return false;
                };
                bm_idx = sel + 1;
            }
            i += 1;
        }
        self.leaf_bit(node_id)
    }

    fn matches_keywords(&self, host_bytes: &[u8]) -> bool {
        let mut pos = self.kw_off;
        for _ in 0..self.kw_count {
            if pos + 2 > self.data.len() {
                break;
            }
            let kw_len = rd_u16(self.data, pos) as usize;
            pos += 2;
            if pos + kw_len > self.data.len() {
                break;
            }
            let kw = &self.data[pos..pos + kw_len];
            pos += kw_len;
            if !kw.is_empty() && bytes_contains(host_bytes, kw) {
                return true;
            }
        }
        false
    }

    fn compile_regexes_with_masks(&self) -> Vec<(u64, Regex)> {
        let mut out = Vec::with_capacity(self.re_count);
        let mut pos = self.re_off;
        for _ in 0..self.re_count {
            if pos + 2 > self.data.len() {
                break;
            }
            let rlen = rd_u16(self.data, pos) as usize;
            pos += 2;
            if pos + rlen > self.data.len() {
                break;
            }
            if let Ok(pat) = std::str::from_utf8(&self.data[pos..pos + rlen]) {
                if let Ok(re) = Regex::new(pat) {
                    out.push((0u64, re));
                }
            }
            pos += rlen;
        }
        out
    }
}

#[derive(Clone, Copy)]
pub struct FgdGeoSiteViewV2<'a> {
    data: &'a [u8],
    exact_words: usize,
    suffix_words: usize,
    subonly_words: usize,
    bm_words: usize,
    num_sb: usize,
    select_words: usize,
    labels_len: usize,
    kw_count: usize,
    re_count: usize,
    attr_count: usize,
    mask_bytes: usize,
    exact_ones: usize,
    suffix_ones: usize,
    exact_overflow_count: usize,
    suffix_overflow_count: usize,
    legacy_plus: bool,
    exact_off: usize,
    suffix_off: usize,
    subonly_off: usize,
    bm_off: usize,
    rank_off: usize,
    select_off: usize,
    labels_off: usize,
    attr_names_off: usize,
    exact_rank_off: usize,
    exact_masks_off: usize,
    exact_overflow_off: usize,
    suffix_rank_off: usize,
    suffix_masks_off: usize,
    suffix_overflow_off: usize,
    kw_off: usize,
    re_off: usize,
}

impl<'a> FgdGeoSiteViewV2<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if data.len() < GEOSITE_HDR_LEN_V2 {
            bail!("truncated FGD v2 geosite payload");
        }
        let exact_words = rd_u32(data, 0) as usize;
        let suffix_words = rd_u32(data, 4) as usize;
        let subonly_words = rd_u32(data, 8) as usize;
        let bm_words = rd_u32(data, 12) as usize;
        let rank_words = rd_u32(data, 16) as usize;
        let select_words = rd_u32(data, 20) as usize;
        let labels_len = rd_u32(data, 24) as usize;
        let kw_count = rd_u32(data, 28) as usize;
        let re_count = rd_u32(data, 32) as usize;
        let attr_count = rd_u32(data, 36) as usize;
        let mask_bytes = rd_u32(data, 40) as usize;
        let exact_overflow_count = rd_u32(data, 44) as usize;
        let suffix_overflow_count = rd_u32(data, 48) as usize;
        let flags = rd_u32(data, 52);

        let exact_off = rd_u32(data, 56) as usize;
        let suffix_off = rd_u32(data, 60) as usize;
        let subonly_off = rd_u32(data, 64) as usize;
        let bm_off = rd_u32(data, 68) as usize;
        let rank_off = rd_u32(data, 72) as usize;
        let select_off = rd_u32(data, 76) as usize;
        let labels_off = rd_u32(data, 80) as usize;
        let attr_names_off = rd_u32(data, 84) as usize;
        let exact_rank_off = rd_u32(data, 88) as usize;
        let exact_masks_off = rd_u32(data, 92) as usize;
        let exact_overflow_off = rd_u32(data, 96) as usize;
        let suffix_rank_off = rd_u32(data, 100) as usize;
        let suffix_masks_off = rd_u32(data, 104) as usize;
        let suffix_overflow_off = rd_u32(data, 108) as usize;
        let kw_off = rd_u32(data, 112) as usize;
        let re_off = rd_u32(data, 116) as usize;

        let num_sb = (bm_words + 3) >> 2;
        if rank_words != num_sb + 1 {
            bail!("invalid FGD v2 geosite rank table length");
        }
        if attr_count > 64 {
            bail!("invalid FGD v2 geosite attr_count {attr_count}");
        }
        if attr_count > 0 && !matches!(mask_bytes, 1 | 2 | 4 | 8) {
            bail!("invalid FGD v2 geosite mask_bytes {mask_bytes}");
        }

        let check_range = |off: usize, bytes: Option<usize>| -> Result<()> {
            let len = bytes.ok_or_else(|| anyhow!("FGD v2 geosite size overflow"))?;
            off.checked_add(len)
                .filter(|&end| end <= data.len())
                .ok_or_else(|| anyhow!("FGD v2 geosite section out of bounds"))?;
            Ok(())
        };
        check_range(exact_off, exact_words.checked_mul(8))?;
        check_range(suffix_off, suffix_words.checked_mul(8))?;
        check_range(subonly_off, subonly_words.checked_mul(8))?;
        check_range(bm_off, bm_words.checked_mul(8))?;
        check_range(rank_off, rank_words.checked_mul(4))?;
        check_range(select_off, select_words.checked_mul(4))?;
        check_range(labels_off, Some(labels_len))?;
        check_range(attr_names_off, Some(0))?;

        let mut exact_ones = 0usize;
        let mut suffix_ones = 0usize;
        if attr_count > 0 {
            let ex_sb = (exact_words + 3) >> 2;
            let su_sb = (suffix_words + 3) >> 2;
            check_range(exact_rank_off, (ex_sb + 1).checked_mul(4))?;
            check_range(suffix_rank_off, (su_sb + 1).checked_mul(4))?;
            exact_ones = rd_u32(data, exact_rank_off + (ex_sb << 2)) as usize;
            suffix_ones = rd_u32(data, suffix_rank_off + (su_sb << 2)) as usize;
            check_range(exact_masks_off, exact_ones.checked_mul(mask_bytes))?;
            check_range(suffix_masks_off, suffix_ones.checked_mul(mask_bytes))?;
            check_range(exact_overflow_off, exact_overflow_count.checked_mul(12))?;
            check_range(suffix_overflow_off, suffix_overflow_count.checked_mul(12))?;
        }
        check_range(kw_off, Some(0))?;
        check_range(re_off, Some(0))?;

        Ok(Self {
            data,
            exact_words,
            suffix_words,
            subonly_words,
            bm_words,
            num_sb,
            select_words,
            labels_len,
            kw_count,
            re_count,
            attr_count,
            mask_bytes,
            exact_ones,
            suffix_ones,
            exact_overflow_count,
            suffix_overflow_count,
            legacy_plus: (flags & GS_V2_FLAG_LEGACY_PLUS) != 0,
            exact_off,
            suffix_off,
            subonly_off,
            bm_off,
            rank_off,
            select_off,
            labels_off,
            attr_names_off,
            exact_rank_off,
            exact_masks_off,
            exact_overflow_off,
            suffix_rank_off,
            suffix_masks_off,
            suffix_overflow_off,
            kw_off,
            re_off,
        })
    }

    /// Resolves a lowercase attribute name to its bit index (`0..attr_count`).
    pub fn find_attr_bit(&self, attr_lower: &[u8]) -> Option<u8> {
        if self.attr_count == 0 {
            return None;
        }
        let mut pos = self.attr_names_off;
        for idx in 0..self.attr_count {
            if pos >= self.data.len() {
                break;
            }
            let nlen = self.data[pos] as usize;
            pos += 1;
            if pos + nlen > self.data.len() {
                break;
            }
            if &self.data[pos..pos + nlen] == attr_lower {
                return Some(idx as u8);
            }
            pos += nlen;
        }
        None
    }

    #[inline]
    fn exact_bit(&self, bit_idx: usize) -> bool {
        let w = bit_idx >> 6;
        if w >= self.exact_words {
            return false;
        }
        (rd_u64(self.data, self.exact_off + (w << 3)) & (1u64 << (bit_idx & 63))) != 0
    }

    #[inline]
    fn suffix_bit(&self, bit_idx: usize) -> bool {
        let w = bit_idx >> 6;
        if w >= self.suffix_words {
            return false;
        }
        (rd_u64(self.data, self.suffix_off + (w << 3)) & (1u64 << (bit_idx & 63))) != 0
    }

    #[inline]
    fn subonly_bit(&self, bit_idx: usize) -> bool {
        let w = bit_idx >> 6;
        if w >= self.subonly_words {
            return false;
        }
        (rd_u64(self.data, self.subonly_off + (w << 3)) & (1u64 << (bit_idx & 63))) != 0
    }

    #[inline]
    fn read_mask(&self, base_off: usize, rank: usize) -> u64 {
        let off = base_off + rank * self.mask_bytes;
        match self.mask_bytes {
            1 => self.data[off] as u64,
            2 => rd_u16(self.data, off) as u64,
            4 => rd_u32(self.data, off) as u64,
            8 => rd_u64(self.data, off),
            _ => 0,
        }
    }

    #[inline]
    fn check_overflow(
        &self,
        ov_off: usize,
        ov_count: usize,
        rank: u32,
        req_pos: u64,
        req_neg: u64,
    ) -> bool {
        let mut lo = 0usize;
        let mut hi = ov_count;
        while lo < hi {
            let mid = (lo + hi) >> 1;
            let k = rd_u32(self.data, ov_off + mid * 12);
            if k < rank {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut idx = lo;
        while idx < ov_count {
            let entry_off = ov_off + idx * 12;
            if rd_u32(self.data, entry_off) != rank {
                break;
            }
            let m = rd_u64(self.data, entry_off + 4);
            if (m & req_pos) == req_pos && (m & req_neg) == 0 {
                return true;
            }
            idx += 1;
        }
        false
    }

    #[inline]
    fn matches_exact_node(&self, node_id: usize, req_pos: u64, req_neg: u64) -> bool {
        if !self.exact_bit(node_id) {
            return false;
        }
        if self.attr_count == 0 || (req_pos == 0 && req_neg == 0) {
            return true;
        }
        let rank = superblock_rank1(
            self.data,
            self.exact_off,
            self.exact_words,
            self.exact_rank_off,
            node_id,
        );
        if rank >= self.exact_ones {
            return false;
        }
        let m = self.read_mask(self.exact_masks_off, rank);
        if (m & req_pos) == req_pos && (m & req_neg) == 0 {
            return true;
        }
        if self.exact_overflow_count > 0 {
            return self.check_overflow(
                self.exact_overflow_off,
                self.exact_overflow_count,
                rank as u32,
                req_pos,
                req_neg,
            );
        }
        false
    }

    #[inline]
    fn matches_suffix_node(&self, node_id: usize, req_pos: u64, req_neg: u64) -> bool {
        if !self.suffix_bit(node_id) {
            return false;
        }
        if self.attr_count == 0 || (req_pos == 0 && req_neg == 0) {
            return true;
        }
        let rank = superblock_rank1(
            self.data,
            self.suffix_off,
            self.suffix_words,
            self.suffix_rank_off,
            node_id,
        );
        if rank >= self.suffix_ones {
            return false;
        }
        let m = self.read_mask(self.suffix_masks_off, rank);
        if (m & req_pos) == req_pos && (m & req_neg) == 0 {
            return true;
        }
        if self.suffix_overflow_count > 0 {
            return self.check_overflow(
                self.suffix_overflow_off,
                self.suffix_overflow_count,
                rank as u32,
                req_pos,
                req_neg,
            );
        }
        false
    }

    #[inline]
    fn bm_word(&self, w: usize) -> u64 {
        rd_u64(self.data, self.bm_off + (w << 3))
    }

    #[inline]
    fn bm_bit(&self, bit_idx: usize) -> bool {
        let w = bit_idx >> 6;
        if w >= self.bm_words {
            return true;
        }
        (self.bm_word(w) & (1u64 << (bit_idx & 63))) != 0
    }

    #[inline]
    fn rank_sb(&self, sb: usize) -> usize {
        rd_u32(self.data, self.rank_off + (sb << 2)) as usize
    }

    #[inline]
    fn rank1(&self, bit_idx: usize) -> usize {
        superblock_rank1(self.data, self.bm_off, self.bm_words, self.rank_off, bit_idx)
    }

    #[inline]
    fn rank0(&self, bit_idx: usize) -> usize {
        bit_idx.saturating_sub(self.rank1(bit_idx))
    }

    #[inline]
    fn select1(&self, k: usize) -> Option<usize> {
        if self.bm_words == 0 || self.num_sb == 0 {
            return None;
        }
        let total_ones = self.rank_sb(self.num_sb);
        if k >= total_ones {
            return None;
        }
        let sample_idx = k >> 8;
        let mut lo = if sample_idx < self.select_words {
            (rd_u32(self.data, self.select_off + (sample_idx << 2)) as usize)
                .min(self.num_sb - 1)
        } else {
            0
        };
        let hi = if sample_idx + 1 < self.select_words {
            (rd_u32(self.data, self.select_off + ((sample_idx + 1) << 2)) as usize)
                .saturating_add(1)
                .clamp(lo + 1, self.num_sb)
        } else {
            self.num_sb
        };

        let sb = if hi.saturating_sub(lo) <= 8 {
            while lo + 1 < hi && self.rank_sb(lo + 1) <= k {
                lo += 1;
            }
            lo
        } else {
            let mut l = lo;
            let mut r = hi;
            while l + 1 < r {
                let mid = (l + r) >> 1;
                if self.rank_sb(mid) <= k {
                    l = mid;
                } else {
                    r = mid;
                }
            }
            l
        };

        let mut rem = k.checked_sub(self.rank_sb(sb))?;
        let mut w = sb << 2;
        let end_w = (w + 4).min(self.bm_words);
        while w < end_w {
            let word = self.bm_word(w);
            let ones = word.count_ones() as usize;
            if rem < ones {
                return Some((w << 6) + select_in_u64(word, rem));
            }
            rem -= ones;
            w += 1;
        }
        None
    }

    #[inline]
    fn label_at(&self, idx: usize) -> Option<u8> {
        if idx >= self.labels_len {
            return None;
        }
        Some(self.data[self.labels_off + idx])
    }

    pub fn matches_trie_and_keywords_filtered(
        &self,
        domain_lower: &str,
        req_pos: u64,
        req_neg: u64,
    ) -> bool {
        if domain_lower.is_empty() {
            return false;
        }
        if self.bm_words > 0
            && self.matches_louds_bytes(domain_lower.as_bytes(), req_pos, req_neg)
        {
            return true;
        }
        if self.kw_count > 0 && self.matches_keywords(domain_lower.as_bytes(), req_pos, req_neg) {
            return true;
        }
        false
    }

    #[inline]
    fn matches_louds_bytes(&self, key_bytes: &[u8], req_pos: u64, req_neg: u64) -> bool {
        let len = key_bytes.len();
        let mut node_id: usize = 0;
        let mut bm_idx: usize = 0;
        let mut wc_stack: [(usize, usize); 16] = [(0, 0); 16];
        let mut wc_len: usize = 0;
        let mut i: usize = 0;

        while i < len {
            let mut restart = true;
            while restart {
                restart = false;
                let c = key_bytes[len - 1 - i];
                loop {
                    if self.bm_bit(bm_idx) {
                        let mut resumed = false;
                        while wc_len > 0 {
                            wc_len -= 1;
                            let (wc_bm_idx, wc_index) = wc_stack[wc_len];
                            let next_node_id = self.rank0(wc_bm_idx + 1);
                            let mut j = wc_index;
                            while j < len && key_bytes[len - 1 - j] != b'.' {
                                j += 1;
                            }
                            if j == len {
                                if self.matches_exact_node(next_node_id, req_pos, req_neg)
                                    || self.matches_suffix_node(next_node_id, req_pos, req_neg)
                                {
                                    return true;
                                }
                                continue;
                            }
                            // `j < len` guarantees `key_bytes[len - 1 - j] == b'.'` (subdomain boundary)
                            if self.matches_suffix_node(next_node_id, req_pos, req_neg)
                                || (req_pos == 0 && self.subonly_bit(next_node_id))
                            {
                                return true;
                            }
                            let Some(sel) = next_node_id
                                .checked_sub(1)
                                .and_then(|k| self.select1(k))
                            else {
                                continue;
                            };
                            let mut next_bm_idx = sel + 1;
                            while !self.bm_bit(next_bm_idx) {
                                let label_pos = next_bm_idx.saturating_sub(next_node_id);
                                if self.label_at(label_pos) == Some(b'.') {
                                    bm_idx = next_bm_idx;
                                    node_id = next_node_id;
                                    i = j;
                                    resumed = true;
                                    break;
                                }
                                next_bm_idx += 1;
                            }
                            if resumed {
                                break;
                            }
                        }
                        if resumed {
                            restart = true;
                            break;
                        }
                        return false;
                    }

                    let label_idx = bm_idx.saturating_sub(node_id);
                    let Some(lbl) = self.label_at(label_idx) else {
                        return false;
                    };
                    if self.legacy_plus && lbl == b'+' {
                        return true;
                    } else if lbl == b'*' {
                        if wc_len < wc_stack.len() {
                            wc_stack[wc_len] = (bm_idx, i);
                            wc_len += 1;
                        }
                    } else if lbl == c {
                        if c <= b'+' {
                            let mut scan = bm_idx + 1;
                            while !self.bm_bit(scan) {
                                let Some(slbl) = self.label_at(scan.saturating_sub(node_id)) else {
                                    break;
                                };
                                if self.legacy_plus && slbl == b'+' {
                                    return true;
                                } else if slbl == b'*' {
                                    if wc_len < wc_stack.len() {
                                        wc_stack[wc_len] = (scan, i);
                                        wc_len += 1;
                                    }
                                } else if slbl > b'+' {
                                    break;
                                }
                                scan += 1;
                            }
                        }
                        break;
                    }
                    bm_idx += 1;
                }
                if restart {
                    continue;
                }

                node_id = bm_idx.saturating_sub(node_id) + 1;
                if i == len - 1 {
                    if self.matches_exact_node(node_id, req_pos, req_neg)
                        || self.matches_suffix_node(node_id, req_pos, req_neg)
                    {
                        return true;
                    }
                    if wc_len == 0 {
                        return false;
                    }
                    let Some(sel) = self.select1(node_id) else {
                        return false;
                    };
                    bm_idx = sel;
                    restart = true;
                    continue;
                }
                // Check complete domain label boundary (`next_char == '.'`) for O(1) suffix / subonly hit
                if !self.legacy_plus && key_bytes[len - 2 - i] == b'.' {
                    if self.matches_suffix_node(node_id, req_pos, req_neg)
                        || (req_pos == 0 && self.subonly_bit(node_id))
                    {
                        return true;
                    }
                }
                let Some(sel) = node_id.checked_sub(1).and_then(|k| self.select1(k)) else {
                    return false;
                };
                bm_idx = sel + 1;
            }
            i += 1;
        }
        self.matches_exact_node(node_id, req_pos, req_neg)
            || self.matches_suffix_node(node_id, req_pos, req_neg)
    }

    fn matches_keywords(&self, host_bytes: &[u8], req_pos: u64, req_neg: u64) -> bool {
        let mut pos = self.kw_off;
        for _ in 0..self.kw_count {
            let mask = if self.attr_count > 0 {
                if pos + self.mask_bytes > self.data.len() {
                    break;
                }
                let m = match self.mask_bytes {
                    1 => self.data[pos] as u64,
                    2 => rd_u16(self.data, pos) as u64,
                    4 => rd_u32(self.data, pos) as u64,
                    8 => rd_u64(self.data, pos),
                    _ => 0,
                };
                pos += self.mask_bytes;
                m
            } else {
                0
            };
            if pos + 2 > self.data.len() {
                break;
            }
            let kw_len = rd_u16(self.data, pos) as usize;
            pos += 2;
            if pos + kw_len > self.data.len() {
                break;
            }
            let kw = &self.data[pos..pos + kw_len];
            pos += kw_len;
            if (mask & req_pos) == req_pos
                && (mask & req_neg) == 0
                && !kw.is_empty()
                && bytes_contains(host_bytes, kw)
            {
                return true;
            }
        }
        false
    }

    fn compile_regexes_with_masks(&self) -> Vec<(u64, Regex)> {
        let mut out = Vec::with_capacity(self.re_count);
        let mut pos = self.re_off;
        for _ in 0..self.re_count {
            let mask = if self.attr_count > 0 {
                if pos + self.mask_bytes > self.data.len() {
                    break;
                }
                let m = match self.mask_bytes {
                    1 => self.data[pos] as u64,
                    2 => rd_u16(self.data, pos) as u64,
                    4 => rd_u32(self.data, pos) as u64,
                    8 => rd_u64(self.data, pos),
                    _ => 0,
                };
                pos += self.mask_bytes;
                m
            } else {
                0
            };
            if pos + 2 > self.data.len() {
                break;
            }
            let rlen = rd_u16(self.data, pos) as usize;
            pos += 2;
            if pos + rlen > self.data.len() {
                break;
            }
            if let Ok(pat) = std::str::from_utf8(&self.data[pos..pos + rlen]) {
                if let Ok(re) = Regex::new(pat) {
                    out.push((mask, re));
                }
            }
            pos += rlen;
        }
        out
    }
}

/// Unified zero-copy GeoSite payload view supporting both `.fgd v1` and `.fgd v2`.
#[derive(Clone, Copy)]
pub enum FgdGeoSiteView<'a> {
    V1(FgdGeoSiteViewV1<'a>),
    V2(FgdGeoSiteViewV2<'a>),
}

impl<'a> FgdGeoSiteView<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        Ok(Self::V2(FgdGeoSiteViewV2::parse(data)?))
    }

    pub fn parse_versioned(version: u8, data: &'a [u8]) -> Result<Self> {
        match version {
            1 => Ok(Self::V1(FgdGeoSiteViewV1::parse(data)?)),
            _ => Ok(Self::V2(FgdGeoSiteViewV2::parse(data)?)),
        }
    }

    pub fn matches_trie_and_keywords(&self, domain_lower: &str) -> bool {
        self.matches_trie_and_keywords_filtered(domain_lower, 0, 0)
    }

    pub fn matches_trie_and_keywords_filtered(
        &self,
        domain_lower: &str,
        req_pos: u64,
        req_neg: u64,
    ) -> bool {
        match self {
            Self::V1(v) => v.matches_trie_and_keywords(domain_lower),
            Self::V2(v) => v.matches_trie_and_keywords_filtered(domain_lower, req_pos, req_neg),
        }
    }

    pub fn has_regexes(&self) -> bool {
        match self {
            Self::V1(v) => v.re_count > 0,
            Self::V2(v) => v.re_count > 0,
        }
    }

    pub fn compile_regexes(&self) -> Vec<Regex> {
        self.compile_regexes_with_masks()
            .into_iter()
            .map(|(_, r)| r)
            .collect()
    }

    pub fn compile_regexes_with_masks(&self) -> Vec<(u64, Regex)> {
        match self {
            Self::V1(v) => v.compile_regexes_with_masks(),
            Self::V2(v) => v.compile_regexes_with_masks(),
        }
    }
}

#[inline]
fn bytes_contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.len() > haystack.len() {
        return false;
    }
    if needle.len() == 1 {
        return haystack.contains(&needle[0]);
    }
    let first = needle[0];
    let last_start = haystack.len() - needle.len();
    let mut i = 0;
    while i <= last_start {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

// ==================== Zero-Copy GeoIP View ====================

/// Zero-copy view into a GeoIP payload inside an mmap-backed `.fgd` file.
#[derive(Clone, Copy)]
pub struct FgdGeoIpView<'a> {
    data: &'a [u8],
    v4_count: usize,
    v6_count: usize,
    reverse_match: bool,
    v6_off: usize,
}

impl<'a> FgdGeoIpView<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if data.len() < GEOIP_HDR_LEN {
            bail!("truncated FGD geoip payload");
        }
        let v4_count = rd_u32(data, 0) as usize;
        let v6_count = rd_u32(data, 4) as usize;
        let flags = rd_u32(data, 8);
        let v6_off = rd_u32(data, 12) as usize;

        let v4_end = GEOIP_HDR_LEN
            .checked_add(
                v4_count
                    .checked_mul(8)
                    .ok_or_else(|| anyhow!("v4 overflow"))?,
            )
            .ok_or_else(|| anyhow!("v4 end overflow"))?;
        let v6_end = v6_off
            .checked_add(
                v6_count
                    .checked_mul(32)
                    .ok_or_else(|| anyhow!("v6 overflow"))?,
            )
            .ok_or_else(|| anyhow!("v6 end overflow"))?;
        if v4_end > data.len() || v6_off < v4_end || v6_end > data.len() {
            bail!("FGD geoip payload bounds invalid");
        }
        Ok(Self {
            data,
            v4_count,
            v6_count,
            reverse_match: (flags & 1) != 0,
            v6_off,
        })
    }

    #[inline]
    pub fn matches(&self, ip: IpAddr) -> bool {
        let hit = match ip {
            IpAddr::V4(v4) => self.contains_v4(u32::from(v4)),
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    self.contains_v4(u32::from(mapped))
                } else {
                    self.contains_v6(u128::from(v6))
                }
            }
        };
        if self.reverse_match {
            !hit
        } else {
            hit
        }
    }

    #[inline]
    fn contains_v4(&self, target: u32) -> bool {
        if self.v4_count == 0 {
            return false;
        }
        let mut lo = 0usize;
        let mut hi = self.v4_count;
        while lo < hi {
            let mid = (lo + hi) >> 1;
            let start = rd_u32(self.data, GEOIP_HDR_LEN + (mid << 3));
            if start <= target {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            return false;
        }
        let end = rd_u32(self.data, GEOIP_HDR_LEN + ((lo - 1) << 3) + 4);
        target <= end
    }

    #[inline]
    fn contains_v6(&self, target: u128) -> bool {
        if self.v6_count == 0 {
            return false;
        }
        let mut lo = 0usize;
        let mut hi = self.v6_count;
        while lo < hi {
            let mid = (lo + hi) >> 1;
            let start = rd_u128(self.data, self.v6_off + (mid << 5));
            if start <= target {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            return false;
        }
        let end = rd_u128(self.data, self.v6_off + ((lo - 1) << 5) + 16);
        target <= end
    }
}

/// Compact owned GeoSite matcher backed by the `.fgd v2` succinct LOUDS binary payload
/// (used when falling back to raw `geosite.dat` without a precompiled `fletch.fgd`).
pub struct FgdGeoSiteOwned {
    payload: Vec<u8>,
    regexes: Vec<Regex>,
}

impl FgdGeoSiteOwned {
    pub fn build(input: &FgdGeoSiteInput) -> Self {
        let (payload, _) = encode_geosite_payload(input);
        let regexes = FgdGeoSiteView::parse(&payload)
            .map(|v| v.compile_regexes())
            .unwrap_or_default();
        Self { payload, regexes }
    }

    pub fn heap_bytes(&self) -> usize {
        self.payload.len()
    }

    pub fn matches(&self, domain: &str) -> bool {
        let lower = normalize_domain_stack(domain);
        let host = lower.as_str();
        if host.is_empty() {
            return false;
        }
        if let Ok(view) = FgdGeoSiteView::parse(&self.payload) {
            if view.matches_trie_and_keywords(host) {
                return true;
            }
        }
        for re in &self.regexes {
            if re.is_match(host) {
                return true;
            }
        }
        false
    }
}

// ==================== Stack Domain Normalizer ====================

enum DomainBuf {
    Stack { buf: [u8; 256], len: usize },
    Heap(String),
}

impl DomainBuf {
    #[inline]
    fn as_str(&self) -> &str {
        match self {
            Self::Stack { buf, len } => unsafe { std::str::from_utf8_unchecked(&buf[..*len]) },
            Self::Heap(s) => s.as_str(),
        }
    }
}

#[inline]
fn normalize_domain_stack(raw: &str) -> DomainBuf {
    let trimmed = raw.trim().trim_end_matches('.');
    let bytes = trimmed.as_bytes();
    if bytes.len() <= 256 {
        let mut buf = [0u8; 256];
        for (dst, &src) in buf.iter_mut().zip(bytes.iter()) {
            *dst = src.to_ascii_lowercase();
        }
        DomainBuf::Stack {
            buf,
            len: bytes.len(),
        }
    } else {
        DomainBuf::Heap(trimmed.to_ascii_lowercase())
    }
}

// ==================== CategoryId Fast Handles ====================

/// Pre-resolved `O(1)` GeoSite category + attribute filter handle for `RuleEngine` binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FgdGeoSiteHandle {
    pub entry_idx: u32,
    pub req_pos: u64,
    pub req_neg: u64,
    pub always_false: bool,
}

/// Pre-resolved `O(1)` GeoIP category handle for `RuleEngine` binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FgdGeoIpHandle {
    pub entry_idx: u32,
}

// ==================== Unified `.fgd v2` Archive Compiler & Reader ====================

#[derive(Debug, Clone, Default)]
pub struct FgdAsnInput {
    pub v4: Vec<(u32, u32, u32)>,
    pub v6: Vec<(u128, u128, u32)>,
}

/// Normalizes IPv4 `(start, end, asn)` ranges into strictly sorted, disjoint, coalesced intervals.
/// Overlapping ranges are resolved by longest-prefix match (narrower span wins).
pub fn normalize_asn_v4_ranges(mut ranges: Vec<(u32, u32, u32)>) -> Vec<(u32, u32, u32)> {
    ranges.retain(|&(s, e, asn)| s <= e && asn != 0);
    if ranges.is_empty() {
        return Vec::new();
    }
    ranges.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| (a.1 - a.0).cmp(&(b.1 - b.0))).then_with(|| a.2.cmp(&b.2)));

    let has_overlap = ranges.windows(2).any(|w| w[1].0 <= w[0].1);
    if !has_overlap {
        let mut out: Vec<(u32, u32, u32)> = Vec::with_capacity(ranges.len());
        for (s, e, asn) in ranges {
            if let Some(last) = out.last_mut() {
                if last.2 == asn && last.1 < u32::MAX && last.1 + 1 == s {
                    last.1 = e;
                    continue;
                }
            }
            out.push((s, e, asn));
        }
        return out;
    }

    let mut out: Vec<(u32, u32, u32)> = Vec::with_capacity(ranges.len());
    let mut heap: BinaryHeap<Reverse<(u32, u32, usize, u32)>> = BinaryHeap::new();
    let mut idx = 0usize;
    let mut cursor = ranges[0].0;

    while idx < ranges.len() || !heap.is_empty() {
        while let Some(&Reverse((_, end, _, _))) = heap.peek() {
            if end < cursor {
                heap.pop();
            } else {
                break;
            }
        }
        if heap.is_empty() {
            if idx >= ranges.len() {
                break;
            }
            cursor = ranges[idx].0;
        }
        while idx < ranges.len() && ranges[idx].0 <= cursor {
            let (s, e, asn) = ranges[idx];
            heap.push(Reverse((e - s, e, idx, asn)));
            idx += 1;
        }
        while let Some(&Reverse((_, end, _, _))) = heap.peek() {
            if end < cursor {
                heap.pop();
            } else {
                break;
            }
        }
        let Some(&Reverse((_, top_end, _, top_asn))) = heap.peek() else {
            continue;
        };
        let seg_end = if idx < ranges.len() && ranges[idx].0 - 1 < top_end {
            ranges[idx].0 - 1
        } else {
            top_end
        };
        if let Some(last) = out.last_mut() {
            if last.2 == top_asn && last.1 < u32::MAX && last.1 + 1 == cursor {
                last.1 = seg_end;
            } else {
                out.push((cursor, seg_end, top_asn));
            }
        } else {
            out.push((cursor, seg_end, top_asn));
        }
        if seg_end == u32::MAX {
            break;
        }
        cursor = seg_end + 1;
    }
    out
}

/// Normalizes IPv6 `(start, end, asn)` ranges into strictly sorted, disjoint, coalesced intervals.
/// Overlapping ranges are resolved by longest-prefix match (narrower span wins).
pub fn normalize_asn_v6_ranges(mut ranges: Vec<(u128, u128, u32)>) -> Vec<(u128, u128, u32)> {
    ranges.retain(|&(s, e, asn)| s <= e && asn != 0);
    if ranges.is_empty() {
        return Vec::new();
    }
    ranges.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| (a.1 - a.0).cmp(&(b.1 - b.0))).then_with(|| a.2.cmp(&b.2)));

    let has_overlap = ranges.windows(2).any(|w| w[1].0 <= w[0].1);
    if !has_overlap {
        let mut out: Vec<(u128, u128, u32)> = Vec::with_capacity(ranges.len());
        for (s, e, asn) in ranges {
            if let Some(last) = out.last_mut() {
                if last.2 == asn && last.1 < u128::MAX && last.1 + 1 == s {
                    last.1 = e;
                    continue;
                }
            }
            out.push((s, e, asn));
        }
        return out;
    }

    let mut out: Vec<(u128, u128, u32)> = Vec::with_capacity(ranges.len());
    let mut heap: BinaryHeap<Reverse<(u128, u128, usize, u32)>> = BinaryHeap::new();
    let mut idx = 0usize;
    let mut cursor = ranges[0].0;

    while idx < ranges.len() || !heap.is_empty() {
        while let Some(&Reverse((_, end, _, _))) = heap.peek() {
            if end < cursor {
                heap.pop();
            } else {
                break;
            }
        }
        if heap.is_empty() {
            if idx >= ranges.len() {
                break;
            }
            cursor = ranges[idx].0;
        }
        while idx < ranges.len() && ranges[idx].0 <= cursor {
            let (s, e, asn) = ranges[idx];
            heap.push(Reverse((e - s, e, idx, asn)));
            idx += 1;
        }
        while let Some(&Reverse((_, end, _, _))) = heap.peek() {
            if end < cursor {
                heap.pop();
            } else {
                break;
            }
        }
        let Some(&Reverse((_, top_end, _, top_asn))) = heap.peek() else {
            continue;
        };
        let seg_end = if idx < ranges.len() && ranges[idx].0 - 1 < top_end {
            ranges[idx].0 - 1
        } else {
            top_end
        };
        if let Some(last) = out.last_mut() {
            if last.2 == top_asn && last.1 < u128::MAX && last.1 + 1 == cursor {
                last.1 = seg_end;
            } else {
                out.push((cursor, seg_end, top_asn));
            }
        } else {
            out.push((cursor, seg_end, top_asn));
        }
        if seg_end == u128::MAX {
            break;
        }
        cursor = seg_end + 1;
    }
    out
}

/// Encodes zero-copy `FASN` section: 32B header + 65,537-entry `/16` IPv4 jump table + sorted IPv4/IPv6 ASN records.
pub fn encode_asn_section(input: &FgdAsnInput) -> (Vec<u8>, u64) {
    let v4 = normalize_asn_v4_ranges(input.v4.clone());
    let v6 = normalize_asn_v6_ranges(input.v6.clone());
    if v4.is_empty() && v6.is_empty() {
        return (Vec::new(), 0);
    }

    let v4_records_rel_off = align8(FASN_HDR_LEN + FASN_V4_L1_COUNT * 4);
    let v6_records_rel_off = align8(v4_records_rel_off + v4.len() * FASN_V4_REC_LEN);
    let total_len = align8(v6_records_rel_off + v6.len() * FASN_V6_REC_LEN);

    let mut buf = Vec::with_capacity(total_len);
    buf.extend_from_slice(&FASN_MAGIC);
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&(v4.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(v6.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(v4_records_rel_off as u64).to_le_bytes());
    buf.extend_from_slice(&(v6_records_rel_off as u64).to_le_bytes());
    debug_assert_eq!(buf.len(), FASN_HDR_LEN);

    // Emit /16 L1 jump table: l1[b] = first index i with v4[i].end >= (b << 16).
    let mut scan_idx = 0usize;
    for b in 0..65_536usize {
        let b_min = (b as u32) << 16;
        while scan_idx < v4.len() && v4[scan_idx].1 < b_min {
            scan_idx += 1;
        }
        buf.extend_from_slice(&(scan_idx as u32).to_le_bytes());
    }
    buf.extend_from_slice(&(v4.len() as u32).to_le_bytes());
    buf.resize(v4_records_rel_off, 0);

    for (s, e, asn) in &v4 {
        buf.extend_from_slice(&s.to_le_bytes());
        buf.extend_from_slice(&e.to_le_bytes());
        buf.extend_from_slice(&asn.to_le_bytes());
    }
    buf.resize(v6_records_rel_off, 0);

    for (s, e, asn) in &v6 {
        buf.extend_from_slice(&s.to_le_bytes());
        buf.extend_from_slice(&e.to_le_bytes());
        buf.extend_from_slice(&asn.to_le_bytes());
    }
    pad_to_8(&mut buf);
    debug_assert_eq!(buf.len(), total_len);

    (buf, (v4.len() + v6.len()) as u64)
}

#[derive(Debug, Clone, Serialize)]
pub struct FgdCompileStats {
    pub output_path: String,
    pub file_size: u64,
    pub geosite_categories: usize,
    pub geoip_categories: usize,
    pub total_domain_rules: u64,
    pub total_ip_ranges: u64,
    pub asn_ranges: u64,
    pub compile_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FgdInspectReport {
    pub format_version: u8,
    pub file_size: u64,
    pub is_mmap: bool,
    pub crc32_ok: bool,
    pub build_unix_sec: u64,
    pub geosite_categories: usize,
    pub geoip_categories: usize,
    pub has_asn: bool,
    pub asn_ranges: u64,
    pub sample_geosites: Vec<(String, u64)>,
    pub sample_geoips: Vec<(String, u64)>,
}

fn hot_priority(name: &str, hot_list: &[&str]) -> Option<usize> {
    hot_list.iter().position(|&h| h == name)
}

/// Assembles pre-encoded `(name, payload, rule_count)` GeoSite & GeoIP entries into a single
/// 8-byte aligned `.fgd v2` image with hot-category physical clustering and sorted directories.
pub fn assemble_fgd_v2_bytes(
    gs_entries: Vec<(String, Vec<u8>, u64)>,
    gi_entries: Vec<(String, Vec<u8>, u64)>,
) -> (Vec<u8>, u64, u64) {
    let (bytes, total_domain_rules, total_ip_ranges, _) =
        assemble_fgd_v2_bytes_with_asn(gs_entries, gi_entries, None);
    (bytes, total_domain_rules, total_ip_ranges)
}

/// Assembles GeoSite + GeoIP entries plus an optional 4096-byte page-aligned embedded `FASN` section
/// into a single unified 4-in-1 `.fgd v2` image.
pub fn assemble_fgd_v2_bytes_with_asn(
    mut gs_entries: Vec<(String, Vec<u8>, u64)>,
    mut gi_entries: Vec<(String, Vec<u8>, u64)>,
    asn_input: Option<&FgdAsnInput>,
) -> (Vec<u8>, u64, u64, u64) {
    gs_entries.sort_by(|a, b| a.0.cmp(&b.0));
    gs_entries.dedup_by(|a, b| a.0 == b.0);
    gi_entries.sort_by(|a, b| a.0.cmp(&b.0));
    gi_entries.dedup_by(|a, b| a.0 == b.0);

    let gs_dir_off = HEADER_LEN;
    let gi_dir_off = gs_dir_off + gs_entries.len() * DIR_ENTRY_LEN;
    let str_pool_off = gi_dir_off + gi_entries.len() * DIR_ENTRY_LEN;

    let mut str_pool = Vec::new();
    let mut gs_name_meta = Vec::with_capacity(gs_entries.len());
    for (name, _, _) in &gs_entries {
        let off = str_pool_off + str_pool.len();
        str_pool.extend_from_slice(name.as_bytes());
        gs_name_meta.push((off as u32, name.len() as u16));
    }
    let mut gi_name_meta = Vec::with_capacity(gi_entries.len());
    for (name, _, _) in &gi_entries {
        let off = str_pool_off + str_pool.len();
        str_pool.extend_from_slice(name.as_bytes());
        gi_name_meta.push((off as u32, name.len() as u16));
    }
    let data_start = align8(str_pool_off + str_pool.len());

    // Build physical write order: hot GeoSites -> hot GeoIPs -> cold GeoSites -> cold GeoIPs
    enum ItemRef {
        Gs(usize),
        Gi(usize),
    }
    let mut hot_gs: Vec<(usize, usize)> = Vec::new();
    let mut cold_gs: Vec<usize> = Vec::new();
    for (i, (name, _, _)) in gs_entries.iter().enumerate() {
        if let Some(prio) = hot_priority(name, HOT_GEOSITES) {
            hot_gs.push((prio, i));
        } else {
            cold_gs.push(i);
        }
    }
    hot_gs.sort_unstable_by_key(|&(p, _)| p);

    let mut hot_gi: Vec<(usize, usize)> = Vec::new();
    let mut cold_gi: Vec<usize> = Vec::new();
    for (i, (name, _, _)) in gi_entries.iter().enumerate() {
        if let Some(prio) = hot_priority(name, HOT_GEOIPS) {
            hot_gi.push((prio, i));
        } else {
            cold_gi.push(i);
        }
    }
    hot_gi.sort_unstable_by_key(|&(p, _)| p);

    let mut write_order: Vec<ItemRef> =
        Vec::with_capacity(gs_entries.len() + gi_entries.len());
    for (_, i) in hot_gs {
        write_order.push(ItemRef::Gs(i));
    }
    for (_, i) in hot_gi {
        write_order.push(ItemRef::Gi(i));
    }
    for i in cold_gs {
        write_order.push(ItemRef::Gs(i));
    }
    for i in cold_gi {
        write_order.push(ItemRef::Gi(i));
    }

    let mut gs_offsets = vec![(0u64, 0u64); gs_entries.len()];
    let mut gi_offsets = vec![(0u64, 0u64); gi_entries.len()];
    let mut payload_blob = Vec::new();
    for item in write_order {
        pad_to_8(&mut payload_blob);
        let p_off = (data_start + payload_blob.len()) as u64;
        match item {
            ItemRef::Gs(i) => {
                let p = &gs_entries[i].1;
                payload_blob.extend_from_slice(p);
                gs_offsets[i] = (p_off, p.len() as u64);
            }
            ItemRef::Gi(i) => {
                let p = &gi_entries[i].1;
                payload_blob.extend_from_slice(p);
                gi_offsets[i] = (p_off, p.len() as u64);
            }
        }
    }
    pad_to_8(&mut payload_blob);

    // Emit sorted directory tables pointing to the clustered payload offsets
    let mut gs_dir_bytes = Vec::with_capacity(gs_entries.len() * DIR_ENTRY_LEN);
    let mut total_domain_rules = 0u64;
    for (i, (_, _, cnt)) in gs_entries.iter().enumerate() {
        let (name_off, name_len) = gs_name_meta[i];
        let (p_off, p_len) = gs_offsets[i];
        total_domain_rules += *cnt;
        gs_dir_bytes.extend_from_slice(&name_off.to_le_bytes());
        gs_dir_bytes.extend_from_slice(&name_len.to_le_bytes());
        gs_dir_bytes.extend_from_slice(&KIND_GEOSITE.to_le_bytes());
        gs_dir_bytes.extend_from_slice(&p_off.to_le_bytes());
        gs_dir_bytes.extend_from_slice(&p_len.to_le_bytes());
        gs_dir_bytes.extend_from_slice(&cnt.to_le_bytes());
    }

    let mut gi_dir_bytes = Vec::with_capacity(gi_entries.len() * DIR_ENTRY_LEN);
    let mut total_ip_ranges = 0u64;
    for (i, (_, _, cnt)) in gi_entries.iter().enumerate() {
        let (name_off, name_len) = gi_name_meta[i];
        let (p_off, p_len) = gi_offsets[i];
        total_ip_ranges += *cnt;
        gi_dir_bytes.extend_from_slice(&name_off.to_le_bytes());
        gi_dir_bytes.extend_from_slice(&name_len.to_le_bytes());
        gi_dir_bytes.extend_from_slice(&KIND_GEOIP.to_le_bytes());
        gi_dir_bytes.extend_from_slice(&p_off.to_le_bytes());
        gi_dir_bytes.extend_from_slice(&p_len.to_le_bytes());
        gi_dir_bytes.extend_from_slice(&cnt.to_le_bytes());
    }

    let (asn_bytes, asn_ranges) = asn_input
        .map(encode_asn_section)
        .unwrap_or_else(|| (Vec::new(), 0));
    let base_end = data_start + payload_blob.len();
    let (asn_section_off, asn_section_len, file_size, flags) = if !asn_bytes.is_empty() {
        let aligned_off = align4096(base_end);
        let total = (aligned_off + asn_bytes.len()) as u64;
        (
            aligned_off as u64,
            asn_bytes.len() as u32,
            total,
            FGD_FLAG_HAS_ASN,
        )
    } else {
        (0u64, 0u32, base_end as u64, 0u32)
    };
    let build_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let mut file = Vec::with_capacity(file_size as usize);
    file.resize(HEADER_LEN, 0);
    file.extend_from_slice(&gs_dir_bytes);
    file.extend_from_slice(&gi_dir_bytes);
    file.extend_from_slice(&str_pool);
    file.resize(data_start, 0);
    file.extend_from_slice(&payload_blob);
    if !asn_bytes.is_empty() {
        file.resize(asn_section_off as usize, 0);
        file.extend_from_slice(&asn_bytes);
    }
    debug_assert_eq!(file.len() as u64, file_size);

    let body_crc32 = crc32fast::hash(&file[HEADER_LEN..]);
    file[0..4].copy_from_slice(&FGD_MAGIC_V2);
    file[4..8].copy_from_slice(&flags.to_le_bytes());
    file[8..12].copy_from_slice(&(gs_entries.len() as u32).to_le_bytes());
    file[12..16].copy_from_slice(&(gi_entries.len() as u32).to_le_bytes());
    file[16..24].copy_from_slice(&(gs_dir_off as u64).to_le_bytes());
    file[24..32].copy_from_slice(&(gi_dir_off as u64).to_le_bytes());
    file[32..40].copy_from_slice(&file_size.to_le_bytes());
    file[40..48].copy_from_slice(&build_ts.to_le_bytes());
    file[48..52].copy_from_slice(&body_crc32.to_le_bytes());
    file[52..60].copy_from_slice(&asn_section_off.to_le_bytes());
    file[60..64].copy_from_slice(&asn_section_len.to_le_bytes());

    (file, total_domain_rules, total_ip_ranges, asn_ranges)
}

fn merge_geosite_v2_inputs(dst: &mut FgdGeoSiteV2Input, src: &FgdGeoSiteV2Input) {
    // Build unified sorted attribute table (capped at 64) and remap masks for both dst and src.
    let mut attr_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for a in &dst.attr_names {
        attr_set.insert(a.trim().to_ascii_lowercase());
    }
    for a in &src.attr_names {
        attr_set.insert(a.trim().to_ascii_lowercase());
    }
    let new_attr_names: Vec<String> = attr_set.into_iter().take(64).collect();
    let build_remap = |old_names: &[String]| -> Vec<Option<u8>> {
        old_names
            .iter()
            .take(64)
            .map(|n| {
                let lower = n.trim().to_ascii_lowercase();
                new_attr_names
                    .binary_search_by(|k| k.as_str().cmp(lower.as_str()))
                    .ok()
                    .map(|idx| idx as u8)
            })
            .collect()
    };
    let remap_mask = |mask: u64, remap: &[Option<u8>]| -> u64 {
        let mut out = 0u64;
        for (bit, mapped) in remap.iter().enumerate() {
            if (mask & (1u64 << bit)) != 0 {
                if let Some(new_bit) = mapped {
                    out |= 1u64 << *new_bit;
                }
            }
        }
        out
    };

    let src_remap = build_remap(&src.attr_names);
    if new_attr_names != dst.attr_names {
        let dst_remap = build_remap(&dst.attr_names);
        for e in &mut dst.full {
            e.attr_mask = remap_mask(e.attr_mask, &dst_remap);
        }
        for e in &mut dst.suffixes {
            e.attr_mask = remap_mask(e.attr_mask, &dst_remap);
        }
        for e in &mut dst.keywords {
            e.attr_mask = remap_mask(e.attr_mask, &dst_remap);
        }
        for e in &mut dst.regexes {
            e.attr_mask = remap_mask(e.attr_mask, &dst_remap);
        }
        dst.attr_names = new_attr_names;
    }
    for e in &src.full {
        dst.full.push(FgdGeoSiteV2Entry {
            value: e.value.clone(),
            attr_mask: remap_mask(e.attr_mask, &src_remap),
        });
    }
    for e in &src.suffixes {
        dst.suffixes.push(FgdGeoSiteV2Entry {
            value: e.value.clone(),
            attr_mask: remap_mask(e.attr_mask, &src_remap),
        });
    }
    dst.subonly.extend(src.subonly.iter().cloned());
    for e in &src.keywords {
        dst.keywords.push(FgdGeoSiteV2Entry {
            value: e.value.clone(),
            attr_mask: remap_mask(e.attr_mask, &src_remap),
        });
    }
    for e in &src.regexes {
        dst.regexes.push(FgdGeoSiteV2Entry {
            value: e.value.clone(),
            attr_mask: remap_mask(e.attr_mask, &src_remap),
        });
    }
}

/// Compiles v2 GeoSite (with `@attr` bitsets) + GeoIP + optional embedded ASN table into 4-in-1 `.fgd v2`.
/// Duplicate case-insensitive category names are merged instead of silently dropped.
pub fn compile_fgd_v2_with_asn_bytes(
    geosites: &[(String, FgdGeoSiteV2Input)],
    geoips: &[(String, FgdGeoIpInput)],
    asn: Option<&FgdAsnInput>,
) -> (Vec<u8>, u64, u64, u64) {
    let mut merged_gs: std::collections::BTreeMap<String, FgdGeoSiteV2Input> =
        std::collections::BTreeMap::new();
    for (k, v) in geosites {
        let key = k.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        match merged_gs.get_mut(&key) {
            Some(existing) => merge_geosite_v2_inputs(existing, v),
            None => {
                merged_gs.insert(key, v.clone());
            }
        }
    }
    let gs_entries: Vec<(String, Vec<u8>, u64)> = merged_gs
        .into_iter()
        .map(|(k, v)| {
            let (payload, cnt) = encode_geosite_v2_payload(&v);
            (k, payload, cnt)
        })
        .collect();

    let mut merged_gi: std::collections::BTreeMap<String, FgdGeoIpInput> =
        std::collections::BTreeMap::new();
    for (k, v) in geoips {
        let key = k.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        let entry = merged_gi.entry(key).or_default();
        entry.v4.extend_from_slice(&v.v4);
        entry.v6.extend_from_slice(&v.v6);
        entry.reverse_match |= v.reverse_match;
    }
    let gi_entries: Vec<(String, Vec<u8>, u64)> = merged_gi
        .into_iter()
        .map(|(k, v)| {
            let (payload, cnt) = encode_geoip_payload(&v);
            (k, payload, cnt)
        })
        .collect();
    assemble_fgd_v2_bytes_with_asn(gs_entries, gi_entries, asn)
}

/// Compiles v2 GeoSite (with `@attr` bitsets) + GeoIP category maps into `.fgd v2`.
pub fn compile_fgd_v2_bytes(
    geosites: &[(String, FgdGeoSiteV2Input)],
    geoips: &[(String, FgdGeoIpInput)],
) -> (Vec<u8>, u64, u64) {
    let (bytes, total_domain_rules, total_ip_ranges, _) =
        compile_fgd_v2_with_asn_bytes(geosites, geoips, None);
    (bytes, total_domain_rules, total_ip_ranges)
}

/// Compiles simple `FgdGeoSiteInput` + `FgdGeoIpInput` category maps into `.fgd v2`.
pub fn compile_fgd_bytes(
    geosites: &[(String, FgdGeoSiteInput)],
    geoips: &[(String, FgdGeoIpInput)],
) -> (Vec<u8>, u64, u64) {
    let gs_v2: Vec<(String, FgdGeoSiteV2Input)> = geosites
        .iter()
        .map(|(k, v)| (k.clone(), FgdGeoSiteV2Input::from(v)))
        .collect();
    compile_fgd_v2_bytes(&gs_v2, geoips)
}

/// Decompresses a zstd-compressed `fletch.fgd.zst` archive into a verified `.fgd` file atomically.
pub fn unpack_fgd_zst(zst_path: &Path, output_path: &Path) -> Result<FgdInspectReport> {
    const MAX_FGD_UNPACK_BYTES: usize = 256 * 1024 * 1024;
    let file = File::open(zst_path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    if magic != [0x28, 0xB5, 0x2F, 0xFD] {
        bail!("input file {} is not a valid zstd frame", zst_path.display());
    }
    let file = File::open(zst_path)?;
    let decoder = StreamingDecoder::new(BufReader::with_capacity(64 * 1024, file))
        .map_err(|e| anyhow!("zstd decoder init failed: {e}"))?;
    let mut limited = decoder.take((MAX_FGD_UNPACK_BYTES + 1) as u64);
    let mut decoded = Vec::new();
    limited.read_to_end(&mut decoded)?;
    if decoded.len() > MAX_FGD_UNPACK_BYTES {
        bail!(
            "decompressed FGD payload exceeds safety limit ({MAX_FGD_UNPACK_BYTES} bytes)"
        );
    }

    // Verify FGD header & CRC32 integrity before touching target file
    let check = FgdFile::from_bytes(decoded.clone())?;
    check.verify_checksum()?;

    crate::common::write_bytes_atomic(output_path, &decoded)?;

    let mapped = FgdFile::open_mmap(output_path)?;
    Ok(mapped.inspect())
}

#[derive(Debug, Clone, Copy)]
struct FgdAsnMeta {
    section_off: usize,
    section_len: usize,
    v4_count: usize,
    v6_count: usize,
    v4_rel_off: usize,
    v6_rel_off: usize,
}

/// Memory-mapped read-only Fletch GeoData archive (supports both `FGD\x01` and `FGD\x02`,
/// including optional page-aligned embedded `FASN` table).
pub struct FgdFile {
    backing: MmapBuf,
    version: u8,
    geosite_count: usize,
    geoip_count: usize,
    geosite_dir_off: usize,
    geoip_dir_off: usize,
    build_unix_sec: u64,
    body_crc32: u32,
    asn_meta: Option<FgdAsnMeta>,
    /// Lazily compiled `(attr_mask, Regex)` lists only for categories containing regex rules.
    regex_cache: RwLock<HashMap<usize, Arc<Vec<(u64, Regex)>>>>,
}

impl FgdFile {
    /// Opens a `.fgd` file using zero-copy OS memory mapping (`CreateFileMappingW` / `MapViewOfFile` on Windows).
    /// Cold-open validates header + directory bounds in < 0.1 ms without touching data pages.
    pub fn open_mmap(path: &Path) -> Result<Self> {
        Self::from_backing(MmapBuf::open(path)?)
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        Self::from_backing(MmapBuf::from_vec(bytes))
    }

    fn from_backing(backing: MmapBuf) -> Result<Self> {
        let data = backing.as_slice();
        if data.len() < HEADER_LEN {
            bail!("FGD file smaller than 64-byte header");
        }
        let version = if data[0..4] == FGD_MAGIC_V2 {
            2u8
        } else if data[0..4] == FGD_MAGIC_V1 {
            1u8
        } else {
            bail!("invalid FGD magic header");
        };
        let flags = rd_u32(data, 4);
        let geosite_count = rd_u32(data, 8) as usize;
        let geoip_count = rd_u32(data, 12) as usize;
        let geosite_dir_off = usize::try_from(rd_u64(data, 16))
            .map_err(|_| anyhow!("geosite_dir_off exceeds usize"))?;
        let geoip_dir_off = usize::try_from(rd_u64(data, 24))
            .map_err(|_| anyhow!("geoip_dir_off exceeds usize"))?;
        let file_size = usize::try_from(rd_u64(data, 32))
            .map_err(|_| anyhow!("file_size exceeds usize"))?;
        let build_unix_sec = rd_u64(data, 40);
        let body_crc32 = rd_u32(data, 48);

        if file_size != data.len() {
            bail!(
                "FGD file size mismatch: header says {file_size}, actual {}",
                data.len()
            );
        }
        let gs_dir_end = geosite_dir_off
            .checked_add(
                geosite_count
                    .checked_mul(DIR_ENTRY_LEN)
                    .ok_or_else(|| anyhow!("geosite dir overflow"))?,
            )
            .ok_or_else(|| anyhow!("geosite dir end overflow"))?;
        let gi_dir_end = geoip_dir_off
            .checked_add(
                geoip_count
                    .checked_mul(DIR_ENTRY_LEN)
                    .ok_or_else(|| anyhow!("geoip dir overflow"))?,
            )
            .ok_or_else(|| anyhow!("geoip dir end overflow"))?;
        if gs_dir_end > data.len() || gi_dir_end > data.len() {
            bail!("FGD directory tables out of bounds");
        }

        let asn_meta = if version >= 2 && (flags & FGD_FLAG_HAS_ASN) != 0 {
            let section_off = usize::try_from(rd_u64(data, 52))
                .map_err(|_| anyhow!("FGD ASN section_off exceeds usize"))?;
            let section_len = rd_u32(data, 60) as usize;
            let section_end = section_off
                .checked_add(section_len)
                .ok_or_else(|| anyhow!("FGD ASN section overflow"))?;
            if section_off < HEADER_LEN || section_len < FASN_HDR_LEN || section_end > data.len() {
                bail!("FGD ASN section out of bounds");
            }
            let sec = &data[section_off..section_end];
            if sec[0..4] != FASN_MAGIC {
                bail!("invalid FASN magic header inside FGD");
            }
            let asn_ver = rd_u32(sec, 4);
            if asn_ver != 1 {
                bail!("unsupported FASN section version: {asn_ver}");
            }
            let v4_count = rd_u32(sec, 8) as usize;
            let v6_count = rd_u32(sec, 12) as usize;
            let v4_rel_off = usize::try_from(rd_u64(sec, 16))
                .map_err(|_| anyhow!("FASN v4_rel_off exceeds usize"))?;
            let v6_rel_off = usize::try_from(rd_u64(sec, 24))
                .map_err(|_| anyhow!("FASN v6_rel_off exceeds usize"))?;
            let l1_end = FASN_HDR_LEN + FASN_V4_L1_COUNT * 4;
            let v4_end = v4_rel_off
                .checked_add(
                    v4_count
                        .checked_mul(FASN_V4_REC_LEN)
                        .ok_or_else(|| anyhow!("FASN v4 table overflow"))?,
                )
                .ok_or_else(|| anyhow!("FASN v4 end overflow"))?;
            let v6_end = v6_rel_off
                .checked_add(
                    v6_count
                        .checked_mul(FASN_V6_REC_LEN)
                        .ok_or_else(|| anyhow!("FASN v6 table overflow"))?,
                )
                .ok_or_else(|| anyhow!("FASN v6 end overflow"))?;
            if l1_end > sec.len() || v4_rel_off < l1_end || v4_end > sec.len() || v6_end > sec.len() {
                bail!("FASN internal tables out of bounds");
            }
            Some(FgdAsnMeta {
                section_off,
                section_len,
                v4_count,
                v6_count,
                v4_rel_off,
                v6_rel_off,
            })
        } else {
            None
        };

        Ok(Self {
            backing,
            version,
            geosite_count,
            geoip_count,
            geosite_dir_off,
            geoip_dir_off,
            build_unix_sec,
            body_crc32,
            asn_meta,
            regex_cache: RwLock::new(HashMap::new()),
        })
    }

    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn verify_checksum(&self) -> Result<()> {
        let data = self.backing.as_slice();
        let actual = crc32fast::hash(&data[HEADER_LEN..]);
        if actual != self.body_crc32 {
            bail!(
                "FGD CRC32 integrity mismatch: expected 0x{:08x}, got 0x{:08x}",
                self.body_crc32,
                actual
            );
        }
        Ok(())
    }

    pub fn is_mmap(&self) -> bool {
        self.backing.is_mmap()
    }

    pub fn file_size(&self) -> u64 {
        self.backing.as_slice().len() as u64
    }

    pub fn geosite_count(&self) -> usize {
        self.geosite_count
    }

    pub fn geoip_count(&self) -> usize {
        self.geoip_count
    }

    pub fn first_geosite_rule_count(&self) -> u64 {
        self.dir_entry_slice(self.geosite_dir_off, 0)
            .map(|(_, _, _, c)| c)
            .unwrap_or(0)
    }

    pub fn first_geoip_rule_count(&self) -> u64 {
        self.dir_entry_slice(self.geoip_dir_off, 0)
            .map(|(_, _, _, c)| c)
            .unwrap_or(0)
    }

    #[inline]
    fn dir_entry_slice(&self, dir_off: usize, idx: usize) -> Option<(&[u8], usize, usize, u64)> {
        let data = self.backing.as_slice();
        let entry_off = dir_off.checked_add(idx.checked_mul(DIR_ENTRY_LEN)?)?;
        if entry_off.checked_add(DIR_ENTRY_LEN)? > data.len() {
            return None;
        }
        let name_off = rd_u32(data, entry_off) as usize;
        let name_len = rd_u16(data, entry_off + 4) as usize;
        let payload_off = usize::try_from(rd_u64(data, entry_off + 8)).ok()?;
        let payload_len = usize::try_from(rd_u64(data, entry_off + 16)).ok()?;
        let rule_count = rd_u64(data, entry_off + 24);
        if name_off.checked_add(name_len)? > data.len()
            || payload_off.checked_add(payload_len)? > data.len()
        {
            return None;
        }
        Some((
            &data[name_off..name_off + name_len],
            payload_off,
            payload_len,
            rule_count,
        ))
    }

    /// Binary-searches the sorted directory table directly inside the mmap buffer (`O(log C)`, 0 allocs).
    fn find_entry(&self, dir_off: usize, count: usize, code_lower: &[u8]) -> Option<(usize, usize, usize)> {
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = (lo + hi) >> 1;
            let (name, payload_off, payload_len, _) = self.dir_entry_slice(dir_off, mid)?;
            match name.cmp(code_lower) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some((mid, payload_off, payload_len)),
            }
        }
        None
    }

    /// Resolves a GeoSite query (`"google"`, `"google@cn"`, `"google@!cn"`, `"google@cn@!ads"`)
    /// into an `O(1)` handle for zero-search runtime matching.
    pub fn resolve_geosite(&self, code: &str) -> Option<FgdGeoSiteHandle> {
        let code_buf = normalize_domain_stack(code);
        let code_str = code_buf.as_str();
        if code_str.is_empty() {
            return None;
        }
        // v1 archives store expanded `base@attr` directory entries directly
        if self.version == 1 {
            let (idx, _, _) =
                self.find_entry(self.geosite_dir_off, self.geosite_count, code_str.as_bytes())?;
            return Some(FgdGeoSiteHandle {
                entry_idx: idx as u32,
                req_pos: 0,
                req_neg: 0,
                always_false: false,
            });
        }
        // v2 archives merge `@attr` filters into the single base Trie
        let mut parts = code_str.split('@');
        let base = parts.next()?.trim();
        if base.is_empty() {
            return None;
        }
        let (idx, p_off, p_len) =
            self.find_entry(self.geosite_dir_off, self.geosite_count, base.as_bytes())?;
        let mut req_pos = 0u64;
        let mut req_neg = 0u64;
        let mut always_false = false;

        let mut any_attr = false;
        let payload = &self.backing.as_slice()[p_off..p_off + p_len];
        let mut parsed_view: Option<FgdGeoSiteViewV2<'_>> = None;

        for raw_attr in parts {
            let attr = raw_attr.trim();
            if attr.is_empty() {
                continue;
            }
            if !any_attr {
                any_attr = true;
                parsed_view = FgdGeoSiteViewV2::parse(payload).ok();
            }
            let Some(view) = parsed_view else {
                return None;
            };
            if let Some(neg) = attr.strip_prefix('!') {
                if !neg.is_empty() {
                    if let Some(bit) = view.find_attr_bit(neg.as_bytes()) {
                        req_neg |= 1u64 << bit;
                    }
                }
            } else if let Some(bit) = view.find_attr_bit(attr.as_bytes()) {
                req_pos |= 1u64 << bit;
            } else {
                always_false = true;
            }
        }
        if (req_pos & req_neg) != 0 {
            always_false = true;
        }
        Some(FgdGeoSiteHandle {
            entry_idx: idx as u32,
            req_pos,
            req_neg,
            always_false,
        })
    }

    /// `O(1)` lookup by pre-resolved `FgdGeoSiteHandle` (`domain_lower` must already be trimmed lowercase).
    #[inline]
    pub fn match_geosite_handle(&self, handle: FgdGeoSiteHandle, domain_lower: &str) -> bool {
        if handle.always_false || domain_lower.is_empty() {
            return false;
        }
        let idx = handle.entry_idx as usize;
        if idx >= self.geosite_count {
            return false;
        }
        let Some((_, p_off, p_len, _)) = self.dir_entry_slice(self.geosite_dir_off, idx) else {
            return false;
        };
        let payload = &self.backing.as_slice()[p_off..p_off + p_len];
        let Ok(view) = FgdGeoSiteView::parse_versioned(self.version, payload) else {
            return false;
        };
        if view.matches_trie_and_keywords_filtered(domain_lower, handle.req_pos, handle.req_neg) {
            return true;
        }
        if view.has_regexes() {
            let cached = self.regex_cache.read().get(&idx).cloned();
            let compiled = match cached {
                Some(c) => c,
                None => {
                    let fresh = Arc::new(view.compile_regexes_with_masks());
                    self.regex_cache.write().insert(idx, fresh.clone());
                    fresh
                }
            };
            for (mask, re) in compiled.iter() {
                if (*mask & handle.req_pos) == handle.req_pos
                    && (*mask & handle.req_neg) == 0
                    && re.is_match(domain_lower)
                {
                    return true;
                }
            }
        }
        false
    }

    /// Looks up `domain` in GeoSite category `code` (`None` if category does not exist in this `.fgd`).
    pub fn match_geosite(&self, code: &str, domain: &str) -> Option<bool> {
        let handle = self.resolve_geosite(code)?;
        let dom_buf = normalize_domain_stack(domain);
        Some(self.match_geosite_handle(handle, dom_buf.as_str()))
    }

    /// Resolves a GeoIP code (`"cn"`, `"us"`, ...) into an `O(1)` handle.
    pub fn resolve_geoip(&self, code: &str) -> Option<FgdGeoIpHandle> {
        let code_buf = normalize_domain_stack(code);
        let code_bytes = code_buf.as_str().as_bytes();
        if code_bytes.is_empty() {
            return None;
        }
        let (idx, _, _) = self.find_entry(self.geoip_dir_off, self.geoip_count, code_bytes)?;
        Some(FgdGeoIpHandle {
            entry_idx: idx as u32,
        })
    }

    /// `O(1)` lookup by pre-resolved `FgdGeoIpHandle`.
    #[inline]
    pub fn match_geoip_handle(&self, handle: FgdGeoIpHandle, ip: IpAddr) -> bool {
        let idx = handle.entry_idx as usize;
        if idx >= self.geoip_count {
            return false;
        }
        let Some((_, p_off, p_len, _)) = self.dir_entry_slice(self.geoip_dir_off, idx) else {
            return false;
        };
        let payload = &self.backing.as_slice()[p_off..p_off + p_len];
        FgdGeoIpView::parse(payload)
            .map(|v| v.matches(ip))
            .unwrap_or(false)
    }

    /// Looks up `ip` in GeoIP category `code` (`None` if category does not exist in this `.fgd`).
    pub fn match_geoip(&self, code: &str, ip: IpAddr) -> Option<bool> {
        let handle = self.resolve_geoip(code)?;
        Some(self.match_geoip_handle(handle, ip))
    }

    #[inline]
    pub fn has_asn(&self) -> bool {
        self.asn_meta.is_some()
    }

    #[inline]
    pub fn asn_range_count(&self) -> u64 {
        self.asn_meta
            .map(|m| (m.v4_count + m.v6_count) as u64)
            .unwrap_or(0)
    }

    /// Zero-copy `O(1)` `/16`-indexed IPv4 + binary-search IPv6 ASN lookup directly inside mmap.
    #[inline]
    pub fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
        let meta = self.asn_meta?;
        let sec = &self.backing.as_slice()[meta.section_off..meta.section_off + meta.section_len];
        let norm = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        match norm {
            IpAddr::V4(v4) => {
                if meta.v4_count == 0 {
                    return None;
                }
                let q = u32::from(v4);
                let bucket = (q >> 16) as usize;
                let mut lo = rd_u32(sec, FASN_HDR_LEN + bucket * 4) as usize;
                let next_lo = rd_u32(sec, FASN_HDR_LEN + (bucket + 1) * 4) as usize;
                let mut hi = next_lo.saturating_add(1).min(meta.v4_count);
                if lo > hi {
                    return None;
                }
                while lo < hi {
                    let mid = (lo + hi) >> 1;
                    let off = meta.v4_rel_off + mid * FASN_V4_REC_LEN;
                    let start = rd_u32(sec, off);
                    let end = rd_u32(sec, off + 4);
                    if q < start {
                        hi = mid;
                    } else if q > end {
                        lo = mid + 1;
                    } else {
                        return Some(rd_u32(sec, off + 8));
                    }
                }
                None
            }
            IpAddr::V6(v6) => {
                if meta.v6_count == 0 {
                    return None;
                }
                let q = u128::from(v6);
                let mut lo = 0usize;
                let mut hi = meta.v6_count;
                while lo < hi {
                    let mid = (lo + hi) >> 1;
                    let off = meta.v6_rel_off + mid * FASN_V6_REC_LEN;
                    let start = rd_u128(sec, off);
                    let end = rd_u128(sec, off + 16);
                    if q < start {
                        hi = mid;
                    } else if q > end {
                        lo = mid + 1;
                    } else {
                        return Some(rd_u32(sec, off + 32));
                    }
                }
                None
            }
        }
    }

    pub fn inspect(&self) -> FgdInspectReport {
        let crc32_ok = self.verify_checksum().is_ok();
        let mut sample_geosites = Vec::new();
        for i in 0..self.geosite_count.min(12) {
            if let Some((name, _, _, cnt)) = self.dir_entry_slice(self.geosite_dir_off, i) {
                sample_geosites.push((String::from_utf8_lossy(name).into_owned(), cnt));
            }
        }
        let mut sample_geoips = Vec::new();
        for i in 0..self.geoip_count.min(12) {
            if let Some((name, _, _, cnt)) = self.dir_entry_slice(self.geoip_dir_off, i) {
                sample_geoips.push((String::from_utf8_lossy(name).into_owned(), cnt));
            }
        }
        FgdInspectReport {
            format_version: self.version,
            file_size: self.file_size(),
            is_mmap: self.is_mmap(),
            crc32_ok,
            build_unix_sec: self.build_unix_sec,
            geosite_categories: self.geosite_count,
            geoip_categories: self.geoip_count,
            has_asn: self.has_asn(),
            asn_ranges: self.asn_range_count(),
            sample_geosites,
            sample_geoips,
        }
    }
}

/// Ensures `File` import is always used on non-Windows targets too.
#[allow(dead_code)]
fn _use_file(_: Option<File>) {}
