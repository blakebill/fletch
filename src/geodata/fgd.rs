//! Fletch GeoData v2 (`.fgd`): 8-byte aligned, zero-copy mmap GeoSite + GeoIP + ASN engine.
use crate::rules::HostLower;
use anyhow::{anyhow, bail, Result};
use ipnet::IpNet;
use regex::{Regex, RegexSet};
use serde::Serialize;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap},
    fs::File,
};
use std::{
    io::BufReader,
    net::IpAddr,
    path::Path,
    str,
    sync::{Arc, OnceLock},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
pub const FGD_MAGIC_V2: [u8; 4] = *b"FGD\x02";
pub const FGD_FLAG_HAS_ASN: u32 = 1 << 0;
pub const FASN_MAGIC: [u8; 4] = *b"FASN";
const HDR_LEN: usize = 64;
const DIR_LEN: usize = 32;
const GS_HDR_V2: usize = 128;
const GI_HDR: usize = 16;
const FASN_HDR: usize = 32;
const FASN_L1: usize = 65_537;
const GS_FLAG_LEGACY: u32 = 1;
const GS_FLAG_FLAT: u32 = 2;
const GS_FLAG_S64: u32 = 4;
const LF_EX: u8 = 1;
const LF_SU: u8 = 2;
const LF_SUB: u8 = 4;
const LF_ATTR: u8 = 8;
const LF_MEX: u8 = 16;
const LF_MSU: u8 = 32;
const LF_PID32: u8 = 64;
const LF_HL16: u8 = 128;
const HOT_GS: &[&str] = &[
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
const HOT_GI: &[&str] = &[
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
#[inline]
pub(crate) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}
pub(crate) fn drain_arc<T>(arc: Arc<T>) {
    for _ in 0..500 {
        if Arc::strong_count(&arc) == 1 {
            break;
        }
        std::thread::yield_now();
    }
    drop(arc);
}
pub(crate) fn wildcard_to_regex(pat: &str, mode: u8) -> String {
    let mut b = String::with_capacity(pat.len() + 16);
    for ch in pat.chars() {
        match ch {
            '*' => b.push_str(r"[^.]*"),
            '?' => b.push_str(r"[^.]"),
            o => {
                let mut t = [0u8; 4];
                b.push_str(&regex::escape(o.encode_utf8(&mut t)));
            }
        }
    }
    match mode {
        0 => format!("^{b}$"),
        1 => format!(r"^(?:.+\.)?{b}$"),
        2 => format!(r"^.+\.{b}$"),
        _ => b,
    }
}
pub(crate) trait IpUint: Copy + Ord + Eq {
    const MAX: Self;
    const BYTES: usize;
    fn sat_add1(self) -> Self;
    fn add1(self) -> Self;
    fn sub1(self) -> Self;
    fn diff(self, r: Self) -> Self;
    fn read_le(b: &[u8], o: usize) -> Self;
    fn write_le(self, o: &mut Vec<u8>);
}
macro_rules! impl_ip_uint {
    ($t:ty, $n:expr, $rd:ident) => {
        impl IpUint for $t {
            const MAX: Self = <$t>::MAX;
            const BYTES: usize = $n;
            #[inline]
            fn sat_add1(self) -> Self {
                self.saturating_add(1)
            }
            #[inline]
            fn add1(self) -> Self {
                self + 1
            }
            #[inline]
            fn sub1(self) -> Self {
                self - 1
            }
            #[inline]
            fn diff(self, r: Self) -> Self {
                self - r
            }
            #[inline]
            fn read_le(b: &[u8], o: usize) -> Self {
                $rd(b, o)
            }
            #[inline]
            fn write_le(self, o: &mut Vec<u8>) {
                o.extend_from_slice(&self.to_le_bytes());
            }
        }
    };
}
impl_ip_uint!(u32, 4, rd_u32);
impl_ip_uint!(u128, 16, rd_u128);
pub(crate) fn merge_ranges<T: IpUint>(mut rs: Vec<(T, T)>) -> Vec<(T, T)> {
    rs.retain(|&(s, e)| s <= e);
    if rs.is_empty() {
        return rs;
    }
    rs.sort_unstable();
    let (mut out, mut cur) = (Vec::with_capacity(rs.len()), rs[0]);
    for (s, e) in rs.into_iter().skip(1) {
        if s <= cur.1.sat_add1() {
            if e > cur.1 {
                cur.1 = e;
            }
        } else {
            out.push(cur);
            cur = (s, e);
        }
    }
    out.push(cur);
    out
}
pub(crate) fn normalize_asn_ranges<T: IpUint>(mut rs: Vec<(T, T, u32)>) -> Vec<(T, T, u32)> {
    rs.retain(|&(s, e, a)| s <= e && a != 0);
    if rs.is_empty() {
        return vec![];
    }
    rs.sort_unstable_by(|a, b| {
        a.0.cmp(&b.0)
            .then(a.1.diff(a.0).cmp(&b.1.diff(b.0)))
            .then(a.2.cmp(&b.2))
    });
    let mut out: Vec<(T, T, u32)> = Vec::with_capacity(rs.len());
    let mut push = |s: T, e: T, a: u32| {
        if let Some(l) = out.last_mut() {
            if l.2 == a && l.1 < T::MAX && l.1.add1() == s {
                l.1 = e;
                return;
            }
        }
        out.push((s, e, a));
    };
    if !rs.windows(2).any(|w| w[1].0 <= w[0].1) {
        for (s, e, a) in rs {
            push(s, e, a);
        }
        return out;
    }
    let (mut heap, mut i, mut cur) = (
        BinaryHeap::<Reverse<(T, T, usize, u32)>>::new(),
        0usize,
        rs[0].0,
    );
    while i < rs.len() || !heap.is_empty() {
        while heap.peek().is_some_and(|&Reverse((_, e, _, _))| e < cur) {
            heap.pop();
        }
        if heap.is_empty() {
            if i >= rs.len() {
                break;
            }
            cur = rs[i].0;
        }
        while i < rs.len() && rs[i].0 <= cur {
            let (s, e, a) = rs[i];
            heap.push(Reverse((e.diff(s), e, i, a)));
            i += 1;
        }
        while heap.peek().is_some_and(|&Reverse((_, e, _, _))| e < cur) {
            heap.pop();
        }
        let Some(&Reverse((_, te, _, ta))) = heap.peek() else {
            continue;
        };
        let se = if i < rs.len() && rs[i].0.sub1() < te {
            rs[i].0.sub1()
        } else {
            te
        };
        push(cur, se, ta);
        if se == T::MAX {
            break;
        }
        cur = se.add1();
    }
    out
}
fn open_nonempty_file(path: &Path) -> Result<(File, usize)> {
    let file = File::open(path)?;
    let len = usize::try_from(file.metadata()?.len()).map_err(|_| anyhow!("file too large"))?;
    if len == 0 {
        bail!("cannot mmap empty file {}", path.display());
    }
    Ok((file, len))
}
#[cfg(windows)]
mod win_mmap {
    use super::open_nonempty_file;
    use anyhow::{bail, Result};
    use std::{ffi::c_void as Cv, fs::File, os::windows::io::AsRawHandle, path::Path, ptr, slice};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE as H};
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileMappingW(h: H, a: *const Cv, p: u32, hi: u32, lo: u32, n: *const u16) -> H;
        fn MapViewOfFile(h: H, access: u32, hi: u32, lo: u32, bytes: usize) -> *mut Cv;
        fn UnmapViewOfFile(base: *const Cv) -> i32;
    }
    pub struct WinMmap {
        _file: File,
        mapping: H,
        ptr: *const u8,
        len: usize,
    }
    unsafe impl Send for WinMmap {}
    unsafe impl Sync for WinMmap {}
    impl WinMmap {
        pub fn open(path: &Path) -> Result<Self> {
            let (file, len) = open_nonempty_file(path)?;
            unsafe {
                let m = CreateFileMappingW(
                    file.as_raw_handle() as H,
                    ptr::null(),
                    2,
                    0,
                    0,
                    ptr::null(),
                );
                if m.is_null() {
                    bail!("CreateFileMappingW: {}", std::io::Error::last_os_error());
                }
                let v = MapViewOfFile(m, 4, 0, 0, 0);
                if v.is_null() {
                    CloseHandle(m);
                    bail!("MapViewOfFile: {}", std::io::Error::last_os_error());
                }
                Ok(Self {
                    _file: file,
                    mapping: m,
                    ptr: v as *const u8,
                    len,
                })
            }
        }
        #[inline]
        pub fn as_slice(&self) -> &[u8] {
            unsafe { slice::from_raw_parts(self.ptr, self.len) }
        }
    }
    impl Drop for WinMmap {
        fn drop(&mut self) {
            unsafe {
                if !self.ptr.is_null() {
                    let _ = UnmapViewOfFile(self.ptr as *const Cv);
                }
                if !self.mapping.is_null() {
                    let _ = CloseHandle(self.mapping);
                }
            }
        }
    }
}
#[cfg(all(unix, target_pointer_width = "64"))]
mod unix_mmap {
    use super::open_nonempty_file;
    use anyhow::{bail, Result};
    use std::{ffi::c_void as Cv, fs::File, os::fd::AsRawFd, path::Path, ptr, slice};
    const PROT_READ: i32 = 1;
    const MAP_PRIVATE: i32 = 2;
    extern "C" {
        fn mmap(addr: *mut Cv, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut Cv;
        fn munmap(addr: *mut Cv, len: usize) -> i32;
    }
    pub struct UnixMmap {
        _file: File,
        ptr: *const u8,
        len: usize,
    }
    unsafe impl Send for UnixMmap {}
    unsafe impl Sync for UnixMmap {}
    impl UnixMmap {
        pub fn open(path: &Path) -> Result<Self> {
            let (file, len) = open_nonempty_file(path)?;
            let p = unsafe {
                mmap(
                    ptr::null_mut(),
                    len,
                    PROT_READ,
                    MAP_PRIVATE,
                    file.as_raw_fd(),
                    0,
                )
            };
            if p.is_null() || (p as isize) == -1 {
                bail!(
                    "mmap {}: {}",
                    path.display(),
                    std::io::Error::last_os_error()
                );
            }
            Ok(Self {
                _file: file,
                ptr: p as *const u8,
                len,
            })
        }
        #[inline]
        pub fn as_slice(&self) -> &[u8] {
            unsafe { slice::from_raw_parts(self.ptr, self.len) }
        }
    }
    impl Drop for UnixMmap {
        fn drop(&mut self) {
            unsafe {
                if !self.ptr.is_null() {
                    let _ = munmap(self.ptr as *mut Cv, self.len);
                }
            }
        }
    }
}
pub enum MmapBuf {
    #[cfg(windows)]
    Mmap(win_mmap::WinMmap),
    #[cfg(all(unix, target_pointer_width = "64"))]
    Mmap(unix_mmap::UnixMmap),
    Owned(Arc<[u8]>),
}
impl MmapBuf {
    pub fn open(path: &Path) -> Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self::Mmap(win_mmap::WinMmap::open(path)?))
        }
        #[cfg(all(unix, target_pointer_width = "64"))]
        {
            Ok(Self::Mmap(unix_mmap::UnixMmap::open(path)?))
        }
        #[cfg(not(any(windows, all(unix, target_pointer_width = "64"))))]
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
            #[cfg(any(windows, all(unix, target_pointer_width = "64")))]
            Self::Mmap(m) => m.as_slice(),
            Self::Owned(v) => v.as_ref(),
        }
    }
    pub fn is_mmap(&self) -> bool {
        #[cfg(any(windows, all(unix, target_pointer_width = "64")))]
        {
            matches!(self, Self::Mmap(_))
        }
        #[cfg(not(any(windows, all(unix, target_pointer_width = "64"))))]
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
macro_rules! def_rd { ($($f:ident:$t:ty,$n:expr);+) => { $(#[inline] fn $f(b: &[u8], o: usize) -> $t {
  <$t>::from_le_bytes(b[o..o + $n].try_into().unwrap()) })+ }; }
def_rd!(rd_u16:u16,2; rd_u32:u32,4; rd_u64:u64,8; rd_u128:u128,16);
fn put_u32s(b: &mut Vec<u8>, xs: &[u32]) {
    for &w in xs {
        b.extend_from_slice(&w.to_le_bytes());
    }
}
fn put_u64s(b: &mut Vec<u8>, xs: &[u64]) {
    for &w in xs {
        b.extend_from_slice(&w.to_le_bytes());
    }
}
#[inline]
fn align8(n: usize) -> usize {
    (n + 7) & !7
}
#[inline]
fn pad8(b: &mut Vec<u8>) {
    let r = b.len() & 7;
    if r != 0 {
        b.resize(b.len() + 8 - r, 0);
    }
}
#[inline]
fn rd_mask(d: &[u8], o: usize, mb: usize) -> u64 {
    match mb {
        1 => d[o] as u64,
        2 => rd_u16(d, o) as u64,
        4 => rd_u32(d, o) as u64,
        8 => rd_u64(d, o),
        _ => 0,
    }
}
fn wr_mask(b: &mut Vec<u8>, m: u64, mb: usize) {
    if matches!(mb, 1 | 2 | 4 | 8) {
        b.extend_from_slice(&m.to_le_bytes()[..mb]);
    }
}
fn chk_span(total: usize, off: usize, cnt: usize, mul: usize) -> Result<usize> {
    let bytes = cnt.checked_mul(mul).ok_or_else(|| anyhow!("FGD size ov"))?;
    off.checked_add(bytes)
        .filter(|&e| e <= total)
        .ok_or_else(|| anyhow!("FGD section OOB"))
}
const ROLL_INIT: u64 = 0xcbf2_9ce4_8422_2325;
const ROLL_PRIME: u64 = 0x0000_0100_0000_01b3;
#[inline]
fn roll_step(h: u64, b: u8) -> u64 {
    (h ^ b as u64).wrapping_mul(ROLL_PRIME)
}
#[inline]
fn hash_dom_rev(s: &[u8]) -> u64 {
    let mut h = ROLL_INIT;
    for &b in s.iter().rev() {
        h = roll_step(h, b);
    }
    h ^ (h >> 33)
}
fn build_rank_select(bitmap: &[u64]) -> (Vec<u32>, Vec<u32>) {
    let nsb = (bitmap.len() + 3) >> 2;
    let (mut rank, mut sel, mut acc, mut nxt) = (Vec::with_capacity(nsb + 1), vec![], 0u32, 0u32);
    for sb in 0..nsb {
        rank.push(acc);
        let end = ((sb << 2) + 4).min(bitmap.len());
        let ones: u32 = bitmap[sb << 2..end].iter().map(|w| w.count_ones()).sum();
        while nxt < acc + ones {
            sel.push(sb as u32);
            nxt = nxt.saturating_add(256);
        }
        acc += ones;
    }
    rank.push(acc);
    (rank, sel)
}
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
    pub attr_mask: u64,
}
#[derive(Debug, Default, Clone)]
pub struct FgdGeoSiteV2Input {
    pub attr_names: Vec<String>,
    pub full: Vec<FgdGeoSiteV2Entry>,
    pub suffixes: Vec<FgdGeoSiteV2Entry>,
    pub subonly: Vec<String>,
    pub keywords: Vec<FgdGeoSiteV2Entry>,
    pub regexes: Vec<FgdGeoSiteV2Entry>,
}
impl FgdGeoSiteV2Input {
    pub(crate) fn with_attrs(attrs: impl IntoIterator<Item = String>) -> Self {
        Self {
            attr_names: attrs.into_iter().take(64).collect(),
            ..Default::default()
        }
    }
    pub(crate) fn attr_mask(&self, attrs: &[String]) -> u64 {
        attrs.iter().fold(0u64, |m, a| {
            self.attr_names
                .binary_search_by(|k| k.as_str().cmp(a))
                .map_or(m, |i| m | (1u64 << i))
        })
    }
}
impl From<&FgdGeoSiteInput> for FgdGeoSiteV2Input {
    fn from(v: &FgdGeoSiteInput) -> Self {
        let w = |xs: &[String]| -> Vec<_> {
            xs.iter()
                .map(|s| FgdGeoSiteV2Entry {
                    value: s.clone(),
                    attr_mask: 0,
                })
                .collect()
        };
        Self {
            attr_names: vec![],
            full: w(&v.full),
            suffixes: w(&v.suffixes),
            subonly: vec![],
            keywords: w(&v.keywords),
            regexes: w(&v.regexes),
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
    pub(crate) fn push_net(&mut self, net: IpNet) {
        match net {
            IpNet::V4(n) => self.v4.push((n.network().into(), n.broadcast().into())),
            IpNet::V6(n) => self.v6.push((n.network().into(), n.broadcast().into())),
        }
    }
    pub fn from_cidrs(cidrs: &[IpNet], reverse_match: bool) -> Self {
        let mut inp = Self {
            reverse_match,
            ..Default::default()
        };
        for &n in cidrs {
            inp.push_net(n);
        }
        inp.v4 = merge_ranges(inp.v4);
        inp.v6 = merge_ranges(inp.v6);
        inp
    }
}
#[derive(Debug, Clone, Default)]
pub struct FgdAsnInput {
    pub v4: Vec<(u32, u32, u32)>,
    pub v6: Vec<(u128, u128, u32)>,
}
fn pack_tagged(
    es: &[FgdGeoSiteV2Entry],
    extra: &[(String, u64)],
    lower: bool,
    vm: u64,
    ac: usize,
    mb: usize,
) -> (usize, Vec<u8>) {
    let mut items: Vec<(String, u64)> = es
        .iter()
        .map(|e| {
            let s = e.value.trim();
            (
                if lower {
                    s.to_ascii_lowercase()
                } else {
                    s.into()
                },
                e.attr_mask & vm,
            )
        })
        .chain(extra.iter().map(|(s, m)| (s.clone(), *m & vm)))
        .filter(|(s, _)| !s.is_empty() && s.len() <= u16::MAX as usize)
        .collect();
    items.sort_unstable();
    items.dedup();
    let mut blob = Vec::new();
    for (s, m) in &items {
        if ac > 0 {
            wr_mask(&mut blob, *m, mb);
        }
        blob.extend_from_slice(&(s.len() as u16).to_le_bytes());
        blob.extend_from_slice(s.as_bytes());
    }
    (items.len(), blob)
}
fn finish_gs_hdr(mut out: Vec<u8>, mut h: [u32; 32]) -> Vec<u8> {
    h[30] = out.len() as u32;
    for (i, &w) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}
fn emit_sec(out: &mut Vec<u8>, f: impl FnOnce(&mut Vec<u8>)) -> u32 {
    let o = out.len() as u32;
    f(out);
    pad8(out);
    o
}
pub fn encode_geosite_v2_payload(input: &FgdGeoSiteV2Input) -> (Vec<u8>, u64) {
    let ac = input.attr_names.len().min(64);
    let mb = match ac {
        0 => 0,
        1..=8 => 1,
        9..=16 => 2,
        17..=32 => 4,
        _ => 8,
    };
    let vm = match ac {
        0 => 0,
        64 => u64::MAX,
        n => (1u64 << n) - 1,
    };
    let est = input.full.len() + input.suffixes.len() + input.subonly.len();
    let (mut raw, mut extra_re, mut rc) = (Vec::with_capacity(est), vec![], 0u64);
    let mut add = |s: &str, lead: bool, kind: u8, mask: u64| {
        let t = (if lead {
            s.trim().trim_start_matches('.')
        } else {
            s.trim()
        })
        .trim_end_matches('.');
        if t.is_empty() || t.len() > u16::MAX as usize {
            return;
        }
        let low = t.to_ascii_lowercase();
        if low.contains(['*', '?']) {
            extra_re.push((wildcard_to_regex(&low, kind), mask & vm));
        } else {
            raw.push((low, kind, mask & vm));
            rc += 1;
        }
    };
    for e in &input.full {
        add(&e.value, false, 0, e.attr_mask);
    }
    for e in &input.suffixes {
        add(&e.value, true, 1, e.attr_mask);
    }
    for s in &input.subonly {
        add(s, true, 2, 0);
    }
    raw.sort_unstable();
    raw.dedup();
    let mut grouped: Vec<(String, Vec<u64>, Vec<u64>, bool)> = Vec::new();
    for (dom, kind, mask) in raw {
        if grouped.last().map(|g| g.0.as_str()) != Some(dom.as_str()) {
            grouped.push((dom, vec![], vec![], false));
        }
        let g = grouped.last_mut().unwrap();
        match kind {
            0 => g.1.push(mask),
            1 => g.2.push(mask),
            _ => g.3 = true,
        }
    }
    let mut parents: Vec<&str> = grouped
        .iter()
        .filter_map(|(d, ..)| d.split_once('.').map(|(_, p)| p).filter(|p| !p.is_empty()))
        .collect();
    parents.sort_unstable();
    parents.dedup();
    let (mut poff, mut pbyt) = (Vec::with_capacity(parents.len() + 1), vec![]);
    for &p in &parents {
        poff.push(pbyt.len() as u32);
        pbyt.extend_from_slice(p.as_bytes());
    }
    if !parents.is_empty() {
        poff.push(pbyt.len() as u32);
    }
    let (mut lb, mut hashed) = (
        Vec::with_capacity(grouped.len() * 14),
        Vec::with_capacity(grouped.len()),
    );
    for (dom, ex, su, is_sub) in &grouped {
        let (head, pid) = match dom.split_once('.') {
            Some((h, p)) if !p.is_empty() => {
                (h.as_bytes(), parents.binary_search(&p).unwrap() as u32 + 1)
            }
            _ => (dom.as_bytes(), 0u32),
        };
        let off = lb.len();
        let fl = (u8::from(!ex.is_empty()) * LF_EX)
            | (u8::from(!su.is_empty()) * LF_SU)
            | (u8::from(*is_sub) * LF_SUB)
            | (u8::from(ac > 0) * LF_ATTR)
            | (u8::from(ac > 0 && ex.len() > 1) * LF_MEX)
            | (u8::from(ac > 0 && su.len() > 1) * LF_MSU)
            | (u8::from(pid > u16::MAX as u32) * LF_PID32)
            | (u8::from(head.len() > u8::MAX as usize) * LF_HL16);
        lb.push(fl);
        wr_mask(
            &mut lb,
            head.len() as u64,
            if (fl & LF_HL16) != 0 { 2 } else { 1 },
        );
        wr_mask(
            &mut lb,
            pid as u64,
            if (fl & LF_PID32) != 0 { 4 } else { 2 },
        );
        lb.extend_from_slice(head);
        if ac > 0 {
            for ms in [ex, su] {
                if ms.is_empty() {
                    continue;
                }
                let cnt = ms.len().min(u16::MAX as usize);
                if cnt > 1 {
                    lb.extend_from_slice(&(cnt as u16).to_le_bytes());
                }
                for &m in &ms[..cnt] {
                    wr_mask(&mut lb, m, mb);
                }
            }
        }
        hashed.push((hash_dom_rev(dom.as_bytes()), off));
    }
    let cap = if hashed.is_empty() {
        0
    } else {
        ((hashed.len() * 10) / 6 + 1).next_power_of_two()
    };
    let (s64, mut slots) = (lb.len() >= (1 << 24) - 1, vec![0u64; cap]);
    if cap > 0 {
        let mask = cap - 1;
        for &(fh, off) in &hashed {
            let mut p = (fh as usize) & mask;
            while slots[p] != 0 {
                p = (p + 1) & mask;
            }
            slots[p] = ((fh >> 56) << 56) | ((off as u64) + 1);
        }
    }
    let mut attr_b = Vec::new();
    for name in input.attr_names.iter().take(ac) {
        let low = name.trim().to_ascii_lowercase();
        let n = low.len().min(255);
        attr_b.push(n as u8);
        attr_b.extend_from_slice(&low.as_bytes()[..n]);
    }
    let (kw_c, kw_b) = pack_tagged(&input.keywords, &[], true, vm, ac, mb);
    let (re_c, re_b) = pack_tagged(&input.regexes, &extra_re, false, vm, ac, mb);
    let (mut out, mut h) = (vec![0u8; GS_HDR_V2], [0u32; 32]);
    h[0] = cap as u32;
    h[1] = parents.len() as u32;
    h[2] = pbyt.len() as u32;
    h[3] = lb.len() as u32;
    h[7] = kw_c as u32;
    h[8] = re_c as u32;
    h[9] = ac as u32;
    h[10] = mb as u32;
    h[13] = GS_FLAG_FLAT | if s64 { GS_FLAG_S64 } else { 0 };
    h[14] = emit_sec(&mut out, |b| {
        if s64 {
            put_u64s(b, &slots);
        } else {
            for &v in &slots {
                let s32 = (((v >> 56) as u32) << 24) | (v as u32 & 0x00FF_FFFF);
                b.extend_from_slice(&s32.to_le_bytes());
            }
        }
    });
    h[15] = emit_sec(&mut out, |b| put_u32s(b, &poff));
    for (slot, data) in [
        (16, &pbyt),
        (17, &lb),
        (21, &attr_b),
        (28, &kw_b),
        (29, &re_b),
    ] {
        h[slot] = emit_sec(&mut out, |b| b.extend_from_slice(data));
    }
    (finish_gs_hdr(out, h), rc + (kw_c + re_c) as u64)
}
pub fn encode_geosite_v2_from_raw_louds(leaves: &[u64], bm: &[u64], labels: &[u8]) -> Vec<u8> {
    let (rk, sel) = build_rank_select(bm);
    let (mut out, mut h) = (vec![0u8; GS_HDR_V2], [0u32; 32]);
    h[0] = leaves.len() as u32;
    h[3] = bm.len() as u32;
    h[4] = rk.len() as u32;
    h[5] = sel.len() as u32;
    h[6] = labels.len() as u32;
    h[13] = GS_FLAG_LEGACY;
    h[14] = emit_sec(&mut out, |b| put_u64s(b, leaves));
    h[17] = emit_sec(&mut out, |b| put_u64s(b, bm));
    h[18] = emit_sec(&mut out, |b| put_u32s(b, &rk));
    h[19] = emit_sec(&mut out, |b| put_u32s(b, &sel));
    h[20] = emit_sec(&mut out, |b| b.extend_from_slice(labels));
    let t = out.len() as u32;
    h[21] = t;
    h[28] = t;
    h[29] = t;
    finish_gs_hdr(out, h)
}
pub fn encode_geoip_payload(input: &FgdGeoIpInput) -> (Vec<u8>, u64) {
    let (v4, v6) = (
        merge_ranges(input.v4.clone()),
        merge_ranges(input.v6.clone()),
    );
    let v6_o = align8(GI_HDR + v4.len() * 8);
    let mut out = Vec::with_capacity(v6_o + v6.len() * 32 + 8);
    put_u32s(
        &mut out,
        &[
            v4.len() as u32,
            v6.len() as u32,
            u32::from(input.reverse_match),
            v6_o as u32,
        ],
    );
    for &(s, e) in &v4 {
        s.write_le(&mut out);
        e.write_le(&mut out);
    }
    pad8(&mut out);
    for &(s, e) in &v6 {
        s.write_le(&mut out);
        e.write_le(&mut out);
    }
    pad8(&mut out);
    (out, (v4.len() + v6.len()) as u64)
}
pub fn encode_asn_section(input: &FgdAsnInput) -> (Vec<u8>, u64) {
    let (v4, v6) = (
        normalize_asn_ranges(input.v4.clone()),
        normalize_asn_ranges(input.v6.clone()),
    );
    if v4.is_empty() && v6.is_empty() {
        return (vec![], 0);
    }
    let v4_o = align8(FASN_HDR + FASN_L1 * 4);
    let v6_o = align8(v4_o + v4.len() * 12);
    let mut buf = Vec::with_capacity(align8(v6_o + v6.len() * 36));
    buf.extend_from_slice(&FASN_MAGIC);
    put_u32s(&mut buf, &[1, v4.len() as u32, v6.len() as u32]);
    put_u64s(&mut buf, &[v4_o as u64, v6_o as u64]);
    let mut sc = 0usize;
    for b in 0..65_536usize {
        while sc < v4.len() && v4[sc].1 < ((b as u32) << 16) {
            sc += 1;
        }
        (sc as u32).write_le(&mut buf);
    }
    (v4.len() as u32).write_le(&mut buf);
    buf.resize(v4_o, 0);
    for &(s, e, a) in &v4 {
        s.write_le(&mut buf);
        e.write_le(&mut buf);
        a.write_le(&mut buf);
    }
    buf.resize(v6_o, 0);
    for &(s, e, a) in &v6 {
        s.write_le(&mut buf);
        e.write_le(&mut buf);
        a.write_le(&mut buf);
    }
    pad8(&mut buf);
    (buf, (v4.len() + v6.len()) as u64)
}
#[derive(Clone, Copy)]
struct FlatMeta {
    cap: u32,
    slot_o: u32,
    par_c: u32,
    poff_o: u32,
    pbyt_o: u32,
    pbyt_l: u32,
    leaf_o: u32,
    leaf_l: u32,
    attr_o: u32,
    kw_c: u32,
    kw_o: u32,
    re_c: u32,
    re_o: u32,
    s64: bool,
    attr_c: u8,
    mask_b: u8,
}
#[derive(Clone, Copy)]
struct LoudsMeta {
    ex_w: u32,
    bm_w: u32,
    lbl_l: u32,
    nsb: u32,
    ex_o: u32,
    bm_o: u32,
    rank_o: u32,
    lbl_o: u32,
    lp: bool,
}
#[derive(Clone, Copy)]
enum GeoSiteMeta {
    Flat(FlatMeta),
    Louds(LoudsMeta),
}
impl GeoSiteMeta {
    fn parse(d: &[u8]) -> Result<Self> {
        if d.len() < GS_HDR_V2 {
            bail!("truncated FGD v2 geosite");
        }
        let h: [usize; 30] = std::array::from_fn(|i| rd_u32(d, i * 4) as usize);
        if h[9] > 64 || (h[9] > 0 && !matches!(h[10], 1 | 2 | 4 | 8)) {
            bail!("invalid FGD v2 hdr");
        }
        for o in [h[21], h[28], h[29]] {
            chk_span(d.len(), o, 0, 1)?;
        }
        let fl = h[13] as u32;
        if (fl & GS_FLAG_FLAT) != 0 {
            if h[0] != 0 && !h[0].is_power_of_two() {
                bail!("invalid FGD flat cap");
            }
            let s64 = (fl & GS_FLAG_S64) != 0;
            for (o, c, m) in [
                (h[14], h[0], if s64 { 8 } else { 4 }),
                (h[15], if h[1] > 0 { h[1] + 1 } else { 0 }, 4),
                (h[16], h[2], 1),
                (h[17], h[3], 1),
            ] {
                chk_span(d.len(), o, c, m)?;
            }
            return Ok(Self::Flat(FlatMeta {
                cap: h[0] as u32,
                slot_o: h[14] as u32,
                par_c: h[1] as u32,
                poff_o: h[15] as u32,
                pbyt_o: h[16] as u32,
                pbyt_l: h[2] as u32,
                leaf_o: h[17] as u32,
                leaf_l: h[3] as u32,
                attr_o: h[21] as u32,
                kw_c: h[7] as u32,
                kw_o: h[28] as u32,
                re_c: h[8] as u32,
                re_o: h[29] as u32,
                s64,
                attr_c: h[9] as u8,
                mask_b: h[10] as u8,
            }));
        }
        let nsb = (h[3] + 3) >> 2;
        if h[4] != nsb + 1 {
            bail!("invalid FGD v2 LOUDS hdr");
        }
        for (o, c, m) in [
            (h[14], h[0], 8),
            (h[17], h[3], 8),
            (h[18], h[4], 4),
            (h[19], h[5], 4),
            (h[20], h[6], 1),
        ] {
            chk_span(d.len(), o, c, m)?;
        }
        Ok(Self::Louds(LoudsMeta {
            ex_w: h[0] as u32,
            bm_w: h[3] as u32,
            lbl_l: h[6] as u32,
            nsb: nsb as u32,
            ex_o: h[14] as u32,
            bm_o: h[17] as u32,
            rank_o: h[18] as u32,
            lbl_o: h[20] as u32,
            lp: (fl & GS_FLAG_LEGACY) != 0,
        }))
    }
}
#[derive(Clone, Copy)]
pub struct FgdGeoSiteViewV2<'a> {
    data: &'a [u8],
    meta: GeoSiteMeta,
}
impl<'a> FgdGeoSiteViewV2<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        Ok(Self {
            data,
            meta: GeoSiteMeta::parse(data)?,
        })
    }
    pub fn find_attr_bit(&self, attr_lower: &[u8]) -> Option<u8> {
        let GeoSiteMeta::Flat(m) = self.meta else {
            return None;
        };
        let mut p = m.attr_o as usize;
        for idx in 0..m.attr_c as usize {
            let n = *self.data.get(p)? as usize;
            p += 1;
            if p + n > self.data.len() {
                break;
            }
            if &self.data[p..p + n] == attr_lower {
                return Some(idx as u8);
            }
            p += n;
        }
        None
    }
    pub fn matches_trie_and_keywords_filtered(&self, domain_lower: &str, rp: u64, rn: u64) -> bool {
        if domain_lower.is_empty() {
            return false;
        }
        let b = domain_lower.as_bytes();
        match self.meta {
            GeoSiteMeta::Flat(ref m) => {
                (m.cap > 0 && match_flat(self.data, m, b, rp, rn))
                    || (m.kw_c > 0 && match_kws(self.data, m, b, rp, rn))
            }
            GeoSiteMeta::Louds(ref m) => m.bm_w > 0 && match_louds(self.data, m, b),
        }
    }
    fn regex_count(&self) -> usize {
        match self.meta {
            GeoSiteMeta::Flat(m) => m.re_c as usize,
            _ => 0,
        }
    }
    fn compile_regex_set(&self) -> CachedRegexSet {
        let GeoSiteMeta::Flat(m) = self.meta else {
            return CachedRegexSet::Empty;
        };
        let (mut pats, mut masks, mut p) = (
            Vec::with_capacity(m.re_c as usize),
            Vec::with_capacity(m.re_c as usize),
            m.re_o as usize,
        );
        for _ in 0..m.re_c {
            let Some((mk, r)) = next_tagged(self.data, m.attr_c > 0, m.mask_b as usize, &mut p)
            else {
                break;
            };
            if let Ok(s) = str::from_utf8(r) {
                pats.push(s);
                masks.push(mk);
            }
        }
        if pats.is_empty() {
            return CachedRegexSet::Empty;
        }
        if let Ok(set) = RegexSet::new(&pats) {
            return CachedRegexSet::Set { set, masks };
        }
        let mut valid_pats = Vec::with_capacity(pats.len());
        let mut valid_masks = Vec::with_capacity(pats.len());
        let mut list = Vec::with_capacity(pats.len());
        for (s, mk) in pats.into_iter().zip(masks) {
            if let Ok(re) = Regex::new(s) {
                valid_pats.push(s);
                valid_masks.push(mk);
                list.push((mk, re));
            }
        }
        if valid_pats.is_empty() {
            return CachedRegexSet::Empty;
        }
        if let Ok(set) = RegexSet::new(&valid_pats) {
            CachedRegexSet::Set {
                set,
                masks: valid_masks,
            }
        } else {
            CachedRegexSet::List(list)
        }
    }
}
enum CachedRegexSet {
    Empty,
    Set { set: RegexSet, masks: Vec<u64> },
    List(Vec<(u64, Regex)>),
}
impl CachedRegexSet {
    #[inline]
    fn matches(&self, domain_lower: &str, rp: u64, rn: u64) -> bool {
        match self {
            Self::Empty => false,
            Self::Set { set, masks } => {
                if rp == 0 && rn == 0 {
                    set.is_match(domain_lower)
                } else {
                    set.matches(domain_lower)
                        .into_iter()
                        .any(|i| (masks[i] & rp) == rp && (masks[i] & rn) == 0)
                }
            }
            Self::List(v) => v
                .iter()
                .any(|(m, re)| (*m & rp) == rp && (*m & rn) == 0 && re.is_match(domain_lower)),
        }
    }
}
#[inline(always)]
fn take_u(d: &[u8], p: &mut usize, end: usize, n: usize) -> Option<usize> {
    if *p + n > end {
        return None;
    }
    let v = match n {
        1 => d[*p] as usize,
        2 => rd_u16(d, *p) as usize,
        _ => rd_u32(d, *p) as usize,
    };
    *p += n;
    Some(v)
}
#[inline]
fn match_flat(d: &[u8], m: &FlatMeta, key: &[u8], rp: u64, rn: u64) -> bool {
    let (mut h, mut i) = (ROLL_INIT, key.len());
    while i > 0 {
        i -= 1;
        let b = key[i];
        if b == b'.'
            && i + 1 < key.len()
            && probe_flat(d, m, &key[i + 1..], h ^ (h >> 33), true, (rp, rn))
        {
            return true;
        }
        h = roll_step(h, b);
    }
    probe_flat(d, m, key, h ^ (h >> 33), false, (rp, rn))
}
#[inline]
fn probe_flat(d: &[u8], m: &FlatMeta, c: &[u8], fh: u64, sub: bool, f: (u64, u64)) -> bool {
    let (cap, tag8, sb) = (m.cap as usize, (fh >> 56) as u8, m.slot_o as usize);
    let (lb, le, mask) = (m.leaf_o as usize, (m.leaf_o + m.leaf_l) as usize, cap - 1);
    let mut pos = (fh as usize) & mask;
    for _ in 0..cap {
        let (st, off_p1) = if m.s64 {
            let s = rd_u64(d, sb + (pos << 3));
            if s == 0 {
                return false;
            }
            ((s >> 56) as u8, (s & 0x00FF_FFFF_FFFF_FFFF) as usize)
        } else {
            let s = rd_u32(d, sb + (pos << 2));
            if s == 0 {
                return false;
            }
            ((s >> 24) as u8, (s & 0x00FF_FFFF) as usize)
        };
        if let Some(res) = (st == tag8)
            .then(|| off_p1.checked_sub(1))
            .flatten()
            .and_then(|lo| check_leaf(d, m, (lb + lo, le), c, sub, f))
        {
            return res;
        }
        pos = (pos + 1) & mask;
    }
    false
}
#[inline]
fn check_leaf(
    d: &[u8],
    m: &FlatMeta,
    (mut p, end): (usize, usize),
    cand: &[u8],
    sub: bool,
    (rp, rn): (u64, u64),
) -> Option<bool> {
    let fl = take_u(d, &mut p, end, 1)? as u8;
    let hlen = take_u(d, &mut p, end, if (fl & LF_HL16) != 0 { 2 } else { 1 })?;
    let pid = take_u(d, &mut p, end, if (fl & LF_PID32) != 0 { 4 } else { 2 })?;
    if p + hlen > end {
        return None;
    }
    let head = &d[p..p + hlen];
    p += hlen;
    if pid == 0 {
        if cand != head {
            return None;
        }
    } else {
        let pi = pid - 1;
        if pi >= m.par_c as usize {
            return None;
        }
        let po = m.poff_o as usize + pi * 4;
        let (ps, pe) = (rd_u32(d, po) as usize, rd_u32(d, po + 4) as usize);
        if ps > pe || pe > m.pbyt_l as usize {
            return None;
        }
        let par = &d[m.pbyt_o as usize + ps..m.pbyt_o as usize + pe];
        if cand.len() != hlen + 1 + par.len()
            || cand[hlen] != b'.'
            || &cand[..hlen] != head
            || &cand[hlen + 1..] != par
        {
            return None;
        }
    }
    if (fl & LF_ATTR) == 0 || (rp == 0 && rn == 0) {
        return Some(rp == 0 && (fl & if sub { LF_SU | LF_SUB } else { LF_EX | LF_SU }) != 0);
    }
    if sub && (fl & LF_SUB) != 0 && rp == 0 {
        return Some(true);
    }
    let mb = m.mask_b as usize;
    let mut chk = |has: bool, multi: bool, test: bool| -> bool {
        if !has {
            return false;
        }
        let cnt = if multi {
            let Some(c) = take_u(d, &mut p, end, 2) else {
                return false;
            };
            c
        } else {
            1
        };
        let bytes = cnt.saturating_mul(mb);
        if p + bytes > end {
            return false;
        }
        let hit = test
            && (0..cnt).any(|i| {
                let mk = rd_mask(d, p + i * mb, mb);
                (mk & rp) == rp && (mk & rn) == 0
            });
        p += bytes;
        hit
    };
    let ex_ok = chk((fl & LF_EX) != 0, (fl & LF_MEX) != 0, !sub);
    Some(ex_ok || chk((fl & LF_SU) != 0, (fl & LF_MSU) != 0, true))
}
#[inline]
fn next_tagged<'a>(d: &'a [u8], a: bool, mb: usize, p: &mut usize) -> Option<(u64, &'a [u8])> {
    let mk = if a {
        if *p + mb > d.len() {
            return None;
        }
        let v = rd_mask(d, *p, mb);
        *p += mb;
        v
    } else {
        0
    };
    let n = take_u(d, p, d.len(), 2)?;
    if *p + n > d.len() {
        return None;
    }
    let s = &d[*p..*p + n];
    *p += n;
    Some((mk, s))
}
fn match_kws(d: &[u8], m: &FlatMeta, host: &[u8], rp: u64, rn: u64) -> bool {
    let mut p = m.kw_o as usize;
    for _ in 0..m.kw_c {
        let Some((mk, kw)) = next_tagged(d, m.attr_c > 0, m.mask_b as usize, &mut p) else {
            break;
        };
        if (mk & rp) == rp
            && (mk & rn) == 0
            && !kw.is_empty()
            && host.windows(kw.len()).any(|w| w == kw)
        {
            return true;
        }
    }
    false
}
fn match_louds(d: &[u8], m: &LoudsMeta, key: &[u8]) -> bool {
    let (bm_o, bm_w, rk_o, nsb) = (
        m.bm_o as usize,
        m.bm_w as usize,
        m.rank_o as usize,
        m.nsb as usize,
    );
    let rk = |i: usize| rd_u32(d, rk_o + (i << 2)) as usize;
    let bw = |i: usize| rd_u64(d, bm_o + (i << 3));
    let bm1 = |b: usize| (b >> 6) >= bm_w || (bw(b >> 6) & (1u64 << (b & 63))) != 0;
    let leaf = |n: usize| {
        (n >> 6) < m.ex_w as usize
            && (rd_u64(d, m.ex_o as usize + ((n >> 6) << 3)) & (1u64 << (n & 63))) != 0
    };
    let lbl = |i: usize| (i < m.lbl_l as usize).then(|| d[m.lbl_o as usize + i]);
    let rank0 = |bit: usize| {
        let w = bit >> 6;
        let r1 = if w >= bm_w {
            rk(nsb)
        } else {
            let sb = w >> 2;
            let mut c = rk(sb);
            for kw in (sb << 2)..w {
                c += bw(kw).count_ones() as usize;
            }
            c + (bw(w) & ((1u64 << (bit & 63)) - 1)).count_ones() as usize
        };
        bit.saturating_sub(r1)
    };
    let sel1 = |k: usize| -> Option<usize> {
        if bm_w == 0 || nsb == 0 || k >= rk(nsb) {
            return None;
        }
        let (mut lo, mut hi) = (0usize, nsb);
        while lo + 1 < hi {
            let md = (lo + hi) >> 1;
            if rk(md) <= k {
                lo = md;
            } else {
                hi = md;
            }
        }
        let mut rem = k.checked_sub(rk(lo))?;
        for w in (lo << 2)..((lo << 2) + 4).min(bm_w) {
            let mut word = bw(w);
            let ones = word.count_ones() as usize;
            if rem < ones {
                while rem > 0 {
                    word &= word - 1;
                    rem -= 1;
                }
                return Some((w << 6) + word.trailing_zeros() as usize);
            }
            rem -= ones;
        }
        None
    };
    let (len, lp, mut nid, mut bi, mut wn, mut i, mut wc) =
        (key.len(), m.lp, 0, 0, 0, 0, [(0, 0); 16]);
    while i < len {
        let mut restart = true;
        while restart {
            restart = false;
            let c = key[len - 1 - i];
            loop {
                if bm1(bi) {
                    let mut res = false;
                    while wn > 0 {
                        wn -= 1;
                        let (wbi, wi) = wc[wn];
                        let nn = rank0(wbi + 1);
                        let mut j = wi;
                        while j < len && key[len - 1 - j] != b'.' {
                            j += 1;
                        }
                        if j == len {
                            if leaf(nn) {
                                return true;
                            }
                            continue;
                        }
                        let Some(s) = nn.checked_sub(1).and_then(&sel1) else {
                            continue;
                        };
                        let mut nbi = s + 1;
                        while !bm1(nbi) {
                            if lbl(nbi.saturating_sub(nn)) == Some(b'.') {
                                bi = nbi;
                                nid = nn;
                                i = j;
                                res = true;
                                break;
                            }
                            nbi += 1;
                        }
                        if res {
                            break;
                        }
                    }
                    if res {
                        restart = true;
                        break;
                    }
                    return false;
                }
                let Some(lb) = lbl(bi.saturating_sub(nid)) else {
                    return false;
                };
                if lp && lb == b'+' {
                    return true;
                }
                if lb == b'*' {
                    if wn < wc.len() {
                        wc[wn] = (bi, i);
                        wn += 1;
                    }
                } else if lb == c {
                    if c <= b'+' {
                        let mut sc = bi + 1;
                        while !bm1(sc) {
                            let Some(sl) = lbl(sc.saturating_sub(nid)) else {
                                break;
                            };
                            if lp && sl == b'+' {
                                return true;
                            }
                            if sl == b'*' && wn < wc.len() {
                                wc[wn] = (sc, i);
                                wn += 1;
                            } else if sl > b'+' {
                                break;
                            }
                            sc += 1;
                        }
                    }
                    break;
                }
                bi += 1;
            }
            if restart {
                continue;
            }
            nid = bi.saturating_sub(nid) + 1;
            if i == len - 1 {
                if leaf(nid) {
                    return true;
                }
                if wn == 0 {
                    return false;
                }
                let Some(s) = sel1(nid) else { return false };
                bi = s;
                restart = true;
                continue;
            }
            let Some(s) = nid.checked_sub(1).and_then(&sel1) else {
                return false;
            };
            bi = s + 1;
        }
        i += 1;
    }
    leaf(nid)
}
#[derive(Clone, Copy)]
struct GeoIpMeta {
    v4_c: u32,
    v6_c: u32,
    v6_o: u32,
    rev: bool,
}
#[derive(Clone, Copy)]
pub struct FgdGeoIpView<'a> {
    data: &'a [u8],
    meta: GeoIpMeta,
}
impl<'a> FgdGeoIpView<'a> {
    pub fn parse(d: &'a [u8]) -> Result<Self> {
        if d.len() < GI_HDR {
            bail!("truncated FGD geoip");
        }
        let (v4_c, v6_c) = (rd_u32(d, 0) as usize, rd_u32(d, 4) as usize);
        let (fl, v6_o) = (rd_u32(d, 8), rd_u32(d, 12) as usize);
        if v6_o < chk_span(d.len(), GI_HDR, v4_c, 8)? {
            bail!("FGD geoip OOB");
        }
        chk_span(d.len(), v6_o, v6_c, 32)?;
        Ok(Self {
            data: d,
            meta: GeoIpMeta {
                v4_c: v4_c as u32,
                v6_c: v6_c as u32,
                v6_o: v6_o as u32,
                rev: (fl & 1) != 0,
            },
        })
    }
    #[inline]
    pub fn matches(&self, ip: IpAddr) -> bool {
        let m = self.meta;
        let hit = match normalize_ip(ip) {
            IpAddr::V4(a) => bsearch_ip(self.data, GI_HDR, m.v4_c as usize, u32::from(a)),
            IpAddr::V6(a) => bsearch_ip(self.data, m.v6_o as usize, m.v6_c as usize, u128::from(a)),
        };
        hit ^ m.rev
    }
}
#[inline]
fn bsearch_ip<T: IpUint>(d: &[u8], base: usize, cnt: usize, q: T) -> bool {
    if cnt == 0 {
        return false;
    }
    let (st, mut lo, mut hi) = (T::BYTES * 2, 0usize, cnt);
    while lo < hi {
        let m = (lo + hi) >> 1;
        if T::read_le(d, base + m * st) <= q {
            lo = m + 1;
        } else {
            hi = m;
        }
    }
    lo > 0 && q <= T::read_le(d, base + (lo - 1) * st + T::BYTES)
}
#[inline]
fn bsearch_asn<T: IpUint>(
    sec: &[u8],
    base: usize,
    mut lo: usize,
    mut hi: usize,
    q: T,
) -> Option<u32> {
    let st = T::BYTES * 2 + 4;
    while lo < hi {
        let m = (lo + hi) >> 1;
        let o = base + m * st;
        let (s, e) = (T::read_le(sec, o), T::read_le(sec, o + T::BYTES));
        if q < s {
            hi = m;
        } else if q > e {
            lo = m + 1;
        } else {
            return Some(rd_u32(sec, o + T::BYTES * 2));
        }
    }
    None
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FgdGeoSiteHandle {
    pub entry_idx: u32,
    pub req_pos: u64,
    pub req_neg: u64,
    pub always_false: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FgdGeoIpHandle {
    pub entry_idx: u32,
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
impl FgdCompileStats {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write_and_finish(
        out_p: &Path,
        bytes: &[u8],
        geosite_categories: usize,
        geoip_categories: usize,
        total_domain_rules: u64,
        total_ip_ranges: u64,
        asn_ranges: u64,
        start: Instant,
    ) -> Result<Self> {
        crate::common::write_bytes_atomic(out_p, bytes)?;
        Ok(Self {
            output_path: out_p.to_string_lossy().into_owned(),
            file_size: bytes.len() as u64,
            geosite_categories,
            geoip_categories,
            total_domain_rules,
            total_ip_ranges,
            asn_ranges,
            compile_ms: start.elapsed().as_millis() as u64,
        })
    }
}
#[derive(Debug, Clone, Default, Serialize)]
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
type Sec = (String, Vec<u8>, u64);
pub fn assemble_fgd_v2_bytes(
    gs: Vec<(String, Vec<u8>, u64)>,
    gi: Vec<(String, Vec<u8>, u64)>,
) -> (Vec<u8>, u64, u64) {
    let (b, d, i, _) = assemble_fgd_v2_bytes_with_asn(gs, gi, None);
    (b, d, i)
}
pub fn assemble_fgd_v2_bytes_with_asn(
    mut gs: Vec<(String, Vec<u8>, u64)>,
    mut gi: Vec<(String, Vec<u8>, u64)>,
    asn: Option<&FgdAsnInput>,
) -> (Vec<u8>, u64, u64, u64) {
    for v in [&mut gs, &mut gi] {
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| a.0 == b.0);
    }
    let (gs_do, gi_do) = (HDR_LEN, HDR_LEN + gs.len() * DIR_LEN);
    let (str_o, mut pool) = (gi_do + gi.len() * DIR_LEN, vec![]);
    let mut intern = |es: &[Sec]| -> Vec<(u32, u16)> {
        es.iter()
            .map(|(n, _, _)| {
                let o = (str_o + pool.len()) as u32;
                pool.extend_from_slice(n.as_bytes());
                (o, n.len() as u16)
            })
            .collect()
    };
    let (gs_nm, gi_nm) = (intern(&gs), intern(&gi));
    let data_o = align8(str_o + pool.len());
    let split = |es: &[Sec], hots: &[&str]| {
        let (mut hot, mut cold) = (vec![], vec![]);
        for (i, (n, _, _)) in es.iter().enumerate() {
            if let Some(p) = hots.iter().position(|&h| h == n) {
                hot.push((p, i));
            } else {
                cold.push(i);
            }
        }
        hot.sort_unstable_by_key(|&(p, _)| p);
        (hot.into_iter().map(|(_, i)| i).collect::<Vec<_>>(), cold)
    };
    let ((h_gs, c_gs), (h_gi, c_gi)) = (split(&gs, HOT_GS), split(&gi, HOT_GI));
    let (mut gs_os, mut gi_os) = (vec![(0u64, 0u64); gs.len()], vec![(0u64, 0u64); gi.len()]);
    let mut blob = Vec::new();
    let mut emit = |idxs: &[usize], es: &[Sec], os: &mut [(u64, u64)]| {
        for &i in idxs {
            pad8(&mut blob);
            os[i] = ((data_o + blob.len()) as u64, es[i].1.len() as u64);
            blob.extend_from_slice(&es[i].1);
        }
    };
    emit(&h_gs, &gs, &mut gs_os);
    emit(&h_gi, &gi, &mut gi_os);
    emit(&c_gs, &gs, &mut gs_os);
    emit(&c_gi, &gi, &mut gi_os);
    pad8(&mut blob);
    let mk_dir = |es: &[Sec], ns: &[(u32, u16)], os: &[(u64, u64)], kind: u16| {
        let (mut d, mut tot) = (Vec::with_capacity(es.len() * DIR_LEN), 0u64);
        for (i, (_, _, cnt)) in es.iter().enumerate() {
            tot += *cnt;
            d.extend_from_slice(&ns[i].0.to_le_bytes());
            d.extend_from_slice(&ns[i].1.to_le_bytes());
            d.extend_from_slice(&kind.to_le_bytes());
            put_u64s(&mut d, &[os[i].0, os[i].1, *cnt]);
        }
        (d, tot)
    };
    let (gs_dir, tot_dom) = mk_dir(&gs, &gs_nm, &gs_os, 1);
    let (gi_dir, tot_ip) = mk_dir(&gi, &gi_nm, &gi_os, 2);
    let (asn_b, asn_r) = asn.map(encode_asn_section).unwrap_or_default();
    let end = data_o + blob.len();
    let (asn_o, asn_l, fsize, flags) = if !asn_b.is_empty() {
        let o = (end + 4095) & !4095;
        (
            o as u64,
            asn_b.len() as u32,
            (o + asn_b.len()) as u64,
            FGD_FLAG_HAS_ASN,
        )
    } else {
        (0, 0, end as u64, 0)
    };
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut file = Vec::with_capacity(fsize as usize);
    file.resize(HDR_LEN, 0);
    file.extend_from_slice(&gs_dir);
    file.extend_from_slice(&gi_dir);
    file.extend_from_slice(&pool);
    file.resize(data_o, 0);
    file.extend_from_slice(&blob);
    if !asn_b.is_empty() {
        file.resize(asn_o as usize, 0);
        file.extend_from_slice(&asn_b);
    }
    let mut hdr = Vec::with_capacity(HDR_LEN);
    hdr.extend_from_slice(&FGD_MAGIC_V2);
    put_u32s(&mut hdr, &[flags, gs.len() as u32, gi.len() as u32]);
    put_u64s(&mut hdr, &[gs_do as u64, gi_do as u64, fsize, ts]);
    hdr.extend_from_slice(&crc32fast::hash(&file[HDR_LEN..]).to_le_bytes());
    hdr.extend_from_slice(&asn_o.to_le_bytes());
    hdr.extend_from_slice(&asn_l.to_le_bytes());
    file[..HDR_LEN].copy_from_slice(&hdr);
    (file, tot_dom, tot_ip, asn_r)
}
fn merge_gs(dst: &mut FgdGeoSiteV2Input, src: &FgdGeoSiteV2Input) {
    let names: Vec<String> = dst
        .attr_names
        .iter()
        .chain(&src.attr_names)
        .map(|a| a.trim().to_ascii_lowercase())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(64)
        .collect();
    let mk_rm = |old: &[String]| -> Vec<Option<u8>> {
        old.iter()
            .take(64)
            .map(|n| {
                names
                    .binary_search(&n.trim().to_ascii_lowercase())
                    .ok()
                    .map(|i| i as u8)
            })
            .collect()
    };
    let remap = |m: u64, rm: &[Option<u8>]| {
        rm.iter().enumerate().fold(0u64, |acc, (b, x)| {
            if (m & (1u64 << b)) != 0 {
                x.map_or(acc, |nb| acc | (1u64 << nb))
            } else {
                acc
            }
        })
    };
    let srm = mk_rm(&src.attr_names);
    if names != dst.attr_names {
        let drm = mk_rm(&dst.attr_names);
        for l in [
            &mut dst.full,
            &mut dst.suffixes,
            &mut dst.keywords,
            &mut dst.regexes,
        ] {
            for e in l.iter_mut() {
                e.attr_mask = remap(e.attr_mask, &drm);
            }
        }
        dst.attr_names = names;
    }
    for (d, s) in [
        (&mut dst.full, &src.full),
        (&mut dst.suffixes, &src.suffixes),
        (&mut dst.keywords, &src.keywords),
        (&mut dst.regexes, &src.regexes),
    ] {
        d.extend(s.iter().map(|e| FgdGeoSiteV2Entry {
            value: e.value.clone(),
            attr_mask: remap(e.attr_mask, &srm),
        }));
    }
    dst.subonly.extend(src.subonly.iter().cloned());
}
pub fn compile_fgd_v2_with_asn_bytes(
    gs: &[(String, FgdGeoSiteV2Input)],
    gi: &[(String, FgdGeoIpInput)],
    asn: Option<&FgdAsnInput>,
) -> (Vec<u8>, u64, u64, u64) {
    let (mut m_gs, mut m_gi): (
        BTreeMap<String, FgdGeoSiteV2Input>,
        BTreeMap<String, FgdGeoIpInput>,
    ) = Default::default();
    for (k, v) in gs {
        let key = k.trim().to_ascii_lowercase();
        if !key.is_empty() {
            match m_gs.get_mut(&key) {
                Some(ex) => merge_gs(ex, v),
                None => {
                    m_gs.insert(key, v.clone());
                }
            }
        }
    }
    for (k, v) in gi {
        let key = k.trim().to_ascii_lowercase();
        if !key.is_empty() {
            let e = m_gi.entry(key).or_default();
            e.v4.extend_from_slice(&v.v4);
            e.v6.extend_from_slice(&v.v6);
            e.reverse_match |= v.reverse_match;
        }
    }
    let gs = m_gs
        .into_iter()
        .map(|(k, v)| {
            let (p, c) = encode_geosite_v2_payload(&v);
            (k, p, c)
        })
        .collect();
    let gi = m_gi
        .into_iter()
        .map(|(k, v)| {
            let (p, c) = encode_geoip_payload(&v);
            (k, p, c)
        })
        .collect();
    assemble_fgd_v2_bytes_with_asn(gs, gi, asn)
}
pub fn compile_fgd_v2_bytes(
    gs: &[(String, FgdGeoSiteV2Input)],
    gi: &[(String, FgdGeoIpInput)],
) -> (Vec<u8>, u64, u64) {
    let (b, d, i, _) = compile_fgd_v2_with_asn_bytes(gs, gi, None);
    (b, d, i)
}
pub fn compile_fgd_bytes(
    gs: &[(String, FgdGeoSiteInput)],
    gi: &[(String, FgdGeoIpInput)],
) -> (Vec<u8>, u64, u64) {
    compile_fgd_v2_bytes(
        &gs.iter()
            .map(|(k, v)| (k.clone(), v.into()))
            .collect::<Vec<_>>(),
        gi,
    )
}
pub fn unpack_fgd_zst(zst_path: &Path, output_path: &Path) -> Result<FgdInspectReport> {
    let dec = crate::common::decode_zstd_frames(
        BufReader::with_capacity(64 << 10, File::open(zst_path)?),
        256 << 20,
    )
    .map_err(|e| anyhow!("invalid zstd {}: {e}", zst_path.display()))?;
    let parsed = FgdFile::from_bytes(dec)?;
    parsed.verify_checksum()?;
    crate::common::write_bytes_atomic(output_path, parsed.backing.as_slice())?;
    Ok(FgdFile::open_mmap(output_path)?.inspect())
}
#[derive(Clone, Copy)]
struct DirEntry<M> {
    nm_o: usize,
    nm_l: usize,
    pl_o: usize,
    pl_l: usize,
    cnt: u64,
    meta: Option<M>,
}
#[derive(Clone, Copy)]
struct FgdAsnMeta {
    sec_o: usize,
    sec_l: usize,
    v4_c: usize,
    v6_c: usize,
    v4_o: usize,
    v6_o: usize,
}
fn rd_usz64(b: &[u8], o: usize) -> Result<usize> {
    usize::try_from(rd_u64(b, o)).map_err(|_| anyhow!("FGD ov"))
}
#[inline]
fn is_clean_code(cb: &[u8], no_at: bool) -> bool {
    !cb.is_empty()
        && !cb.ends_with(b".")
        && !cb
            .iter()
            .any(|&b| (no_at && b == b'@') || b.is_ascii_uppercase() || b.is_ascii_whitespace())
}
fn sample_dir<M>(d: &[u8], dir: &[DirEntry<M>]) -> Vec<(String, u64)> {
    dir.iter()
        .take(12)
        .map(|e| {
            (
                String::from_utf8_lossy(&d[e.nm_o..e.nm_o + e.nm_l]).into_owned(),
                e.cnt,
            )
        })
        .collect()
}
pub struct FgdFile {
    backing: MmapBuf,
    pub(crate) generation: u32,
    gs_dir: Vec<DirEntry<GeoSiteMeta>>,
    gi_dir: Vec<DirEntry<GeoIpMeta>>,
    build_unix_sec: u64,
    body_crc32: u32,
    asn_meta: Option<FgdAsnMeta>,
    regex_cache: Vec<OnceLock<CachedRegexSet>>,
}
impl FgdFile {
    pub fn open_mmap(path: &Path) -> Result<Self> {
        Self::from_backing(MmapBuf::open(path)?)
    }
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        Self::from_backing(MmapBuf::from_vec(bytes))
    }
    pub fn from_vec(bytes: Vec<u8>) -> Result<Self> {
        Self::from_bytes(bytes)
    }
    pub(crate) fn with_generation(mut self, generation: u32) -> Self {
        self.generation = generation;
        self
    }
    fn parse_dir<M>(
        d: &[u8],
        off: usize,
        cnt: usize,
        pm: fn(&[u8]) -> Result<M>,
    ) -> Result<Vec<DirEntry<M>>> {
        chk_span(d.len(), off, cnt, DIR_LEN)?;
        let mut out = Vec::with_capacity(cnt);
        for i in 0..cnt {
            let o = off + i * DIR_LEN;
            let (nm_o, nm_l) = (rd_u32(d, o) as usize, rd_u16(d, o + 4) as usize);
            let (pl_o, pl_l) = (rd_usz64(d, o + 8)?, rd_usz64(d, o + 16)?);
            chk_span(d.len(), nm_o, nm_l, 1)?;
            chk_span(d.len(), pl_o, pl_l, 1)?;
            out.push(DirEntry {
                nm_o,
                nm_l,
                pl_o,
                pl_l,
                cnt: rd_u64(d, o + 24),
                meta: pm(&d[pl_o..pl_o + pl_l]).ok(),
            });
        }
        Ok(out)
    }
    fn from_backing(backing: MmapBuf) -> Result<Self> {
        let d = backing.as_slice();
        if d.len() < HDR_LEN || d[0..4] != FGD_MAGIC_V2 {
            bail!("invalid FGD header");
        }
        let (flags, gs_c, gi_c) = (rd_u32(d, 4), rd_u32(d, 8) as usize, rd_u32(d, 12) as usize);
        let (gs_do, gi_do, fsize) = (rd_usz64(d, 16)?, rd_usz64(d, 24)?, rd_usz64(d, 32)?);
        if fsize != d.len() {
            bail!("FGD size mismatch: {fsize} != {}", d.len());
        }
        let gs_dir = Self::parse_dir(d, gs_do, gs_c, GeoSiteMeta::parse)?;
        let gi_dir = Self::parse_dir(d, gi_do, gi_c, |p| FgdGeoIpView::parse(p).map(|v| v.meta))?;
        let asn_meta = if (flags & FGD_FLAG_HAS_ASN) != 0 {
            let (sec_o, sec_l) = (rd_usz64(d, 52)?, rd_u32(d, 60) as usize);
            if sec_o < HDR_LEN || sec_l < FASN_HDR {
                bail!("FGD ASN OOB");
            }
            let sec = &d[sec_o..chk_span(d.len(), sec_o, sec_l, 1)?];
            if sec[0..4] != FASN_MAGIC || rd_u32(sec, 4) != 1 {
                bail!("invalid FASN hdr");
            }
            let (v4_c, v6_c) = (rd_u32(sec, 8) as usize, rd_u32(sec, 12) as usize);
            let (v4_o, v6_o) = (rd_usz64(sec, 16)?, rd_usz64(sec, 24)?);
            if FASN_HDR + FASN_L1 * 4 > sec.len() || v4_o < FASN_HDR + FASN_L1 * 4 {
                bail!("FASN OOB");
            }
            chk_span(sec.len(), v4_o, v4_c, 12)?;
            chk_span(sec.len(), v6_o, v6_c, 36)?;
            Some(FgdAsnMeta {
                sec_o,
                sec_l,
                v4_c,
                v6_c,
                v4_o,
                v6_o,
            })
        } else {
            None
        };
        let (build_unix_sec, body_crc32) = (rd_u64(d, 40), rd_u32(d, 48));
        let regex_cache = (0..gs_dir.len()).map(|_| OnceLock::new()).collect();
        Ok(Self {
            backing,
            generation: 0,
            gs_dir,
            gi_dir,
            build_unix_sec,
            body_crc32,
            asn_meta,
            regex_cache,
        })
    }
    pub fn version(&self) -> u8 {
        2
    }
    pub fn is_mmap(&self) -> bool {
        self.backing.is_mmap()
    }
    pub fn file_size(&self) -> u64 {
        self.backing.as_slice().len() as u64
    }
    pub fn geosite_count(&self) -> usize {
        self.gs_dir.len()
    }
    pub fn geoip_count(&self) -> usize {
        self.gi_dir.len()
    }
    pub fn first_geosite_rule_count(&self) -> u64 {
        self.gs_dir.first().map_or(0, |e| e.cnt)
    }
    pub fn first_geoip_rule_count(&self) -> u64 {
        self.gi_dir.first().map_or(0, |e| e.cnt)
    }
    #[inline]
    pub fn has_asn(&self) -> bool {
        self.asn_meta.is_some()
    }
    pub fn asn_range_count(&self) -> u64 {
        self.asn_meta.map_or(0, |m| (m.v4_c + m.v6_c) as u64)
    }
    pub fn verify_checksum(&self) -> Result<()> {
        let got = crc32fast::hash(&self.backing.as_slice()[HDR_LEN..]);
        if got != self.body_crc32 {
            bail!(
                "FGD CRC32 mismatch: 0x{:08x} != 0x{got:08x}",
                self.body_crc32
            );
        }
        Ok(())
    }
    #[inline]
    fn find<M>(&self, dir: &[DirEntry<M>], k: &[u8]) -> Option<usize> {
        let d = self.backing.as_slice();
        dir.binary_search_by(|e| d[e.nm_o..e.nm_o + e.nm_l].cmp(k))
            .ok()
    }
    #[inline]
    fn slice<M>(&self, e: DirEntry<M>) -> &[u8] {
        &self.backing.as_slice()[e.pl_o..e.pl_o + e.pl_l]
    }
    #[inline]
    pub fn resolve_geosite(&self, code: &str) -> Option<FgdGeoSiteHandle> {
        let cb = code.as_bytes();
        if is_clean_code(cb, true) {
            let entry_idx = self.find(&self.gs_dir, cb)? as u32;
            return Some(FgdGeoSiteHandle {
                entry_idx,
                req_pos: 0,
                req_neg: 0,
                always_false: false,
            });
        }
        let low = HostLower::from_raw(code);
        let mut parts = low.as_str().split('@');
        let base = parts.next()?.trim();
        if base.is_empty() {
            return None;
        }
        let idx = self.find(&self.gs_dir, base.as_bytes())?;
        let (mut rp, mut rn, mut af, mut view_opt) = (0u64, 0u64, false, None);
        for attr in parts.map(str::trim).filter(|a| !a.is_empty()) {
            let v = match view_opt {
                Some(v) => v,
                None => {
                    let e = self.gs_dir[idx];
                    let v = FgdGeoSiteViewV2 {
                        data: self.slice(e),
                        meta: e.meta?,
                    };
                    view_opt = Some(v);
                    v
                }
            };
            if let Some(neg) = attr.strip_prefix('!') {
                if !neg.is_empty() {
                    if let Some(b) = v.find_attr_bit(neg.as_bytes()) {
                        rn |= 1 << b;
                    }
                }
            } else if let Some(b) = v.find_attr_bit(attr.as_bytes()) {
                rp |= 1 << b;
            } else {
                af = true;
            }
        }
        Some(FgdGeoSiteHandle {
            entry_idx: idx as u32,
            req_pos: rp,
            req_neg: rn,
            always_false: af || (rp & rn) != 0,
        })
    }
    #[inline]
    pub fn match_geosite_handle(&self, h: FgdGeoSiteHandle, domain_lower: &str) -> bool {
        if h.always_false || domain_lower.is_empty() {
            return false;
        }
        let idx = h.entry_idx as usize;
        let Some((e, meta)) = self.gs_dir.get(idx).and_then(|&e| Some((e, e.meta?))) else {
            return false;
        };
        let view = FgdGeoSiteViewV2 {
            data: self.slice(e),
            meta,
        };
        if view.matches_trie_and_keywords_filtered(domain_lower, h.req_pos, h.req_neg) {
            return true;
        }
        if view.regex_count() > 0 {
            let c = self.regex_cache[idx].get_or_init(|| view.compile_regex_set());
            return c.matches(domain_lower, h.req_pos, h.req_neg);
        }
        false
    }
    #[inline]
    pub fn match_geosite(&self, code: &str, domain: &str) -> Option<bool> {
        Some(self.match_geosite_handle(
            self.resolve_geosite(code)?,
            HostLower::from_raw(domain).as_str(),
        ))
    }
    #[inline]
    pub fn resolve_geoip(&self, code: &str) -> Option<FgdGeoIpHandle> {
        let cb = code.as_bytes();
        let mk = |i| FgdGeoIpHandle {
            entry_idx: i as u32,
        };
        if is_clean_code(cb, false) {
            return self.find(&self.gi_dir, cb).map(mk);
        }
        let low = HostLower::from_raw(code);
        let b = low.as_str().as_bytes();
        (!b.is_empty())
            .then(|| self.find(&self.gi_dir, b).map(mk))
            .flatten()
    }
    #[inline]
    pub fn match_geoip_handle(&self, h: FgdGeoIpHandle, ip: IpAddr) -> bool {
        self.gi_dir
            .get(h.entry_idx as usize)
            .and_then(|&e| {
                Some(
                    FgdGeoIpView {
                        data: self.slice(e),
                        meta: e.meta?,
                    }
                    .matches(ip),
                )
            })
            .unwrap_or(false)
    }
    #[inline]
    pub fn match_geoip(&self, code: &str, ip: IpAddr) -> Option<bool> {
        Some(self.match_geoip_handle(self.resolve_geoip(code)?, ip))
    }
    #[inline]
    pub fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
        let m = self.asn_meta?;
        let sec = &self.backing.as_slice()[m.sec_o..m.sec_o + m.sec_l];
        match normalize_ip(ip) {
            IpAddr::V4(v4) if m.v4_c > 0 => {
                let (q, bkt) = (u32::from(v4), (u32::from(v4) >> 16) as usize);
                let lo = rd_u32(sec, FASN_HDR + bkt * 4) as usize;
                let hi = (rd_u32(sec, FASN_HDR + (bkt + 1) * 4) as usize)
                    .saturating_add(1)
                    .min(m.v4_c);
                (lo <= hi)
                    .then(|| bsearch_asn(sec, m.v4_o, lo, hi, q))
                    .flatten()
            }
            IpAddr::V6(v6) if m.v6_c > 0 => bsearch_asn(sec, m.v6_o, 0, m.v6_c, u128::from(v6)),
            _ => None,
        }
    }
    pub fn inspect(&self) -> FgdInspectReport {
        let d = self.backing.as_slice();
        FgdInspectReport {
            format_version: 2,
            file_size: self.file_size(),
            is_mmap: self.is_mmap(),
            crc32_ok: self.verify_checksum().is_ok(),
            build_unix_sec: self.build_unix_sec,
            geosite_categories: self.gs_dir.len(),
            geoip_categories: self.gi_dir.len(),
            has_asn: self.has_asn(),
            asn_ranges: self.asn_range_count(),
            sample_geosites: sample_dir(d, &self.gs_dir),
            sample_geoips: sample_dir(d, &self.gi_dir),
        }
    }
}
