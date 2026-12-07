use crate::geodata::fgd::{
    encode_geosite_v2_from_raw_louds, merge_ranges, normalize_ip, FgdGeoSiteViewV2,
};
use crate::rules::HostLower;
use anyhow::{anyhow, bail, Result};
use ipnet::IpNet;
use ruzstd::decoding::StreamingDecoder;
use std::io::{Cursor, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MRS_MAGIC: [u8; 4] = [b'M', b'R', b'S', 1];
const V4_MAPPED_START: u128 = 0x0000_0000_0000_0000_0000_FFFF_0000_0000;
const V4_MAPPED_END: u128 = 0x0000_0000_0000_0000_0000_FFFF_FFFF_FFFF;
const MAX_MRS_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MrsBehavior { Domain = 0, IpCidr = 1 }

pub enum MrsRuleSet { Domain(MrsDomainSet), IpCidr(MrsIpCidrSet) }

pub enum ParsedMrsRaw {
    Domain { leaves: Vec<u64>, label_bitmap: Vec<u64>, labels: Vec<u8>, count: usize },
    IpCidr { v4: Vec<(u32, u32)>, v6: Vec<(u128, u128)>, count: usize },
}

fn project_v6_mapped_to_v4(v6: &[(u128, u128)], v4: &mut Vec<(u32, u32)>) {
    for &(s, e) in v6 {
        if s <= V4_MAPPED_END && e >= V4_MAPPED_START {
            let a = (s.max(V4_MAPPED_START) - V4_MAPPED_START) as u32;
            let b = (e.min(V4_MAPPED_END) - V4_MAPPED_START) as u32;
            v4.push((a, b));
        }
    }
}

#[inline] fn contains_range<T: Ord>(ranges: &[(T, T)], v: T) -> bool {
    let idx = ranges.partition_point(|(s, _)| *s <= v);
    idx > 0 && v <= ranges[idx - 1].1
}

#[derive(Debug, Default)]
pub struct MrsIpCidrSet { v4: Vec<(u32, u32)>, v6: Vec<(u128, u128)>, count: usize }

impl MrsIpCidrSet {
    pub fn from_cidrs(cidrs: &[IpNet]) -> Self {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for net in cidrs {
            match net {
                IpNet::V4(n) => v4.push((u32::from(n.network()), u32::from(n.broadcast()))),
                IpNet::V6(n) => v6.push((u128::from(n.network()), u128::from(n.broadcast()))),
            }
        }
        let v6 = merge_ranges(v6);
        project_v6_mapped_to_v4(&v6, &mut v4);
        Self { v4: merge_ranges(v4), v6, count: cidrs.len() }
    }
    pub fn count(&self) -> usize { self.count }
    pub fn matches(&self, ip: IpAddr) -> bool {
        match normalize_ip(ip) {
            IpAddr::V4(a) => contains_range(&self.v4, u32::from(a)),
            IpAddr::V6(a) => contains_range(&self.v6, u128::from(a)),
        }
    }
}

#[derive(Debug, Default)]
pub struct MrsDomainSet { fgd_payload: Vec<u8>, count: usize }

impl MrsDomainSet {
    fn from_raw_louds(leaves: &[u64], bm: &[u64], labels: &[u8], count: usize) -> Self {
        let fgd_payload = if bm.is_empty() {
            Vec::new()
        } else {
            encode_geosite_v2_from_raw_louds(leaves, bm, labels)
        };
        Self { fgd_payload, count }
    }
    pub fn count(&self) -> usize { self.count }
    pub fn matches(&self, domain: &str) -> bool {
        if self.fgd_payload.is_empty() || domain.is_empty() { return false; }
        let lower = HostLower::from_raw(domain);
        !lower.as_str().is_empty()
            && FgdGeoSiteViewV2::parse(&self.fgd_payload)
                .is_ok_and(|v| v.matches_trie_and_keywords_filtered(lower.as_str(), 0, 0))
    }
}

fn rd<R: Read, const N: usize>(r: &mut R) -> Result<[u8; N]> {
    let mut b = [0u8; N];
    r.read_exact(&mut b)?;
    Ok(b)
}
fn rd_i64<R: Read>(r: &mut R) -> Result<i64> { Ok(i64::from_be_bytes(rd::<_, 8>(r)?)) }
fn rd_u64_vec<R: Read>(r: &mut R, name: &str) -> Result<Vec<u64>> {
    let len = rd_i64(r)?;
    if !(0..=8_000_000).contains(&len) { bail!("invalid MRS DomainSet {name} length {len}"); }
    let mut out = Vec::with_capacity((len as usize).min(65_536));
    for _ in 0..len { out.push(u64::from_be_bytes(rd::<_, 8>(r)?)); }
    Ok(out)
}
fn ip16(raw: [u8; 16]) -> IpAddr { normalize_ip(IpAddr::V6(Ipv6Addr::from(raw))) }

pub fn parse_mrs_raw(compressed: &[u8], expected: MrsBehavior) -> Result<ParsedMrsRaw> {
    let mut r = StreamingDecoder::new(Cursor::new(compressed))
        .map_err(|e| anyhow!("zstd decoder init failed: {e}"))?
        .take(MAX_MRS_DECOMPRESSED_BYTES);
    if rd::<_, 4>(&mut r)? != MRS_MAGIC { bail!("invalid MRS magic header"); }
    let beh = rd::<_, 1>(&mut r)?[0];
    if beh != expected as u8 { bail!("MRS behavior mismatch: got {beh}, expected {}", expected as u8); }
    let count = rd_i64(&mut r)?;
    if count < 0 { bail!("invalid negative MRS rule count"); }
    let extra_len = rd_i64(&mut r)?;
    if !(0..=16 * 1024 * 1024).contains(&extra_len) { bail!("invalid MRS extra length: {extra_len}"); }
    if extra_len > 0 { let mut ex = vec![0u8; extra_len as usize]; r.read_exact(&mut ex)?; }
    let ver = rd::<_, 1>(&mut r)?[0];
    if ver != 1 { bail!("unsupported MRS payload version {ver}"); }

    match expected {
        MrsBehavior::IpCidr => {
            let len = rd_i64(&mut r)?;
            if !(0..=2_000_000).contains(&len) { bail!("invalid MRS IpCidrSet range length {len}"); }
            let (mut v4, mut v6) = (Vec::new(), Vec::new());
            for _ in 0..len {
                match (ip16(rd::<_, 16>(&mut r)?), ip16(rd::<_, 16>(&mut r)?)) {
                    (IpAddr::V4(a), IpAddr::V4(b)) => v4.push((u32::from(a), u32::from(b))),
                    (IpAddr::V6(a), IpAddr::V6(b)) => v6.push((u128::from(a), u128::from(b))),
                    (IpAddr::V4(a), IpAddr::V6(b)) => v6.push((u128::from(a.to_ipv6_mapped()), u128::from(b))),
                    (IpAddr::V6(a), IpAddr::V4(b)) => v6.push((u128::from(a), u128::from(b.to_ipv6_mapped()))),
                }
            }
            let v6 = merge_ranges(v6);
            project_v6_mapped_to_v4(&v6, &mut v4);
            Ok(ParsedMrsRaw::IpCidr { v4: merge_ranges(v4), v6, count: count as usize })
        }
        MrsBehavior::Domain => {
            let leaves = rd_u64_vec(&mut r, "leaves")?;
            let label_bitmap = rd_u64_vec(&mut r, "labelBitmap")?;
            let labels_len = rd_i64(&mut r)?;
            if labels_len < 0 || labels_len > MAX_MRS_DECOMPRESSED_BYTES as i64 {
                bail!("invalid MRS DomainSet labels length {labels_len}");
            }
            let target = labels_len as usize;
            let (mut labels, mut chunk) = (Vec::with_capacity(target.min(65_536)), [0u8; 16 * 1024]);
            while labels.len() < target {
                let want = (target - labels.len()).min(chunk.len());
                let n = r.read(&mut chunk[..want])?;
                if n == 0 { bail!("unexpected EOF reading MRS DomainSet labels"); }
                labels.extend_from_slice(&chunk[..n]);
            }
            Ok(ParsedMrsRaw::Domain { leaves, label_bitmap, labels, count: count as usize })
        }
    }
}

pub fn parse_mrs(compressed: &[u8], expected: MrsBehavior) -> Result<MrsRuleSet> {
    match parse_mrs_raw(compressed, expected)? {
        ParsedMrsRaw::IpCidr { v4, v6, count } => Ok(MrsRuleSet::IpCidr(MrsIpCidrSet { v4, v6, count })),
        ParsedMrsRaw::Domain { leaves, label_bitmap, labels, count } => {
            Ok(MrsRuleSet::Domain(MrsDomainSet::from_raw_louds(&leaves, &label_bitmap, &labels, count)))
        }
    }
}

fn build_raw_louds(patterns: &[String]) -> (Vec<u64>, Vec<u64>, Vec<u8>) {
    let rev = |s: &str| -> Vec<u8> { s.as_bytes().iter().rev().copied().collect() };
    let mut keys: Vec<Vec<u8>> = Vec::new();
    for raw in patterns {
        let p = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if p.is_empty() { continue; }
        if let Some(root) = p.strip_prefix("+.").filter(|s| !s.is_empty()) {
            keys.push(rev(root));
            keys.push(rev(&format!("+.{root}")));
        } else if let Some(rest) = p.strip_prefix('.').filter(|s| !s.is_empty()) {
            keys.push(rev(&format!("+.{rest}")));
        } else if !p.starts_with("+.") && !p.starts_with('.') {
            keys.push(rev(&p));
        }
    }
    keys.sort();
    keys.dedup();
    if keys.is_empty() { return (Vec::new(), Vec::new(), Vec::new()); }
    let (mut leaves, mut bm, mut labels) = (Vec::new(), Vec::new(), Vec::new());
    let set_bit = |v: &mut Vec<u64>, idx: usize, on: bool| {
        let w = idx >> 6;
        if w >= v.len() { v.resize(w + 1, 0); }
        if on { v[w] |= 1u64 << (idx & 63); }
    };
    let (mut l_idx, mut nid, mut col) = (0usize, 0usize, 0usize);
    let (mut q, mut next) = (vec![(0usize, keys.len())], Vec::new());
    while !q.is_empty() {
        for (mut s, e) in q.drain(..) {
            if col == keys[s].len() { set_bit(&mut leaves, nid, true); s += 1; }
            let mut j = s;
            while j < e {
                let (frm, ch) = (j, keys[j][col]);
                while j < e && keys[j][col] == ch { j += 1; }
                next.push((frm, j)); labels.push(ch); set_bit(&mut bm, l_idx, false); l_idx += 1;
            }
            set_bit(&mut bm, l_idx, true); l_idx += 1; nid += 1;
        }
        std::mem::swap(&mut q, &mut next);
        col += 1;
    }
    (leaves, bm, labels)
}

pub fn build_mrs_domain_set_from_patterns(patterns: &[String]) -> MrsDomainSet {
    let (leaves, bm, labels) = build_raw_louds(patterns);
    MrsDomainSet::from_raw_louds(&leaves, &bm, &labels, if bm.is_empty() { 0 } else { patterns.len() })
}

pub fn wrap_zstd_raw_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 32);
    out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD, 0xA0]);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    if payload.is_empty() { out.extend_from_slice(&[0x01, 0x00, 0x00]); return out; }
    let chunks = payload.chunks(128 * 1024);
    let total = chunks.len();
    for (i, c) in chunks.enumerate() {
        let hdr = ((c.len() as u32) << 3) | u32::from(i + 1 == total);
        out.extend_from_slice(&hdr.to_le_bytes()[..3]);
        out.extend_from_slice(c);
    }
    out
}

fn mrs_header(beh: MrsBehavior, count: usize) -> Vec<u8> {
    let mut raw = Vec::with_capacity(64);
    raw.extend_from_slice(&MRS_MAGIC);
    raw.push(beh as u8);
    raw.extend_from_slice(&(count as i64).to_be_bytes());
    raw.extend_from_slice(&0i64.to_be_bytes());
    raw.push(1u8);
    raw
}

pub fn encode_mrs_domain_set_zstd(patterns: &[String]) -> Vec<u8> {
    let (leaves, bm, labels) = build_raw_louds(patterns);
    let mut raw = mrs_header(MrsBehavior::Domain, if bm.is_empty() { 0 } else { patterns.len() });
    for arr in [&leaves, &bm] {
        raw.extend_from_slice(&(arr.len() as i64).to_be_bytes());
        for w in arr { raw.extend_from_slice(&w.to_be_bytes()); }
    }
    raw.extend_from_slice(&(labels.len() as i64).to_be_bytes());
    raw.extend_from_slice(&labels);
    wrap_zstd_raw_frame(&raw)
}

pub fn encode_mrs_ipcidr_set_zstd(cidrs: &[IpNet]) -> Vec<u8> {
    let set = MrsIpCidrSet::from_cidrs(cidrs);
    let mut raw = mrs_header(MrsBehavior::IpCidr, set.count);
    raw.extend_from_slice(&((set.v4.len() + set.v6.len()) as i64).to_be_bytes());
    for &(s, e) in &set.v4 {
        raw.extend_from_slice(&Ipv4Addr::from(s).to_ipv6_mapped().octets());
        raw.extend_from_slice(&Ipv4Addr::from(e).to_ipv6_mapped().octets());
    }
    for &(s, e) in &set.v6 {
        raw.extend_from_slice(&Ipv6Addr::from(s).octets());
        raw.extend_from_slice(&Ipv6Addr::from(e).octets());
    }
    wrap_zstd_raw_frame(&raw)
}
