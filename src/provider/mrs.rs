use crate::geodata::fgd::{
    encode_geosite_v2_from_raw_louds as enc_louds, merge_ranges, normalize_ip, FgdGeoIpInput,
    FgdGeoSiteViewV2,
};
use crate::rules::HostLower;
use anyhow::{anyhow, bail, Result};
use ipnet::IpNet;
use std::{io::Cursor, net::IpAddr};

const MRS_MAGIC: [u8; 4] = *b"MRS\x01";
const MAX_MRS_BYTES: usize = 64 << 20;
const V4_LO: u128 = 0xFFFF_0000_0000;
const V4_HI: u128 = 0xFFFF_FFFF_FFFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MrsBehavior {
    Domain = 0,
    IpCidr = 1,
}
pub enum MrsRuleSet {
    Domain(MrsDomainSet),
    IpCidr(MrsIpCidrSet),
}
pub enum ParsedMrsRaw {
    Domain {
        leaves: Vec<u64>,
        label_bitmap: Vec<u64>,
        labels: Vec<u8>,
        count: usize,
    },
    IpCidr {
        v4: Vec<(u32, u32)>,
        v6: Vec<(u128, u128)>,
        count: usize,
    },
}
type IpRanges = (Vec<(u32, u32)>, Vec<(u128, u128)>);
fn finish_ip(mut v4: Vec<(u32, u32)>, v6: Vec<(u128, u128)>) -> IpRanges {
    let v6 = merge_ranges(v6);
    v4.extend(
        v6.iter()
            .filter(|&&(s, e)| s <= V4_HI && e >= V4_LO)
            .map(|&(s, e)| ((s.max(V4_LO) - V4_LO) as u32, (e.min(V4_HI) - V4_LO) as u32)),
    );
    (merge_ranges(v4), v6)
}
#[inline]
fn has<T: Ord>(rs: &[(T, T)], v: T) -> bool {
    let i = rs.partition_point(|(s, _)| *s <= v);
    i > 0 && v <= rs[i - 1].1
}
#[derive(Debug, Default)]
pub struct MrsIpCidrSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    count: usize,
}
impl MrsIpCidrSet {
    pub fn from_cidrs(cidrs: &[IpNet]) -> Self {
        let g = FgdGeoIpInput::from_cidrs(cidrs, false);
        let (v4, v6) = finish_ip(g.v4, g.v6);
        Self {
            v4,
            v6,
            count: cidrs.len(),
        }
    }
    pub fn count(&self) -> usize {
        self.count
    }
    pub fn matches(&self, ip: IpAddr) -> bool {
        match normalize_ip(ip) {
            IpAddr::V4(a) => has(&self.v4, a.into()),
            IpAddr::V6(a) => has(&self.v6, a.into()),
        }
    }
}
#[derive(Debug, Default)]
pub struct MrsDomainSet {
    fgd_payload: Vec<u8>,
    count: usize,
}
impl MrsDomainSet {
    pub fn count(&self) -> usize {
        self.count
    }
    pub fn matches(&self, domain: &str) -> bool {
        if self.fgd_payload.is_empty() || domain.is_empty() {
            return false;
        }
        let low = HostLower::from_raw(domain);
        !low.as_str().is_empty()
            && FgdGeoSiteViewV2::parse(&self.fgd_payload)
                .is_ok_and(|v| v.matches_trie_and_keywords_filtered(low.as_str(), 0, 0))
    }
}
fn take<'a>(b: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(n)
        .filter(|&e| e <= b.len())
        .ok_or_else(|| anyhow!("MRS EOF"))?;
    let s = &b[*pos..end];
    *pos = end;
    Ok(s)
}
fn rd_len(b: &[u8], p: &mut usize, max: i64, what: &str) -> Result<usize> {
    let n = i64::from_be_bytes(take(b, p, 8)?.try_into().unwrap());
    if !(0..=max).contains(&n) {
        bail!("invalid MRS {what} len {n}");
    }
    Ok(n as usize)
}
fn rd_u64s(b: &[u8], p: &mut usize, name: &str) -> Result<Vec<u64>> {
    let n = rd_len(b, p, 8_000_000, name)?;
    Ok(take(b, p, n * 8)?
        .as_chunks::<8>()
        .0
        .iter()
        .copied()
        .map(u64::from_be_bytes)
        .collect())
}
fn push_i64(b: &mut Vec<u8>, n: usize) {
    b.extend_from_slice(&(n as i64).to_be_bytes());
}

pub fn parse_mrs_raw(compressed: &[u8], expected: MrsBehavior) -> Result<ParsedMrsRaw> {
    let raw = crate::common::decode_zstd_frames(Cursor::new(compressed), MAX_MRS_BYTES)?;
    let mut pos = 0usize;
    if take(&raw, &mut pos, 4)? != MRS_MAGIC || take(&raw, &mut pos, 1)?[0] != expected as u8 {
        bail!("invalid MRS magic or behavior");
    }
    let count = rd_len(&raw, &mut pos, i64::MAX, "count")?;
    let extra = rd_len(&raw, &mut pos, 16 << 20, "extra")?;
    let _ = take(&raw, &mut pos, extra)?;
    if take(&raw, &mut pos, 1)?[0] != 1 {
        bail!("unsupported MRS version");
    }
    if expected == MrsBehavior::Domain {
        let (leaves, bm) = (
            rd_u64s(&raw, &mut pos, "leaves")?,
            rd_u64s(&raw, &mut pos, "bm")?,
        );
        let n = rd_len(&raw, &mut pos, MAX_MRS_BYTES as i64, "labels")?;
        let labels = take(&raw, &mut pos, n)?.to_vec();
        return Ok(ParsedMrsRaw::Domain {
            leaves,
            label_bitmap: bm,
            labels,
            count,
        });
    }
    let (len, mut v4, mut v6) = (rd_len(&raw, &mut pos, 2_000_000, "IpCidr")?, vec![], vec![]);
    for c in take(&raw, &mut pos, len * 32)?.as_chunks::<32>().0 {
        let a = u128::from_be_bytes(c[..16].try_into().unwrap());
        let b = u128::from_be_bytes(c[16..].try_into().unwrap());
        if (V4_LO..=V4_HI).contains(&a) && (V4_LO..=V4_HI).contains(&b) {
            v4.push(((a - V4_LO) as u32, (b - V4_LO) as u32));
        } else {
            v6.push((a, b));
        }
    }
    let (v4, v6) = finish_ip(v4, v6);
    Ok(ParsedMrsRaw::IpCidr { v4, v6, count })
}
pub fn parse_mrs(compressed: &[u8], expected: MrsBehavior) -> Result<MrsRuleSet> {
    Ok(match parse_mrs_raw(compressed, expected)? {
        ParsedMrsRaw::IpCidr { v4, v6, count } => {
            MrsRuleSet::IpCidr(MrsIpCidrSet { v4, v6, count })
        }
        ParsedMrsRaw::Domain {
            leaves,
            label_bitmap: bm,
            labels,
            count,
        } => {
            let fgd_payload = if bm.is_empty() {
                vec![]
            } else {
                enc_louds(&leaves, &bm, &labels)
            };
            MrsRuleSet::Domain(MrsDomainSet { fgd_payload, count })
        }
    })
}
fn build_raw_louds(patterns: &[String]) -> (Vec<u64>, Vec<u64>, Vec<u8>) {
    let (mut keys, mut leaves, mut bm, mut labels) =
        (Vec::<Vec<u8>>::new(), vec![], vec![], vec![]);
    let mut add = |s: &str| keys.push(s.bytes().rev().collect());
    for raw in patterns {
        let p = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(r) = p.strip_prefix("+.").filter(|s| !s.is_empty()) {
            add(r);
            add(&format!("+.{r}"));
        } else if let Some(r) = p.strip_prefix('.').filter(|s| !s.is_empty()) {
            add(&format!("+.{r}"));
        } else if !p.is_empty() && !p.starts_with("+.") && !p.starts_with('.') {
            add(&p);
        }
    }
    keys.sort();
    keys.dedup();
    if keys.is_empty() {
        return Default::default();
    }
    let set = |v: &mut Vec<u64>, i: usize, on: bool| {
        if (i >> 6) >= v.len() {
            v.resize((i >> 6) + 1, 0);
        }
        if on {
            v[i >> 6] |= 1u64 << (i & 63);
        }
    };
    let (mut li, mut nid, mut col, mut q, mut nq) = (0, 0, 0, vec![(0, keys.len())], Vec::new());
    while !q.is_empty() {
        for (mut s, e) in q.drain(..) {
            if col == keys[s].len() {
                set(&mut leaves, nid, true);
                s += 1;
            }
            let mut j = s;
            while j < e {
                let (frm, ch) = (j, keys[j][col]);
                while j < e && keys[j][col] == ch {
                    j += 1;
                }
                nq.push((frm, j));
                labels.push(ch);
                set(&mut bm, li, false);
                li += 1;
            }
            set(&mut bm, li, true);
            li += 1;
            nid += 1;
        }
        std::mem::swap(&mut q, &mut nq);
        col += 1;
    }
    (leaves, bm, labels)
}
pub fn wrap_zstd_raw_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 32);
    out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD, 0xA0]);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    if payload.is_empty() {
        out.extend_from_slice(&[1, 0, 0]);
        return out;
    }
    let tot = payload.len().div_ceil(128 << 10);
    for (i, c) in payload.chunks(128 << 10).enumerate() {
        let h = ((c.len() as u32) << 3) | u32::from(i + 1 == tot);
        out.extend_from_slice(&h.to_le_bytes()[..3]);
        out.extend_from_slice(c);
    }
    out
}
fn mrs_hdr(beh: MrsBehavior, count: usize) -> Vec<u8> {
    let mut r = Vec::with_capacity(64);
    r.extend_from_slice(&MRS_MAGIC);
    r.push(beh as u8);
    push_i64(&mut r, count);
    push_i64(&mut r, 0);
    r.push(1);
    r
}
pub fn encode_mrs_domain_set_zstd(patterns: &[String]) -> Vec<u8> {
    let (leaves, bm, labels) = build_raw_louds(patterns);
    let mut raw = mrs_hdr(
        MrsBehavior::Domain,
        if bm.is_empty() { 0 } else { patterns.len() },
    );
    for a in [&leaves, &bm] {
        push_i64(&mut raw, a.len());
        for w in a {
            raw.extend_from_slice(&w.to_be_bytes());
        }
    }
    push_i64(&mut raw, labels.len());
    raw.extend_from_slice(&labels);
    wrap_zstd_raw_frame(&raw)
}
pub fn encode_mrs_ipcidr_set_zstd(cidrs: &[IpNet]) -> Vec<u8> {
    let set = MrsIpCidrSet::from_cidrs(cidrs);
    let mut raw = mrs_hdr(MrsBehavior::IpCidr, set.count);
    push_i64(&mut raw, set.v4.len() + set.v6.len());
    for a in set
        .v4
        .iter()
        .flat_map(|&(s, e)| [V4_LO + s as u128, V4_LO + e as u128])
        .chain(set.v6.iter().flat_map(|&(s, e)| [s, e]))
    {
        raw.extend_from_slice(&a.to_be_bytes());
    }
    wrap_zstd_raw_frame(&raw)
}
