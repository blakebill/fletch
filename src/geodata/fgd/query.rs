use crate::rules::HostLower;
use anyhow::{anyhow, bail, Result};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
};
use std::{
    io::BufReader,
    net::IpAddr,
    path::Path,
    str,
    sync::{Arc, OnceLock},
    time::Instant,
};

use super::*;

#[inline(always)]
pub(super) fn take_u(d: &[u8], p: &mut usize, end: usize, n: usize) -> Option<usize> {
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
pub(super) fn match_flat(d: &[u8], m: &FlatMeta, key: &[u8], rp: u64, rn: u64) -> bool {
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
pub(super) fn probe_flat(
    d: &[u8],
    m: &FlatMeta,
    c: &[u8],
    fh: u64,
    sub: bool,
    f: (u64, u64),
) -> bool {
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
pub(super) fn check_leaf(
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
pub(super) fn next_tagged<'a>(
    d: &'a [u8],
    a: bool,
    mb: usize,
    p: &mut usize,
) -> Option<(u64, &'a [u8])> {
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
pub(super) fn match_kws(d: &[u8], m: &FlatMeta, host: &[u8], rp: u64, rn: u64) -> bool {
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
pub(super) fn match_louds(d: &[u8], m: &LoudsMeta, key: &[u8]) -> bool {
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
pub(super) struct GeoIpMeta {
    pub(super) v4_c: u32,
    pub(super) v6_c: u32,
    pub(super) v6_o: u32,
    pub(super) rev: bool,
}
#[derive(Clone, Copy)]
pub struct FgdGeoIpView<'a> {
    pub(super) data: &'a [u8],
    pub(super) meta: GeoIpMeta,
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
pub(super) fn bsearch_ip<T: IpUint>(d: &[u8], base: usize, cnt: usize, q: T) -> bool {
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
pub(super) fn bsearch_asn<T: IpUint>(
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
pub(super) type Sec = (String, Vec<u8>, u64);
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
    let ts = crate::common::unix_secs();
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
pub(super) fn merge_gs(dst: &mut FgdGeoSiteV2Input, src: &FgdGeoSiteV2Input) {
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
pub(super) struct DirEntry<M> {
    pub(super) nm_o: usize,
    pub(super) nm_l: usize,
    pub(super) pl_o: usize,
    pub(super) pl_l: usize,
    pub(super) cnt: u64,
    pub(super) meta: Option<M>,
}
#[derive(Clone, Copy)]
pub(super) struct FgdAsnMeta {
    pub(super) sec_o: usize,
    pub(super) sec_l: usize,
    pub(super) v4_c: usize,
    pub(super) v6_c: usize,
    pub(super) v4_o: usize,
    pub(super) v6_o: usize,
}
pub(super) fn rd_usz64(b: &[u8], o: usize) -> Result<usize> {
    usize::try_from(rd_u64(b, o)).map_err(|_| anyhow!("FGD ov"))
}
#[inline]
pub(super) fn is_clean_code(cb: &[u8], no_at: bool) -> bool {
    !cb.is_empty()
        && !cb.ends_with(b".")
        && !cb
            .iter()
            .any(|&b| (no_at && b == b'@') || b.is_ascii_uppercase() || b.is_ascii_whitespace())
}
pub(super) fn sample_dir<M>(d: &[u8], dir: &[DirEntry<M>]) -> Vec<(String, u64)> {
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
    pub(super) backing: MmapBuf,
    pub(crate) generation: u32,
    pub(super) gs_dir: Vec<DirEntry<GeoSiteMeta>>,
    pub(super) gi_dir: Vec<DirEntry<GeoIpMeta>>,
    pub(super) build_unix_sec: u64,
    pub(super) body_crc32: u32,
    pub(super) asn_meta: Option<FgdAsnMeta>,
    pub(super) regex_cache: Vec<OnceLock<CachedRegexSet>>,
}
impl FgdFile {
    pub fn open_mmap(path: &Path) -> Result<Self> {
        Self::from_backing(MmapBuf::open(path)?)
    }
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        Self::from_backing(MmapBuf::from_vec(bytes))
    }
    pub fn from_arc(bytes: Arc<[u8]>) -> Result<Self> {
        Self::from_backing(MmapBuf::from_arc(bytes))
    }
    pub(crate) fn with_generation(mut self, generation: u32) -> Self {
        self.generation = generation;
        self
    }
    pub(super) fn parse_dir<M>(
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
    pub(super) fn from_backing(backing: MmapBuf) -> Result<Self> {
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
    pub(super) fn find<M>(&self, dir: &[DirEntry<M>], k: &[u8]) -> Option<usize> {
        let d = self.backing.as_slice();
        dir.binary_search_by(|e| d[e.nm_o..e.nm_o + e.nm_l].cmp(k))
            .ok()
    }
    #[inline]
    pub(super) fn slice<M>(&self, e: DirEntry<M>) -> &[u8] {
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
