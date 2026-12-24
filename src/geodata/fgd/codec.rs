use anyhow::{anyhow, bail, Result};
use ipnet::IpNet;
use regex::{Regex, RegexSet};
use std::str;
use std::{cmp::Reverse, collections::BinaryHeap};

use super::*;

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

macro_rules! def_rd { ($($f:ident:$t:ty,$n:expr);+) => { $(#[inline] pub(super) fn $f(b: &[u8], o: usize) -> $t {
  <$t>::from_le_bytes(b[o..o + $n].try_into().unwrap()) })+ }; }
def_rd!(rd_u16:u16,2; rd_u32:u32,4; rd_u64:u64,8; rd_u128:u128,16);
pub(super) fn put_u32s(b: &mut Vec<u8>, xs: &[u32]) {
    for &w in xs {
        b.extend_from_slice(&w.to_le_bytes());
    }
}
pub(super) fn put_u64s(b: &mut Vec<u8>, xs: &[u64]) {
    for &w in xs {
        b.extend_from_slice(&w.to_le_bytes());
    }
}
#[inline]
pub(super) fn align8(n: usize) -> usize {
    (n + 7) & !7
}
#[inline]
pub(super) fn pad8(b: &mut Vec<u8>) {
    let r = b.len() & 7;
    if r != 0 {
        b.resize(b.len() + 8 - r, 0);
    }
}
#[inline]
pub(super) fn rd_mask(d: &[u8], o: usize, mb: usize) -> u64 {
    match mb {
        1 => d[o] as u64,
        2 => rd_u16(d, o) as u64,
        4 => rd_u32(d, o) as u64,
        8 => rd_u64(d, o),
        _ => 0,
    }
}
pub(super) fn wr_mask(b: &mut Vec<u8>, m: u64, mb: usize) {
    if matches!(mb, 1 | 2 | 4 | 8) {
        b.extend_from_slice(&m.to_le_bytes()[..mb]);
    }
}
pub(super) fn chk_span(total: usize, off: usize, cnt: usize, mul: usize) -> Result<usize> {
    let bytes = cnt.checked_mul(mul).ok_or_else(|| anyhow!("FGD size ov"))?;
    off.checked_add(bytes)
        .filter(|&e| e <= total)
        .ok_or_else(|| anyhow!("FGD section OOB"))
}
pub(super) const ROLL_INIT: u64 = 0xcbf2_9ce4_8422_2325;
pub(super) const ROLL_PRIME: u64 = 0x0000_0100_0000_01b3;
#[inline]
pub(super) fn roll_step(h: u64, b: u8) -> u64 {
    (h ^ b as u64).wrapping_mul(ROLL_PRIME)
}
#[inline]
pub(super) fn hash_dom_rev(s: &[u8]) -> u64 {
    let mut h = ROLL_INIT;
    for &b in s.iter().rev() {
        h = roll_step(h, b);
    }
    h ^ (h >> 33)
}
pub(super) fn build_rank_select(bitmap: &[u64]) -> (Vec<u32>, Vec<u32>) {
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
pub(super) fn pack_tagged(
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
pub(super) fn finish_gs_hdr(mut out: Vec<u8>, mut h: [u32; 32]) -> Vec<u8> {
    h[30] = out.len() as u32;
    for (i, &w) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}
pub(super) fn emit_sec(out: &mut Vec<u8>, f: impl FnOnce(&mut Vec<u8>)) -> u32 {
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
pub(super) struct FlatMeta {
    pub(super) cap: u32,
    pub(super) slot_o: u32,
    pub(super) par_c: u32,
    pub(super) poff_o: u32,
    pub(super) pbyt_o: u32,
    pub(super) pbyt_l: u32,
    pub(super) leaf_o: u32,
    pub(super) leaf_l: u32,
    pub(super) attr_o: u32,
    pub(super) kw_c: u32,
    pub(super) kw_o: u32,
    pub(super) re_c: u32,
    pub(super) re_o: u32,
    pub(super) s64: bool,
    pub(super) attr_c: u8,
    pub(super) mask_b: u8,
}
#[derive(Clone, Copy)]
pub(super) struct LoudsMeta {
    pub(super) ex_w: u32,
    pub(super) bm_w: u32,
    pub(super) lbl_l: u32,
    pub(super) nsb: u32,
    pub(super) ex_o: u32,
    pub(super) bm_o: u32,
    pub(super) rank_o: u32,
    pub(super) lbl_o: u32,
    pub(super) lp: bool,
}
#[derive(Clone, Copy)]
pub(super) enum GeoSiteMeta {
    Flat(FlatMeta),
    Louds(LoudsMeta),
}
impl GeoSiteMeta {
    pub(super) fn parse(d: &[u8]) -> Result<Self> {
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
    pub(super) data: &'a [u8],
    pub(super) meta: GeoSiteMeta,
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
    pub(super) fn regex_count(&self) -> usize {
        match self.meta {
            GeoSiteMeta::Flat(m) => m.re_c as usize,
            _ => 0,
        }
    }
    pub(super) fn compile_regex_set(&self) -> CachedRegexSet {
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
pub(super) enum CachedRegexSet {
    Empty,
    Set { set: RegexSet, masks: Vec<u64> },
    List(Vec<(u64, Regex)>),
}
impl CachedRegexSet {
    #[inline]
    pub(super) fn matches(&self, domain_lower: &str, rp: u64, rn: u64) -> bool {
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
