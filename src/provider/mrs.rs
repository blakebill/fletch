use anyhow::{bail, Result};
use ipnet::IpNet;
use ruzstd::StreamingDecoder;
use std::io::{Cursor, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MRS_MAGIC: [u8; 4] = [b'M', b'R', b'S', 1];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MrsBehavior {
    Domain = 0,
    IpCidr = 1,
}

pub enum MrsRuleSet {
    Domain(MrsDomainSet),
    IpCidr(MrsIpCidrSet),
}

/// Raw decoded MRSv1 arrays without the heap-heavy `one_positions: Vec<usize>` index,
/// allowing direct conversion into a zero-copy mmap `.fgd v2` file.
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

const V4_MAPPED_START: u128 = 0x0000_0000_0000_0000_0000_FFFF_0000_0000;
const V4_MAPPED_END: u128 = 0x0000_0000_0000_0000_0000_FFFF_FFFF_FFFF;
const MAX_MRS_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

fn merge_ranges_u32(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    ranges.retain(|&(s, e)| s <= e);
    ranges.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if let Some(last) = out.last_mut() {
            if s <= last.1.saturating_add(1) {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        out.push((s, e));
    }
    out
}

fn merge_ranges_u128(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    ranges.retain(|&(s, e)| s <= e);
    ranges.sort_unstable();
    let mut out: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if let Some(last) = out.last_mut() {
            if s <= last.1.saturating_add(1) {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        out.push((s, e));
    }
    out
}

fn project_v6_mapped_to_v4(v6: &[(u128, u128)], v4: &mut Vec<(u32, u32)>) {
    for &(s, e) in v6 {
        if s <= V4_MAPPED_END && e >= V4_MAPPED_START {
            let lo = (s.max(V4_MAPPED_START) - V4_MAPPED_START) as u32;
            let hi = (e.min(V4_MAPPED_END) - V4_MAPPED_START) as u32;
            v4.push((lo, hi));
        }
    }
}

/// Binary-searchable IPv4/IPv6 inclusive range set parsed from MRSv1 `IpCidrSet`.
#[derive(Debug, Default)]
pub struct MrsIpCidrSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    count: usize,
}

impl MrsIpCidrSet {
    pub fn from_cidrs(cidrs: &[IpNet]) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for net in cidrs {
            match net {
                IpNet::V4(n) => v4.push((u32::from(n.network()), u32::from(n.broadcast()))),
                IpNet::V6(n) => v6.push((u128::from(n.network()), u128::from(n.broadcast()))),
            }
        }
        let v6 = merge_ranges_u128(v6);
        project_v6_mapped_to_v4(&v6, &mut v4);
        let v4 = merge_ranges_u32(v4);
        Self {
            count: cidrs.len(),
            v4,
            v6,
        }
    }

    pub fn count(&self) -> usize {
        self.count
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => {
                let v = u32::from(a);
                let idx = self.v4.partition_point(|&(s, _)| s <= v);
                idx > 0 && v <= self.v4[idx - 1].1
            }
            IpAddr::V6(a) => {
                if let Some(mapped) = a.to_ipv4_mapped() {
                    let v = u32::from(mapped);
                    let idx = self.v4.partition_point(|&(s, _)| s <= v);
                    idx > 0 && v <= self.v4[idx - 1].1
                } else {
                    let v = u128::from(a);
                    let idx = self.v6.partition_point(|&(s, _)| s <= v);
                    idx > 0 && v <= self.v6[idx - 1].1
                }
            }
        }
    }
}

/// LOUDS succinct trie parsed from MRSv1 `DomainSet` binary format.
#[derive(Debug, Default)]
pub struct MrsDomainSet {
    leaves: Vec<u64>,
    label_bitmap: Vec<u64>,
    labels: Vec<u8>,
    one_positions: Vec<usize>,
    count: usize,
}

impl MrsDomainSet {
    pub fn count(&self) -> usize {
        self.count
    }

    fn build_index(&mut self) {
        self.one_positions.clear();
        for (word_idx, &word) in self.label_bitmap.iter().enumerate() {
            let mut w = word;
            while w != 0 {
                let tz = w.trailing_zeros() as usize;
                self.one_positions.push((word_idx << 6) + tz);
                w &= w - 1;
            }
        }
    }

    #[inline]
    fn get_bit(bm: &[u64], i: usize) -> bool {
        let word = i >> 6;
        if word >= bm.len() {
            return false;
        }
        (bm[word] & (1u64 << (i & 63))) != 0
    }

    #[inline]
    fn select_ith_one(&self, i: usize) -> Option<usize> {
        self.one_positions.get(i).copied()
    }

    #[inline]
    fn count_ones_before(&self, idx: usize) -> usize {
        self.one_positions.partition_point(|&pos| pos < idx)
    }

    #[inline]
    fn count_zeros_before(&self, idx: usize) -> usize {
        idx.saturating_sub(self.count_ones_before(idx))
    }

    pub fn matches(&self, domain: &str) -> bool {
        if self.label_bitmap.is_empty() || domain.is_empty() {
            return false;
        }
        let cleaned = domain.trim().trim_end_matches('.');
        if cleaned.is_empty() {
            return false;
        }
        let lowered = cleaned.to_ascii_lowercase();
        let key_bytes = lowered.as_bytes();
        let mut node_id: usize = 0;
        let mut bm_idx: usize = 0;
        let mut stack: Vec<(usize, usize)> = Vec::new();
        let mut i: usize = 0;

        while i < key_bytes.len() {
            let mut restart = true;
            while restart {
                restart = false;
                let c = key_bytes[key_bytes.len() - 1 - i];
                loop {
                    if Self::get_bit(&self.label_bitmap, bm_idx) {
                        let mut resumed = false;
                        while let Some((wc_bm_idx, wc_index)) = stack.pop() {
                            let next_node_id = self.count_zeros_before(wc_bm_idx + 1);
                            let mut j = wc_index;
                            while j < key_bytes.len() && key_bytes[key_bytes.len() - 1 - j] != b'.'
                            {
                                j += 1;
                            }
                            if j == key_bytes.len() {
                                if Self::get_bit(&self.leaves, next_node_id) {
                                    return true;
                                }
                                continue;
                            }
                            let Some(sel) = next_node_id
                                .checked_sub(1)
                                .and_then(|k| self.select_ith_one(k))
                            else {
                                continue;
                            };
                            let total_bits = self.label_bitmap.len().saturating_mul(64);
                            let mut next_bm_idx = sel + 1;
                            while next_bm_idx < total_bits
                                && !Self::get_bit(&self.label_bitmap, next_bm_idx)
                            {
                                let label_pos = next_bm_idx.saturating_sub(next_node_id);
                                let Some(&lbl_ch) = self.labels.get(label_pos) else {
                                    break;
                                };
                                if lbl_ch == b'.' {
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
                    let Some(&lbl) = self.labels.get(label_idx) else {
                        return false;
                    };
                    if lbl == b'+' {
                        return true;
                    } else if lbl == b'*' {
                        stack.push((bm_idx, i));
                    } else if lbl == c {
                        if c < b'+' {
                            let total_bits = self.label_bitmap.len().saturating_mul(64);
                            let mut scan = bm_idx + 1;
                            while scan < total_bits && !Self::get_bit(&self.label_bitmap, scan) {
                                let Some(&slbl) = self.labels.get(scan.saturating_sub(node_id))
                                else {
                                    break;
                                };
                                if slbl == b'+' {
                                    return true;
                                } else if slbl == b'*' {
                                    stack.push((scan, i));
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
                if i == key_bytes.len() - 1 {
                    if Self::get_bit(&self.leaves, node_id) {
                        return true;
                    }
                    if stack.is_empty() {
                        return false;
                    }
                    let Some(sel) = self.select_ith_one(node_id) else {
                        return false;
                    };
                    bm_idx = sel;
                    restart = true;
                    continue;
                }
                let Some(sel) = node_id
                    .checked_sub(1)
                    .and_then(|k| self.select_ith_one(k))
                else {
                    return false;
                };
                bm_idx = sel + 1;
            }
            i += 1;
        }
        Self::get_bit(&self.leaves, node_id)
    }
}

fn read_u8<R: Read>(r: &mut R) -> Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}

fn read_i64_be<R: Read>(r: &mut R) -> Result<i64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(i64::from_be_bytes(b))
}

fn read_u64_be<R: Read>(r: &mut R) -> Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_be_bytes(b))
}

fn ip16_to_ipaddr(raw: [u8; 16]) -> IpAddr {
    let v6 = Ipv6Addr::from(raw);
    if let Some(v4) = v6.to_ipv4_mapped() {
        IpAddr::V4(v4)
    } else {
        IpAddr::V6(v6)
    }
}

pub fn parse_mrs_raw(compressed: &[u8], expected_behavior: MrsBehavior) -> Result<ParsedMrsRaw> {
    let raw_decoder = StreamingDecoder::new(Cursor::new(compressed))
        .map_err(|e| anyhow::anyhow!("zstd decoder init failed: {e}"))?;
    let mut decoder = raw_decoder.take(MAX_MRS_DECOMPRESSED_BYTES);

    let mut magic = [0u8; 4];
    decoder.read_exact(&mut magic)?;
    if magic != MRS_MAGIC {
        bail!("invalid MRS magic header");
    }

    let behavior_byte = read_u8(&mut decoder)?;
    if behavior_byte != expected_behavior as u8 {
        bail!(
            "MRS behavior mismatch: got {behavior_byte}, expected {}",
            expected_behavior as u8
        );
    }

    let count = read_i64_be(&mut decoder)?;
    if count < 0 {
        bail!("invalid negative MRS rule count");
    }

    let extra_len = read_i64_be(&mut decoder)?;
    if extra_len < 0 || extra_len > 16 * 1024 * 1024 {
        bail!("invalid MRS extra length: {extra_len}");
    }
    if extra_len > 0 {
        let mut extra = vec![0u8; extra_len as usize];
        decoder.read_exact(&mut extra)?;
    }

    match expected_behavior {
        MrsBehavior::IpCidr => {
            let ver = read_u8(&mut decoder)?;
            if ver != 1 {
                bail!("unsupported MRS IpCidrSet version {ver}");
            }
            let len = read_i64_be(&mut decoder)?;
            if len < 0 || len > 2_000_000 {
                bail!("invalid MRS IpCidrSet range length {len}");
            }
            let mut v4 = Vec::new();
            let mut v6 = Vec::new();
            for _ in 0..len {
                let mut from_raw = [0u8; 16];
                let mut to_raw = [0u8; 16];
                decoder.read_exact(&mut from_raw)?;
                decoder.read_exact(&mut to_raw)?;
                match (ip16_to_ipaddr(from_raw), ip16_to_ipaddr(to_raw)) {
                    (IpAddr::V4(a), IpAddr::V4(b)) => v4.push((u32::from(a), u32::from(b))),
                    (IpAddr::V6(a), IpAddr::V6(b)) => v6.push((u128::from(a), u128::from(b))),
                    (IpAddr::V4(a), IpAddr::V6(b)) => {
                        v6.push((u128::from(a.to_ipv6_mapped()), u128::from(b)))
                    }
                    (IpAddr::V6(a), IpAddr::V4(b)) => {
                        v6.push((u128::from(a), u128::from(b.to_ipv6_mapped())))
                    }
                }
            }
            let v6 = merge_ranges_u128(v6);
            project_v6_mapped_to_v4(&v6, &mut v4);
            let v4 = merge_ranges_u32(v4);
            Ok(ParsedMrsRaw::IpCidr {
                v4,
                v6,
                count: count as usize,
            })
        }
        MrsBehavior::Domain => {
            let ver = read_u8(&mut decoder)?;
            if ver != 1 {
                bail!("unsupported MRS DomainSet version {ver}");
            }
            let leaves_len = read_i64_be(&mut decoder)?;
            if leaves_len < 0 || leaves_len > 8_000_000 {
                bail!("invalid MRS DomainSet leaves length {leaves_len}");
            }
            let mut leaves = Vec::with_capacity((leaves_len as usize).min(65_536));
            for _ in 0..leaves_len {
                leaves.push(read_u64_be(&mut decoder)?);
            }
            let bm_len = read_i64_be(&mut decoder)?;
            if bm_len < 0 || bm_len > 8_000_000 {
                bail!("invalid MRS DomainSet labelBitmap length {bm_len}");
            }
            let mut label_bitmap = Vec::with_capacity((bm_len as usize).min(65_536));
            for _ in 0..bm_len {
                label_bitmap.push(read_u64_be(&mut decoder)?);
            }
            let labels_len = read_i64_be(&mut decoder)?;
            if labels_len < 0 || labels_len > MAX_MRS_DECOMPRESSED_BYTES as i64 {
                bail!("invalid MRS DomainSet labels length {labels_len}");
            }
            // Read labels incrementally so a forged header claiming tens of MiB fails at EOF
            // without pre-allocating up front.
            let target_len = labels_len as usize;
            let mut labels = Vec::with_capacity(target_len.min(65_536));
            let mut chunk = [0u8; 16 * 1024];
            while labels.len() < target_len {
                let want = (target_len - labels.len()).min(chunk.len());
                let n = decoder.read(&mut chunk[..want])?;
                if n == 0 {
                    bail!("unexpected EOF reading MRS DomainSet labels");
                }
                labels.extend_from_slice(&chunk[..n]);
            }

            Ok(ParsedMrsRaw::Domain {
                leaves,
                label_bitmap,
                labels,
                count: count as usize,
            })
        }
    }
}

pub fn parse_mrs(compressed: &[u8], expected_behavior: MrsBehavior) -> Result<MrsRuleSet> {
    match parse_mrs_raw(compressed, expected_behavior)? {
        ParsedMrsRaw::IpCidr { v4, v6, count } => {
            Ok(MrsRuleSet::IpCidr(MrsIpCidrSet { v4, v6, count }))
        }
        ParsedMrsRaw::Domain {
            leaves,
            label_bitmap,
            labels,
            count,
        } => {
            let mut ds = MrsDomainSet {
                leaves,
                label_bitmap,
                labels,
                one_positions: Vec::new(),
                count,
            };
            ds.build_index();
            Ok(MrsRuleSet::Domain(ds))
        }
    }
}

/// Helper for tests and building local in-memory `MrsDomainSet` from domain patterns.
pub fn build_mrs_domain_set_from_patterns(patterns: &[String]) -> MrsDomainSet {
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let rev_bytes = |s: &str| -> Vec<u8> { s.as_bytes().iter().rev().copied().collect() };
    for raw in patterns {
        let p = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if p.is_empty() {
            continue;
        }
        if let Some(root) = p.strip_prefix("+.") {
            if root.is_empty() {
                continue;
            }
            keys.push(rev_bytes(root));
            keys.push(rev_bytes(&format!("+.{root}")));
        } else if let Some(rest) = p.strip_prefix('.') {
            if rest.is_empty() {
                continue;
            }
            keys.push(rev_bytes(&format!("+.{rest}")));
        } else {
            keys.push(rev_bytes(&p));
        }
    }
    keys.sort();
    keys.dedup();
    if keys.is_empty() {
        return MrsDomainSet::default();
    }

    let mut leaves: Vec<u64> = Vec::new();
    let mut label_bitmap: Vec<u64> = Vec::new();
    let mut labels: Vec<u8> = Vec::new();

    let set_bit = |bm: &mut Vec<u64>, idx: usize, v: bool| {
        let w = idx >> 6;
        if w >= bm.len() {
            bm.resize(w + 1, 0);
        }
        if v {
            bm[w] |= 1u64 << (idx & 63);
        }
    };

    let mut l_idx = 0usize;
    let mut node_id = 0usize;
    let mut queue = vec![(0usize, keys.len())];
    let mut next = Vec::new();
    let mut col = 0usize;
    while !queue.is_empty() {
        for (mut s, e) in queue.drain(..) {
            if col == keys[s].len() {
                set_bit(&mut leaves, node_id, true);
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
                set_bit(&mut label_bitmap, l_idx, false);
                l_idx += 1;
            }
            set_bit(&mut label_bitmap, l_idx, true);
            l_idx += 1;
            node_id += 1;
        }
        std::mem::swap(&mut queue, &mut next);
        col += 1;
    }

    let mut ds = MrsDomainSet {
        leaves,
        label_bitmap,
        labels,
        one_positions: Vec::new(),
        count: patterns.len(),
    };
    ds.build_index();
    ds
}

/// Wraps an uncompressed payload inside a valid RFC 8878 Zstandard frame using Raw_Block blocks.
pub fn wrap_zstd_raw_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 32);
    // Zstd magic number
    out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]);
    // Frame_Header_Descriptor: FCS_Field_Size=2 (4 bytes LE), Single_Segment_Flag=1 -> 0xA0
    out.push(0xA0);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());

    const MAX_BLOCK: usize = 128 * 1024;
    if payload.is_empty() {
        // Empty last raw block: last=1, type=0, size=0
        out.extend_from_slice(&[0x01, 0x00, 0x00]);
        return out;
    }

    let chunks = payload.chunks(MAX_BLOCK);
    let total_chunks = chunks.len();
    for (idx, chunk) in chunks.enumerate() {
        let is_last = idx + 1 == total_chunks;
        let hdr: u32 = ((chunk.len() as u32) << 3) | if is_last { 1 } else { 0 };
        let b = hdr.to_le_bytes();
        out.extend_from_slice(&b[..3]);
        out.extend_from_slice(chunk);
    }
    out
}

/// Serializes domain patterns into a real zstd-framed MRSv1 binary DomainSet payload.
pub fn encode_mrs_domain_set_zstd(patterns: &[String]) -> Vec<u8> {
    let ds = build_mrs_domain_set_from_patterns(patterns);
    let mut raw = Vec::new();
    raw.extend_from_slice(&MRS_MAGIC);
    raw.push(MrsBehavior::Domain as u8);
    raw.extend_from_slice(&(ds.count as i64).to_be_bytes());
    raw.extend_from_slice(&0i64.to_be_bytes()); // extra_len = 0
    raw.push(1u8); // DomainSet format version 1
    raw.extend_from_slice(&(ds.leaves.len() as i64).to_be_bytes());
    for &w in &ds.leaves {
        raw.extend_from_slice(&w.to_be_bytes());
    }
    raw.extend_from_slice(&(ds.label_bitmap.len() as i64).to_be_bytes());
    for &w in &ds.label_bitmap {
        raw.extend_from_slice(&w.to_be_bytes());
    }
    raw.extend_from_slice(&(ds.labels.len() as i64).to_be_bytes());
    raw.extend_from_slice(&ds.labels);
    wrap_zstd_raw_frame(&raw)
}

/// Serializes CIDRs into a real zstd-framed MRSv1 binary IpCidrSet payload.
pub fn encode_mrs_ipcidr_set_zstd(cidrs: &[IpNet]) -> Vec<u8> {
    let set = MrsIpCidrSet::from_cidrs(cidrs);
    let total_ranges = set.v4.len() + set.v6.len();
    let mut raw = Vec::new();
    raw.extend_from_slice(&MRS_MAGIC);
    raw.push(MrsBehavior::IpCidr as u8);
    raw.extend_from_slice(&(set.count as i64).to_be_bytes());
    raw.extend_from_slice(&0i64.to_be_bytes()); // extra_len = 0
    raw.push(1u8); // IpCidrSet format version 1
    raw.extend_from_slice(&(total_ranges as i64).to_be_bytes());
    for &(start, end) in &set.v4 {
        raw.extend_from_slice(&Ipv4Addr::from(start).to_ipv6_mapped().octets());
        raw.extend_from_slice(&Ipv4Addr::from(end).to_ipv6_mapped().octets());
    }
    for &(start, end) in &set.v6 {
        raw.extend_from_slice(&Ipv6Addr::from(start).octets());
        raw.extend_from_slice(&Ipv6Addr::from(end).octets());
    }
    wrap_zstd_raw_frame(&raw)
}

#[allow(dead_code)]
fn _ensure_ipv4_used(_: Ipv4Addr) {}
