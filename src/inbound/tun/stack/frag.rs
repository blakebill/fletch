use {
    super::packet::{
        be16, internet_checksum, ip4, ip6, is_multicast_or_broadcast, put16, stack_mono_ms,
    },
    crate::common::FastMap,
    std::net::IpAddr::{self, V4, V6},
};
const MAX_FRAG_FLOWS: usize = 64;
const MAX_FRAG_SEGS_PER_FLOW: usize = 64;
const MAX_FRAG_BYTES: usize = 1024 * 1024;
const FRAG_TTL_MS: u64 = 5_000;
struct FragFlow {
    created_ms: u64,
    prefix: Option<(Vec<u8>, Option<usize>, u8)>,
    total_len: Option<usize>,
    segs: Vec<(usize, Vec<u8>)>,
    rcvd_bytes: usize,
    buffered_bytes: usize,
}
#[derive(Default)]
pub struct IpFragReassembler {
    flows: FastMap<(IpAddr, IpAddr, u8, u32), FragFlow>,
    total_bytes: usize,
    inserts: u32,
}
impl IpFragReassembler {
    fn drop_flow(&mut self, k: &(IpAddr, IpAddr, u8, u32)) {
        if let Some(f) = self.flows.remove(k) {
            self.total_bytes = self.total_bytes.saturating_sub(f.buffered_bytes);
        }
    }
    pub fn sweep_expired(&mut self) {
        if self.flows.is_empty() {
            return;
        }
        let now = stack_mono_ms();
        let mut removed = 0usize;
        self.flows.retain(|_, f| {
            let ok = now.saturating_sub(f.created_ms) <= FRAG_TTL_MS;
            if !ok {
                removed += f.buffered_bytes;
            }
            ok
        });
        self.total_bytes = self.total_bytes.saturating_sub(removed);
    }
    fn evict_oldest(&mut self, keep: Option<&(IpAddr, IpAddr, u8, u32)>) -> bool {
        let Some(k) = self
            .flows
            .iter()
            .filter(|(k, _)| keep != Some(*k))
            .min_by_key(|(_, f)| f.created_ms)
            .map(|(k, _)| *k)
        else {
            return false;
        };
        self.drop_flow(&k);
        true
    }
    pub fn feed(&mut self, pkt: &[u8]) -> Option<Vec<u8>> {
        let (key, off, more, frag_data, prefix) = match pkt.first()? >> 4 {
            4 if pkt.len() >= 20 => {
                let (ihl, tot) = (((pkt[0] & 0xf) as usize) * 4, be16(pkt, 2) as usize);
                if ihl < 20
                    || tot <= ihl
                    || tot > pkt.len()
                    || internet_checksum(0, &pkt[..ihl]) != 0
                {
                    return None;
                }
                let ff = be16(pkt, 6);
                if (ff & 0x3FFF) == 0 {
                    return None;
                }
                let (src, dst) = (V4(ip4(pkt, 12)), V4(ip4(pkt, 16)));
                if src.is_multicast() || src.is_unspecified() || is_multicast_or_broadcast(dst) {
                    return None;
                }
                let off = ((ff & 0x1FFF) as usize) * 8;
                let more = (ff & 0x2000) != 0;
                let key = (src, dst, pkt[9], be16(pkt, 4) as u32);
                let pfx = (off == 0).then(|| (pkt[..ihl].to_vec(), None, pkt[9]));
                (key, off, more, &pkt[ihl..tot], pfx)
            }
            6 if pkt.len() >= 48 => {
                let tot = 40 + be16(pkt, 4) as usize;
                if tot > pkt.len() {
                    return None;
                }
                let (src, dst) = (V6(ip6(pkt, 8)), V6(ip6(pkt, 24)));
                if src.is_multicast() || src.is_unspecified() || is_multicast_or_broadcast(dst) {
                    return None;
                }
                let (mut nh, mut cur, mut prev_nh_pos) = (pkt[6], 40usize, 6usize);
                let mut found = None;
                for _ in 0..6 {
                    match nh {
                        0 | 43 | 60 => {
                            if cur + 2 > tot {
                                return None;
                            }
                            let hlen = (pkt[cur + 1] as usize + 1) * 8;
                            if cur + hlen > tot {
                                return None;
                            }
                            prev_nh_pos = cur;
                            (nh, cur) = (pkt[cur], cur + hlen);
                        }
                        51 => {
                            if cur + 2 > tot {
                                return None;
                            }
                            let hlen = (pkt[cur + 1] as usize + 2) * 4;
                            if cur + hlen > tot {
                                return None;
                            }
                            prev_nh_pos = cur;
                            (nh, cur) = (pkt[cur], cur + hlen);
                        }
                        44 => {
                            if cur + 8 <= tot {
                                found = Some((cur, prev_nh_pos));
                            }
                            break;
                        }
                        _ => return None,
                    }
                }
                let (fh_off, prev_pos) = found?;
                let ff = be16(pkt, fh_off + 2);
                if (ff & 0xFFF9) == 0 {
                    return None;
                }
                let next_hdr = pkt[fh_off];
                let off = (ff & 0xFFF8) as usize;
                let more = (ff & 1) != 0;
                let id = u32::from_be_bytes(pkt[fh_off + 4..fh_off + 8].try_into().ok()?);
                let data = &pkt[fh_off + 8..tot];
                let key = (src, dst, next_hdr, id);
                let pfx = (off == 0).then(|| (pkt[..fh_off].to_vec(), Some(prev_pos), next_hdr));
                (key, off, more, data, pfx)
            }
            _ => return None,
        };
        let flen = frag_data.len();
        let end = off.checked_add(flen)?;
        if flen == 0 || (more && flen % 8 != 0) || end > 65_515 {
            return None;
        }
        self.inserts = self.inserts.wrapping_add(1);
        let now = stack_mono_ms();
        if !self.flows.is_empty()
            && (self.flows.len() >= MAX_FRAG_FLOWS || (self.inserts & 31) == 0)
        {
            self.sweep_expired();
        }
        if let Some(f) = self.flows.get(&key) {
            if now.saturating_sub(f.created_ms) > FRAG_TTL_MS {
                self.drop_flow(&key);
            }
        }
        if !self.flows.contains_key(&key) {
            while self.flows.len() >= MAX_FRAG_FLOWS && self.evict_oldest(None) {}
        }
        let add_bytes = flen + prefix.as_ref().map_or(0, |(v, _, _)| v.len());
        if self.total_bytes.saturating_add(add_bytes) > MAX_FRAG_BYTES {
            self.sweep_expired();
            while self.total_bytes.saturating_add(add_bytes) > MAX_FRAG_BYTES {
                if !self.evict_oldest(Some(&key)) {
                    return None;
                }
            }
        }
        let flow = self.flows.entry(key).or_insert_with(|| FragFlow {
            created_ms: now,
            prefix: None,
            total_len: None,
            segs: Vec::with_capacity(4),
            rcvd_bytes: 0,
            buffered_bytes: 0,
        });
        if !more {
            if let Some(prev_tot) = flow.total_len {
                if prev_tot != end {
                    self.drop_flow(&key);
                    return None;
                }
            } else {
                flow.total_len = Some(end);
            }
        }
        if let Some(tot) = flow.total_len {
            if end > tot {
                self.drop_flow(&key);
                return None;
            }
        }
        let mut dup = false;
        let mut overlap = false;
        for (so, sd) in &flow.segs {
            let se = *so + sd.len();
            if *so == off && se == end {
                dup = true;
                break;
            }
            if off < se && *so < end {
                overlap = true;
                break;
            }
        }
        if overlap {
            self.drop_flow(&key);
            return None;
        }
        if let Some(pfx) = prefix {
            if flow.prefix.is_none() {
                let bl = pfx.0.len();
                flow.prefix = Some(pfx);
                flow.buffered_bytes += bl;
                self.total_bytes += bl;
            }
        }
        if !dup {
            if flow.segs.len() >= MAX_FRAG_SEGS_PER_FLOW {
                self.drop_flow(&key);
                return None;
            }
            flow.segs.push((off, frag_data.to_vec()));
            flow.rcvd_bytes += flen;
            flow.buffered_bytes += flen;
            self.total_bytes += flen;
        }
        let complete = flow.prefix.is_some() && flow.total_len == Some(flow.rcvd_bytes);
        if !complete {
            return None;
        }
        let mut flow = self.flows.remove(&key)?;
        self.total_bytes = self.total_bytes.saturating_sub(flow.buffered_bytes);
        let (pfx, prev_nh_pos, next_hdr) = flow.prefix?;
        let tot_payload = flow.total_len?;
        let full_len = pfx.len().checked_add(tot_payload)?;
        if full_len > 65_535 {
            return None;
        }
        flow.segs.sort_unstable_by_key(|(o, _)| *o);
        let mut cur = 0usize;
        for (o, d) in &flow.segs {
            if *o != cur {
                return None;
            }
            cur += d.len();
        }
        if cur != tot_payload {
            return None;
        }
        let mut out = Vec::with_capacity(full_len);
        out.extend_from_slice(&pfx);
        for (_, d) in flow.segs {
            out.extend_from_slice(&d);
        }
        if let Some(nh_pos) = prev_nh_pos {
            let plen = full_len.checked_sub(40)?;
            if plen > 65_535 {
                return None;
            }
            out[nh_pos] = next_hdr;
            put16(&mut out, 4, plen as u16);
        } else {
            let ihl = pfx.len();
            put16(&mut out, 2, full_len as u16);
            put16(&mut out, 6, 0);
            put16(&mut out, 10, 0);
            let ck = internet_checksum(0, &out[..ihl]);
            put16(&mut out, 10, ck);
        }
        Some(out)
    }
}
