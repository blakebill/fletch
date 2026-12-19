use {
    crate::{
        common::{FastBuildHasher, FastMap, Metadata, Network, TargetAddr},
        config::{normalize_tun_mtu, TunConfig},
        dns::serve_dns_stream,
        inbound::{FakeRev, UdpRelayPool},
        klog_warn,
        proxy::outbound::direct::UdpRejectedActive,
        tunnel::Tunnel,
    },
    bytes::Bytes,
    parking_lot::{Mutex as SyncMutex, RwLock},
    smoltcp::{
        iface::{
            Config as SmolConfig, Interface, PollIngressSingleResult, SocketHandle, SocketSet,
        },
        phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken},
        socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState},
        time::Instant as SmolInstant,
        wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address},
    },
    std::{
        collections::VecDeque,
        hash::{BuildHasher, Hasher},
        io::{
            self,
            ErrorKind::{BrokenPipe, ConnectionAborted, TimedOut},
        },
        net::{
            IpAddr::{self, V4, V6},
            Ipv4Addr, Ipv6Addr, SocketAddr,
        },
        pin::Pin,
        sync::{
            atomic::{AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering::*},
            Arc, OnceLock,
        },
        task::{Context, Poll, Waker},
        time::{Duration, Instant},
    },
    tokio::{
        io::{AsyncRead, AsyncWrite, ReadBuf},
        spawn,
        sync::{
            mpsc::{
                self,
                error::{TryRecvError, TrySendError},
            },
            Notify, Semaphore,
        },
        time::{interval, sleep_until, Instant as TInstant},
    },
    tokio_util::sync::CancellationToken,
};
const MAX_POOLED_CAP: usize = 16_384;
const RX_FLUSH: usize = 32;
const CHAN_CAP: usize = 24;
const MAX_UDP_SESS: usize = 2048;
const MAX_TCP_CONNS: usize = 2048;
const UDP_MAX_BYTES: usize = 256 * 1024;
const STREAM_CHUNK: usize = 64 * 1024;
static NEXT_IP_ID: AtomicU32 = AtomicU32::new(1);
#[inline]
pub(crate) fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}
#[inline]
pub(crate) fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}
#[inline]
pub(crate) fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}
#[inline]
pub(crate) fn put16(b: &mut [u8], i: usize, v: u16) {
    b[i..i + 2].copy_from_slice(&v.to_be_bytes());
}
#[inline]
pub(crate) fn ip4(b: &[u8], i: usize) -> Ipv4Addr {
    Ipv4Addr::new(b[i], b[i + 1], b[i + 2], b[i + 3])
}
#[inline]
pub(crate) fn ip6(b: &[u8], i: usize) -> Ipv6Addr {
    Ipv6Addr::from(<[u8; 16]>::try_from(&b[i..i + 16]).unwrap())
}
#[inline]
pub(crate) fn stack_mono_ms() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

#[derive(Debug, Clone)]
pub struct DnsHijackMatcher {
    rules: Vec<(bool, bool, Option<IpAddr>, u16)>,
}
impl DnsHijackMatcher {
    pub fn from_config(entries: &[String]) -> Self {
        let rules = entries
            .iter()
            .filter_map(|raw| {
                let s = raw.trim().to_ascii_lowercase();
                let (t, u, rest) = s
                    .strip_prefix("tcp://")
                    .map(|r| (true, false, r))
                    .or_else(|| s.strip_prefix("udp://").map(|r| (false, true, r)))
                    .unwrap_or((true, true, &s));
                let (h, ps) = rest.rsplit_once(':')?;
                let (port, h) = (ps.parse::<u16>().ok()?, h.trim());
                let ip = if matches!(h, "any" | "*" | "0.0.0.0" | "::" | "[::]") {
                    None
                } else {
                    let b = h
                        .strip_prefix('[')
                        .and_then(|x| x.strip_suffix(']'))
                        .unwrap_or(h);
                    match b.parse::<IpAddr>() {
                        Ok(ip) => Some(ip),
                        Err(_) => {
                            klog_warn!("[TUN] Bad dns-hijack '{raw}'");
                            return None;
                        }
                    }
                };
                Some((t, u, ip, port))
            })
            .collect();
        Self { rules }
    }
    fn ensure_host_53(&mut self, ip: IpAddr) {
        let sa = SocketAddr::new(ip, 53);
        if !self.matches_tcp(sa) || !self.matches_udp(sa) {
            self.rules.push((true, true, Some(ip), 53));
        }
    }
    pub fn from_tun_config(cfg: &TunConfig, enable_v6: bool) -> Self {
        let mut m = Self::from_config(&cfg.dns_hijack);
        if cfg.auto_route {
            let ips = parse_tun_self_ips(cfg);
            let v4_dns = ips.peer_v4.unwrap_or(Ipv4Addr::new(198, 18, 0, 2));
            m.ensure_host_53(V4(v4_dns));
            if enable_v6 {
                let v6_dns = ips
                    .peer_v6
                    .unwrap_or_else(|| "fdfe:dcba:9876::2".parse().unwrap());
                m.ensure_host_53(V6(v6_dns));
            }
        }
        m
    }
    fn matches(&self, tcp: bool, d: SocketAddr) -> bool {
        self.rules.iter().any(|&(t, u, ip, p)| {
            (if tcp { t } else { u }) && p == d.port() && ip.is_none_or(|a| a == d.ip())
        })
    }
    pub fn matches_udp(&self, d: SocketAddr) -> bool {
        self.matches(false, d)
    }
    pub fn matches_tcp(&self, d: SocketAddr) -> bool {
        self.matches(true, d)
    }
}

#[derive(Debug)]
pub struct ParsedIpPacket<'a> {
    pub is_v6: bool,
    pub proto: u8,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub payload: &'a [u8],
}
pub(crate) fn skip_ipv6_ext_headers(pkt: &[u8], tot: usize) -> Option<(u8, usize)> {
    let (mut nh, mut off) = (pkt[6], 40usize);
    for _ in 0..6 {
        match nh {
            0 | 43 | 60 => {
                if off + 2 > tot {
                    return None;
                }
                let next = pkt[off];
                let hlen = (pkt[off + 1] as usize + 1) * 8;
                if off + hlen > tot {
                    return None;
                }
                (nh, off) = (next, off + hlen);
            }
            51 => {
                if off + 2 > tot {
                    return None;
                }
                let next = pkt[off];
                let hlen = (pkt[off + 1] as usize + 2) * 4;
                if off + hlen > tot {
                    return None;
                }
                (nh, off) = (next, off + hlen);
            }
            44 => {
                if off + 8 > tot || (be16(pkt, off + 2) & 0xFFF9) != 0 {
                    return None;
                }
                (nh, off) = (pkt[off], off + 8);
            }
            _ => return Some((nh, off)),
        }
    }
    (!matches!(nh, 0 | 43 | 44 | 51 | 60)).then_some((nh, off))
}
#[inline]
pub fn is_ip_fragment(pkt: &[u8]) -> bool {
    match pkt.first().map(|b| b >> 4) {
        Some(4) if pkt.len() >= 20 => (be16(pkt, 6) & 0x3FFF) != 0,
        Some(6) if pkt.len() >= 48 && matches!(pkt[6], 0 | 43 | 44 | 51 | 60) => {
            let tot = 40 + be16(pkt, 4) as usize;
            if tot > pkt.len() {
                return false;
            }
            let (mut nh, mut off) = (pkt[6], 40usize);
            for _ in 0..6 {
                match nh {
                    0 | 43 | 60 => {
                        if off + 2 > tot {
                            return false;
                        }
                        let hlen = (pkt[off + 1] as usize + 1) * 8;
                        if off + hlen > tot {
                            return false;
                        }
                        (nh, off) = (pkt[off], off + hlen);
                    }
                    51 => {
                        if off + 2 > tot {
                            return false;
                        }
                        let hlen = (pkt[off + 1] as usize + 2) * 4;
                        if off + hlen > tot {
                            return false;
                        }
                        (nh, off) = (pkt[off], off + hlen);
                    }
                    44 => {
                        return off + 8 <= tot && (be16(pkt, off + 2) & 0xFFF9) != 0;
                    }
                    _ => return false,
                }
            }
            false
        }
        _ => false,
    }
}
const MAX_FRAG_FLOWS: usize = 64;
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
pub fn parse_ip_packet(pkt: &[u8]) -> Option<ParsedIpPacket<'_>> {
    let (is_v6, proto, src_ip, dst_ip, payload) = match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => {
            let (ihl, tot) = (((pkt[0] & 0xf) as usize) * 4, be16(pkt, 2) as usize);
            if ihl < 20 || tot < ihl || tot > pkt.len() || (be16(pkt, 6) & 0x3FFF) != 0 {
                return None;
            }
            (
                false,
                pkt[9],
                V4(ip4(pkt, 12)),
                V4(ip4(pkt, 16)),
                &pkt[ihl..tot],
            )
        }
        6 if pkt.len() >= 40 => {
            let plen = be16(pkt, 4) as usize;
            let tot = 40 + plen;
            if tot > pkt.len() {
                return None;
            }
            let (nh, off) = if !matches!(pkt[6], 0 | 43 | 44 | 51 | 60) {
                (pkt[6], 40)
            } else {
                skip_ipv6_ext_headers(pkt, tot)?
            };
            (true, nh, V6(ip6(pkt, 8)), V6(ip6(pkt, 24)), &pkt[off..tot])
        }
        _ => return None,
    };
    Some(ParsedIpPacket {
        is_v6,
        proto,
        src_ip,
        dst_ip,
        payload,
    })
}
pub fn internet_checksum(init: u32, data: &[u8]) -> u16 {
    let (mut sum, mut c8) = (init as u64, data.chunks_exact(8));
    let add = |s: &mut u64, v: u64| {
        let (n, cy) = s.overflowing_add(v);
        *s = n + cy as u64;
    };
    for c in &mut c8 {
        add(&mut sum, u64::from_be_bytes(c.try_into().unwrap()));
    }
    let mut c2 = c8.remainder().chunks_exact(2);
    for c in &mut c2 {
        add(&mut sum, be16(c, 0) as u64);
    }
    if let Some(&r) = c2.remainder().first() {
        add(&mut sum, (r as u64) << 8);
    }
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
#[inline]
pub(crate) fn pseudo_sum(src: IpAddr, dst: IpAddr, proto: u8, len: usize) -> u32 {
    let mut sum = proto as u32 + len as u32;
    match (src, dst) {
        (V4(s), V4(d)) => {
            let (a, b) = (u32::from(s), u32::from(d));
            sum += (a >> 16) + (a & 0xFFFF) + (b >> 16) + (b & 0xFFFF);
        }
        (V6(s), V6(d)) => {
            for w in s.segments().into_iter().chain(d.segments()) {
                sum += w as u32;
            }
        }
        _ => {}
    }
    sum
}
#[inline]
pub(crate) fn write_ip_header(
    b: &mut [u8],
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    l4: usize,
    df: bool,
) -> Option<usize> {
    match (src, dst) {
        (V4(s), V4(d)) if 20 + l4 <= 65535 && b.len() >= 20 => {
            let tot = (20 + l4) as u16;
            b[..20].fill(0);
            (b[0], b[6], b[8], b[9]) = (0x45, if df { 0x40 } else { 0 }, 64, proto);
            put16(b, 2, tot);
            b[12..16].copy_from_slice(&s.octets());
            b[16..20].copy_from_slice(&d.octets());
            let (su, du) = (u32::from(s), u32::from(d));
            let mut ck = if df { 0xC500u32 } else { 0x8500 }
                + tot as u32
                + proto as u32
                + (su >> 16)
                + (su & 0xFFFF)
                + (du >> 16)
                + (du & 0xFFFF);
            ck = (ck & 0xFFFF) + (ck >> 16);
            ck = (ck & 0xFFFF) + (ck >> 16);
            put16(b, 10, !(ck as u16));
            Some(20)
        }
        (V6(s), V6(d)) if l4 <= 65535 && b.len() >= 40 => {
            b[..40].fill(0);
            (b[0], b[6], b[7]) = (0x60, proto, 64);
            put16(b, 4, l4 as u16);
            b[8..24].copy_from_slice(&s.octets());
            b[24..40].copy_from_slice(&d.octets());
            Some(40)
        }
        _ => None,
    }
}
#[inline]
pub(crate) fn parse_tcp_l4(payload: &[u8]) -> Option<(u16, u16, u8)> {
    if payload.len() < 20 {
        return None;
    }
    let (doff, sp, dp) = (
        ((payload[12] >> 4) as usize) * 4,
        be16(payload, 0),
        be16(payload, 2),
    );
    (doff >= 20 && doff <= payload.len() && sp != 0 && dp != 0).then_some((sp, dp, payload[13]))
}
pub(crate) fn write_udp_ip_packet_into(
    buf: &mut [u8],
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
) -> Option<usize> {
    let (ulen, hdr) = (8 + payload.len(), if src.is_ipv4() { 20 } else { 40 });
    let total = hdr + ulen;
    if src.is_ipv4() != dst.is_ipv4() || ulen > 65535 || buf.len() < total {
        return None;
    }
    let off = write_ip_header(buf, src.ip(), dst.ip(), 17, ulen, false)?;
    put16(buf, off, src.port());
    put16(buf, off + 2, dst.port());
    put16(buf, off + 4, ulen as u16);
    put16(buf, off + 6, 0);
    buf[off + 8..total].copy_from_slice(payload);
    let uck = internet_checksum(pseudo_sum(src.ip(), dst.ip(), 17, ulen), &buf[off..total]);
    put16(buf, off + 6, if uck == 0 { 0xffff } else { uck });
    Some(total)
}
pub fn build_udp_ip_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let (ulen, hdr) = (8 + payload.len(), if src.is_ipv4() { 20 } else { 40 });
    if src.is_ipv4() != dst.is_ipv4() || ulen > 65535 {
        return None;
    }
    let mut pkt = vec![0u8; hdr + ulen];
    write_udp_ip_packet_into(&mut pkt, src, dst, payload)?;
    Some(pkt)
}
pub fn build_udp_ip_packets_for_mtu(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    mtu: usize,
) -> Option<Vec<Vec<u8>>> {
    let (ulen, hdr) = (8 + payload.len(), if src.is_ipv4() { 20 } else { 40 });
    if src.is_ipv4() != dst.is_ipv4() || ulen > 65535 {
        return None;
    }
    let lim = mtu.clamp(if src.is_ipv4() { 576 } else { 1280 }, 65535);
    if hdr + ulen <= lim {
        return build_udp_ip_packet(src, dst, payload).map(|p| vec![p]);
    }
    let mut l4 = vec![0u8; ulen];
    put16(&mut l4, 0, src.port());
    put16(&mut l4, 2, dst.port());
    put16(&mut l4, 4, ulen as u16);
    l4[8..].copy_from_slice(payload);
    let uck = internet_checksum(pseudo_sum(src.ip(), dst.ip(), 17, ulen), &l4);
    put16(&mut l4, 6, if uck == 0 { 0xffff } else { uck });
    let mut out = Vec::new();
    match (src.ip(), dst.ip()) {
        (V4(s), V4(d)) => {
            let max_frag = (lim - 20) & !7;
            let id = ((NEXT_IP_ID.fetch_add(1, Relaxed) % 65535) + 1) as u16;
            let mut off = 0usize;
            while off < ulen {
                let take = (ulen - off).min(max_frag);
                let more = off + take < ulen;
                let mut pkt = vec![0u8; 20 + take];
                pkt[0] = 0x45;
                put16(&mut pkt, 2, (20 + take) as u16);
                put16(&mut pkt, 4, id);
                put16(
                    &mut pkt,
                    6,
                    ((off / 8) as u16) | if more { 0x2000 } else { 0 },
                );
                pkt[8] = 64;
                pkt[9] = 17;
                pkt[12..16].copy_from_slice(&s.octets());
                pkt[16..20].copy_from_slice(&d.octets());
                let ck = internet_checksum(0, &pkt[..20]);
                put16(&mut pkt, 10, ck);
                pkt[20..].copy_from_slice(&l4[off..off + take]);
                out.push(pkt);
                off += take;
            }
        }
        (V6(s), V6(d)) => {
            let max_frag = (lim - 48) & !7;
            let id = NEXT_IP_ID.fetch_add(1, Relaxed).max(1);
            let mut off = 0usize;
            while off < ulen {
                let take = (ulen - off).min(max_frag);
                let more = off + take < ulen;
                let mut pkt = vec![0u8; 48 + take];
                write_ip_header(&mut pkt, V6(s), V6(d), 44, 8 + take, false)?;
                pkt[40] = 17;
                pkt[41] = 0;
                put16(&mut pkt, 42, ((off as u16) & 0xFFF8) | u16::from(more));
                pkt[44..48].copy_from_slice(&id.to_be_bytes());
                pkt[48..].copy_from_slice(&l4[off..off + take]);
                out.push(pkt);
                off += take;
            }
        }
        _ => return None,
    }
    Some(out)
}
pub fn build_icmp_port_unreachable_packet(orig: &[u8]) -> Option<Vec<u8>> {
    let p = parse_ip_packet(orig)?;
    if p.payload.len() < 8 || is_unroutable_tun_src(p.src_ip) || is_multicast_or_broadcast(p.dst_ip)
    {
        return None;
    }
    let (proto, ty, code, max_q, olen, hdr) = if p.is_v6 {
        if p.proto == 58 {
            return None;
        }
        (58, 1, 4, 1232, 40 + be16(orig, 4) as usize, 40)
    } else {
        if p.proto == 1 {
            return None;
        }
        (1, 3, 3, 548, be16(orig, 2) as usize, 20)
    };
    let (q, ilen) = (olen.min(max_q), 8 + olen.min(max_q));
    let mut pkt = Vec::with_capacity(hdr + ilen);
    pkt.resize(hdr + 8, 0);
    let off = write_ip_header(&mut pkt, p.dst_ip, p.src_ip, proto, ilen, false)?;
    (pkt[off], pkt[off + 1]) = (ty, code);
    pkt.extend_from_slice(&orig[..q]);
    let init = if p.is_v6 {
        pseudo_sum(p.dst_ip, p.src_ip, 58, ilen)
    } else {
        0
    };
    let ck = internet_checksum(init, &pkt[off..]);
    put16(&mut pkt, off + 2, ck);
    Some(pkt)
}

pub struct PacketPool {
    max_cached: usize,
    bufs: SyncMutex<Vec<Vec<u8>>>,
}
impl PacketPool {
    pub fn new(max_cached: usize) -> Self {
        Self {
            max_cached,
            bufs: SyncMutex::new(Vec::with_capacity(max_cached.min(256))),
        }
    }
    pub fn pop_batch(&self, dst: &mut Vec<Vec<u8>>, count: usize) {
        let mut g = self.bufs.lock();
        let take = count.min(g.len());
        if take > 0 {
            let s = g.len() - take;
            dst.extend(g.drain(s..));
        }
    }
    pub fn push_batch(&self, src: &mut Vec<Vec<u8>>) {
        if src.is_empty() {
            return;
        }
        let mut g = self.bufs.lock();
        for mut b in src.drain(..) {
            if g.len() >= self.max_cached {
                break;
            }
            if b.capacity() <= MAX_POOLED_CAP {
                b.clear();
                g.push(b);
            }
        }
    }
    pub fn recycle_one(&self, mut buf: Vec<u8>) {
        if buf.capacity() > MAX_POOLED_CAP {
            return;
        }
        let mut g = self.bufs.lock();
        if g.len() < self.max_cached {
            buf.clear();
            g.push(buf);
        }
    }
}
#[cfg(windows)]
use super::wintun_ffi::WintunSession;
#[derive(Clone)]
pub enum TunTxSink {
    Channel(mpsc::Sender<Vec<u8>>),
    #[cfg(windows)]
    Wintun(Arc<WintunSession>),
    #[cfg(windows)]
    WintunWeak(std::sync::Weak<WintunSession>),
}
impl TunTxSink {
    #[cfg(windows)]
    #[inline]
    fn with_wt<R>(&self, f: impl FnOnce(&WintunSession) -> R) -> Option<R> {
        match self {
            Self::Wintun(s) => Some(f(s)),
            Self::WintunWeak(w) => w.upgrade().map(|s| f(&s)),
            _ => None,
        }
    }
    pub fn for_detached_udp(&self) -> Self {
        match self {
            Self::Channel(tx) => Self::Channel(tx.clone()),
            #[cfg(windows)]
            Self::Wintun(s) => Self::WintunWeak(Arc::downgrade(s)),
            #[cfg(windows)]
            Self::WintunWeak(w) => Self::WintunWeak(w.clone()),
        }
    }
    #[inline]
    pub fn is_udp_active(&self) -> bool {
        #[cfg(windows)]
        {
            self.with_wt(|s| s.is_udp_active()).unwrap_or(false)
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
    #[inline]
    pub fn mark_udp_active(&self) {
        #[cfg(windows)]
        {
            self.with_wt(|s| s.mark_udp_active());
        }
    }
    pub fn send_inline_or_spawn(&self, pkt: Vec<u8>) {
        match self {
            Self::Channel(tx) => {
                if let Err(TrySendError::Full(p)) = tx.try_send(pkt) {
                    let tx = tx.clone();
                    spawn(async move {
                        let _ = tx.send(p).await;
                    });
                }
            }
            #[cfg(windows)]
            _ => {
                self.with_wt(|s| {
                    let _ = s.send_udp_packet(&pkt);
                });
            }
        }
    }
    pub fn send_udp_inline(&self, src: SocketAddr, dst: SocketAddr, payload: &[u8]) {
        match self {
            Self::Channel(_) => {
                if let Some(r) = build_udp_ip_packet(src, dst, payload) {
                    self.send_inline_or_spawn(r);
                }
            }
            #[cfg(windows)]
            _ => {
                let need = (if src.is_ipv4() { 20 } else { 40 }) + 8 + payload.len();
                if need <= 600 {
                    let mut stack = [0u8; 600];
                    if let Some(n) = write_udp_ip_packet_into(&mut stack, src, dst, payload) {
                        self.with_wt(|s| {
                            let _ = s.send_udp_packet(&stack[..n]);
                        });
                    }
                } else if let Some(r) = build_udp_ip_packet(src, dst, payload) {
                    self.with_wt(|s| {
                        let _ = s.send_udp_packet(&r);
                    });
                }
            }
        }
    }
    pub async fn send_udp_one(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        #[cfg_attr(not(windows), allow(unused_variables))] scratch: &mut Vec<u8>,
    ) -> bool {
        match self {
            Self::Channel(tx) => match build_udp_ip_packet(src, dst, payload) {
                Some(r) => tx.send(r).await.is_ok(),
                None => true,
            },
            #[cfg(windows)]
            _ => {
                let need = (if src.is_ipv4() { 20 } else { 40 }) + 8 + payload.len();
                if scratch.len() < need {
                    scratch.resize(need, 0);
                }
                match write_udp_ip_packet_into(scratch, src, dst, payload) {
                    Some(n) => self
                        .with_wt(|s| s.send_udp_packet(&scratch[..n]).is_ok())
                        .unwrap_or(false),
                    None => true,
                }
            }
        }
    }
    #[cfg(windows)]
    fn try_send_wintun_fast(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
    ) -> Option<bool> {
        let need = (if src.is_ipv4() { 20 } else { 40 }) + 8 + payload.len();
        if need > 2048 || matches!(self, Self::Channel(_)) {
            return None;
        }
        let mut stack = [0u8; 2048];
        let n = write_udp_ip_packet_into(&mut stack, src, dst, payload)?;
        Some(
            self.with_wt(|s| s.send_udp_packet(&stack[..n]).is_ok())
                .unwrap_or(false),
        )
    }
    pub async fn send_udp_mtu(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        mtu: u32,
    ) -> bool {
        let hdr = if src.is_ipv4() { 20 } else { 40 };
        let lim = (mtu as usize).clamp(if src.is_ipv4() { 576 } else { 1280 }, 65535);
        if hdr + 8 + payload.len() <= lim {
            #[cfg(windows)]
            if let Some(ok) = self.try_send_wintun_fast(src, dst, payload) {
                return ok;
            }
            return match build_udp_ip_packet(src, dst, payload) {
                Some(r) => self.send_one(r).await,
                None => true,
            };
        }
        let Some(frags) = build_udp_ip_packets_for_mtu(src, dst, payload, lim) else {
            return true;
        };
        for f in frags {
            if !self.send_one(f).await {
                return false;
            }
        }
        true
    }
    pub async fn send_one(&self, pkt: Vec<u8>) -> bool {
        match self {
            Self::Channel(tx) => tx.send(pkt).await.is_ok(),
            #[cfg(windows)]
            _ => self
                .with_wt(|s| s.send_udp_packet(&pkt).is_ok())
                .unwrap_or(false),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunPacketRoute {
    Tcp(usize),
    Udp,
    Drop,
}
pub fn classify_tun_packet(pkt: &[u8], num_shards: usize) -> TunPacketRoute {
    let Some(p) = parse_ip_packet(pkt) else {
        return TunPacketRoute::Drop;
    };
    if is_unroutable_tun_src(p.src_ip) || is_multicast_or_broadcast(p.dst_ip) {
        return TunPacketRoute::Drop;
    }
    match p.proto {
        6 if p.payload.len() >= 4 => {
            let mut h = FastBuildHasher.build_hasher();
            match (p.src_ip, p.dst_ip) {
                (V4(s), V4(d)) => h.write_u64(((u32::from(s) as u64) << 32) | u32::from(d) as u64),
                (V6(s), V6(d)) => {
                    h.write_u128(u128::from(s));
                    h.write_u128(u128::from(d));
                }
                _ => return TunPacketRoute::Drop,
            }
            h.write_u32(u32::from_ne_bytes(p.payload[..4].try_into().unwrap()));
            let v = h.finish();
            TunPacketRoute::Tcp(((v ^ (v >> 32)) as usize) % num_shards.max(1))
        }
        17 => TunPacketRoute::Udp,
        _ => TunPacketRoute::Drop,
    }
}

struct VirtualIpDevice {
    mtu: Arc<AtomicU32>,
    rx_q: VecDeque<Vec<u8>>,
    rx_rec: Vec<Vec<u8>>,
    tx_sink: TunTxSink,
    tx_q: VecDeque<Vec<u8>>,
    scratch: Vec<u8>,
    skip_rx_ck: bool,
}
impl VirtualIpDevice {
    fn new(mtu: Arc<AtomicU32>, tx_sink: TunTxSink) -> Self {
        #[cfg(windows)]
        let skip = matches!(tx_sink, TunTxSink::Wintun(_) | TunTxSink::WintunWeak(_));
        #[cfg(not(windows))]
        let skip = false;
        Self {
            mtu,
            rx_q: VecDeque::with_capacity(512),
            rx_rec: Vec::with_capacity(128),
            tx_sink,
            tx_q: VecDeque::with_capacity(if skip { 0 } else { 512 }),
            scratch: Vec::new(),
            skip_rx_ck: skip,
        }
    }
    #[inline]
    fn flush_rec(&mut self, pool: Option<&PacketPool>) {
        if self.rx_rec.is_empty() {
            return;
        }
        match pool {
            Some(p) if self.rx_rec.len() >= RX_FLUSH => p.push_batch(&mut self.rx_rec),
            None => self.rx_rec.clear(),
            _ => {}
        }
    }
}
struct VRx<'a>(Vec<u8>, &'a mut Vec<Vec<u8>>);
impl RxToken for VRx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(mut self, f: F) -> R {
        let r = f(&self.0);
        if self.1.len() < 128 && self.0.capacity() <= MAX_POOLED_CAP {
            self.0.clear();
            self.1.push(self.0);
        }
        r
    }
}
struct VTx<'a>(
    &'a TunTxSink,
    &'a mut VecDeque<Vec<u8>>,
    #[cfg_attr(not(windows), allow(dead_code))] &'a mut Vec<u8>,
);
impl TxToken for VTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        match self.0 {
            #[cfg(windows)]
            TunTxSink::Wintun(s) => s.transmit_in_place(len, self.2, f),
            #[cfg(windows)]
            TunTxSink::WintunWeak(w) => match w.upgrade() {
                Some(s) => s.transmit_in_place(len, self.2, f),
                None => {
                    if self.2.len() < len {
                        self.2.resize(len, 0);
                    }
                    f(&mut self.2[..len])
                }
            },
            TunTxSink::Channel(_) => {
                let mut b = vec![0u8; len];
                let r = f(&mut b);
                self.1.push_back(b);
                r
            }
        }
    }
}
impl Device for VirtualIpDevice {
    type RxToken<'a>
        = VRx<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = VTx<'a>
    where
        Self: 'a;
    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let rx = VRx(self.rx_q.pop_front()?, &mut self.rx_rec);
        Some((rx, VTx(&self.tx_sink, &mut self.tx_q, &mut self.scratch)))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VTx(&self.tx_sink, &mut self.tx_q, &mut self.scratch))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = (self.mtu.load(Relaxed) as usize).clamp(1280, 65535);
        if self.skip_rx_ck {
            let t = Checksum::Tx;
            (c.checksum.ipv4, c.checksum.tcp, c.checksum.udp) = (t, t, t);
        }
        c
    }
}
struct ChannelStream {
    rx: mpsc::Receiver<Bytes>,
    rbuf: Bytes,
    tx: mpsc::Sender<Bytes>,
    tx_waker: Arc<SyncMutex<Option<Waker>>>,
    wake: Arc<Notify>,
    fin_q: bool,
    dirty_tx: bool,
    last_cap: usize,
}
impl ChannelStream {
    fn poll_permit(&mut self, cx: &Context<'_>) -> Poll<Result<mpsc::Permit<'_, Bytes>, ()>> {
        for i in 0..2 {
            match self.tx.try_reserve() {
                Ok(p) => {
                    if i == 1 {
                        *self.tx_waker.lock() = None;
                    }
                    return Poll::Ready(Ok(p));
                }
                Err(TrySendError::Closed(())) => {
                    if i == 1 {
                        *self.tx_waker.lock() = None;
                    }
                    return Poll::Ready(Err(()));
                }
                Err(TrySendError::Full(())) if i == 0 => {
                    *self.tx_waker.lock() = Some(cx.waker().clone());
                    self.wake.notify_one();
                }
                Err(TrySendError::Full(())) => return Poll::Pending,
            }
        }
        Poll::Pending
    }
}
impl AsyncRead for ChannelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if !s.rbuf.is_empty() {
            let n = s.rbuf.len().min(buf.remaining());
            buf.put_slice(&s.rbuf.split_to(n));
            return Poll::Ready(Ok(()));
        }
        match s.rx.poll_recv(cx) {
            Poll::Ready(Some(mut c)) => {
                if !c.is_empty() {
                    let n = c.len().min(buf.remaining());
                    buf.put_slice(&c.split_to(n));
                    if !c.is_empty() {
                        s.rbuf = c;
                    }
                    if s.rx.len() >= CHAN_CAP / 2 {
                        s.wake.notify_one();
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}
impl AsyncWrite for ChannelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let (s, n) = (self.get_mut(), data.len().min(STREAM_CHUNK));
        let cap_before = s.tx.capacity();
        match s.poll_permit(cx) {
            Poll::Ready(Ok(p)) => p.send(Bytes::copy_from_slice(&data[..n])),
            Poll::Ready(Err(())) => return Poll::Ready(Err(BrokenPipe.into())),
            Poll::Pending => return Poll::Pending,
        }
        let cap_after = s.tx.capacity();
        if !s.dirty_tx || cap_before > s.last_cap || cap_after >= CHAN_CAP - 1 {
            s.wake.notify_one();
        }
        s.dirty_tx = cap_after < CHAN_CAP - 1;
        s.last_cap = cap_after;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if s.dirty_tx {
            s.dirty_tx = false;
            s.last_cap = s.tx.capacity();
            s.wake.notify_one();
        }
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if s.fin_q {
            return Poll::Ready(Ok(()));
        }
        match s.poll_permit(cx) {
            Poll::Ready(Ok(p)) => p.send(Bytes::new()),
            Poll::Ready(Err(())) => {}
            Poll::Pending => return Poll::Pending,
        }
        s.fin_q = true;
        s.dirty_tx = false;
        s.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}
impl Drop for ChannelStream {
    fn drop(&mut self) {
        self.wake.notify_one();
    }
}
#[inline]
pub fn choose_tcp_buf_sizes_for_mtu(active: usize, mtu: u32) -> (usize, usize) {
    let (r, t) = match (mtu <= 2000, active) {
        (true, 0..=7) => (256, 128),
        (true, 8..=23) => (128, 64),
        (true, _) => (64, 64),
        (false, 0..=7) => (512, 256),
        (false, 8..=23) => (256, 128),
        (false, _) => (128, 64),
    };
    (r * 1024, t * 1024)
}
#[inline]
pub fn choose_tcp_buf_sizes(active: usize) -> (usize, usize) {
    choose_tcp_buf_sizes_for_mtu(active, 1500)
}
pub(crate) fn is_unroutable_tun_src(ip: IpAddr) -> bool {
    ip.is_multicast() || ip.is_unspecified() || ip.is_loopback()
}
pub(crate) fn is_multicast_or_broadcast(ip: IpAddr) -> bool {
    ip.is_multicast()
        || ip.is_unspecified()
        || match ip {
            V4(a) => a.is_broadcast() || a.is_link_local(),
            V6(a) => (a.segments()[0] & 0xffc0) == 0xfe80,
        }
}
fn is_unroutable_dst(ip: IpAddr, bc: Option<Ipv4Addr>) -> bool {
    is_multicast_or_broadcast(ip) || matches!((ip, bc), (V4(a), Some(b)) if a == b)
}
#[derive(Clone, Copy, Default)]
struct TunSelfIps {
    v4: Option<Ipv4Addr>,
    peer_v4: Option<Ipv4Addr>,
    bc: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    peer_v6: Option<Ipv6Addr>,
}
impl TunSelfIps {
    fn is_blocked_local(&self, ip: IpAddr, tun: &Tunnel) -> bool {
        match ip {
            V4(a) => {
                self.v4 == Some(a)
                    || (self.peer_v4 == Some(a) && tun.dns.fakeip.lookup(ip).is_none())
            }
            V6(a) => {
                self.v6 == Some(a)
                    || (self.peer_v6 == Some(a) && tun.dns.fakeip.lookup(ip).is_none())
            }
        }
    }
}

struct TcpBridge {
    h: SocketHandle,
    key: (SocketAddr, SocketAddr),
    to_app: Option<mpsc::Sender<Bytes>>,
    from_app: mpsc::Receiver<Bytes>,
    tx_waker: Arc<SyncMutex<Option<Waker>>>,
    pend: Bytes,
    closed: bool,
    sent: bool,
    ab: Arc<AtomicU8>,
    closing: Option<Instant>,
    created: Instant,
}
impl Drop for TcpBridge {
    fn drop(&mut self) {
        self.to_app = None;
        self.from_app.close();
        if let Some(w) = self.tx_waker.lock().take() {
            w.wake();
        }
    }
}
impl TcpBridge {
    fn close_tx(&mut self, sock: &mut TcpSocket<'_>, force: bool, now: Instant) {
        self.closed = true;
        self.closing.get_or_insert(now);
        if !force && !self.sent {
            sock.abort();
        } else {
            sock.close();
        }
    }
    fn touch(&mut self, st: TcpState, now: Instant) {
        if self.closing.is_some() && st != TcpState::TimeWait {
            self.closing = Some(now);
        }
    }
}
struct UdpSessionState {
    last_active_ms: AtomicU64,
    queued_bytes: AtomicUsize,
}
struct UdpQueuedPkt {
    dst: SocketAddr,
    data: Vec<u8>,
    quote: Option<Vec<u8>>,
}
struct UdpNatEntry {
    tx: mpsc::Sender<UdpQueuedPkt>,
    state: Arc<UdpSessionState>,
    last_dst: Option<SocketAddr>,
    cancel: CancellationToken,
}
impl Drop for UdpNatEntry {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
impl UdpNatEntry {
    fn try_enqueue(&self, pkt: UdpQueuedPkt) -> Result<(), UdpQueuedPkt> {
        let cost = pkt.data.len().max(256);
        let prev = self.state.queued_bytes.fetch_add(cost, AcqRel);
        if prev > 0 && prev.saturating_add(cost) > UDP_MAX_BYTES {
            self.state.queued_bytes.fetch_sub(cost, AcqRel);
            return Ok(());
        }
        match self.tx.try_send(pkt) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                self.state.queued_bytes.fetch_sub(cost, AcqRel);
                Ok(())
            }
            Err(TrySendError::Closed(p)) => {
                self.state.queued_bytes.fetch_sub(cost, AcqRel);
                Err(p)
            }
        }
    }
}
struct UdpContext {
    hj: DnsHijackMatcher,
    ips: TunSelfIps,
    sem: Arc<Semaphore>,
    tun: Arc<Tunnel>,
    sink: TunTxSink,
    sd: CancellationToken,
    reasm: IpFragReassembler,
    nat: FastMap<SocketAddr, UdpNatEntry>,
}
impl UdpContext {
    fn new(cfg: &TunConfig, tun: Arc<Tunnel>, sink: TunTxSink, sd: CancellationToken) -> Self {
        Self {
            hj: DnsHijackMatcher::from_tun_config(cfg, !cfg.inet6_address.is_empty()),
            ips: parse_tun_self_ips(cfg),
            sem: Arc::new(Semaphore::new(256)),
            tun,
            sink,
            sd,
            reasm: IpFragReassembler::default(),
            nat: FastMap::default(),
        }
    }
    fn gc(&mut self, age: u64) {
        self.reasm.sweep_expired();
        let now = stack_mono_ms();
        self.nat.retain(|_, v| {
            !v.tx.is_closed() && now.saturating_sub(v.state.last_active_ms.load(Relaxed)) < age
        });
    }
    fn handle_raw(&mut self, pkt: &[u8]) {
        if is_ip_fragment(pkt) {
            if let Some(full) = self.reasm.feed(pkt) {
                self.handle_raw_unfrag(&full);
            }
            return;
        }
        self.handle_raw_unfrag(pkt);
    }
    fn handle_raw_unfrag(&mut self, pkt: &[u8]) {
        if let Some(p) = parse_ip_packet(pkt) {
            if p.proto == 17
                && !is_unroutable_tun_src(p.src_ip)
                && !is_unroutable_dst(p.dst_ip, self.ips.bc)
            {
                self.handle_parsed(pkt, p);
            }
        }
    }
    fn handle_parsed(&mut self, raw: &[u8], p: ParsedIpPacket<'_>) {
        if p.payload.len() < 8 {
            return;
        }
        let (sp, dp, ulen) = (
            be16(p.payload, 0),
            be16(p.payload, 2),
            be16(p.payload, 4) as usize,
        );
        if sp == 0 || dp == 0 || ulen < 8 || p.payload.len() < ulen {
            return;
        }
        let (payload, src, dst) = (
            &p.payload[8..ulen],
            (p.src_ip, sp).into(),
            (p.dst_ip, dp).into(),
        );
        if self.hj.matches_udp(dst) {
            let mut out = [0u8; 512];
            if let Some(n) = self.tun.dns.try_handle_dns_wire_fast(payload, &mut out) {
                self.sink.send_udp_inline(dst, src, &out[..n]);
                return;
            }
            let Ok(permit) = self.sem.clone().try_acquire_owned() else {
                return;
            };
            let (data, tun, sink, sd) = (
                payload.to_vec(),
                self.tun.clone(),
                self.sink.for_detached_udp(),
                self.sd.clone(),
            );
            spawn(async move {
                let _p = permit;
                tokio::select! {
                    _ = sd.cancelled() => {}
                    res = tun.dns.handle_dns_packet(&data) => {
                        if let Ok(resp) = res {
                            let _ = sink
                                .send_udp_mtu(dst, src, &resp, tun.tun_mtu.load(Relaxed))
                                .await;
                        }
                    }
                }
            });
            return;
        }
        if self.ips.is_blocked_local(p.dst_ip, &self.tun) {
            return;
        }
        let now = stack_mono_ms();
        let mut pkt = UdpQueuedPkt {
            dst,
            data: payload.to_vec(),
            quote: None,
        };
        if let Some(e) = self.nat.get_mut(&src) {
            e.state.last_active_ms.store(now, Relaxed);
            if e.last_dst != Some(dst) {
                pkt.quote = Some(raw[..raw.len().min(1280)].to_vec());
                e.last_dst = Some(dst);
            }
            match e.try_enqueue(pkt) {
                Ok(()) => return,
                Err(ret) => {
                    pkt = ret;
                    self.nat.remove(&src);
                }
            }
        }
        if pkt.quote.is_none() {
            pkt.quote = Some(raw[..raw.len().min(1280)].to_vec());
        }
        if self.nat.len() >= MAX_UDP_SESS {
            self.gc(15_000);
            if self.nat.len() >= MAX_UDP_SESS {
                if let Some(old) = self
                    .nat
                    .iter()
                    .min_by_key(|(_, v)| v.state.last_active_ms.load(Relaxed))
                    .map(|(k, _)| *k)
                {
                    self.nat.remove(&old);
                }
            }
        }
        let (tx, rx) = mpsc::channel::<UdpQueuedPkt>(256);
        let state = Arc::new(UdpSessionState {
            last_active_ms: AtomicU64::new(now),
            queued_bytes: AtomicUsize::new(0),
        });
        let sess_sd = self.sd.child_token();
        let entry = UdpNatEntry {
            tx,
            state: state.clone(),
            last_dst: Some(dst),
            cancel: sess_sd.clone(),
        };
        let _ = entry.try_enqueue(pkt);
        self.nat.insert(src, entry);
        let (tun, sink) = (self.tun.clone(), self.sink.for_detached_udp());
        spawn(run_udp_nat_session(src, rx, state, tun, sink, sess_sd));
    }
}
async fn run_udp_nat_session(
    src: SocketAddr,
    rx: mpsc::Receiver<UdpQueuedPkt>,
    state: Arc<UdpSessionState>,
    tun: Arc<Tunnel>,
    sink: TunTxSink,
    sd: CancellationToken,
) {
    tokio::select! {
        biased;
        _ = sd.cancelled() => {}
        _ = run_udp_nat_session_loop(src, rx, state, tun, sink) => {}
    }
}
async fn run_udp_nat_session_loop(
    src: SocketAddr,
    mut rx: mpsc::Receiver<UdpQueuedPkt>,
    state: Arc<UdpSessionState>,
    tun: Arc<Tunnel>,
    sink: TunTxSink,
) {
    let pool = UdpRelayPool::new(tun.clone(), CancellationToken::new());
    let fake = Arc::new(RwLock::new(FakeRev::default()));
    let sweep = Arc::new(Notify::new());
    let last_dst_ip = Arc::new(RwLock::new(src.ip()));
    let idle = sleep_until(TInstant::now() + secs(60));
    tokio::pin!(idle);
    loop {
        tokio::select! {
            biased;
            _ = sweep.notified() => {
                pool.sweep_dead();
                if pool.is_empty() && rx.is_empty() {
                    break;
                }
            }
            res = rx.recv() => {
                let Some(pkt) = res else { break };
                state.queued_bytes.fetch_sub(pkt.data.len().max(256), AcqRel);
                *last_dst_ip.write() = pkt.dst.ip();
                let mut meta = Metadata::from_target(
                    Network::Udp,
                    "tun",
                    Some(src),
                    TargetAddr::Ip(pkt.dst),
                );
                if tun.prepare_udp_meta(&mut meta, Some(&pkt.data)).is_err() {
                    continue;
                }
                let raw_key = TargetAddr::Ip(pkt.dst);
                let fast_route = if !pool.has_slow_queue(&raw_key) {
                    tun.try_resolve_route_fast(&mut meta)
                } else {
                    None
                };
                let inline_ready = fast_route.as_ref().is_some_and(|(ob, _, _)| {
                    pool.is_outbound_target_fast(ob, &meta.target_addr())
                });
                if !inline_ready {
                    let ph = pool.handle();
                    let (sk, fk, st, sw, fb_ip) = (
                        sink.clone(),
                        fake.clone(),
                        state.clone(),
                        sweep.clone(),
                        last_dst_ip.clone(),
                    );
                    pool.enqueue_slow(raw_key, async move {
                        let (ob, rt, rp) = ph.tun().resolve_route(&mut meta).await;
                        let f_orig = meta.is_fake_ip.then_some(pkt.dst.ip());
                        let pre_ips = if f_orig.is_some() && !meta.dst_host.is_empty() {
                            ph.tun().dns.lookup_cached_ips_any(&meta.dst_host)
                        } else {
                            Vec::new()
                        };
                        let (slot_key, pinned) =
                            fk.write().plan_udp_slot(ob.name(), &meta, f_orig, &pre_ips);
                        let (sk_rx, fk_rx, st_rx, mtu_rx, fb_rx) = (
                            sk.clone(),
                            fk.clone(),
                            st.clone(),
                            ph.tun().tun_mtu.clone(),
                            fb_ip.clone(),
                        );
                        let dialed = match ph
                            .get_or_dial(
                                slot_key,
                                pinned.is_some(),
                                ob,
                                rt,
                                rp,
                                &meta,
                                Some(sw),
                                move |rsrc, payload| {
                                    let (sk, fk, st, mtu, fb_ip) = (
                                        sk_rx.clone(),
                                        fk_rx.clone(),
                                        st_rx.clone(),
                                        mtu_rx.clone(),
                                        fb_rx.clone(),
                                    );
                                    async move {
                                        let fb = *fb_ip.read();
                                        let Some(from_sa) =
                                            fk.read().resolve_tun_src(rsrc, pinned, src.is_ipv6(), fb)
                                        else {
                                            return true;
                                        };
                                        sk.mark_udp_active();
                                        st.last_active_ms.store(stack_mono_ms(), Relaxed);
                                        sk.send_udp_mtu(from_sa, src, &payload, mtu.load(Relaxed))
                                            .await
                                    }
                                },
                            )
                            .await
                        {
                            Ok(Some(v)) => v,
                            Ok(None) => return,
                            Err(err) => {
                                if err.downcast_ref::<UdpRejectedActive>().is_some() {
                                    let raw_q = pkt
                                        .quote
                                        .or_else(|| build_udp_ip_packet(src, pkt.dst, &pkt.data));
                                    if let Some(ic) =
                                        raw_q.as_deref().and_then(build_icmp_port_unreachable_packet)
                                    {
                                        let _ = sk.send_one(ic).await;
                                    }
                                }
                                return;
                            }
                        };
                        let (ob_name, relay, act) = dialed;
                        sk.mark_udp_active();
                        st.last_active_ms.store(stack_mono_ms(), Relaxed);
                        if ph
                            .send_payload(&ob_name, &relay, &act, &meta.target_addr(), &pkt.data)
                            .await
                            .is_ok()
                            && pinned.is_none()
                            && meta.is_fake_ip
                            && !meta.dst_host.is_empty()
                        {
                            let ips = ph.tun().dns.lookup_cached_ips_any(&meta.dst_host);
                            if !ips.is_empty() {
                                fk.write()
                                    .record_cached_ips(pkt.dst.ip(), pkt.dst.port(), &ips);
                            }
                        }
                    });
                    continue;
                }
                let (ob, rt, rp) = fast_route.unwrap();
                let f_orig = meta.is_fake_ip.then_some(pkt.dst.ip());
                let pre_ips = if f_orig.is_some() && !meta.dst_host.is_empty() {
                    tun.dns.lookup_cached_ips_any(&meta.dst_host)
                } else {
                    Vec::new()
                };
                let (slot_key, pinned) =
                    fake.write()
                        .plan_udp_slot(ob.name(), &meta, f_orig, &pre_ips);
                let (sk, fk, st, mtu, fb_ip) = (
                    sink.clone(),
                    fake.clone(),
                    state.clone(),
                    tun.tun_mtu.clone(),
                    last_dst_ip.clone(),
                );
                let dialed = match pool
                    .get_or_dial(
                        slot_key,
                        pinned.is_some(),
                        ob,
                        rt,
                        rp,
                        &meta,
                        Some(sweep.clone()),
                        move |rsrc, payload| {
                            let (sk, fk, st, mtu, fb_ip) = (
                                sk.clone(),
                                fk.clone(),
                                st.clone(),
                                mtu.clone(),
                                fb_ip.clone(),
                            );
                            async move {
                                let fb = *fb_ip.read();
                                let Some(from_sa) =
                                    fk.read().resolve_tun_src(rsrc, pinned, src.is_ipv6(), fb)
                                else {
                                    return true;
                                };
                                sk.mark_udp_active();
                                st.last_active_ms.store(stack_mono_ms(), Relaxed);
                                sk.send_udp_mtu(from_sa, src, &payload, mtu.load(Relaxed))
                                    .await
                            }
                        },
                    )
                    .await
                {
                    Ok(Some(v)) => v,
                    Ok(None) => continue,
                    Err(err) => {
                        if err.downcast_ref::<UdpRejectedActive>().is_some() {
                            let raw_q = pkt
                                .quote
                                .or_else(|| build_udp_ip_packet(src, pkt.dst, &pkt.data));
                            if let Some(ic) =
                                raw_q.as_deref().and_then(build_icmp_port_unreachable_packet)
                            {
                                let _ = sink.send_one(ic).await;
                            }
                        }
                        continue;
                    }
                };
                let (ob_name, relay, act) = dialed;
                sink.mark_udp_active();
                state.last_active_ms.store(stack_mono_ms(), Relaxed);
                if pool
                    .send_payload(&ob_name, &relay, &act, &meta.target_addr(), &pkt.data)
                    .await
                    .is_ok()
                    && pinned.is_none()
                    && meta.is_fake_ip
                    && !meta.dst_host.is_empty()
                {
                    let ips = tun.dns.lookup_cached_ips_any(&meta.dst_host);
                    if !ips.is_empty() {
                        fake.write()
                            .record_cached_ips(pkt.dst.ip(), pkt.dst.port(), &ips);
                    }
                }
            }
            _ = &mut idle => {
                let elapsed = stack_mono_ms().saturating_sub(state.last_active_ms.load(Relaxed));
                if elapsed >= 60_000 {
                    break;
                }
                idle.as_mut().reset(TInstant::now() + ms(60_000 - elapsed));
            }
        }
    }
    pool.teardown();
}

fn build_smoltcp_iface(dev: &mut VirtualIpDevice, now: SmolInstant) -> Interface {
    let mut cfg = SmolConfig::new(HardwareAddress::Ip);
    cfg.random_seed = rand::random();
    let mut iface = Interface::new(cfg, dev, now);
    let (gw4, gw6) = (
        Ipv4Address::new(0, 0, 0, 1),
        Ipv6Address::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2),
    );
    iface.set_any_ip(true);
    iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::Ipv4(gw4), 0));
        let _ = a.push(IpCidr::new(IpAddress::Ipv6(gw6), 0));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(gw4);
    let _ = iface.routes_mut().add_default_ipv6_route(gw6);
    iface
}
fn parse_tun_self_ips(cfg: &TunConfig) -> TunSelfIps {
    let mut ips = TunSelfIps::default();
    if let Some(s) = cfg.inet4_address.first() {
        if let Ok(n) = s.parse::<ipnet::Ipv4Net>() {
            ips.v4 = Some(n.addr());
            ips.peer_v4 = Some(super::derive_tun_dns_ip(n));
            if n.prefix_len() <= 30 {
                ips.bc = Some(n.broadcast());
            }
        } else if let Ok(ip) = s.parse() {
            ips.v4 = Some(ip);
        }
    }
    if let Some(s) = cfg.inet6_address.first() {
        if let Ok(n) = s.parse::<ipnet::Ipv6Net>() {
            ips.v6 = Some(n.addr());
            ips.peer_v6 = Some(super::system_tcp::derive_nat_v6(n));
        } else if let Ok(ip) = s.parse() {
            ips.v6 = Some(ip);
        }
    }
    ips
}
enum InboundItem {
    One(Vec<u8>),
    Many(Vec<Vec<u8>>),
}
enum InboundRx {
    Single(mpsc::Receiver<Vec<u8>>),
    Batched(mpsc::Receiver<Vec<Vec<u8>>>),
}
impl InboundRx {
    async fn recv(&mut self) -> Option<InboundItem> {
        match self {
            Self::Single(r) => r.recv().await.map(InboundItem::One),
            Self::Batched(r) => r.recv().await.map(InboundItem::Many),
        }
    }
    fn try_recv(&mut self) -> Option<InboundItem> {
        match self {
            Self::Single(r) => r.try_recv().ok().map(InboundItem::One),
            Self::Batched(r) => r.try_recv().ok().map(InboundItem::Many),
        }
    }
}
pub async fn run_tun_stack(
    c: TunConfig,
    t: Arc<Tunnel>,
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
    sd: CancellationToken,
) {
    run_stack_loop(
        c,
        t,
        InboundRx::Single(rx),
        TunTxSink::Channel(tx),
        None,
        true,
        true,
        sd,
    )
    .await;
}
pub async fn run_tcp_shard(
    c: TunConfig,
    t: Arc<Tunnel>,
    rx: mpsc::Receiver<Vec<u8>>,
    s: TunTxSink,
    p: Arc<PacketPool>,
    sd: CancellationToken,
) {
    run_stack_loop(c, t, InboundRx::Single(rx), s, Some(p), false, false, sd).await;
}
pub async fn run_tcp_shard_batched(
    c: TunConfig,
    t: Arc<Tunnel>,
    rx: mpsc::Receiver<Vec<Vec<u8>>>,
    s: TunTxSink,
    p: Arc<PacketPool>,
    sd: CancellationToken,
) {
    run_stack_loop(c, t, InboundRx::Batched(rx), s, Some(p), false, false, sd).await;
}
pub async fn run_udp_worker(
    cfg: TunConfig,
    tunnel: Arc<Tunnel>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    tx_sink: TunTxSink,
    rx_pool: Arc<PacketPool>,
    sd: CancellationToken,
) {
    let (mut ctx, mut tick, mut st) = (
        UdpContext::new(&cfg, tunnel, tx_sink, sd.clone()),
        interval(secs(10)),
        Vec::with_capacity(64),
    );
    let handle = |p: Vec<u8>, c: &mut UdpContext, st: &mut Vec<Vec<u8>>| {
        c.handle_raw(&p);
        if st.len() < 64 && p.capacity() <= MAX_POOLED_CAP {
            st.push(p);
        }
    };
    loop {
        tokio::select! { biased; _ = sd.cancelled() => break,
        p = rx.recv() => { let Some(pkt) = p else { break }; handle(pkt, &mut ctx, &mut st);
            for _ in 0..256 {
                match rx.try_recv() { Ok(m) => handle(m, &mut ctx, &mut st), Err(_) => break } }
            if st.len() >= RX_FLUSH { rx_pool.push_batch(&mut st); } }
        _ = tick.tick() => { ctx.gc(60_000); rx_pool.push_batch(&mut st); } }
    }
    rx_pool.push_batch(&mut st);
}

struct SmolShard<'a> {
    udp_on: bool,
    udp: UdpContext,
    sd: CancellationToken,
    pool: Option<Arc<PacketPool>>,
    dev: VirtualIpDevice,
    iface: Interface,
    socks: SocketSet<'a>,
    brs: Vec<TcpBridge>,
    keys: FastMap<(SocketAddr, SocketAddr), SocketHandle>,
    notify: Arc<Notify>,
    start: Instant,
    mtu: u32,
}
impl SmolShard<'_> {
    #[inline]
    fn smol_at(&self, now: Instant) -> SmolInstant {
        SmolInstant::from_millis(now.saturating_duration_since(self.start).as_millis() as i64)
    }
    #[inline]
    fn recycle(&self, p: Vec<u8>) {
        if let Some(ref pool) = self.pool {
            pool.recycle_one(p);
        }
    }
    #[inline]
    fn refresh_mtu(&mut self) {
        let cur = self.udp.tun.tun_mtu.load(Relaxed);
        if cur != self.mtu {
            self.mtu = cur;
            let now = self.smol_at(Instant::now());
            self.iface = build_smoltcp_iface(&mut self.dev, now);
        }
    }
    fn remove_bridge_at(&mut self, pos: usize) {
        let br = self.brs.swap_remove(pos);
        self.keys.remove(&br.key);
        self.socks.remove(br.h);
    }
    fn remove_bridge(&mut self, h: SocketHandle) {
        if let Some(pos) = self.brs.iter().position(|b| b.h == h) {
            self.remove_bridge_at(pos);
        } else {
            self.socks.remove(h);
        }
    }
    fn drain_tx(&mut self) {
        match &self.udp.sink {
            TunTxSink::Channel(tx) => {
                while let Some(p) = self.dev.tx_q.pop_front() {
                    let _ = tx.try_send(p);
                }
            }
            #[cfg(windows)]
            _ => {}
        }
    }
    fn handle_inbound(&mut self, pkt: Vec<u8>) {
        if let Some(drop_p) = self.route_inbound(pkt) {
            self.recycle(drop_p);
        }
    }
    fn route_inbound(&mut self, mut pkt: Vec<u8>) -> Option<Vec<u8>> {
        if is_ip_fragment(&pkt) {
            match self.udp.reasm.feed(&pkt) {
                Some(full) => {
                    self.recycle(pkt);
                    pkt = full;
                }
                None => return Some(pkt),
            }
        }
        let (is_v6, src_ip, dst_ip, l4_off, l4_len, (sp, dp, flags)) = {
            let Some(p) = parse_ip_packet(&pkt) else {
                return Some(pkt);
            };
            if is_unroutable_tun_src(p.src_ip) || is_unroutable_dst(p.dst_ip, self.udp.ips.bc) {
                return Some(pkt);
            }
            if p.proto == 17 && self.udp_on {
                self.udp.handle_parsed(&pkt, p);
                return Some(pkt);
            }
            if p.proto != 6 {
                return Some(pkt);
            }
            let Some(tcp_hdr) = parse_tcp_l4(p.payload) else {
                return Some(pkt);
            };
            let l4_off = p.payload.as_ptr() as usize - pkt.as_ptr() as usize;
            (
                p.is_v6,
                p.src_ip,
                p.dst_ip,
                l4_off,
                p.payload.len(),
                tcp_hdr,
            )
        };
        let (src, dst) = ((src_ip, sp).into(), (dst_ip, dp).into());
        if self.udp.ips.is_blocked_local(dst_ip, &self.udp.tun) && !self.udp.hj.matches_tcp(dst) {
            return Some(pkt);
        }
        if is_v6 && l4_off > 40 {
            pkt.copy_within(l4_off..l4_off + l4_len, 40);
            pkt.truncate(40 + l4_len);
            put16(&mut pkt, 4, l4_len as u16);
            pkt[6] = 6;
        }
        let (is_syn, key) = ((flags & 0x17) == 0x02, (src, dst));
        if is_syn {
            if let Some(&old) = self.keys.get(&key) {
                if matches!(
                    self.socks.get::<TcpSocket>(old).state(),
                    TcpState::TimeWait | TcpState::Closed
                ) {
                    self.remove_bridge(old);
                }
            }
        }
        if !is_syn || self.keys.contains_key(&key) {
            self.dev.rx_q.push_back(pkt);
            return None;
        }
        if self.brs.len() >= MAX_TCP_CONNS {
            return Some(pkt);
        }
        if !self.dev.rx_q.is_empty() {
            self.pump(false);
            if self.keys.contains_key(&key) {
                self.dev.rx_q.push_back(pkt);
                return None;
            }
            if self.brs.len() >= MAX_TCP_CONNS {
                return Some(pkt);
            }
        }
        let (rxb, txb) =
            choose_tcp_buf_sizes_for_mtu(self.brs.len(), self.udp.tun.tun_mtu.load(Relaxed));
        let mut sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; rxb]),
            TcpSocketBuffer::new(vec![0u8; txb]),
        );
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        let lip = match dst.ip() {
            V4(a) => IpAddress::Ipv4(a),
            V6(a) => IpAddress::Ipv6(a),
        };
        if sock
            .listen(IpListenEndpoint {
                addr: Some(lip),
                port: dst.port(),
            })
            .is_err()
        {
            return Some(pkt);
        }
        let h = self.socks.add(sock);
        self.dev.rx_q.push_back(pkt);
        let now = self.smol_at(Instant::now());
        let _ = self.iface.poll(now, &mut self.dev, &mut self.socks);
        self.drain_tx();
        if self.socks.get::<TcpSocket>(h).state() == TcpState::Listen {
            self.socks.remove(h);
            return None;
        }
        let ((to_tx, to_rx), (from_tx, from_rx)) =
            (mpsc::channel(CHAN_CAP), mpsc::channel(CHAN_CAP));
        let (tx_waker, ab) = (Arc::new(SyncMutex::new(None)), Arc::new(AtomicU8::new(0)));
        let wake = self.notify.clone();
        self.keys.insert(key, h);
        self.brs.push(TcpBridge {
            h,
            key,
            to_app: Some(to_tx),
            from_app: from_rx,
            tx_waker: tx_waker.clone(),
            pend: Bytes::new(),
            closed: false,
            sent: false,
            ab: ab.clone(),
            closing: None,
            created: Instant::now(),
        });
        let app = ChannelStream {
            rx: to_rx,
            rbuf: Bytes::new(),
            tx: from_tx,
            tx_waker,
            wake: wake.clone(),
            fin_q: false,
            dirty_tx: false,
            last_cap: CHAN_CAP,
        };
        let (tun, sd, dns) = (
            self.udp.tun.clone(),
            self.sd.clone(),
            self.udp.hj.matches_tcp(dst),
        );
        spawn(async move {
            if dns {
                tokio::select! {
                    _ = sd.cancelled() => { ab.store(2, Release); wake.notify_one(); }
                    _ = serve_dns_stream(app, &tun.dns, 4096) => {}
                }
            } else {
                let meta =
                    Metadata::from_target(Network::Tcp, "tun", Some(src), TargetAddr::Ip(dst));
                tokio::select! {
                    _ = sd.cancelled() => { ab.store(2, Release); wake.notify_one(); }
                    res = tun.handle_tcp_stream(Box::new(app), meta) => {
                        if let Err(e) = res {
                            let imm = e
                                .downcast_ref::<io::Error>()
                                .is_some_and(|e| matches!(e.kind(), TimedOut | ConnectionAborted));
                            ab.store(if imm { 2 } else { 1 }, Release);
                            wake.notify_one();
                        }
                    }
                }
            }
        });
        None
    }
    fn pump(&mut self, udp_hot: bool) {
        use TcpState::*;
        let max_passes = if udp_hot { 2 } else { 8 };
        let max_in = if self.mtu > 2000 && self.brs.len() >= 8 {
            12
        } else if udp_hot {
            16
        } else if self.mtu > 2000 {
            48
        } else if self.brs.len() >= 8 {
            32
        } else {
            128
        };
        let max_tx = if matches!(self.udp.sink, TunTxSink::Channel(_)) {
            usize::MAX
        } else if udp_hot {
            64 * 1024
        } else if self.mtu <= 2000 {
            128 * 1024
        } else {
            512 * 1024
        };
        for _ in 0..max_passes {
            let (now_i, mut prog, mut maybe_reap) = (Instant::now(), false, false);
            let (now, dur) = (self.smol_at(now_i), |t: Instant| {
                now_i.saturating_duration_since(t)
            });
            for _ in 0..max_in {
                if matches!(
                    self.iface
                        .poll_ingress_single(now, &mut self.dev, &mut self.socks),
                    PollIngressSingleResult::None
                ) {
                    break;
                }
            }
            for br in &mut self.brs {
                let sock = self.socks.get_mut::<TcpSocket>(br.h);
                if br.to_app.as_ref().is_some_and(|tx| tx.is_closed()) {
                    br.to_app = None;
                }
                let ab = br.ab.load(Acquire);
                if ab == 2 {
                    br.pend = Bytes::new();
                    br.to_app = None;
                    br.closed = true;
                    maybe_reap = true;
                    if sock.state() != Closed {
                        sock.abort();
                        prog = true;
                    }
                    continue;
                }
                if ab == 1 {
                    br.to_app = None;
                    br.closed = true;
                    br.closing.get_or_insert(now_i);
                    maybe_reap = true;
                }
                while sock.can_recv() {
                    let Some(ref tx) = br.to_app else { break };
                    if tx.is_closed() {
                        br.to_app = None;
                        break;
                    }
                    let Ok(p) = tx.try_reserve() else { break };
                    let Ok(c) = sock.recv(|d| {
                        let n = d.len().min(STREAM_CHUNK);
                        (n, Bytes::copy_from_slice(&d[..n]))
                    }) else {
                        break;
                    };
                    if c.is_empty() {
                        break;
                    }
                    p.send(c);
                    br.touch(sock.state(), now_i);
                    prog = true;
                }
                while sock.can_send() {
                    if br.pend.is_empty() {
                        if sock.send_queue() >= max_tx {
                            break;
                        }
                        match br.from_app.try_recv() {
                            Ok(b) => {
                                if let Some(w) = br.tx_waker.lock().take() {
                                    w.wake();
                                }
                                if b.is_empty() {
                                    if ab == 0 {
                                        br.close_tx(sock, true, now_i);
                                        prog = true;
                                    }
                                    break;
                                }
                                br.pend = b;
                            }
                            Err(TryRecvError::Empty) => break,
                            Err(TryRecvError::Disconnected) => {
                                if ab == 0 {
                                    br.close_tx(sock, false, now_i);
                                    prog = true;
                                }
                                break;
                            }
                        }
                    }
                    let bud = max_tx.saturating_sub(sock.send_queue());
                    if bud == 0 {
                        break;
                    }
                    match sock.send_slice(&br.pend[..br.pend.len().min(bud)]) {
                        Ok(n) if n > 0 => {
                            br.sent = true;
                            let _ = br.pend.split_to(n);
                            br.touch(sock.state(), now_i);
                            prog = true;
                        }
                        _ => break,
                    }
                }
                if ab == 1 && br.pend.is_empty() && br.from_app.is_empty() && sock.send_queue() == 0
                {
                    if sock.state() != Closed {
                        sock.abort();
                        prog = true;
                    }
                    continue;
                }
                if ab == 0
                    && !br.closed
                    && br.pend.is_empty()
                    && br.from_app.is_closed()
                    && br.from_app.is_empty()
                {
                    br.close_tx(sock, false, now_i);
                    prog = true;
                }
                let st = sock.state();
                if matches!(st, CloseWait | LastAck | Closing | TimeWait | Closed)
                    && !sock.can_recv()
                    && br.to_app.is_some()
                {
                    br.to_app = None;
                    prog = true;
                }
                if ab == 0 && st == CloseWait && br.closed {
                    br.closing.get_or_insert(now_i);
                    sock.close();
                }
                let gone = (br.closed || br.from_app.is_closed()) && br.to_app.is_none();
                if matches!(st, TimeWait | FinWait1 | FinWait2 | Closing | LastAck) || gone {
                    let since = *br.closing.get_or_insert(now_i);
                    let w = if gone && br.pend.is_empty() && sock.send_queue() == 0 {
                        4
                    } else {
                        8
                    };
                    if !matches!(st, TimeWait | Closed) && dur(since) > secs(w) {
                        sock.abort();
                        prog = true;
                    }
                }
                if st == SynReceived && dur(br.created) > secs(15) {
                    sock.abort();
                    prog = true;
                }
                if !matches!(st, Established | SynSent) || br.closed || br.closing.is_some() {
                    maybe_reap = true;
                }
            }
            let _ = self.iface.poll_egress(now, &mut self.dev, &mut self.socks);
            self.drain_tx();
            if maybe_reap {
                let mut i = 0;
                while i < self.brs.len() {
                    let sock = self.socks.get::<TcpSocket>(self.brs[i].h);
                    let st = sock.state();
                    let tw =
                        st == TimeWait && self.brs[i].closing.is_some_and(|t| dur(t) > secs(2));
                    if st == Listen || tw || (st == Closed && sock.remote_endpoint().is_none()) {
                        self.remove_bridge_at(i);
                        prog = true;
                    } else {
                        if st == Closed {
                            prog = true;
                        }
                        i += 1;
                    }
                }
            }
            if self.dev.rx_q.is_empty() && !prog {
                break;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_stack_loop(
    cfg: TunConfig,
    tunnel: Arc<Tunnel>,
    mut rx: InboundRx,
    sink: TunTxSink,
    pool: Option<Arc<PacketPool>>,
    udp_on: bool,
    exclusive: bool,
    sd: CancellationToken,
) {
    let init_mtu = if exclusive {
        let m = normalize_tun_mtu(cfg.mtu);
        tunnel.tun_mtu.store(m, Release);
        tunnel.config.write().tun.mtu = m;
        m
    } else {
        tunnel.tun_mtu.load(Acquire)
    };
    let mut dev = VirtualIpDevice::new(tunnel.tun_mtu.clone(), sink.clone());
    let iface = build_smoltcp_iface(&mut dev, SmolInstant::from_millis(0));
    let notify = Arc::new(Notify::new());
    let mut shard = SmolShard {
        udp_on,
        udp: UdpContext::new(&cfg, tunnel.clone(), sink, sd.clone()),
        sd: sd.clone(),
        pool,
        dev,
        iface,
        socks: SocketSet::new(Vec::new()),
        brs: Vec::new(),
        keys: FastMap::default(),
        notify: notify.clone(),
        start: Instant::now(),
        mtu: init_mtu,
    };
    let (wtx, mut wrx) = mpsc::unbounded_channel::<()>();
    if exclusive {
        tunnel.set_tun_stack_waker(Some(wtx));
    } else {
        tunnel.add_tun_stack_waker(wtx);
    }
    let (mut tick, mut busy, mut dl) = (interval(secs(10)), 0u32, TInstant::now() + ms(50));
    let poll_sleep = sleep_until(dl);
    tokio::pin!(poll_sleep);
    loop {
        shard.refresh_mtu();
        let mut woke_idle = false;
        if shard.dev.rx_q.is_empty() {
            let idle_ms = if shard.brs.is_empty() { 1000 } else { 50 };
            let next_ms = shard
                .iface
                .poll_delay(shard.smol_at(Instant::now()), &shard.socks)
                .map(|d| d.total_millis().clamp(1, idle_ms))
                .unwrap_or(idle_ms);
            let now_t = TInstant::now();
            let target = now_t + ms(next_ms);
            if target < dl || dl <= now_t {
                dl = target;
                poll_sleep.as_mut().reset(dl);
            }
            tokio::select! { biased;
            _ = sd.cancelled() => break,
            batch = rx.recv() => { let Some(first) = batch else { break }; shard.refresh_mtu();
                let mut n = 0usize;
                match first {
                    InboundItem::One(p) => { shard.handle_inbound(p); n += 1; }
                    InboundItem::Many(v) => for p in v { shard.handle_inbound(p); n += 1; }
                }
                let max_d = if shard.udp.sink.is_udp_active() { 12 } else { 128 };
                while n < max_d { let Some(b) = rx.try_recv() else { break };
                    match b {
                        InboundItem::One(p) => { shard.handle_inbound(p); n += 1; }
                        InboundItem::Many(v) => for p in v { shard.handle_inbound(p); n += 1; }
                    } } }
            _ = notify.notified() => {}
            Some(_) = wrx.recv() => { while wrx.try_recv().is_ok() {} }
            _ = &mut poll_sleep => { dl = TInstant::now(); woke_idle = true; }
            _ = tick.tick() => { woke_idle = true; if shard.udp_on { shard.udp.gc(60_000); }
                if let Some(ref p) = shard.pool { p.push_batch(&mut shard.dev.rx_rec); } } }
        } else if sd.is_cancelled() {
            break;
        }
        shard.refresh_mtu();
        let udp_hot = shard.udp.sink.is_udp_active();
        shard.pump(udp_hot);
        shard.dev.flush_rec(shard.pool.as_deref());
        if woke_idle {
            busy = 0;
        } else {
            busy += 1;
            let lim = if udp_hot || shard.udp.sink.is_udp_active() {
                1
            } else {
                12
            };
            if busy >= lim {
                busy = 0;
                tokio::task::yield_now().await;
            }
        }
    }
    if let Some(ref p) = shard.pool {
        p.push_batch(&mut shard.dev.rx_rec);
    }
    if exclusive {
        tunnel.set_tun_stack_waker(None);
    }
}
