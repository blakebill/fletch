use {
    crate::{common::FastBuildHasher, config::TunConfig, klog_warn, tunnel::Tunnel},
    std::{
        hash::{BuildHasher, Hasher},
        net::{
            IpAddr::{self, V4, V6},
            Ipv4Addr, Ipv6Addr, SocketAddr,
        },
        sync::atomic::{AtomicU32, Ordering::*},
        time::Duration,
    },
};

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
pub(crate) use crate::common::mono_ms as stack_mono_ms;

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
    let (mut sum, (c8, rem8)) = (init as u64, data.as_chunks::<8>());
    let add = |s: &mut u64, v: u64| {
        let (n, cy) = s.overflowing_add(v);
        *s = n + cy as u64;
    };
    for c in c8 {
        add(&mut sum, u64::from_be_bytes(*c));
    }
    let (c2, rem2) = rem8.as_chunks::<2>();
    for c in c2 {
        add(&mut sum, u16::from_be_bytes(*c) as u64);
    }
    if let Some(&r) = rem2.first() {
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
pub(crate) fn is_unroutable_dst(ip: IpAddr, bc: Option<Ipv4Addr>) -> bool {
    is_multicast_or_broadcast(ip) || matches!((ip, bc), (V4(a), Some(b)) if a == b)
}
#[derive(Clone, Copy, Default)]
pub(super) struct TunSelfIps {
    pub(super) v4: Option<Ipv4Addr>,
    pub(super) peer_v4: Option<Ipv4Addr>,
    pub(super) bc: Option<Ipv4Addr>,
    pub(super) v6: Option<Ipv6Addr>,
    pub(super) peer_v6: Option<Ipv6Addr>,
}
impl TunSelfIps {
    pub(super) fn is_blocked_local(&self, ip: IpAddr, tun: &Tunnel) -> bool {
        match ip {
            V4(a) => {
                self.v4 == Some(a)
                    || (self.peer_v4 == Some(a)
                        && tun.routing_snapshot().dns_cfg.lookup_fake_ip(ip).is_none())
            }
            V6(a) => {
                self.v6 == Some(a)
                    || (self.peer_v6 == Some(a)
                        && tun.routing_snapshot().dns_cfg.lookup_fake_ip(ip).is_none())
            }
        }
    }
}
pub(super) fn parse_tun_self_ips(cfg: &TunConfig) -> TunSelfIps {
    let mut ips = TunSelfIps::default();
    if let Some(s) = cfg.inet4_address.first() {
        if let Ok(n) = s.parse::<ipnet::Ipv4Net>() {
            ips.v4 = Some(n.addr());
            ips.peer_v4 = Some(super::super::derive_tun_dns_ip(n));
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
            ips.peer_v6 = Some(super::super::system_tcp::derive_nat_v6(n));
        } else if let Ok(ip) = s.parse() {
            ips.v6 = Some(ip);
        }
    }
    ips
}
