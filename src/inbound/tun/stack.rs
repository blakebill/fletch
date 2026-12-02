use crate::common::{Metadata, Network, TargetAddr};
use crate::config::TunConfig;
use crate::tunnel::Tunnel;
use bytes::Bytes;
use parking_lot::Mutex as SyncMutex;
use smoltcp::iface::{
    Config as SmolConfig, Interface, PollIngressSingleResult, SocketHandle, SocketSet,
};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Notify, Semaphore};
use tokio_util::sync::CancellationToken;

#[inline]
fn stack_mono_ms() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

#[derive(Debug, Clone)]
pub struct DnsHijackMatcher {
    rules: Vec<HijackRule>,
}

#[derive(Debug, Clone)]
struct HijackRule {
    tcp: bool,
    udp: bool,
    ip: Option<IpAddr>,
    port: u16,
}

impl DnsHijackMatcher {
    pub fn from_config(entries: &[String]) -> Self {
        let mut rules = Vec::new();
        for raw in entries {
            let s = raw.trim().to_ascii_lowercase();
            if s.is_empty() {
                continue;
            }
            let (tcp, udp, rest) = if let Some(r) = s.strip_prefix("tcp://") {
                (true, false, r)
            } else if let Some(r) = s.strip_prefix("udp://") {
                (false, true, r)
            } else {
                // Scheme-less `any:53` hijacks both TCP and UDP DNS on the given host/port.
                (true, true, s.as_str())
            };
            if let Some((host, port_s)) = rest.rsplit_once(':') {
                if let Ok(port) = port_s.parse::<u16>() {
                    let host_clean = host.trim();
                    let ip = if matches!(host_clean, "any" | "*" | "0.0.0.0" | "::" | "[::]") {
                        None
                    } else {
                        let bare = host_clean
                            .strip_prefix('[')
                            .and_then(|x| x.strip_suffix(']'))
                            .unwrap_or(host_clean);
                        let Ok(parsed_ip) = bare.parse::<IpAddr>() else {
                            crate::klog_warn!(
                                "[TUN] Ignoring unparseable dns-hijack entry '{raw}'"
                            );
                            continue;
                        };
                        Some(parsed_ip)
                    };
                    rules.push(HijackRule { tcp, udp, ip, port });
                }
            }
        }
        Self { rules }
    }

    pub fn matches_udp(&self, dst: SocketAddr) -> bool {
        self.rules.iter().any(|r| {
            r.udp && r.port == dst.port() && r.ip.map(|ip| ip == dst.ip()).unwrap_or(true)
        })
    }

    pub fn matches_tcp(&self, dst: SocketAddr) -> bool {
        self.rules.iter().any(|r| {
            r.tcp && r.port == dst.port() && r.ip.map(|ip| ip == dst.ip()).unwrap_or(true)
        })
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

pub fn parse_ip_packet(pkt: &[u8]) -> Option<ParsedIpPacket<'_>> {
    if pkt.is_empty() {
        return None;
    }
    let version = pkt[0] >> 4;
    match version {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if total_len < ihl || total_len > pkt.len() {
                return None;
            }
            // Drop fragmented IPv4 packets (MF flag or non-zero fragment offset)
            let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if (flags_frag & 0x3FFF) != 0 {
                return None;
            }
            let proto = pkt[9];
            let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            Some(ParsedIpPacket {
                is_v6: false,
                proto,
                src_ip,
                dst_ip,
                payload: &pkt[ihl..total_len],
            })
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            if 40 + payload_len > pkt.len() {
                return None;
            }
            let proto = pkt[6];
            let mut src_b = [0u8; 16];
            let mut dst_b = [0u8; 16];
            src_b.copy_from_slice(&pkt[8..24]);
            dst_b.copy_from_slice(&pkt[24..40]);
            Some(ParsedIpPacket {
                is_v6: true,
                proto,
                src_ip: IpAddr::V6(Ipv6Addr::from(src_b)),
                dst_ip: IpAddr::V6(Ipv6Addr::from(dst_b)),
                payload: &pkt[40..40 + payload_len],
            })
        }
        _ => None,
    }
}

fn internet_checksum(mut sum: u32, data: &[u8]) -> u16 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a valid raw L3 IPv4 or IPv6 UDP packet with correct IP and UDP checksums.
pub fn build_udp_ip_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(sip), IpAddr::V4(dip)) => {
            let udp_len = 8 + payload.len();
            let total_len = 20 + udp_len;
            if total_len > u16::MAX as usize {
                return None;
            }
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45; // IPv4, IHL=5
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[6] = 0x40; // DF
            pkt[8] = 64; // TTL
            pkt[9] = 17; // UDP
            pkt[12..16].copy_from_slice(&sip.octets());
            pkt[16..20].copy_from_slice(&dip.octets());
            let ip_cksum = internet_checksum(0, &pkt[0..20]);
            pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

            pkt[20..22].copy_from_slice(&src.port().to_be_bytes());
            pkt[22..24].copy_from_slice(&dst.port().to_be_bytes());
            pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[28..].copy_from_slice(payload);

            // IPv4 UDP pseudo-header checksum
            let mut pseudo = 0u32;
            let so = sip.octets();
            let do_ = dip.octets();
            pseudo += u16::from_be_bytes([so[0], so[1]]) as u32;
            pseudo += u16::from_be_bytes([so[2], so[3]]) as u32;
            pseudo += u16::from_be_bytes([do_[0], do_[1]]) as u32;
            pseudo += u16::from_be_bytes([do_[2], do_[3]]) as u32;
            pseudo += 17u32;
            pseudo += udp_len as u32;
            let mut uck = internet_checksum(pseudo, &pkt[20..]);
            if uck == 0 {
                uck = 0xffff;
            }
            pkt[26..28].copy_from_slice(&uck.to_be_bytes());
            Some(pkt)
        }
        (IpAddr::V6(sip), IpAddr::V6(dip)) => {
            let udp_len = 8 + payload.len();
            if udp_len > u16::MAX as usize {
                return None;
            }
            let mut pkt = vec![0u8; 40 + udp_len];
            pkt[0] = 0x60; // IPv6
            pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[6] = 17; // UDP
            pkt[7] = 64; // Hop Limit
            pkt[8..24].copy_from_slice(&sip.octets());
            pkt[24..40].copy_from_slice(&dip.octets());

            pkt[40..42].copy_from_slice(&src.port().to_be_bytes());
            pkt[42..44].copy_from_slice(&dst.port().to_be_bytes());
            pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[48..].copy_from_slice(payload);

            let mut pseudo = 0u32;
            for c in sip.octets().chunks_exact(2) {
                pseudo += u16::from_be_bytes([c[0], c[1]]) as u32;
            }
            for c in dip.octets().chunks_exact(2) {
                pseudo += u16::from_be_bytes([c[0], c[1]]) as u32;
            }
            pseudo += udp_len as u32;
            pseudo += 17u32;
            let mut uck = internet_checksum(pseudo, &pkt[40..]);
            if uck == 0 {
                uck = 0xffff;
            }
            pkt[46..48].copy_from_slice(&uck.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

/// Builds a valid RFC 792 `ICMPv4 Destination Port Unreachable` (Type 3, Code 3) or RFC 4443
/// `ICMPv6 Destination Port Unreachable` (Type 1, Code 4) packet in response to a rejected
/// unicast L3 IP packet (e.g. QUIC `UDP 443 -> REJECT`) so browsers fall back to TCP in <1ms.
pub fn build_icmp_port_unreachable_packet(orig_ip_pkt: &[u8]) -> Option<Vec<u8>> {
    if orig_ip_pkt.is_empty() {
        return None;
    }
    match orig_ip_pkt[0] >> 4 {
        4 => {
            if orig_ip_pkt.len() < 28 {
                return None;
            }
            let ihl = ((orig_ip_pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || orig_ip_pkt.len() < ihl + 8 {
                return None;
            }
            let orig_total_len = u16::from_be_bytes([orig_ip_pkt[2], orig_ip_pkt[3]]) as usize;
            if orig_total_len < ihl + 8 || orig_total_len > orig_ip_pkt.len() {
                return None;
            }
            // Never generate ICMP error messages in response to ICMP packets
            if orig_ip_pkt[9] == 1 {
                return None;
            }
            let orig_src = Ipv4Addr::new(
                orig_ip_pkt[12],
                orig_ip_pkt[13],
                orig_ip_pkt[14],
                orig_ip_pkt[15],
            );
            let orig_dst = Ipv4Addr::new(
                orig_ip_pkt[16],
                orig_ip_pkt[17],
                orig_ip_pkt[18],
                orig_ip_pkt[19],
            );
            if is_unroutable_tun_src(IpAddr::V4(orig_src))
                || is_multicast_or_broadcast(IpAddr::V4(orig_dst))
            {
                return None;
            }
            let quote_len = orig_total_len.min(576 - 20 - 8);
            let total_len = 20 + 8 + quote_len;
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45; // IPv4, IHL=5
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[8] = 64; // TTL
            pkt[9] = 1; // ICMPv4
            pkt[12..16].copy_from_slice(&orig_dst.octets());
            pkt[16..20].copy_from_slice(&orig_src.octets());
            let ip_cksum = internet_checksum(0, &pkt[0..20]);
            pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

            pkt[20] = 3; // Destination Unreachable
            pkt[21] = 3; // Port Unreachable
            pkt[28..28 + quote_len].copy_from_slice(&orig_ip_pkt[..quote_len]);
            let icmp_cksum = internet_checksum(0, &pkt[20..]);
            pkt[22..24].copy_from_slice(&icmp_cksum.to_be_bytes());
            Some(pkt)
        }
        6 => {
            if orig_ip_pkt.len() < 48 {
                return None;
            }
            let orig_payload_len = u16::from_be_bytes([orig_ip_pkt[4], orig_ip_pkt[5]]) as usize;
            if orig_payload_len < 8 || 40 + orig_payload_len > orig_ip_pkt.len() {
                return None;
            }
            // Never generate ICMPv6 error messages in response to ICMPv6 packets
            if orig_ip_pkt[6] == 58 {
                return None;
            }
            let mut src_b = [0u8; 16];
            let mut dst_b = [0u8; 16];
            src_b.copy_from_slice(&orig_ip_pkt[8..24]);
            dst_b.copy_from_slice(&orig_ip_pkt[24..40]);
            let orig_src = Ipv6Addr::from(src_b);
            let orig_dst = Ipv6Addr::from(dst_b);
            if is_unroutable_tun_src(IpAddr::V6(orig_src))
                || is_multicast_or_broadcast(IpAddr::V6(orig_dst))
            {
                return None;
            }
            let quote_len = (40 + orig_payload_len).min(1280 - 40 - 8);
            let icmp_len = 8 + quote_len;
            let mut pkt = vec![0u8; 40 + icmp_len];
            pkt[0] = 0x60; // IPv6
            pkt[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
            pkt[6] = 58; // ICMPv6
            pkt[7] = 64; // Hop Limit
            pkt[8..24].copy_from_slice(&orig_dst.octets());
            pkt[24..40].copy_from_slice(&orig_src.octets());

            pkt[40] = 1; // Destination Unreachable
            pkt[41] = 4; // Port Unreachable
            pkt[48..48 + quote_len].copy_from_slice(&orig_ip_pkt[..quote_len]);

            let mut pseudo = 0u32;
            for c in orig_dst.octets().chunks_exact(2) {
                pseudo += u16::from_be_bytes([c[0], c[1]]) as u32;
            }
            for c in orig_src.octets().chunks_exact(2) {
                pseudo += u16::from_be_bytes([c[0], c[1]]) as u32;
            }
            pseudo += icmp_len as u32;
            pseudo += 58u32;
            let icmp_cksum = internet_checksum(pseudo, &pkt[40..]);
            pkt[42..44].copy_from_slice(&icmp_cksum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

// ==================== Pooled Packet Buffers, Direct TX Sink, & Sharding ====================

const MAX_POOLED_PKT_CAP: usize = 16_384;
const LOCAL_TX_POOL_MAX: usize = 256;
const LOCAL_RX_RECYCLE_FLUSH: usize = 32;

/// Bounded reusable `Vec<u8>` packet buffer pool shared between the Wintun RX thread and
/// `smoltcp`/UDP worker shards. Threads pop/push in batches so mutex traffic stays negligible.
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
        let mut guard = self.bufs.lock();
        let take = count.min(guard.len());
        if take > 0 {
            let start = guard.len() - take;
            dst.extend(guard.drain(start..));
        }
    }

    pub fn push_batch(&self, src: &mut Vec<Vec<u8>>) {
        if src.is_empty() {
            return;
        }
        let mut guard = self.bufs.lock();
        for mut b in src.drain(..) {
            if guard.len() >= self.max_cached {
                break;
            }
            if b.capacity() <= MAX_POOLED_PKT_CAP {
                b.clear();
                guard.push(b);
            }
        }
    }

    pub fn recycle_one(&self, mut buf: Vec<u8>) {
        if buf.capacity() > MAX_POOLED_PKT_CAP {
            return;
        }
        let mut guard = self.bufs.lock();
        if guard.len() < self.max_cached {
            buf.clear();
            guard.push(buf);
        }
    }
}

/// Output sink for L3 IP packets produced by `smoltcp` shards and UDP/DNS tasks.
#[derive(Clone)]
pub enum TunTxSink {
    Channel(mpsc::Sender<Vec<u8>>),
    #[cfg(windows)]
    Wintun(Arc<crate::inbound::tun::wintun_ffi::WintunSession>),
    #[cfg(windows)]
    WintunWeak(std::sync::Weak<crate::inbound::tun::wintun_ffi::WintunSession>),
}

impl TunTxSink {
    /// Returns a lightweight clone suitable for detached async UDP/DNS reply tasks.
    /// On Windows Wintun this downgrades to `Weak<WintunSession>` so detached tasks can never
    /// delay `WintunEndSession` during `TunHandle::close`.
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
        match self {
            Self::Channel(_) => false,
            #[cfg(windows)]
            Self::Wintun(s) => s.is_udp_active(),
            #[cfg(windows)]
            Self::WintunWeak(w) => w.upgrade().map(|s| s.is_udp_active()).unwrap_or(false),
        }
    }

    #[inline]
    pub fn mark_udp_active(&self) {
        match self {
            Self::Channel(_) => {}
            #[cfg(windows)]
            Self::Wintun(s) => s.mark_udp_active(),
            #[cfg(windows)]
            Self::WintunWeak(w) => {
                if let Some(s) = w.upgrade() {
                    s.mark_udp_active();
                }
            }
        }
    }

    pub async fn send_one(&self, pkt: Vec<u8>) -> bool {
        match self {
            Self::Channel(tx) => tx.send(pkt).await.is_ok(),
            #[cfg(windows)]
            Self::Wintun(s) => s.send_udp_packet(&pkt).is_ok(),
            #[cfg(windows)]
            Self::WintunWeak(w) => match w.upgrade() {
                Some(s) => s.send_udp_packet(&pkt).is_ok(),
                None => false,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunPacketRoute {
    Tcp(usize),
    Udp,
    Drop,
}

#[inline]
fn mix_u64(mut h: u64, v: u64) -> u64 {
    h ^= v;
    h = h.wrapping_mul(0x517c_c1b7_2722_0a95);
    h ^ (h >> 32)
}

/// Classifies a raw L3 IP packet in O(1) time and hashes TCP 4-tuples deterministically across
/// `num_shards` independent `smoltcp` workers so every packet of a connection hits the same shard.
pub fn classify_tun_packet(pkt: &[u8], num_shards: usize) -> TunPacketRoute {
    if pkt.is_empty() {
        return TunPacketRoute::Drop;
    }
    let shards = num_shards.max(1);
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return TunPacketRoute::Drop;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return TunPacketRoute::Drop;
            }
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if total_len < ihl || total_len > pkt.len() {
                return TunPacketRoute::Drop;
            }
            let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if (flags_frag & 0x3FFF) != 0 {
                return TunPacketRoute::Drop;
            }
            // Drop loopback/unspecified source, unspecified/broadcast/multicast destination.
            if pkt[12] == 127
                || pkt[12..16] == [0, 0, 0, 0]
                || pkt[16..20] == [0, 0, 0, 0]
                || pkt[16..20] == [255, 255, 255, 255]
                || (pkt[16] & 0xf0) == 0xe0
            {
                return TunPacketRoute::Drop;
            }
            match pkt[9] {
                6 => {
                    if total_len < ihl + 4 {
                        return TunPacketRoute::Drop;
                    }
                    let ips = u64::from_ne_bytes([
                        pkt[12], pkt[13], pkt[14], pkt[15], pkt[16], pkt[17], pkt[18], pkt[19],
                    ]);
                    let ports = u32::from_ne_bytes([
                        pkt[ihl],
                        pkt[ihl + 1],
                        pkt[ihl + 2],
                        pkt[ihl + 3],
                    ]) as u64;
                    let h = mix_u64(mix_u64(0x9e37_79b9_7f4a_7c15, ips), ports);
                    TunPacketRoute::Tcp((h as usize) % shards)
                }
                17 => TunPacketRoute::Udp,
                _ => TunPacketRoute::Drop,
            }
        }
        6 => {
            if pkt.len() < 40 {
                return TunPacketRoute::Drop;
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            if 40 + payload_len > pkt.len() {
                return TunPacketRoute::Drop;
            }
            if pkt[24] == 0xff {
                return TunPacketRoute::Drop;
            }
            match pkt[6] {
                6 => {
                    if 40 + payload_len < 44 {
                        return TunPacketRoute::Drop;
                    }
                    let mut h = 0x9e37_79b9_7f4a_7c15u64;
                    for chunk in pkt[8..40].chunks_exact(8) {
                        let w = u64::from_ne_bytes([
                            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6],
                            chunk[7],
                        ]);
                        h = mix_u64(h, w);
                    }
                    let ports = u32::from_ne_bytes([pkt[40], pkt[41], pkt[42], pkt[43]]) as u64;
                    h = mix_u64(h, ports);
                    TunPacketRoute::Tcp((h as usize) % shards)
                }
                17 => TunPacketRoute::Udp,
                _ => TunPacketRoute::Drop,
            }
        }
        _ => TunPacketRoute::Drop,
    }
}

// ==================== smoltcp virtual L3 Device ====================

struct VirtualIpDevice {
    mtu: Arc<AtomicU32>,
    rx_queue: VecDeque<Vec<u8>>,
    rx_recycle: Vec<Vec<u8>>,
    tx_sink: TunTxSink,
    tx_queue: VecDeque<Vec<u8>>,
    tx_pool: Vec<Vec<u8>>,
    scratch_tx: Vec<u8>,
    skip_rx_checksum: bool,
}

impl VirtualIpDevice {
    fn new(mtu: Arc<AtomicU32>, tx_sink: TunTxSink) -> Self {
        #[cfg(windows)]
        let skip_rx_checksum =
            matches!(tx_sink, TunTxSink::Wintun(_) | TunTxSink::WintunWeak(_));
        #[cfg(not(windows))]
        let skip_rx_checksum = false;

        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(512),
            rx_recycle: Vec::with_capacity(128),
            tx_sink,
            tx_queue: VecDeque::with_capacity(if skip_rx_checksum { 0 } else { 512 }),
            tx_pool: Vec::with_capacity(if skip_rx_checksum { 0 } else { LOCAL_TX_POOL_MAX }),
            scratch_tx: Vec::new(),
            skip_rx_checksum,
        }
    }

    #[inline]
    fn flush_rx_recycle(&mut self, pool: Option<&PacketPool>) {
        if self.rx_recycle.is_empty() {
            return;
        }
        if let Some(p) = pool {
            if self.rx_recycle.len() >= LOCAL_RX_RECYCLE_FLUSH {
                p.push_batch(&mut self.rx_recycle);
            }
        } else {
            self.rx_recycle.clear();
        }
    }
}

struct VirtualRxToken<'a> {
    pkt: Vec<u8>,
    recycle: &'a mut Vec<Vec<u8>>,
}

impl<'a> RxToken for VirtualRxToken<'a> {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let r = f(&self.pkt);
        if self.recycle.len() < 128 && self.pkt.capacity() <= MAX_POOLED_PKT_CAP {
            self.pkt.clear();
            self.recycle.push(self.pkt);
        }
        r
    }
}

struct VirtualTxToken<'a> {
    tx_sink: &'a TunTxSink,
    tx_queue: &'a mut VecDeque<Vec<u8>>,
    tx_pool: &'a mut Vec<Vec<u8>>,
    scratch_tx: &'a mut Vec<u8>,
}

impl<'a> TxToken for VirtualTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        match self.tx_sink {
            #[cfg(windows)]
            TunTxSink::Wintun(session) => session.transmit_in_place(len, self.scratch_tx, f),
            #[cfg(windows)]
            TunTxSink::WintunWeak(weak) => {
                if let Some(session) = weak.upgrade() {
                    session.transmit_in_place(len, self.scratch_tx, f)
                } else {
                    if self.scratch_tx.len() < len {
                        self.scratch_tx.resize(len, 0);
                    }
                    f(&mut self.scratch_tx[..len])
                }
            }
            TunTxSink::Channel(_) => {
                let mut buf = self
                    .tx_pool
                    .pop()
                    .unwrap_or_else(|| Vec::with_capacity(len.max(2048)));
                buf.clear();
                buf.resize(len, 0);
                let r = f(&mut buf);
                self.tx_queue.push_back(buf);
                r
            }
        }
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a> = VirtualRxToken<'a> where Self: 'a;
    type TxToken<'a> = VirtualTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((
            VirtualRxToken {
                pkt,
                recycle: &mut self.rx_recycle,
            },
            VirtualTxToken {
                tx_sink: &self.tx_sink,
                tx_queue: &mut self.tx_queue,
                tx_pool: &mut self.tx_pool,
                scratch_tx: &mut self.scratch_tx,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtualTxToken {
            tx_sink: &self.tx_sink,
            tx_queue: &mut self.tx_queue,
            tx_pool: &mut self.tx_pool,
            scratch_tx: &mut self.scratch_tx,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = (self.mtu.load(Ordering::Relaxed) as usize).clamp(1280, 65535);
        if self.skip_rx_checksum {
            // Local OS tcpip.sys packets arriving via Wintun already carry valid checksums;
            // skip redundant RX checksum verification while still computing all TX checksums.
            caps.checksum.ipv4 = Checksum::Tx;
            caps.checksum.tcp = Checksum::Tx;
            caps.checksum.udp = Checksum::Tx;
        }
        caps
    }
}

// ==================== Channel-backed AsyncRead/AsyncWrite for Tunnel ====================

struct ChannelStream {
    rx: mpsc::Receiver<Bytes>,
    read_buf: Bytes,
    tx: mpsc::Sender<Bytes>,
    tx_waker: Arc<SyncMutex<Option<Waker>>>,
    wake: Arc<Notify>,
    fin_queued: bool,
}

impl AsyncRead for ChannelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.read_buf.is_empty() {
            let n = this.read_buf.len().min(buf.remaining());
            let head = this.read_buf.split_to(n);
            buf.put_slice(&head);
            return Poll::Ready(Ok(()));
        }
        match this.rx.poll_recv(cx) {
            Poll::Ready(Some(mut chunk)) => {
                if chunk.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let n = chunk.len().min(buf.remaining());
                let head = chunk.split_to(n);
                buf.put_slice(&head);
                if !chunk.is_empty() {
                    this.read_buf = chunk;
                }
                this.wake.notify_one();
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
        let this = self.get_mut();
        let chunk_len = data.len().min(TUN_STREAM_CHUNK_BYTES);
        match this.tx.try_send(Bytes::copy_from_slice(&data[..chunk_len])) {
            Ok(()) => {
                this.wake.notify_one();
                Poll::Ready(Ok(chunk_len))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "tun tcp closed")))
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                // Register waker BEFORE re-checking try_send so pump_smoltcp can never miss a wakeup
                *this.tx_waker.lock() = Some(cx.waker().clone());
                this.wake.notify_one();
                match this.tx.try_send(Bytes::copy_from_slice(&data[..chunk_len])) {
                    Ok(()) => {
                        *this.tx_waker.lock() = None;
                        this.wake.notify_one();
                        Poll::Ready(Ok(chunk_len))
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "tun tcp closed")))
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => Poll::Pending,
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.wake.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.fin_queued {
            this.wake.notify_one();
            return Poll::Ready(Ok(()));
        }
        match this.tx.try_send(Bytes::new()) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {
                this.fin_queued = true;
                this.wake.notify_one();
                Poll::Ready(Ok(()))
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                *this.tx_waker.lock() = Some(cx.waker().clone());
                this.wake.notify_one();
                match this.tx.try_send(Bytes::new()) {
                    Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {
                        *this.tx_waker.lock() = None;
                        this.fin_queued = true;
                        this.wake.notify_one();
                        Poll::Ready(Ok(()))
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => Poll::Pending,
                }
            }
        }
    }
}

impl Drop for ChannelStream {
    fn drop(&mut self) {
        self.wake.notify_one();
    }
}

const MAX_UDP_NAT_SESSIONS: usize = 2048;
const MAX_TCP_TUN_CONNECTIONS: usize = 2048;
const TUN_CHANNEL_CAPACITY: usize = 24;
const TUN_STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// MTU-aware asymmetric per-connection `smoltcp` TCP RX/TX ring sizes:
/// - `MTU <= 2000`: TSQ caps per-socket Wintun TX in-flight at `<= 128 KiB`, so TX never needs
///   512 KiB; RX keeps `>= 64 KiB` (> 32 × 1.46 KiB single-pass burst) to prevent burst drops.
/// - `MTU > 2000` (e.g. jumbo 9000): keeps larger RX tiers (`512/256/128 KiB`) paired with
///   bounded `pump_smoltcp` ingress passes to absorb jumbo bursts without zero-window stalls.
#[inline]
pub fn choose_tcp_buf_sizes_for_mtu(active_in_shard: usize, mtu: u32) -> (usize, usize) {
    if mtu <= 2000 {
        if active_in_shard < 8 {
            (256 * 1024, 128 * 1024)
        } else if active_in_shard < 24 {
            (128 * 1024, 64 * 1024)
        } else {
            (64 * 1024, 64 * 1024)
        }
    } else if active_in_shard < 8 {
        (512 * 1024, 256 * 1024)
    } else if active_in_shard < 24 {
        (256 * 1024, 128 * 1024)
    } else {
        (128 * 1024, 64 * 1024)
    }
}

/// Default `MTU 1500` adaptive per-connection `smoltcp` TCP RX/TX ring sizes.
#[inline]
pub fn choose_tcp_buf_sizes(active_in_shard: usize) -> (usize, usize) {
    choose_tcp_buf_sizes_for_mtu(active_in_shard, 1500)
}

pub(crate) fn is_unroutable_tun_src(ip: IpAddr) -> bool {
    ip.is_multicast() || ip.is_unspecified() || ip.is_loopback()
}

pub(crate) fn is_multicast_or_broadcast(ip: IpAddr) -> bool {
    if ip.is_multicast() || ip.is_unspecified() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn is_unroutable_tun_dst(ip: IpAddr, tun_v4_bcast: Option<Ipv4Addr>) -> bool {
    if is_multicast_or_broadcast(ip) {
        return true;
    }
    match (ip, tun_v4_bcast) {
        (IpAddr::V4(v4), Some(bcast)) => v4 == bcast,
        _ => false,
    }
}

fn is_tun_self_ip(ip: IpAddr, tun_v4: Option<Ipv4Addr>, tun_v6: Option<Ipv6Addr>) -> bool {
    match ip {
        IpAddr::V4(v4) => tun_v4 == Some(v4),
        IpAddr::V6(v6) => tun_v6 == Some(v6),
    }
}

struct TcpBridge {
    handle: SocketHandle,
    key: (SocketAddr, SocketAddr),
    to_app_tx: Option<mpsc::Sender<Bytes>>,
    from_app_rx: mpsc::Receiver<Bytes>,
    tx_waker: Arc<SyncMutex<Option<Waker>>>,
    pending_tx: Bytes,
    app_closed_tx: bool,
    sent_any_tx: bool,
    closing_since: Option<Instant>,
    created_at: Instant,
}

struct UdpNatEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_active_ms: Arc<AtomicU64>,
}

fn build_smoltcp_interface(device: &mut VirtualIpDevice, now: SmolInstant) -> Interface {
    let mut smol_cfg = SmolConfig::new(HardwareAddress::Ip);
    smol_cfg.random_seed = rand::random::<u64>();
    let mut iface = Interface::new(smol_cfg, device, now);
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(0, 0, 0, 1), 0));
        let _ = addrs.push(IpCidr::new(
            IpAddress::v6(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2),
            0,
        ));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2));
    iface
}

#[inline]
fn refresh_iface_if_mtu_changed<F: Fn() -> SmolInstant>(
    tunnel: &Tunnel,
    applied_mtu: &mut u32,
    device: &mut VirtualIpDevice,
    iface: &mut Interface,
    now_smol: &F,
) {
    let cur_mtu = tunnel.tun_mtu.load(Ordering::Relaxed);
    if cur_mtu != *applied_mtu {
        *applied_mtu = cur_mtu;
        *iface = build_smoltcp_interface(device, now_smol());
    }
}

fn parse_tun_self_ips(
    tun_cfg: &TunConfig,
) -> (Option<Ipv4Addr>, Option<Ipv4Addr>, Option<Ipv6Addr>) {
    let mut tun_v4 = None;
    let mut tun_v4_bcast = None;
    if let Some(s) = tun_cfg.inet4_address.first() {
        if let Ok(net) = s.parse::<ipnet::Ipv4Net>() {
            tun_v4 = Some(net.addr());
            if net.prefix_len() <= 30 {
                tun_v4_bcast = Some(net.broadcast());
            }
        } else if let Ok(ip) = s.parse::<Ipv4Addr>() {
            tun_v4 = Some(ip);
        }
    }
    let tun_v6 = tun_cfg.inet6_address.first().and_then(|s| {
        s.parse::<ipnet::Ipv6Net>()
            .ok()
            .map(|n| n.addr())
            .or_else(|| s.parse().ok())
    });
    (tun_v4, tun_v4_bcast, tun_v6)
}

enum InboundRx {
    Single(mpsc::Receiver<Vec<u8>>),
    Batched(mpsc::Receiver<Vec<Vec<u8>>>),
}

/// Runs the pure-Rust L3 TUN stack (UDP fast-path + `dns-hijack` + `smoltcp` transparent TCP)
/// over async L3 packet channels. Independently testable in memory without Wintun or Admin rights.
pub async fn run_tun_stack(
    tun_cfg: TunConfig,
    tunnel: Arc<Tunnel>,
    inbound_rx: mpsc::Receiver<Vec<u8>>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    shutdown: CancellationToken,
) {
    run_stack_loop(
        tun_cfg,
        tunnel,
        InboundRx::Single(inbound_rx),
        TunTxSink::Channel(outbound_tx),
        None,
        true,
        true,
        shutdown,
    )
    .await;
}

/// Runs an independent pure-Rust `smoltcp` TCP shard worker over a pooled RX channel and direct
/// `TunTxSink` (zero-copy direct writes into Wintun on Windows). Multiple shards execute in parallel
/// across CPU cores with zero cross-shard lock contention.
pub async fn run_tcp_shard(
    tun_cfg: TunConfig,
    tunnel: Arc<Tunnel>,
    inbound_rx: mpsc::Receiver<Vec<u8>>,
    tx_sink: TunTxSink,
    rx_pool: Arc<PacketPool>,
    shutdown: CancellationToken,
) {
    run_stack_loop(
        tun_cfg,
        tunnel,
        InboundRx::Single(inbound_rx),
        tx_sink,
        Some(rx_pool),
        false,
        false,
        shutdown,
    )
    .await;
}

/// Batched variant of `run_tcp_shard` driven by the Wintun RX reader thread using micro-batches
/// (`Vec<Vec<u8>>`) to slash cross-thread channel atomic operations and Tokio task wakeups by 10–24x
/// under high-PPS (MTU 1500) traffic.
pub async fn run_tcp_shard_batched(
    tun_cfg: TunConfig,
    tunnel: Arc<Tunnel>,
    inbound_rx: mpsc::Receiver<Vec<Vec<u8>>>,
    tx_sink: TunTxSink,
    rx_pool: Arc<PacketPool>,
    shutdown: CancellationToken,
) {
    run_stack_loop(
        tun_cfg,
        tunnel,
        InboundRx::Batched(inbound_rx),
        tx_sink,
        Some(rx_pool),
        false,
        false,
        shutdown,
    )
    .await;
}

/// Runs the dedicated pure-Rust UDP fast-path + `dns-hijack` worker completely decoupled from TCP
/// `smoltcp` shards so DNS queries and UDP flows never queue behind bulk TCP downloads.
pub async fn run_udp_worker(
    tun_cfg: TunConfig,
    tunnel: Arc<Tunnel>,
    mut inbound_rx: mpsc::Receiver<Vec<u8>>,
    tx_sink: TunTxSink,
    rx_pool: Arc<PacketPool>,
    shutdown: CancellationToken,
) {
    let (tun_v4, tun_v4_bcast, tun_v6) = parse_tun_self_ips(&tun_cfg);
    let hijack = DnsHijackMatcher::from_config(&tun_cfg.dns_hijack);
    let dns_sem = Arc::new(Semaphore::new(256));
    let mut udp_nat: HashMap<(SocketAddr, SocketAddr), UdpNatEntry> = HashMap::new();
    let mut cleanup_tick = tokio::time::interval(Duration::from_secs(10));
    let mut local_recycle: Vec<Vec<u8>> = Vec::with_capacity(64);

    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            pkt_opt = inbound_rx.recv() => {
                let Some(pkt) = pkt_opt else { break; };
                handle_udp_packet_raw(&pkt, &hijack, tun_v4, tun_v4_bcast, tun_v6, &dns_sem, &tunnel, &tx_sink, &mut udp_nat);
                if local_recycle.len() < 64 && pkt.capacity() <= MAX_POOLED_PKT_CAP {
                    local_recycle.push(pkt);
                }
                for _ in 0..256 {
                    match inbound_rx.try_recv() {
                        Ok(more) => {
                            handle_udp_packet_raw(&more, &hijack, tun_v4, tun_v4_bcast, tun_v6, &dns_sem, &tunnel, &tx_sink, &mut udp_nat);
                            if local_recycle.len() < 64 && more.capacity() <= MAX_POOLED_PKT_CAP {
                                local_recycle.push(more);
                            }
                        }
                        Err(_) => break,
                    }
                }
                if local_recycle.len() >= LOCAL_RX_RECYCLE_FLUSH {
                    rx_pool.push_batch(&mut local_recycle);
                }
            }
            _ = cleanup_tick.tick() => {
                let now_ms = stack_mono_ms();
                udp_nat.retain(|_, v| {
                    !v.tx.is_closed()
                        && now_ms.saturating_sub(v.last_active_ms.load(Ordering::Relaxed)) < 60_000
                });
                if !local_recycle.is_empty() {
                    rx_pool.push_batch(&mut local_recycle);
                }
            }
        }
    }
    if !local_recycle.is_empty() {
        rx_pool.push_batch(&mut local_recycle);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_stack_loop(
    tun_cfg: TunConfig,
    tunnel: Arc<Tunnel>,
    mut inbound_rx: InboundRx,
    tx_sink: TunTxSink,
    rx_pool: Option<Arc<PacketPool>>,
    handle_udp: bool,
    exclusive_waker: bool,
    shutdown: CancellationToken,
) {
    let init_mtu = crate::config::normalize_tun_mtu(tun_cfg.mtu);
    tunnel.tun_mtu.store(init_mtu, Ordering::Release);
    tunnel.config.write().tun.mtu = init_mtu;

    let (tun_v4, tun_v4_bcast, tun_v6) = parse_tun_self_ips(&tun_cfg);
    let hijack = DnsHijackMatcher::from_config(&tun_cfg.dns_hijack);
    let dns_sem = Arc::new(Semaphore::new(256));
    let mut device = VirtualIpDevice::new(tunnel.tun_mtu.clone(), tx_sink.clone());

    let start = Instant::now();
    let now_smol = || SmolInstant::from_millis(start.elapsed().as_millis() as i64);

    let mut applied_mtu = init_mtu;
    let mut iface = build_smoltcp_interface(&mut device, now_smol());

    let mut sockets = SocketSet::new(Vec::new());
    let mut tcp_bridges: Vec<TcpBridge> = Vec::new();
    let mut active_tcp_keys: HashMap<(SocketAddr, SocketAddr), SocketHandle> = HashMap::new();
    let mut udp_nat: HashMap<(SocketAddr, SocketAddr), UdpNatEntry> = HashMap::new();

    let stream_notify = Arc::new(Notify::new());
    let (wake_tx, mut wake_rx) = mpsc::unbounded_channel::<()>();
    if exclusive_waker {
        tunnel.set_tun_stack_waker(Some(wake_tx.clone()));
    } else {
        tunnel.add_tun_stack_waker(wake_tx.clone());
    }
    let mut cleanup_tick = tokio::time::interval(Duration::from_secs(10));

    // Single pinned reusable Sleep to avoid registering/canceling a Tokio timer wheel entry
    // on every packet iteration (cuts timer churn from ~200k/s to ~20/s).
    let mut sleep_deadline = tokio::time::Instant::now() + Duration::from_millis(50);
    let poll_sleep = tokio::time::sleep_until(sleep_deadline);
    tokio::pin!(poll_sleep);
    let mut busy_iters: u32 = 0;

    loop {
        refresh_iface_if_mtu_changed(&tunnel, &mut applied_mtu, &mut device, &mut iface, &now_smol);

        // If `device.rx_queue` still has unconsumed packets from a prior bounded pass, pump
        // immediately rather than sleeping on `poll_sleep`!
        let mut woke_from_idle = false;
        if device.rx_queue.is_empty() {
            let smol_now = now_smol();
            let idle_poll_ms = if tcp_bridges.is_empty() { 1000 } else { 50 };
            let next_poll_ms = iface
                .poll_delay(smol_now, &sockets)
                .map(|d| d.total_millis().clamp(1, idle_poll_ms))
                .unwrap_or(idle_poll_ms);

            let now_tokio = tokio::time::Instant::now();
            let target_deadline = now_tokio + Duration::from_millis(next_poll_ms);
            if target_deadline < sleep_deadline || sleep_deadline <= now_tokio {
                sleep_deadline = target_deadline;
                poll_sleep.as_mut().reset(sleep_deadline);
            }

            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                pkt_batch = async {
                    match &mut inbound_rx {
                        InboundRx::Single(rx) => rx.recv().await.map(|p| (Some(p), None)),
                        InboundRx::Batched(rx) => rx.recv().await.map(|b| (None, Some(b))),
                    }
                } => {
                    let Some((single_opt, batch_opt)) = pkt_batch else { break; };
                    refresh_iface_if_mtu_changed(&tunnel, &mut applied_mtu, &mut device, &mut iface, &now_smol);
                    let mut ingested = 0usize;
                    if let Some(pkt) = single_opt {
                        handle_inbound_packet(
                            pkt,
                            handle_udp,
                            &hijack,
                            tun_v4,
                            tun_v4_bcast,
                            tun_v6,
                            &dns_sem,
                            &shutdown,
                            &tunnel,
                            &tx_sink,
                            rx_pool.as_deref(),
                            &mut device,
                            &mut iface,
                            &mut sockets,
                            &mut tcp_bridges,
                            &mut active_tcp_keys,
                            &mut udp_nat,
                            &stream_notify,
                            &now_smol,
                        );
                        ingested += 1;
                    }
                    if let Some(batch) = batch_opt {
                        for pkt in batch {
                            handle_inbound_packet(
                                pkt,
                                handle_udp,
                                &hijack,
                                tun_v4,
                                tun_v4_bcast,
                                tun_v6,
                                &dns_sem,
                                &shutdown,
                                &tunnel,
                                &tx_sink,
                                rx_pool.as_deref(),
                                &mut device,
                                &mut iface,
                                &mut sockets,
                                &mut tcp_bridges,
                                &mut active_tcp_keys,
                                &mut udp_nat,
                                &stream_notify,
                                &now_smol,
                            );
                            ingested += 1;
                        }
                    }
                    // Drain bounded burst (<= 32 packets, or <= 12 when UDP is active) so smoltcp
                    // rx_buffer (512 KiB) never overflows and UDP tasks never starve under MTU 1500 PPS.
                    let max_drain = if tx_sink.is_udp_active() { 12 } else { 32 };
                    match &mut inbound_rx {
                        InboundRx::Single(rx) => {
                            while ingested < max_drain {
                                match rx.try_recv() {
                                    Ok(more) => {
                                        handle_inbound_packet(
                                            more,
                                            handle_udp,
                                            &hijack,
                                            tun_v4,
                                            tun_v4_bcast,
                                            tun_v6,
                                            &dns_sem,
                                            &shutdown,
                                            &tunnel,
                                            &tx_sink,
                                            rx_pool.as_deref(),
                                            &mut device,
                                            &mut iface,
                                            &mut sockets,
                                            &mut tcp_bridges,
                                            &mut active_tcp_keys,
                                            &mut udp_nat,
                                            &stream_notify,
                                            &now_smol,
                                        );
                                        ingested += 1;
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                        InboundRx::Batched(rx) => {
                            while ingested < max_drain {
                                match rx.try_recv() {
                                    Ok(more_batch) => {
                                        for more in more_batch {
                                            handle_inbound_packet(
                                                more,
                                                handle_udp,
                                                &hijack,
                                                tun_v4,
                                                tun_v4_bcast,
                                                tun_v6,
                                                &dns_sem,
                                                &shutdown,
                                                &tunnel,
                                                &tx_sink,
                                                rx_pool.as_deref(),
                                                &mut device,
                                                &mut iface,
                                                &mut sockets,
                                                &mut tcp_bridges,
                                                &mut active_tcp_keys,
                                                &mut udp_nat,
                                                &stream_notify,
                                                &now_smol,
                                            );
                                            ingested += 1;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                }
                _ = stream_notify.notified() => {}
                Some(_) = wake_rx.recv() => {
                    while wake_rx.try_recv().is_ok() {}
                }
                _ = &mut poll_sleep => {
                    sleep_deadline = tokio::time::Instant::now();
                    woke_from_idle = true;
                }
                _ = cleanup_tick.tick() => {
                    woke_from_idle = true;
                    if handle_udp {
                        let now_ms = stack_mono_ms();
                        udp_nat.retain(|_, v| {
                            !v.tx.is_closed()
                                && now_ms.saturating_sub(v.last_active_ms.load(Ordering::Relaxed))
                                    < 60_000
                        });
                    }
                    if let Some(ref pool) = rx_pool {
                        pool.push_batch(&mut device.rx_recycle);
                    }
                }
            }
        } else if shutdown.is_cancelled() {
            break;
        }

        // Apply any pending live MTU switch before pumping smoltcp egress segments
        refresh_iface_if_mtu_changed(&tunnel, &mut applied_mtu, &mut device, &mut iface, &now_smol);

        let udp_hot = tx_sink.is_udp_active();
        // Pump all active TCP bridges and advance smoltcp state machine in split-phase pass
        pump_smoltcp(
            &mut device,
            &mut iface,
            &mut sockets,
            &mut tcp_bridges,
            &mut active_tcp_keys,
            &tx_sink,
            &now_smol,
            applied_mtu,
            udp_hot,
        );
        device.flush_rx_recycle(rx_pool.as_deref());

        if woke_from_idle {
            busy_iters = 0;
        } else {
            busy_iters += 1;
            let yield_threshold = if udp_hot || tx_sink.is_udp_active() { 1 } else { 12 };
            if busy_iters >= yield_threshold {
                busy_iters = 0;
                tokio::task::yield_now().await;
            }
        }
    }

    if let Some(ref pool) = rx_pool {
        pool.push_batch(&mut device.rx_recycle);
    }
    if exclusive_waker {
        tunnel.set_tun_stack_waker(None);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_udp_packet_raw(
    pkt: &[u8],
    hijack: &DnsHijackMatcher,
    tun_v4: Option<Ipv4Addr>,
    tun_v4_bcast: Option<Ipv4Addr>,
    tun_v6: Option<Ipv6Addr>,
    dns_sem: &Arc<Semaphore>,
    tunnel: &Arc<Tunnel>,
    tx_sink: &TunTxSink,
    udp_nat: &mut HashMap<(SocketAddr, SocketAddr), UdpNatEntry>,
) {
    let Some(parsed) = parse_ip_packet(pkt) else {
        return;
    };
    if parsed.proto != 17
        || is_unroutable_tun_src(parsed.src_ip)
        || is_unroutable_tun_dst(parsed.dst_ip, tun_v4_bcast)
    {
        return;
    }
    handle_udp_parsed(pkt, parsed, hijack, tun_v4, tun_v6, dns_sem, tunnel, tx_sink, udp_nat);
}

#[allow(clippy::too_many_arguments)]
fn handle_udp_parsed(
    raw_pkt: &[u8],
    parsed: ParsedIpPacket<'_>,
    hijack: &DnsHijackMatcher,
    tun_v4: Option<Ipv4Addr>,
    tun_v6: Option<Ipv6Addr>,
    dns_sem: &Arc<Semaphore>,
    tunnel: &Arc<Tunnel>,
    tx_sink: &TunTxSink,
    udp_nat: &mut HashMap<(SocketAddr, SocketAddr), UdpNatEntry>,
) {
    if parsed.payload.len() < 8 {
        return;
    }
    let src_port = u16::from_be_bytes([parsed.payload[0], parsed.payload[1]]);
    let dst_port = u16::from_be_bytes([parsed.payload[2], parsed.payload[3]]);
    let udp_len = u16::from_be_bytes([parsed.payload[4], parsed.payload[5]]) as usize;
    if udp_len < 8 || parsed.payload.len() < udp_len {
        return;
    }
    let mut data = parsed.payload[8..udp_len].to_vec();
    let src_addr = SocketAddr::new(parsed.src_ip, src_port);
    let dst_addr = SocketAddr::new(parsed.dst_ip, dst_port);

    if hijack.matches_udp(dst_addr) {
        let Ok(permit) = dns_sem.clone().try_acquire_owned() else {
            return;
        };
        let tun = tunnel.clone();
        let out_sink = tx_sink.for_detached_udp();
        tokio::spawn(async move {
            let _permit = permit;
            if let Ok(resp) = tun.dns.handle_dns_packet(&data).await {
                if let Some(reply_pkt) = build_udp_ip_packet(dst_addr, src_addr, &resp) {
                    let _ = out_sink.send_one(reply_pkt).await;
                }
            }
        });
        return;
    }

    if is_tun_self_ip(parsed.dst_ip, tun_v4, tun_v6) {
        return;
    }

    let key = (src_addr, dst_addr);
    let now_ms = stack_mono_ms();
    if let Some(entry) = udp_nat.get_mut(&key) {
        entry.last_active_ms.store(now_ms, Ordering::Relaxed);
        match entry.tx.try_send(data) {
            Ok(()) => return,
            Err(mpsc::error::TrySendError::Full(_)) => return,
            Err(mpsc::error::TrySendError::Closed(returned)) => {
                data = returned;
                udp_nat.remove(&key);
            }
        }
    }

    // Hard cap NAT table size with idle/LRU eviction so a burst can never exhaust memory or ports
    if udp_nat.len() >= MAX_UDP_NAT_SESSIONS {
        udp_nat.retain(|_, v| {
            !v.tx.is_closed()
                && now_ms.saturating_sub(v.last_active_ms.load(Ordering::Relaxed)) < 15_000
        });
        if udp_nat.len() >= MAX_UDP_NAT_SESSIONS {
            if let Some(oldest_key) = udp_nat
                .iter()
                .min_by_key(|(_, v)| v.last_active_ms.load(Ordering::Relaxed))
                .map(|(k, _)| *k)
            {
                udp_nat.remove(&oldest_key);
            }
        }
    }

    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(16);
    let _ = tx.try_send(data);
    let last_active_ms = Arc::new(AtomicU64::new(now_ms));
    udp_nat.insert(
        key,
        UdpNatEntry {
            tx,
            last_active_ms: last_active_ms.clone(),
        },
    );

    let tun = tunnel.clone();
    let out_sink = tx_sink.for_detached_udp();
    let icmp_quote = raw_pkt[..raw_pkt.len().min(1280)].to_vec();
    tokio::spawn(async move {
        let Some(first_pkt) = rx.recv().await else {
            return;
        };
        let mut meta = Metadata::from_target(
            Network::Udp,
            "tun",
            Some(src_addr),
            TargetAddr::Ip(dst_addr),
        );

        let (dialed, active) = match tun.dial_udp_for_meta(&mut meta, Some(&first_pkt)).await {
            Ok(pair) => pair,
            Err(err) => {
                if err
                    .downcast_ref::<crate::proxy::outbound::direct::UdpRejectedActive>()
                    .is_some()
                {
                    if let Some(icmp_pkt) = build_icmp_port_unreachable_packet(&icmp_quote) {
                        let _ = out_sink.send_one(icmp_pkt).await;
                    }
                }
                return;
            }
        };
        let target = meta.target_addr();
        let sock = dialed.conn;
        if sock.send_to(&first_pkt, &target).await.is_err() {
            tun.connections.unregister(active.id);
            return;
        }
        out_sink.mark_udp_active();
        last_active_ms.store(stack_mono_ms(), Ordering::Relaxed);
        active
            .stats
            .upload
            .fetch_add(first_pkt.len() as u64, std::sync::atomic::Ordering::Relaxed);
        tun.connections.traffic.add_upload(first_pkt.len() as u64);

        let cancel = active.stats.cancel.clone();
        let mut recv_buf = vec![0u8; 65535];
        let mut idle_deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let idle_sleep = tokio::time::sleep_until(idle_deadline);
        tokio::pin!(idle_sleep);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = &mut idle_sleep => break,
                res = rx.recv() => {
                    match res {
                        Some(pkt_data) => {
                            out_sink.mark_udp_active();
                            last_active_ms.store(stack_mono_ms(), Ordering::Relaxed);
                            idle_deadline = tokio::time::Instant::now() + Duration::from_secs(60);
                            idle_sleep.as_mut().reset(idle_deadline);
                            active.stats.upload.fetch_add(pkt_data.len() as u64, std::sync::atomic::Ordering::Relaxed);
                            tun.connections.traffic.add_upload(pkt_data.len() as u64);
                            if sock.send_to(&pkt_data, &target).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                res = sock.recv_from(&mut recv_buf) => {
                    match res {
                        Ok((n, _from)) => {
                            out_sink.mark_udp_active();
                            last_active_ms.store(stack_mono_ms(), Ordering::Relaxed);
                            idle_deadline = tokio::time::Instant::now() + Duration::from_secs(60);
                            idle_sleep.as_mut().reset(idle_deadline);
                            let resp_bytes = &recv_buf[..n];
                            active.stats.download.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                            tun.connections.traffic.add_download(n as u64);
                            if let Some(reply_pkt) = build_udp_ip_packet(dst_addr, src_addr, resp_bytes) {
                                if !out_sink.send_one(reply_pkt).await {
                                    break;
                                }
                            }
                        }
                        Err(err) => {
                            let is_transient = err
                                .downcast_ref::<std::io::Error>()
                                .map(|ioe| {
                                    ioe.kind() == std::io::ErrorKind::ConnectionReset
                                        || ioe.raw_os_error() == Some(10054)
                                        || ioe.raw_os_error() == Some(10040)
                                })
                                .unwrap_or(false);
                            if is_transient {
                                continue;
                            }
                            break;
                        }
                    }
                }
            }
        }
        tun.connections.unregister(active.id);
    });
}

#[allow(clippy::too_many_arguments)]
fn handle_inbound_packet<F: Fn() -> SmolInstant>(
    pkt: Vec<u8>,
    handle_udp: bool,
    hijack: &DnsHijackMatcher,
    tun_v4: Option<Ipv4Addr>,
    tun_v4_bcast: Option<Ipv4Addr>,
    tun_v6: Option<Ipv6Addr>,
    dns_sem: &Arc<Semaphore>,
    shutdown: &CancellationToken,
    tunnel: &Arc<Tunnel>,
    tx_sink: &TunTxSink,
    rx_pool: Option<&PacketPool>,
    device: &mut VirtualIpDevice,
    iface: &mut Interface,
    sockets: &mut SocketSet<'_>,
    tcp_bridges: &mut Vec<TcpBridge>,
    active_tcp_keys: &mut HashMap<(SocketAddr, SocketAddr), SocketHandle>,
    udp_nat: &mut HashMap<(SocketAddr, SocketAddr), UdpNatEntry>,
    stream_notify: &Arc<Notify>,
    now_smol: &F,
) {
    let Some(parsed) = parse_ip_packet(&pkt) else {
        if let Some(p) = rx_pool {
            p.recycle_one(pkt);
        }
        return;
    };
    // Drop multicast (mDNS/SSDP/LLMNR), broadcast, subnet broadcast, link-local, loopback, and unspecified packets
    if is_unroutable_tun_src(parsed.src_ip) || is_unroutable_tun_dst(parsed.dst_ip, tun_v4_bcast) {
        if let Some(p) = rx_pool {
            p.recycle_one(pkt);
        }
        return;
    }

    match parsed.proto {
        // UDP fast-path (handled inline in run_tun_stack compatibility mode)
        17 if handle_udp => {
            handle_udp_parsed(&pkt, parsed, hijack, tun_v4, tun_v6, dns_sem, tunnel, tx_sink, udp_nat);
            if let Some(p) = rx_pool {
                p.recycle_one(pkt);
            }
        }

        // TCP via smoltcp transparent stack
        6 => {
            if parsed.payload.len() < 20 {
                if let Some(p) = rx_pool {
                    p.recycle_one(pkt);
                }
                return;
            }
            let data_off = ((parsed.payload[12] >> 4) as usize) * 4;
            if data_off < 20 || data_off > parsed.payload.len() {
                if let Some(p) = rx_pool {
                    p.recycle_one(pkt);
                }
                return;
            }
            let src_port = u16::from_be_bytes([parsed.payload[0], parsed.payload[1]]);
            let dst_port = u16::from_be_bytes([parsed.payload[2], parsed.payload[3]]);
            let flags = parsed.payload[13];
            // Strict SYN-only: SYN=1, FIN=0, RST=0, ACK=0 (`0x17 = ACK|RST|SYN|FIN`).
            let is_syn_only = (flags & 0x17) == 0x02;
            let src_addr = SocketAddr::new(parsed.src_ip, src_port);
            let dst_addr = SocketAddr::new(parsed.dst_ip, dst_port);
            let key = (src_addr, dst_addr);

            if is_tun_self_ip(parsed.dst_ip, tun_v4, tun_v6) && !hijack.matches_tcp(dst_addr) {
                if let Some(p) = rx_pool {
                    p.recycle_one(pkt);
                }
                return;
            }

            // If a fresh SYN arrives for a 4-tuple whose previous smoltcp socket is already in
            // TimeWait/Closed, reclaim the stale bridge immediately so rapid port reuse never stalls.
            if is_syn_only {
                if let Some(&old_handle) = active_tcp_keys.get(&key) {
                    let old_state = sockets.get::<TcpSocket>(old_handle).state();
                    if matches!(old_state, TcpState::TimeWait | TcpState::Closed) {
                        if let Some(pos) = tcp_bridges.iter().position(|b| b.handle == old_handle) {
                            let br = tcp_bridges.swap_remove(pos);
                            let waker = br.tx_waker.lock().take();
                            if let Some(w) = waker {
                                w.wake();
                            }
                        }
                        active_tcp_keys.remove(&key);
                        sockets.remove(old_handle);
                    }
                }
            }

            let mut created_handle: Option<SocketHandle> = None;
            if is_syn_only && !active_tcp_keys.contains_key(&key) {
                if tcp_bridges.len() >= MAX_TCP_TUN_CONNECTIONS {
                    if let Some(p) = rx_pool {
                        p.recycle_one(pkt);
                    }
                    return;
                }
                let cur_mtu = tunnel.tun_mtu.load(Ordering::Relaxed);
                let (rx_bytes, tx_bytes) =
                    choose_tcp_buf_sizes_for_mtu(tcp_bridges.len(), cur_mtu);
                let rx_buf = TcpSocketBuffer::new(vec![0u8; rx_bytes]);
                let tx_buf = TcpSocketBuffer::new(vec![0u8; tx_bytes]);
                let mut sock = TcpSocket::new(rx_buf, tx_buf);
                sock.set_nagle_enabled(false);
                sock.set_ack_delay(None);
                let listen_ip = match dst_addr.ip() {
                    IpAddr::V4(v4) => IpAddress::Ipv4(v4),
                    IpAddr::V6(v6) => IpAddress::Ipv6(v6),
                };
                if sock
                    .listen(IpListenEndpoint {
                        addr: Some(listen_ip),
                        port: dst_addr.port(),
                    })
                    .is_ok()
                {
                    let handle = sockets.add(sock);
                    let (to_app_tx, to_app_rx) = mpsc::channel::<Bytes>(TUN_CHANNEL_CAPACITY);
                    let (from_app_tx, from_app_rx) = mpsc::channel::<Bytes>(TUN_CHANNEL_CAPACITY);
                    let tx_waker = Arc::new(SyncMutex::new(None));
                    active_tcp_keys.insert(key, handle);
                    tcp_bridges.push(TcpBridge {
                        handle,
                        key,
                        to_app_tx: Some(to_app_tx),
                        from_app_rx,
                        tx_waker: tx_waker.clone(),
                        pending_tx: Bytes::new(),
                        app_closed_tx: false,
                        sent_any_tx: false,
                        closing_since: None,
                        created_at: Instant::now(),
                    });

                    let app_stream = ChannelStream {
                        rx: to_app_rx,
                        read_buf: Bytes::new(),
                        tx: from_app_tx,
                        tx_waker,
                        wake: stream_notify.clone(),
                        fin_queued: false,
                    };

                    let tun = tunnel.clone();
                    let sd = shutdown.clone();
                    let is_tcp_dns = hijack.matches_tcp(dst_addr);
                    tokio::spawn(async move {
                        if is_tcp_dns {
                            let _ = handle_tcp_dns_hijack(app_stream, tun, sd).await;
                        } else {
                            let meta = Metadata::from_target(
                                Network::Tcp,
                                "tun",
                                Some(src_addr),
                                TargetAddr::Ip(dst_addr),
                            );
                            let _ = tun.handle_tcp_stream(Box::new(app_stream), meta).await;
                        }
                    });
                    created_handle = Some(handle);
                }
            }

            device.rx_queue.push_back(pkt);
            // Only flush immediately when a brand-new Listen socket was created so it locks onto
            // `src_addr` (SynReceived) before any subsequent SYN to the same dst_addr arrives.
            if let Some(new_handle) = created_handle {
                let _ = iface.poll(now_smol(), device, sockets);
                drain_device_tx(device, tx_sink);
                // If smoltcp rejected the SYN (e.g. bad checksum or invalid options), the socket
                // remains in `Listen`; immediately reclaim it instead of leaking for 15s.
                if sockets.get::<TcpSocket>(new_handle).state() == TcpState::Listen {
                    if let Some(pos) = tcp_bridges.iter().position(|b| b.handle == new_handle) {
                        let br = tcp_bridges.swap_remove(pos);
                        if let Some(w) = br.tx_waker.lock().take() {
                            w.wake();
                        }
                        active_tcp_keys.remove(&br.key);
                    }
                    sockets.remove(new_handle);
                }
            }
        }

        _ => {
            if let Some(p) = rx_pool {
                p.recycle_one(pkt);
            }
        }
    }
}

/// Linux-TSQ-style per-socket in-flight TX byte limit for Wintun's FIFO TX ring:
/// `smoltcp` defaults to unlimited cwnd and can otherwise dump `4 × 512 KiB = 2 MiB` straight into
/// the Wintun kernel FIFO ring (~9.5 ms standing queue at MTU 1500 ahead of UDP replies). Bounding
/// `sock.send_queue()` to local Wintun BDP keeps TCP at full speed while slashing UDP latency < 1 ms.
#[inline]
fn compute_max_inflight_tx(tx_sink: &TunTxSink, mtu: u32, udp_hot: bool) -> usize {
    if matches!(tx_sink, TunTxSink::Channel(_)) {
        return usize::MAX;
    }
    if udp_hot {
        64 * 1024
    } else if mtu <= 2000 {
        128 * 1024
    } else {
        512 * 1024
    }
}

#[allow(clippy::too_many_arguments)]
fn pump_smoltcp<F: Fn() -> SmolInstant>(
    device: &mut VirtualIpDevice,
    iface: &mut Interface,
    sockets: &mut SocketSet<'_>,
    tcp_bridges: &mut Vec<TcpBridge>,
    active_tcp_keys: &mut HashMap<(SocketAddr, SocketAddr), SocketHandle>,
    tx_sink: &TunTxSink,
    now_smol: &F,
    applied_mtu: u32,
    udp_hot: bool,
) {
    let max_passes = if udp_hot { 2 } else { 8 };
    let max_ingress = if applied_mtu > 2000 && tcp_bridges.len() >= 8 {
        12
    } else if udp_hot {
        16
    } else {
        32
    };
    let max_inflight_tx = compute_max_inflight_tx(tx_sink, applied_mtu, udp_hot);
    let mut any_activity = true;
    for _ in 0..max_passes {
        if !any_activity && device.rx_queue.is_empty() {
            break;
        }
        any_activity = false;
        let now = now_smol();

        // Phase 1 (Ingress only): ingest up to 32 packets (16 when UDP active) into smoltcp
        // rx_buffers WITHOUT sending premature ACKs before we drain bytes out to the app channel!
        for _ in 0..max_ingress {
            match iface.poll_ingress_single(now, device, sockets) {
                PollIngressSingleResult::None => break,
                PollIngressSingleResult::PacketProcessed
                | PollIngressSingleResult::SocketStateChanged => {
                    any_activity = true;
                }
            }
        }

        // Phase 2 (Drain RX -> App & Fill App -> TX): fully drain rx_buffer via `while` loop
        // so the subsequent `poll_egress` advertises a wide-open 512 KiB receive window!
        let mut i = 0;
        while i < tcp_bridges.len() {
            let remove = {
                let br = &mut tcp_bridges[i];
                let sock = sockets.get_mut::<TcpSocket>(br.handle);

                // 1. Read ALL ready bytes from smoltcp -> app channel (backpressured by channel capacity)
                while sock.can_recv() {
                    if br.to_app_tx.as_ref().is_some_and(|tx| tx.is_closed()) {
                        br.to_app_tx = None;
                        break;
                    }
                    let Some(ref tx) = br.to_app_tx else {
                        break;
                    };
                    let Ok(permit) = tx.try_reserve() else {
                        break;
                    };
                    let mut chunk = Bytes::new();
                    let _ = sock.recv(|data| {
                        let n = data.len().min(TUN_STREAM_CHUNK_BYTES);
                        chunk = Bytes::copy_from_slice(&data[..n]);
                        (n, ())
                    });
                    if chunk.is_empty() {
                        break;
                    }
                    permit.send(chunk);
                    if br.closing_since.is_some() && sock.state() != TcpState::TimeWait {
                        br.closing_since = Some(Instant::now());
                    }
                    any_activity = true;
                }

                // 2. Write from app channel -> smoltcp (bounded by TSQ `max_inflight_tx` so
                //    Wintun's FIFO TX ring never accumulates multi-millisecond bufferbloat ahead of UDP)
                while sock.can_send() {
                    if br.pending_tx.is_empty() {
                        if sock.send_queue() >= max_inflight_tx {
                            break;
                        }
                        match br.from_app_rx.try_recv() {
                            Ok(bytes) => {
                                if let Some(w) = br.tx_waker.lock().take() {
                                    w.wake();
                                }
                                if bytes.is_empty() {
                                    br.app_closed_tx = true;
                                    br.closing_since.get_or_insert_with(Instant::now);
                                    sock.close();
                                    any_activity = true;
                                    break;
                                }
                                br.pending_tx = bytes;
                            }
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                br.app_closed_tx = true;
                                br.closing_since.get_or_insert_with(Instant::now);
                                if !br.sent_any_tx {
                                    // Outbound dial failed/rejected before sending data: send RST and free buffers immediately
                                    sock.abort();
                                } else {
                                    sock.close();
                                }
                                any_activity = true;
                                break;
                            }
                        }
                    }
                    let budget = max_inflight_tx.saturating_sub(sock.send_queue());
                    if budget == 0 {
                        break;
                    }
                    let step_len = br.pending_tx.len().min(budget);
                    match sock.send_slice(&br.pending_tx[..step_len]) {
                        Ok(n) if n > 0 => {
                            br.sent_any_tx = true;
                            let _ = br.pending_tx.split_to(n);
                            if br.closing_since.is_some() && sock.state() != TcpState::TimeWait {
                                br.closing_since = Some(Instant::now());
                            }
                            any_activity = true;
                        }
                        _ => break,
                    }
                }

                // Also detect a dropped ChannelStream when `!sock.can_send()` (e.g. SynReceived or
                // zero-window peer), strictly AFTER all buffered app TX bytes have been drained.
                if !br.app_closed_tx
                    && br.pending_tx.is_empty()
                    && br.from_app_rx.is_closed()
                    && br.from_app_rx.is_empty()
                {
                    br.app_closed_tx = true;
                    br.closing_since.get_or_insert_with(Instant::now);
                    if !br.sent_any_tx {
                        sock.abort();
                    } else {
                        sock.close();
                    }
                    any_activity = true;
                }

                // 3. Detect remote FIN / half-close and immediately propagate EOF to app reader
                // Note: must NOT trigger in Listen / SynSent / SynReceived where may_recv() is also false!
                let state = sock.state();
                let peer_closed_rx = matches!(
                    state,
                    TcpState::CloseWait
                        | TcpState::LastAck
                        | TcpState::Closing
                        | TcpState::TimeWait
                        | TcpState::Closed
                );
                if peer_closed_rx && !sock.can_recv() && br.to_app_tx.is_some() {
                    br.to_app_tx = None;
                    any_activity = true;
                }
                if state == TcpState::CloseWait && br.app_closed_tx {
                    br.closing_since.get_or_insert_with(Instant::now);
                    sock.close();
                }

                // Reclaim TimeWait quickly (local TUN needs no 60s MSL) and bound stuck FIN/wedged states
                let app_fully_gone = br.app_closed_tx
                    && (br.to_app_tx.is_none()
                        || br.to_app_tx.as_ref().is_some_and(|t| t.is_closed()));
                if matches!(
                    state,
                    TcpState::TimeWait
                        | TcpState::FinWait1
                        | TcpState::FinWait2
                        | TcpState::Closing
                        | TcpState::LastAck
                ) || app_fully_gone
                {
                    let since = *br.closing_since.get_or_insert_with(Instant::now);
                    let max_wait = if state == TcpState::TimeWait {
                        Duration::from_secs(2)
                    } else {
                        Duration::from_secs(10)
                    };
                    if since.elapsed() > max_wait {
                        sock.abort();
                    }
                }

                let stale_half_open = matches!(state, TcpState::Listen | TcpState::SynReceived)
                    && br.created_at.elapsed() > Duration::from_secs(15);

                sock.state() == TcpState::Closed || stale_half_open
            };

            if remove {
                let br = tcp_bridges.swap_remove(i);
                let waker = br.tx_waker.lock().take();
                if let Some(w) = waker {
                    w.wake();
                }
                active_tcp_keys.remove(&br.key);
                sockets.remove(br.handle);
                any_activity = true;
            } else {
                i += 1;
            }
        }

        // Phase 3 (Egress only): emit coalesced ACK (with full open window!) + all queued TX data
        let _ = iface.poll_egress(now_smol(), device, sockets);
        drain_device_tx(device, tx_sink);
    }
}

fn drain_device_tx(device: &mut VirtualIpDevice, tx_sink: &TunTxSink) {
    if device.tx_queue.is_empty() {
        return;
    }
    match tx_sink {
        TunTxSink::Channel(outbound_tx) => {
            while let Some(pkt) = device.tx_queue.pop_front() {
                let _ = outbound_tx.try_send(pkt);
            }
        }
        #[cfg(windows)]
        TunTxSink::Wintun(session) => {
            session.send_packets_batch(&mut device.tx_queue, &mut device.tx_pool, LOCAL_TX_POOL_MAX);
        }
        #[cfg(windows)]
        TunTxSink::WintunWeak(weak) => {
            if let Some(session) = weak.upgrade() {
                session.send_packets_batch(&mut device.tx_queue, &mut device.tx_pool, LOCAL_TX_POOL_MAX);
            } else {
                device.tx_queue.clear();
            }
        }
    }
}

pub(crate) async fn handle_tcp_dns_hijack<S>(
    mut stream: S,
    tunnel: Arc<Tunnel>,
    shutdown: CancellationToken,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let mut len_buf = [0u8; 2];
        let rd_len = tokio::select! {
            _ = shutdown.cancelled() => break,
            r = tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut len_buf)) => r,
        };
        if !matches!(rd_len, Ok(Ok(_))) {
            break;
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 || len > 4096 {
            break;
        }
        let mut query = vec![0u8; len];
        let rd_body = tokio::select! {
            _ = shutdown.cancelled() => break,
            r = tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut query)) => r,
        };
        if !matches!(rd_body, Ok(Ok(_))) {
            break;
        }
        let resp = tunnel.dns.handle_dns_packet(&query).await?;
        if resp.len() > u16::MAX as usize {
            break;
        }
        let mut frame = Vec::with_capacity(2 + resp.len());
        frame.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        frame.extend_from_slice(&resp);
        if tokio::time::timeout(Duration::from_secs(10), stream.write_all(&frame))
            .await
            .is_err()
        {
            break;
        }
        let _ = tokio::time::timeout(Duration::from_secs(10), stream.flush()).await;
    }
    Ok(())
}

/// Keeps `TargetAddr` imported cleanly in case future cone-NAT rewrites reference it.
#[allow(dead_code)]
fn _use_target_addr(_: TargetAddr) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RawConfig;

    #[test]
    fn icmp_port_unreachable_ipv4_and_ipv6_have_valid_headers_and_checksums() {
        let v4_udp = build_udp_ip_packet(
            "198.18.0.1:54321".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
            b"quic-initial-payload",
        )
        .unwrap();
        let icmp4 = build_icmp_port_unreachable_packet(&v4_udp).unwrap();
        assert_eq!(icmp4[0] >> 4, 4);
        assert_eq!(icmp4[9], 1); // ICMPv4
        assert_eq!(&icmp4[12..16], &[1, 1, 1, 1]);
        assert_eq!(&icmp4[16..20], &[198, 18, 0, 1]);
        assert_eq!(internet_checksum(0, &icmp4[0..20]), 0);
        assert_eq!(icmp4[20], 3); // Destination Unreachable
        assert_eq!(icmp4[21], 3); // Port Unreachable
        assert_eq!(internet_checksum(0, &icmp4[20..]), 0);
        assert_eq!(&icmp4[28..], v4_udp.as_slice());
        // Never send ICMP in response to ICMP
        assert!(build_icmp_port_unreachable_packet(&icmp4).is_none());

        let v6_udp = build_udp_ip_packet(
            "[fdfe:dcba:9876::1]:54321".parse().unwrap(),
            "[2606:4700:4700::1111]:443".parse().unwrap(),
            b"quic-v6-initial",
        )
        .unwrap();
        let icmp6 = build_icmp_port_unreachable_packet(&v6_udp).unwrap();
        assert_eq!(icmp6[0] >> 4, 6);
        assert_eq!(icmp6[6], 58); // ICMPv6
        assert_eq!(icmp6[40], 1); // Destination Unreachable
        assert_eq!(icmp6[41], 4); // Port Unreachable
        assert_eq!(&icmp6[48..], v6_udp.as_slice());
        let icmp_len = u16::from_be_bytes([icmp6[4], icmp6[5]]) as u32;
        let mut pseudo = 0u32;
        for c in icmp6[8..24].chunks_exact(2) {
            pseudo += u16::from_be_bytes([c[0], c[1]]) as u32;
        }
        for c in icmp6[24..40].chunks_exact(2) {
            pseudo += u16::from_be_bytes([c[0], c[1]]) as u32;
        }
        pseudo += icmp_len + 58;
        assert_eq!(internet_checksum(pseudo, &icmp6[40..]), 0);
        assert!(build_icmp_port_unreachable_packet(&icmp6).is_none());
    }

    #[tokio::test]
    async fn tun_stack_udp_reject_sends_icmp_and_reject_drop_stays_silent() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = RawConfig::default();
        cfg.rules = vec![
            "DST-PORT,443,REJECT".to_string(),
            "DST-PORT,444,REJECT-DROP".to_string(),
            "MATCH,DIRECT".to_string(),
        ];
        let tun_cfg = TunConfig::default();
        let tunnel = Tunnel::from_config(cfg, dir.path()).unwrap();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(32);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(32);
        let shutdown = CancellationToken::new();

        let stack_task = tokio::spawn(run_tun_stack(
            tun_cfg,
            tunnel,
            in_rx,
            out_tx,
            shutdown.clone(),
        ));

        // 1. UDP 443 hits REJECT -> must receive ICMPv4 Destination Port Unreachable
        let quic_pkt = build_udp_ip_packet(
            "198.18.0.1:50001".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
            b"quic-init",
        )
        .unwrap();
        in_tx.send(quic_pkt).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("expected ICMP Port Unreachable within 2s")
            .expect("outbound channel closed");
        assert_eq!(reply[0] >> 4, 4);
        assert_eq!(reply[9], 1);
        assert_eq!(reply[20], 3);
        assert_eq!(reply[21], 3);
        assert_eq!(&reply[12..16], &[1, 1, 1, 1]);
        assert_eq!(&reply[16..20], &[198, 18, 0, 1]);

        // 2. UDP 444 hits REJECT-DROP -> must remain silent (no ICMP injected)
        let drop_pkt = build_udp_ip_packet(
            "198.18.0.1:50002".parse().unwrap(),
            "1.1.1.1:444".parse().unwrap(),
            b"drop-init",
        )
        .unwrap();
        in_tx.send(drop_pkt).await.unwrap();
        let silent = tokio::time::timeout(Duration::from_millis(200), out_rx.recv()).await;
        assert!(
            silent.is_err(),
            "REJECT-DROP must not inject ICMP Port Unreachable"
        );

        shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), stack_task).await;
    }
}
