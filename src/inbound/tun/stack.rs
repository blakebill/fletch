use crate::common::{Metadata, Network, TargetAddr};
use crate::config::TunConfig;
use crate::tunnel::Tunnel;
use bytes::Bytes;
use parking_lot::Mutex as SyncMutex;
use smoltcp::{
    iface::{Config as SmolConfig, Interface, PollIngressSingleResult, SocketHandle, SocketSet},
    phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState},
    time::Instant as SmolInstant,
    wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address},
};
use std::{
    collections::{HashMap, VecDeque}, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr}, pin::Pin,
    sync::{atomic::{AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering}, Arc, OnceLock},
    task::{Context, Poll, Waker}, time::{Duration, Instant},
};
use tokio::{io::{AsyncRead, AsyncWrite, ReadBuf}, sync::{mpsc, Notify, Semaphore}};
use tokio_util::sync::CancellationToken;

const MAX_POOLED_PKT_CAP: usize = 16_384;
const LOCAL_TX_POOL_MAX: usize = 256;
const LOCAL_RX_RECYCLE_FLUSH: usize = 32;
const MAX_UDP_NAT_SESSIONS: usize = 2048;
const MAX_TCP_TUN_CONNECTIONS: usize = 2048;
const TUN_CHANNEL_CAPACITY: usize = 24;
const TUN_UDP_SESSION_QUEUE: usize = 256;
const TUN_UDP_SESSION_MAX_BYTES: usize = 256 * 1024;
const TUN_STREAM_CHUNK_BYTES: usize = 64 * 1024;

#[inline]
fn stack_mono_ms() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

#[derive(Debug, Clone)]
pub struct DnsHijackMatcher { rules: Vec<HijackRule> }
#[derive(Debug, Clone)]
struct HijackRule { tcp: bool, udp: bool, ip: Option<IpAddr>, port: u16 }

impl DnsHijackMatcher {
    pub fn from_config(entries: &[String]) -> Self {
        let mut rules = Vec::new();
        for raw in entries {
            let s = raw.trim().to_ascii_lowercase();
            if s.is_empty() { continue; }
            let (tcp, udp, rest) = if let Some(r) = s.strip_prefix("tcp://") { (true, false, r) }
                else if let Some(r) = s.strip_prefix("udp://") { (false, true, r) }
                else { (true, true, s.as_str()) };
            let Some((host, ps)) = rest.rsplit_once(':') else { continue };
            let Ok(port) = ps.parse::<u16>() else { continue };
            let h = host.trim();
            let ip = if matches!(h, "any" | "*" | "0.0.0.0" | "::" | "[::]") { None } else {
                let bare = h.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(h);
                match bare.parse::<IpAddr>() {
                    Ok(ip) => Some(ip),
                    Err(_) => { crate::klog_warn!("[TUN] Ignoring unparseable dns-hijack entry '{raw}'"); continue; }
                }
            };
            rules.push(HijackRule { tcp, udp, ip, port });
        }
        Self { rules }
    }
    pub fn matches_udp(&self, d: SocketAddr) -> bool {
        self.rules.iter().any(|r| r.udp && r.port == d.port() && r.ip.is_none_or(|ip| ip == d.ip()))
    }
    pub fn matches_tcp(&self, d: SocketAddr) -> bool {
        self.rules.iter().any(|r| r.tcp && r.port == d.port() && r.ip.is_none_or(|ip| ip == d.ip()))
    }
}

#[derive(Debug)]
pub struct ParsedIpPacket<'a> {
    pub is_v6: bool, pub proto: u8, pub src_ip: IpAddr, pub dst_ip: IpAddr, pub payload: &'a [u8],
}

pub fn parse_ip_packet(pkt: &[u8]) -> Option<ParsedIpPacket<'_>> {
    match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => {
            let (ihl, total) = (((pkt[0] & 0x0f) as usize) * 4, u16::from_be_bytes([pkt[2], pkt[3]]) as usize);
            if ihl < 20 || total < ihl || total > pkt.len() || (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3FFF) != 0 {
                return None;
            }
            Some(ParsedIpPacket {
                is_v6: false, proto: pkt[9],
                src_ip: IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
                dst_ip: IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
                payload: &pkt[ihl..total],
            })
        }
        6 if pkt.len() >= 40 => {
            let plen = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            if 40 + plen > pkt.len() { return None; }
            Some(ParsedIpPacket {
                is_v6: true, proto: pkt[6],
                src_ip: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).ok()?)),
                dst_ip: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).ok()?)),
                payload: &pkt[40..40 + plen],
            })
        }
        _ => None,
    }
}

/// 64-bit accelerated RFC 1071 ones'-complement internet checksum.
pub fn internet_checksum(init: u32, data: &[u8]) -> u16 {
    let mut sum = init as u64;
    let mut c8 = data.chunks_exact(8);
    for c in &mut c8 { let (s, cy) = sum.overflowing_add(u64::from_be_bytes(c.try_into().unwrap())); sum = s + cy as u64; }
    let mut c2 = c8.remainder().chunks_exact(2);
    for c in &mut c2 { let (s, cy) = sum.overflowing_add(u16::from_be_bytes([c[0], c[1]]) as u64); sum = s + cy as u64; }
    if let Some(&rem) = c2.remainder().first() { let (s, cy) = sum.overflowing_add((rem as u64) << 8); sum = s + cy as u64; }
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    while (sum >> 16) != 0 { sum = (sum & 0xffff) + (sum >> 16); }
    !(sum as u16)
}

#[inline]
fn pseudo_sum(src: IpAddr, dst: IpAddr, proto: u8, len: usize) -> u32 {
    let mut sum = proto as u32 + len as u32;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => for b in [s.octets(), d.octets()] {
            sum += u16::from_be_bytes([b[0], b[1]]) as u32 + u16::from_be_bytes([b[2], b[3]]) as u32;
        },
        (IpAddr::V6(s), IpAddr::V6(d)) => for w in s.segments().into_iter().chain(d.segments()) { sum += w as u32; },
        _ => {}
    }
    sum
}

fn alloc_ip_packet(src: IpAddr, dst: IpAddr, proto: u8, l4_len: usize, df: bool) -> Option<(Vec<u8>, usize)> {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total = 20 + l4_len;
            if total > u16::MAX as usize { return None; }
            let mut pkt = vec![0u8; total];
            (pkt[0], pkt[8], pkt[9]) = (0x45, 64, proto);
            if df { pkt[6] = 0x40; }
            pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            pkt[12..16].copy_from_slice(&s.octets());
            pkt[16..20].copy_from_slice(&d.octets());
            let ck = internet_checksum(0, &pkt[..20]);
            pkt[10..12].copy_from_slice(&ck.to_be_bytes());
            Some((pkt, 20))
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            if l4_len > u16::MAX as usize { return None; }
            let mut pkt = vec![0u8; 40 + l4_len];
            (pkt[0], pkt[6], pkt[7]) = (0x60, proto, 64);
            pkt[4..6].copy_from_slice(&(l4_len as u16).to_be_bytes());
            pkt[8..24].copy_from_slice(&s.octets());
            pkt[24..40].copy_from_slice(&d.octets());
            Some((pkt, 40))
        }
        _ => None,
    }
}

pub fn build_udp_ip_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let ulen = 8 + payload.len();
    let (mut pkt, off) = alloc_ip_packet(src.ip(), dst.ip(), 17, ulen, true)?;
    pkt[off..off + 2].copy_from_slice(&src.port().to_be_bytes());
    pkt[off + 2..off + 4].copy_from_slice(&dst.port().to_be_bytes());
    pkt[off + 4..off + 6].copy_from_slice(&(ulen as u16).to_be_bytes());
    pkt[off + 8..].copy_from_slice(payload);
    let mut uck = internet_checksum(pseudo_sum(src.ip(), dst.ip(), 17, ulen), &pkt[off..]);
    if uck == 0 { uck = 0xffff; }
    pkt[off + 6..off + 8].copy_from_slice(&uck.to_be_bytes());
    Some(pkt)
}

pub fn build_icmp_port_unreachable_packet(orig: &[u8]) -> Option<Vec<u8>> {
    let p = parse_ip_packet(orig)?;
    if p.payload.len() < 8 || is_unroutable_tun_src(p.src_ip) || is_multicast_or_broadcast(p.dst_ip) { return None; }
    let (proto, ty, code, max_q, orig_len) = if p.is_v6 {
        if p.proto == 58 { return None; }
        (58u8, 1u8, 4u8, 1232usize, 40 + p.payload.len())
    } else {
        if p.proto == 1 { return None; }
        (1u8, 3u8, 3u8, 548usize, ((orig[0] & 0x0f) as usize) * 4 + p.payload.len())
    };
    let (q, icmp_len) = (orig_len.min(max_q), 8 + orig_len.min(max_q));
    let (mut pkt, off) = alloc_ip_packet(p.dst_ip, p.src_ip, proto, icmp_len, false)?;
    (pkt[off], pkt[off + 1]) = (ty, code);
    pkt[off + 8..off + 8 + q].copy_from_slice(&orig[..q]);
    let init = if p.is_v6 { pseudo_sum(p.dst_ip, p.src_ip, 58, icmp_len) } else { 0 };
    let ck = internet_checksum(init, &pkt[off..]);
    pkt[off + 2..off + 4].copy_from_slice(&ck.to_be_bytes());
    Some(pkt)
}

pub struct PacketPool { max_cached: usize, bufs: SyncMutex<Vec<Vec<u8>>> }

impl PacketPool {
    pub fn new(max_cached: usize) -> Self { Self { max_cached, bufs: SyncMutex::new(Vec::with_capacity(max_cached.min(256))) } }
    pub fn pop_batch(&self, dst: &mut Vec<Vec<u8>>, count: usize) {
        let mut g = self.bufs.lock();
        let take = count.min(g.len());
        if take > 0 { let s = g.len() - take; dst.extend(g.drain(s..)); }
    }
    pub fn push_batch(&self, src: &mut Vec<Vec<u8>>) {
        if src.is_empty() { return; }
        let mut g = self.bufs.lock();
        for mut b in src.drain(..) {
            if g.len() >= self.max_cached { break; }
            if b.capacity() <= MAX_POOLED_PKT_CAP { b.clear(); g.push(b); }
        }
    }
    pub fn recycle_one(&self, mut buf: Vec<u8>) {
        if buf.capacity() > MAX_POOLED_PKT_CAP { return; }
        let mut g = self.bufs.lock();
        if g.len() < self.max_cached { buf.clear(); g.push(buf); }
    }
}

#[derive(Clone)]
pub enum TunTxSink {
    Channel(mpsc::Sender<Vec<u8>>),
    #[cfg(windows)] Wintun(Arc<crate::inbound::tun::wintun_ffi::WintunSession>),
    #[cfg(windows)] WintunWeak(std::sync::Weak<crate::inbound::tun::wintun_ffi::WintunSession>),
}

impl TunTxSink {
    pub fn for_detached_udp(&self) -> Self {
        match self {
            Self::Channel(tx) => Self::Channel(tx.clone()),
            #[cfg(windows)] Self::Wintun(s) => Self::WintunWeak(Arc::downgrade(s)),
            #[cfg(windows)] Self::WintunWeak(w) => Self::WintunWeak(w.clone()),
        }
    }
    #[inline]
    pub fn is_udp_active(&self) -> bool {
        match self {
            Self::Channel(_) => false,
            #[cfg(windows)] Self::Wintun(s) => s.is_udp_active(),
            #[cfg(windows)] Self::WintunWeak(w) => w.upgrade().is_some_and(|s| s.is_udp_active()),
        }
    }
    #[inline]
    pub fn mark_udp_active(&self) {
        match self {
            Self::Channel(_) => {}
            #[cfg(windows)] Self::Wintun(s) => s.mark_udp_active(),
            #[cfg(windows)] Self::WintunWeak(w) => if let Some(s) = w.upgrade() { s.mark_udp_active(); },
        }
    }
    pub fn send_inline_or_spawn(&self, pkt: Vec<u8>) {
        match self {
            Self::Channel(tx) => if let Err(mpsc::error::TrySendError::Full(p)) = tx.try_send(pkt) {
                let tx = tx.clone(); tokio::spawn(async move { let _ = tx.send(p).await; });
            },
            #[cfg(windows)] Self::Wintun(s) => { let _ = s.send_udp_packet(&pkt); }
            #[cfg(windows)] Self::WintunWeak(w) => if let Some(s) = w.upgrade() { let _ = s.send_udp_packet(&pkt); },
        }
    }
    pub async fn send_one(&self, pkt: Vec<u8>) -> bool {
        match self {
            Self::Channel(tx) => tx.send(pkt).await.is_ok(),
            #[cfg(windows)] Self::Wintun(s) => s.send_udp_packet(&pkt).is_ok(),
            #[cfg(windows)] Self::WintunWeak(w) => w.upgrade().is_some_and(|s| s.send_udp_packet(&pkt).is_ok()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunPacketRoute { Tcp(usize), Udp, Drop }

#[inline]
fn mix_u64(mut h: u64, v: u64) -> u64 { h = (h ^ v).wrapping_mul(0x517c_c1b7_2722_0a95); h ^ (h >> 32) }

pub fn classify_tun_packet(pkt: &[u8], num_shards: usize) -> TunPacketRoute {
    let Some(&first) = pkt.first() else { return TunPacketRoute::Drop };
    let shards = num_shards.max(1);
    match first >> 4 {
        4 if pkt.len() >= 20 => {
            let (ihl, total) = (((pkt[0] & 0x0f) as usize) * 4, u16::from_be_bytes([pkt[2], pkt[3]]) as usize);
            if ihl < 20 || total < ihl || total > pkt.len() || (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3FFF) != 0
                || pkt[12] == 127 || pkt[12..16] == [0; 4] || pkt[16..20] == [0; 4]
                || pkt[16..20] == [255; 4] || (pkt[16] & 0xf0) == 0xe0
            { return TunPacketRoute::Drop; }
            match pkt[9] {
                6 if total >= ihl + 4 => {
                    let ips = u64::from_ne_bytes(pkt[12..20].try_into().unwrap());
                    let ports = u32::from_ne_bytes(pkt[ihl..ihl + 4].try_into().unwrap()) as u64;
                    TunPacketRoute::Tcp((mix_u64(mix_u64(0x9e37_79b9_7f4a_7c15, ips), ports) as usize) % shards)
                }
                17 => TunPacketRoute::Udp,
                _ => TunPacketRoute::Drop,
            }
        }
        6 if pkt.len() >= 40 => {
            let plen = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            if 40 + plen > pkt.len() || pkt[24] == 0xff { return TunPacketRoute::Drop; }
            match pkt[6] {
                6 if plen >= 4 => {
                    let mut h = 0x9e37_79b9_7f4a_7c15u64;
                    for c in pkt[8..40].chunks_exact(8) { h = mix_u64(h, u64::from_ne_bytes(c.try_into().unwrap())); }
                    h = mix_u64(h, u32::from_ne_bytes(pkt[40..44].try_into().unwrap()) as u64);
                    TunPacketRoute::Tcp((h as usize) % shards)
                }
                17 => TunPacketRoute::Udp,
                _ => TunPacketRoute::Drop,
            }
        }
        _ => TunPacketRoute::Drop,
    }
}

struct VirtualIpDevice {
    mtu: Arc<AtomicU32>, rx_queue: VecDeque<Vec<u8>>, rx_recycle: Vec<Vec<u8>>,
    tx_sink: TunTxSink, tx_queue: VecDeque<Vec<u8>>, tx_pool: Vec<Vec<u8>>,
    scratch_tx: Vec<u8>, skip_rx_checksum: bool,
}

impl VirtualIpDevice {
    fn new(mtu: Arc<AtomicU32>, tx_sink: TunTxSink) -> Self {
        #[cfg(windows)] let skip_rx = matches!(tx_sink, TunTxSink::Wintun(_) | TunTxSink::WintunWeak(_));
        #[cfg(not(windows))] let skip_rx = false;
        Self {
            mtu, rx_queue: VecDeque::with_capacity(512), rx_recycle: Vec::with_capacity(128), tx_sink,
            tx_queue: VecDeque::with_capacity(if skip_rx { 0 } else { 512 }),
            tx_pool: Vec::with_capacity(if skip_rx { 0 } else { LOCAL_TX_POOL_MAX }),
            scratch_tx: Vec::new(), skip_rx_checksum: skip_rx,
        }
    }
    #[inline]
    fn flush_rx_recycle(&mut self, pool: Option<&PacketPool>) {
        if self.rx_recycle.is_empty() { return; }
        match pool {
            Some(p) if self.rx_recycle.len() >= LOCAL_RX_RECYCLE_FLUSH => p.push_batch(&mut self.rx_recycle),
            None => self.rx_recycle.clear(),
            _ => {}
        }
    }
}

struct VirtualRxToken<'a> { pkt: Vec<u8>, recycle: &'a mut Vec<Vec<u8>> }
impl RxToken for VirtualRxToken<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(mut self, f: F) -> R {
        let r = f(&self.pkt);
        if self.recycle.len() < 128 && self.pkt.capacity() <= MAX_POOLED_PKT_CAP { self.pkt.clear(); self.recycle.push(self.pkt); }
        r
    }
}

struct VirtualTxToken<'a> {
    tx_sink: &'a TunTxSink, tx_queue: &'a mut VecDeque<Vec<u8>>,
    tx_pool: &'a mut Vec<Vec<u8>>, scratch_tx: &'a mut Vec<u8>,
}
impl TxToken for VirtualTxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        match self.tx_sink {
            #[cfg(windows)] TunTxSink::Wintun(s) => s.transmit_in_place(len, self.scratch_tx, f),
            #[cfg(windows)] TunTxSink::WintunWeak(w) => if let Some(s) = w.upgrade() {
                s.transmit_in_place(len, self.scratch_tx, f)
            } else { if self.scratch_tx.len() < len { self.scratch_tx.resize(len, 0); } f(&mut self.scratch_tx[..len]) },
            TunTxSink::Channel(_) => {
                let mut buf = self.tx_pool.pop().unwrap_or_else(|| Vec::with_capacity(len.max(2048)));
                buf.clear(); buf.resize(len, 0);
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
    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((
            VirtualRxToken { pkt, recycle: &mut self.rx_recycle },
            VirtualTxToken { tx_sink: &self.tx_sink, tx_queue: &mut self.tx_queue, tx_pool: &mut self.tx_pool, scratch_tx: &mut self.scratch_tx },
        ))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtualTxToken { tx_sink: &self.tx_sink, tx_queue: &mut self.tx_queue, tx_pool: &mut self.tx_pool, scratch_tx: &mut self.scratch_tx })
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = (self.mtu.load(Ordering::Relaxed) as usize).clamp(1280, 65535);
        if self.skip_rx_checksum { (c.checksum.ipv4, c.checksum.tcp, c.checksum.udp) = (Checksum::Tx, Checksum::Tx, Checksum::Tx); }
        c
    }
}

struct ChannelStream {
    rx: mpsc::Receiver<Bytes>, read_buf: Bytes, tx: mpsc::Sender<Bytes>,
    tx_waker: Arc<SyncMutex<Option<Waker>>>, wake: Arc<Notify>, fin_queued: bool,
}

impl ChannelStream {
    fn poll_tx_permit(&mut self, cx: &Context<'_>) -> Poll<Result<mpsc::Permit<'_, Bytes>, ()>> {
        match self.tx.try_reserve() {
            Ok(p) => Poll::Ready(Ok(p)),
            Err(mpsc::error::TrySendError::Closed(())) => Poll::Ready(Err(())),
            Err(mpsc::error::TrySendError::Full(())) => {
                *self.tx_waker.lock() = Some(cx.waker().clone());
                self.wake.notify_one();
                match self.tx.try_reserve() {
                    Ok(p) => { *self.tx_waker.lock() = None; Poll::Ready(Ok(p)) }
                    Err(mpsc::error::TrySendError::Closed(())) => Poll::Ready(Err(())),
                    Err(mpsc::error::TrySendError::Full(())) => Poll::Pending,
                }
            }
        }
    }
}

impl AsyncRead for ChannelStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.read_buf.is_empty() {
            let n = this.read_buf.len().min(buf.remaining());
            buf.put_slice(&this.read_buf.split_to(n));
            return Poll::Ready(Ok(()));
        }
        match this.rx.poll_recv(cx) {
            Poll::Ready(Some(mut chunk)) => {
                if !chunk.is_empty() {
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk.split_to(n));
                    if !chunk.is_empty() { this.read_buf = chunk; }
                    this.wake.notify_one();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for ChannelStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if data.is_empty() { return Poll::Ready(Ok(0)); }
        let (this, n) = (self.get_mut(), data.len().min(TUN_STREAM_CHUNK_BYTES));
        let sent = match this.poll_tx_permit(cx) {
            Poll::Ready(Ok(p)) => { p.send(Bytes::copy_from_slice(&data[..n])); true }
            Poll::Ready(Err(())) => false,
            Poll::Pending => return Poll::Pending,
        };
        if !sent { return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "tun tcp closed"))); }
        this.wake.notify_one();
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> { self.wake.notify_one(); Poll::Ready(Ok(())) }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.fin_queued { this.wake.notify_one(); return Poll::Ready(Ok(())); }
        match this.poll_tx_permit(cx) {
            Poll::Ready(Ok(p)) => p.send(Bytes::new()),
            Poll::Ready(Err(())) => {}
            Poll::Pending => return Poll::Pending,
        }
        this.fin_queued = true; this.wake.notify_one(); Poll::Ready(Ok(()))
    }
}
impl Drop for ChannelStream { fn drop(&mut self) { self.wake.notify_one(); } }

#[inline]
pub fn choose_tcp_buf_sizes_for_mtu(active_in_shard: usize, mtu: u32) -> (usize, usize) {
    if mtu <= 2000 {
        if active_in_shard < 8 { (256 * 1024, 128 * 1024) }
        else if active_in_shard < 24 { (128 * 1024, 64 * 1024) }
        else { (64 * 1024, 64 * 1024) }
    } else if active_in_shard < 8 { (512 * 1024, 256 * 1024) }
    else if active_in_shard < 24 { (256 * 1024, 128 * 1024) }
    else { (128 * 1024, 64 * 1024) }
}
#[inline]
pub fn choose_tcp_buf_sizes(active_in_shard: usize) -> (usize, usize) { choose_tcp_buf_sizes_for_mtu(active_in_shard, 1500) }
pub(crate) fn is_unroutable_tun_src(ip: IpAddr) -> bool { ip.is_multicast() || ip.is_unspecified() || ip.is_loopback() }
pub(crate) fn is_multicast_or_broadcast(ip: IpAddr) -> bool {
    ip.is_multicast() || ip.is_unspecified() || match ip {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}
fn is_unroutable_tun_dst(ip: IpAddr, bcast: Option<Ipv4Addr>) -> bool {
    is_multicast_or_broadcast(ip) || matches!((ip, bcast), (IpAddr::V4(v4), Some(b)) if v4 == b)
}
fn is_tun_self_ip(ip: IpAddr, v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>) -> bool {
    match ip { IpAddr::V4(a) => v4 == Some(a), IpAddr::V6(a) => v6 == Some(a) }
}

struct TcpBridge {
    handle: SocketHandle, key: (SocketAddr, SocketAddr), to_app_tx: Option<mpsc::Sender<Bytes>>,
    from_app_rx: mpsc::Receiver<Bytes>, tx_waker: Arc<SyncMutex<Option<Waker>>>, pending_tx: Bytes,
    app_closed_tx: bool, sent_any_tx: bool, aborted: Arc<AtomicU8>,
    closing_since: Option<Instant>, created_at: Instant,
}
impl TcpBridge {
    fn close_app_tx(&mut self, sock: &mut TcpSocket<'_>, force_close: bool) {
        self.app_closed_tx = true;
        self.closing_since.get_or_insert_with(Instant::now);
        if !force_close && !self.sent_any_tx { sock.abort(); } else { sock.close(); }
    }
    fn touch_closing(&mut self, st: TcpState) {
        if self.closing_since.is_some() && st != TcpState::TimeWait { self.closing_since = Some(Instant::now()); }
    }
}

struct UdpSessionState { last_active_ms: AtomicU64, queued_bytes: AtomicUsize }
struct UdpQueuedPkt { data: Vec<u8>, cost: usize, state: Arc<UdpSessionState> }
impl Drop for UdpQueuedPkt {
    fn drop(&mut self) { self.state.queued_bytes.fetch_sub(self.cost, Ordering::AcqRel); }
}
struct UdpNatEntry { tx: mpsc::Sender<UdpQueuedPkt>, state: Arc<UdpSessionState> }
impl UdpNatEntry {
    fn try_enqueue(&self, data: Vec<u8>) -> Result<(), Vec<u8>> {
        let cost = data.len().max(256);
        let prev = self.state.queued_bytes.fetch_add(cost, Ordering::AcqRel);
        if prev > 0 && prev.saturating_add(cost) > TUN_UDP_SESSION_MAX_BYTES {
            self.state.queued_bytes.fetch_sub(cost, Ordering::AcqRel);
            return Ok(());
        }
        match self.tx.try_send(UdpQueuedPkt { data, cost, state: self.state.clone() }) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(mut p)) => Err(std::mem::take(&mut p.data)),
        }
    }
}

struct UdpContext {
    hijack: DnsHijackMatcher, tun_v4: Option<Ipv4Addr>, tun_v4_bcast: Option<Ipv4Addr>, tun_v6: Option<Ipv6Addr>,
    dns_sem: Arc<Semaphore>, tunnel: Arc<Tunnel>, tx_sink: TunTxSink,
    udp_nat: HashMap<(SocketAddr, SocketAddr), UdpNatEntry>,
}

impl UdpContext {
    fn new(tun_cfg: &TunConfig, tunnel: Arc<Tunnel>, tx_sink: TunTxSink) -> Self {
        let (tun_v4, tun_v4_bcast, tun_v6) = parse_tun_self_ips(tun_cfg);
        Self {
            hijack: DnsHijackMatcher::from_config(&tun_cfg.dns_hijack), tun_v4, tun_v4_bcast, tun_v6,
            dns_sem: Arc::new(Semaphore::new(256)), tunnel, tx_sink, udp_nat: HashMap::new(),
        }
    }
    fn gc(&mut self, max_age_ms: u64) {
        let now = stack_mono_ms();
        self.udp_nat.retain(|_, v| !v.tx.is_closed() && now.saturating_sub(v.state.last_active_ms.load(Ordering::Relaxed)) < max_age_ms);
    }
    fn handle_raw(&mut self, pkt: &[u8]) {
        let Some(p) = parse_ip_packet(pkt) else { return };
        if p.proto == 17 && !is_unroutable_tun_src(p.src_ip) && !is_unroutable_tun_dst(p.dst_ip, self.tun_v4_bcast) {
            self.handle_parsed(pkt, p);
        }
    }
    fn handle_parsed(&mut self, raw_pkt: &[u8], parsed: ParsedIpPacket<'_>) {
        if parsed.payload.len() < 8 { return; }
        let (sp, dp, ulen) = (
            u16::from_be_bytes([parsed.payload[0], parsed.payload[1]]),
            u16::from_be_bytes([parsed.payload[2], parsed.payload[3]]),
            u16::from_be_bytes([parsed.payload[4], parsed.payload[5]]) as usize,
        );
        if ulen < 8 || parsed.payload.len() < ulen { return; }
        let (payload, src, dst) = (&parsed.payload[8..ulen], SocketAddr::new(parsed.src_ip, sp), SocketAddr::new(parsed.dst_ip, dp));
        if self.hijack.matches_udp(dst) {
            let mut dns_out = [0u8; 512];
            if let Some(n) = self.tunnel.dns.try_handle_dns_wire_fast(payload, &mut dns_out) {
                if let Some(reply) = build_udp_ip_packet(dst, src, &dns_out[..n]) { self.tx_sink.send_inline_or_spawn(reply); }
                return;
            }
            let Ok(permit) = self.dns_sem.clone().try_acquire_owned() else { return };
            let (data, tun, sink) = (payload.to_vec(), self.tunnel.clone(), self.tx_sink.for_detached_udp());
            tokio::spawn(async move {
                let _p = permit;
                if let Ok(resp) = tun.dns.handle_dns_packet(&data).await {
                    if let Some(reply) = build_udp_ip_packet(dst, src, &resp) { let _ = sink.send_one(reply).await; }
                }
            });
            return;
        }
        if is_tun_self_ip(parsed.dst_ip, self.tun_v4, self.tun_v6) { return; }
        let (mut data, key, now_ms) = (payload.to_vec(), (src, dst), stack_mono_ms());
        if let Some(e) = self.udp_nat.get_mut(&key) {
            e.state.last_active_ms.store(now_ms, Ordering::Relaxed);
            match e.try_enqueue(data) {
                Ok(()) => return,
                Err(ret) => { data = ret; self.udp_nat.remove(&key); }
            }
        }
        if self.udp_nat.len() >= MAX_UDP_NAT_SESSIONS {
            self.gc(15_000);
            if self.udp_nat.len() >= MAX_UDP_NAT_SESSIONS {
                if let Some(old) = self.udp_nat.iter().min_by_key(|(_, v)| v.state.last_active_ms.load(Ordering::Relaxed)).map(|(k, _)| *k) {
                    self.udp_nat.remove(&old);
                }
            }
        }
        let (tx, rx) = mpsc::channel::<UdpQueuedPkt>(TUN_UDP_SESSION_QUEUE);
        let state = Arc::new(UdpSessionState { last_active_ms: AtomicU64::new(now_ms), queued_bytes: AtomicUsize::new(0) });
        let entry = UdpNatEntry { tx, state: state.clone() };
        let _ = entry.try_enqueue(data);
        self.udp_nat.insert(key, entry);
        tokio::spawn(run_udp_nat_session(
            src, dst, rx, state, self.tunnel.clone(), self.tx_sink.for_detached_udp(),
            raw_pkt[..raw_pkt.len().min(1280)].to_vec(),
        ));
    }
}

async fn run_udp_nat_session(
    src: SocketAddr, dst: SocketAddr, mut rx: mpsc::Receiver<UdpQueuedPkt>,
    state: Arc<UdpSessionState>, tun: Arc<Tunnel>, sink: TunTxSink, icmp_quote: Vec<u8>,
) {
    let Some(first) = rx.recv().await else { return };
    let mut meta = Metadata::from_target(Network::Udp, "tun", Some(src), TargetAddr::Ip(dst));
    let (dialed, active) = match tun.dial_udp_for_meta(&mut meta, Some(&first.data)).await {
        Ok(pair) => pair,
        Err(err) => {
            if err.downcast_ref::<crate::proxy::outbound::direct::UdpRejectedActive>().is_some() {
                if let Some(icmp) = build_icmp_port_unreachable_packet(&icmp_quote) { let _ = sink.send_one(icmp).await; }
            }
            return;
        }
    };
    let (target, sock) = (meta.target_addr(), dialed.conn);
    if sock.send_to(&first.data, &target).await.is_err() { tun.connections.unregister(active.id); return; }
    let first_len = first.data.len() as u64;
    drop(first);
    sink.mark_udp_active();
    state.last_active_ms.store(stack_mono_ms(), Ordering::Relaxed);
    active.stats.upload.fetch_add(first_len, Ordering::Relaxed);
    tun.connections.traffic.add_upload(first_len);

    let (cancel, mut rbuf) = (active.stats.cancel.clone(), vec![0u8; 65535]);
    let idle = tokio::time::sleep_until(tokio::time::Instant::now() + Duration::from_secs(60));
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = &mut idle => break,
            res = rx.recv() => match res {
                Some(pkt) => {
                    sink.mark_udp_active();
                    state.last_active_ms.store(stack_mono_ms(), Ordering::Relaxed);
                    idle.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(60));
                    active.stats.upload.fetch_add(pkt.data.len() as u64, Ordering::Relaxed);
                    tun.connections.traffic.add_upload(pkt.data.len() as u64);
                    if sock.send_to(&pkt.data, &target).await.is_err() { break; }
                }
                None => break,
            },
            res = sock.recv_from(&mut rbuf) => match res {
                Ok((n, _)) => {
                    sink.mark_udp_active();
                    state.last_active_ms.store(stack_mono_ms(), Ordering::Relaxed);
                    idle.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(60));
                    active.stats.download.fetch_add(n as u64, Ordering::Relaxed);
                    tun.connections.traffic.add_download(n as u64);
                    if let Some(reply) = build_udp_ip_packet(dst, src, &rbuf[..n]) {
                        if !sink.send_one(reply).await { break; }
                    }
                }
                Err(err) => {
                    let tr = err.downcast_ref::<io::Error>().is_some_and(|e| {
                        e.kind() == io::ErrorKind::ConnectionReset || matches!(e.raw_os_error(), Some(10054) | Some(10040))
                    });
                    if !tr { break; }
                }
            },
        }
    }
    tun.connections.unregister(active.id);
}

fn build_smoltcp_interface(device: &mut VirtualIpDevice, now: SmolInstant) -> Interface {
    let mut cfg = SmolConfig::new(HardwareAddress::Ip);
    cfg.random_seed = rand::random::<u64>();
    let mut iface = Interface::new(cfg, device, now);
    iface.set_any_ip(true);
    iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::v4(0, 0, 0, 1), 0));
        let _ = a.push(IpCidr::new(IpAddress::v6(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2), 0));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
    let _ = iface.routes_mut().add_default_ipv6_route(Ipv6Address::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2));
    iface
}

fn parse_tun_self_ips(tun_cfg: &TunConfig) -> (Option<Ipv4Addr>, Option<Ipv4Addr>, Option<Ipv6Addr>) {
    let (mut v4, mut bcast) = (None, None);
    if let Some(s) = tun_cfg.inet4_address.first() {
        if let Ok(net) = s.parse::<ipnet::Ipv4Net>() {
            v4 = Some(net.addr());
            if net.prefix_len() <= 30 { bcast = Some(net.broadcast()); }
        } else if let Ok(ip) = s.parse::<Ipv4Addr>() { v4 = Some(ip); }
    }
    let v6 = tun_cfg.inet6_address.first().and_then(|s| s.parse::<ipnet::Ipv6Net>().ok().map(|n| n.addr()).or_else(|| s.parse().ok()));
    (v4, bcast, v6)
}

enum InboundRx { Single(mpsc::Receiver<Vec<u8>>), Batched(mpsc::Receiver<Vec<Vec<u8>>>) }

pub async fn run_tun_stack(c: TunConfig, t: Arc<Tunnel>, rx: mpsc::Receiver<Vec<u8>>, tx: mpsc::Sender<Vec<u8>>, sd: CancellationToken) {
    run_stack_loop(c, t, InboundRx::Single(rx), TunTxSink::Channel(tx), None, true, true, sd).await;
}
pub async fn run_tcp_shard(c: TunConfig, t: Arc<Tunnel>, rx: mpsc::Receiver<Vec<u8>>, s: TunTxSink, p: Arc<PacketPool>, sd: CancellationToken) {
    run_stack_loop(c, t, InboundRx::Single(rx), s, Some(p), false, false, sd).await;
}
pub async fn run_tcp_shard_batched(c: TunConfig, t: Arc<Tunnel>, rx: mpsc::Receiver<Vec<Vec<u8>>>, s: TunTxSink, p: Arc<PacketPool>, sd: CancellationToken) {
    run_stack_loop(c, t, InboundRx::Batched(rx), s, Some(p), false, false, sd).await;
}

pub async fn run_udp_worker(
    tun_cfg: TunConfig, tunnel: Arc<Tunnel>, mut inbound_rx: mpsc::Receiver<Vec<u8>>,
    tx_sink: TunTxSink, rx_pool: Arc<PacketPool>, shutdown: CancellationToken,
) {
    let (mut ctx, mut tick, mut stash) = (UdpContext::new(&tun_cfg, tunnel, tx_sink), tokio::time::interval(Duration::from_secs(10)), Vec::with_capacity(64));
    let handle = |pkt: Vec<u8>, c: &mut UdpContext, st: &mut Vec<Vec<u8>>| {
        c.handle_raw(&pkt);
        if st.len() < 64 && pkt.capacity() <= MAX_POOLED_PKT_CAP { st.push(pkt); }
    };
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            pkt_opt = inbound_rx.recv() => {
                let Some(pkt) = pkt_opt else { break };
                handle(pkt, &mut ctx, &mut stash);
                for _ in 0..256 { match inbound_rx.try_recv() { Ok(m) => handle(m, &mut ctx, &mut stash), Err(_) => break } }
                if stash.len() >= LOCAL_RX_RECYCLE_FLUSH { rx_pool.push_batch(&mut stash); }
            }
            _ = tick.tick() => { ctx.gc(60_000); rx_pool.push_batch(&mut stash); }
        }
    }
    rx_pool.push_batch(&mut stash);
}

struct SmolShard<'a> {
    handle_udp: bool, udp: UdpContext, shutdown: CancellationToken, rx_pool: Option<Arc<PacketPool>>,
    device: VirtualIpDevice, iface: Interface, sockets: SocketSet<'a>, tcp_bridges: Vec<TcpBridge>,
    active_tcp_keys: HashMap<(SocketAddr, SocketAddr), SocketHandle>, stream_notify: Arc<Notify>,
    start: Instant, applied_mtu: u32,
}

impl SmolShard<'_> {
    #[inline] fn now_smol(&self) -> SmolInstant { SmolInstant::from_millis(self.start.elapsed().as_millis() as i64) }
    #[inline] fn recycle(&self, pkt: Vec<u8>) { if let Some(ref p) = self.rx_pool { p.recycle_one(pkt); } }
    #[inline] fn refresh_mtu(&mut self) {
        let cur = self.udp.tunnel.tun_mtu.load(Ordering::Relaxed);
        if cur != self.applied_mtu { self.applied_mtu = cur; let now = self.now_smol(); self.iface = build_smoltcp_interface(&mut self.device, now); }
    }
    fn remove_bridge(&mut self, handle: SocketHandle) {
        if let Some(pos) = self.tcp_bridges.iter().position(|b| b.handle == handle) {
            let br = self.tcp_bridges.swap_remove(pos);
            if let Some(w) = br.tx_waker.lock().take() { w.wake(); }
            self.active_tcp_keys.remove(&br.key);
        }
        self.sockets.remove(handle);
    }
    fn drain_tx(&mut self) {
        if self.device.tx_queue.is_empty() { return; }
        match &self.udp.tx_sink {
            TunTxSink::Channel(tx) => while let Some(p) = self.device.tx_queue.pop_front() { let _ = tx.try_send(p); },
            #[cfg(windows)] TunTxSink::Wintun(s) => s.send_packets_batch(&mut self.device.tx_queue, &mut self.device.tx_pool, LOCAL_TX_POOL_MAX),
            #[cfg(windows)] TunTxSink::WintunWeak(w) => if let Some(s) = w.upgrade() {
                s.send_packets_batch(&mut self.device.tx_queue, &mut self.device.tx_pool, LOCAL_TX_POOL_MAX);
            } else { self.device.tx_queue.clear(); },
        }
    }

    fn handle_inbound_packet(&mut self, pkt: Vec<u8>) {
        let Some(p) = parse_ip_packet(&pkt) else { self.recycle(pkt); return; };
        if is_unroutable_tun_src(p.src_ip) || is_unroutable_tun_dst(p.dst_ip, self.udp.tun_v4_bcast) { self.recycle(pkt); return; }
        match p.proto {
            17 if self.handle_udp => { self.udp.handle_parsed(&pkt, p); self.recycle(pkt); }
            6 => {
                if p.payload.len() < 20 { self.recycle(pkt); return; }
                let doff = ((p.payload[12] >> 4) as usize) * 4;
                if doff < 20 || doff > p.payload.len() { self.recycle(pkt); return; }
                let src = SocketAddr::new(p.src_ip, u16::from_be_bytes([p.payload[0], p.payload[1]]));
                let dst = SocketAddr::new(p.dst_ip, u16::from_be_bytes([p.payload[2], p.payload[3]]));
                if is_tun_self_ip(p.dst_ip, self.udp.tun_v4, self.udp.tun_v6) && !self.udp.hijack.matches_tcp(dst) { self.recycle(pkt); return; }
                let (is_syn, key) = ((p.payload[13] & 0x17) == 0x02, (src, dst));
                if is_syn {
                    if let Some(&old) = self.active_tcp_keys.get(&key) {
                        if matches!(self.sockets.get::<TcpSocket>(old).state(), TcpState::TimeWait | TcpState::Closed) { self.remove_bridge(old); }
                    }
                }
                let mut created = None;
                if is_syn && !self.active_tcp_keys.contains_key(&key) {
                    if self.tcp_bridges.len() >= MAX_TCP_TUN_CONNECTIONS { self.recycle(pkt); return; }
                    let (rxb, txb) = choose_tcp_buf_sizes_for_mtu(self.tcp_bridges.len(), self.udp.tunnel.tun_mtu.load(Ordering::Relaxed));
                    let mut sock = TcpSocket::new(TcpSocketBuffer::new(vec![0u8; rxb]), TcpSocketBuffer::new(vec![0u8; txb]));
                    sock.set_nagle_enabled(false);
                    sock.set_ack_delay(None);
                    let lip = match dst.ip() { IpAddr::V4(v4) => IpAddress::Ipv4(v4), IpAddr::V6(v6) => IpAddress::Ipv6(v6) };
                    if sock.listen(IpListenEndpoint { addr: Some(lip), port: dst.port() }).is_ok() {
                        let h = self.sockets.add(sock);
                        let ((to_tx, to_rx), (from_tx, from_rx)) = (mpsc::channel(TUN_CHANNEL_CAPACITY), mpsc::channel(TUN_CHANNEL_CAPACITY));
                        let tx_waker = Arc::new(SyncMutex::new(None));
                        let aborted = Arc::new(AtomicU8::new(0));
                        self.active_tcp_keys.insert(key, h);
                        self.tcp_bridges.push(TcpBridge {
                            handle: h, key, to_app_tx: Some(to_tx), from_app_rx: from_rx, tx_waker: tx_waker.clone(),
                            pending_tx: Bytes::new(), app_closed_tx: false, sent_any_tx: false,
                            aborted: aborted.clone(), closing_since: None, created_at: Instant::now(),
                        });
                        let wake = self.stream_notify.clone();
                        let app = ChannelStream { rx: to_rx, read_buf: Bytes::new(), tx: from_tx, tx_waker, wake: wake.clone(), fin_queued: false };
                        let (tun, sd, dns) = (self.udp.tunnel.clone(), self.shutdown.clone(), self.udp.hijack.matches_tcp(dst));
                        tokio::spawn(async move {
                            if dns {
                                tokio::select! {
                                    _ = sd.cancelled() => { aborted.store(2, Ordering::Release); wake.notify_one(); }
                                    _ = crate::dns::serve_dns_stream(app, &tun.dns, 4096) => {}
                                }
                            } else if let Err(err) = tun.handle_tcp_stream(
                                Box::new(app), Metadata::from_target(Network::Tcp, "tun", Some(src), TargetAddr::Ip(dst)),
                            ).await {
                                let imm = err.downcast_ref::<io::Error>().is_some_and(|e| {
                                    matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::ConnectionAborted)
                                });
                                aborted.store(if imm { 2 } else { 1 }, Ordering::Release);
                                wake.notify_one();
                            }
                        });
                        created = Some(h);
                    }
                }
                self.device.rx_queue.push_back(pkt);
                if let Some(nh) = created {
                    let now = self.now_smol();
                    let _ = self.iface.poll(now, &mut self.device, &mut self.sockets);
                    self.drain_tx();
                    if self.sockets.get::<TcpSocket>(nh).state() == TcpState::Listen { self.remove_bridge(nh); }
                }
            }
            _ => self.recycle(pkt),
        }
    }

    fn pump(&mut self, udp_hot: bool) {
        let max_passes = if udp_hot { 2 } else { 8 };
        let max_in = if self.applied_mtu > 2000 && self.tcp_bridges.len() >= 8 { 12 } else if udp_hot { 16 } else { 32 };
        let max_tx = if matches!(self.udp.tx_sink, TunTxSink::Channel(_)) { usize::MAX }
            else if udp_hot { 64 * 1024 } else if self.applied_mtu <= 2000 { 128 * 1024 } else { 512 * 1024 };
        let mut active = true;
        for _ in 0..max_passes {
            if !active && self.device.rx_queue.is_empty() { break; }
            active = false;
            let now = self.now_smol();
            for _ in 0..max_in {
                match self.iface.poll_ingress_single(now, &mut self.device, &mut self.sockets) {
                    PollIngressSingleResult::None => break,
                    PollIngressSingleResult::PacketProcessed | PollIngressSingleResult::SocketStateChanged => active = true,
                }
            }
            for br in &mut self.tcp_bridges {
                let sock = self.sockets.get_mut::<TcpSocket>(br.handle);
                if br.to_app_tx.as_ref().is_some_and(|tx| tx.is_closed()) {
                    br.to_app_tx = None;
                }
                let ab = br.aborted.load(Ordering::Acquire);
                if ab == 2 {
                    br.pending_tx = Bytes::new();
                    br.to_app_tx = None;
                    br.app_closed_tx = true;
                    if sock.state() != TcpState::Closed {
                        sock.abort();
                        active = true;
                    }
                    continue;
                }
                if ab == 1 {
                    br.to_app_tx = None;
                    br.app_closed_tx = true;
                    br.closing_since.get_or_insert_with(Instant::now);
                }
                while sock.can_recv() {
                    if br.to_app_tx.as_ref().is_some_and(|tx| tx.is_closed()) { br.to_app_tx = None; break; }
                    let Some(ref tx) = br.to_app_tx else { break };
                    let Ok(permit) = tx.try_reserve() else { break };
                    let mut chunk = Bytes::new();
                    let _ = sock.recv(|d| { let n = d.len().min(TUN_STREAM_CHUNK_BYTES); chunk = Bytes::copy_from_slice(&d[..n]); (n, ()) });
                    if chunk.is_empty() { break; }
                    permit.send(chunk);
                    br.touch_closing(sock.state());
                    active = true;
                }
                while sock.can_send() {
                    if br.pending_tx.is_empty() {
                        if sock.send_queue() >= max_tx { break; }
                        match br.from_app_rx.try_recv() {
                            Ok(b) => {
                                if let Some(w) = br.tx_waker.lock().take() { w.wake(); }
                                if b.is_empty() {
                                    if ab == 0 { br.close_app_tx(sock, true); active = true; }
                                    break;
                                }
                                br.pending_tx = b;
                            }
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                if ab == 0 { br.close_app_tx(sock, false); active = true; }
                                break;
                            }
                        }
                    }
                    let budget = max_tx.saturating_sub(sock.send_queue());
                    if budget == 0 { break; }
                    let step = br.pending_tx.len().min(budget);
                    match sock.send_slice(&br.pending_tx[..step]) {
                        Ok(n) if n > 0 => { br.sent_any_tx = true; let _ = br.pending_tx.split_to(n); br.touch_closing(sock.state()); active = true; }
                        _ => break,
                    }
                }
                if ab == 1 && br.pending_tx.is_empty() && br.from_app_rx.is_empty() && sock.send_queue() == 0 {
                    if sock.state() != TcpState::Closed {
                        sock.abort();
                        active = true;
                    }
                    continue;
                }
                if ab == 0 && !br.app_closed_tx && br.pending_tx.is_empty() && br.from_app_rx.is_closed() && br.from_app_rx.is_empty() {
                    br.close_app_tx(sock, false); active = true;
                }
                let st = sock.state();
                if matches!(st, TcpState::CloseWait | TcpState::LastAck | TcpState::Closing | TcpState::TimeWait | TcpState::Closed)
                    && !sock.can_recv() && br.to_app_tx.is_some()
                { br.to_app_tx = None; active = true; }
                if ab == 0 && st == TcpState::CloseWait && br.app_closed_tx { br.closing_since.get_or_insert_with(Instant::now); sock.close(); }
                let app_gone = (br.app_closed_tx || br.from_app_rx.is_closed()) && br.to_app_tx.is_none();
                if matches!(st, TcpState::TimeWait | TcpState::FinWait1 | TcpState::FinWait2 | TcpState::Closing | TcpState::LastAck) || app_gone {
                    let since = *br.closing_since.get_or_insert_with(Instant::now);
                    if st != TcpState::TimeWait && st != TcpState::Closed {
                        let wait_secs = if app_gone && br.pending_tx.is_empty() && sock.send_queue() == 0 { 4 } else { 8 };
                        if since.elapsed() > Duration::from_secs(wait_secs) {
                            sock.abort();
                            active = true;
                        }
                    }
                }
                if st == TcpState::SynReceived && br.created_at.elapsed() > Duration::from_secs(15) {
                    sock.abort();
                    active = true;
                }
            }
            let now = self.now_smol();
            let _ = self.iface.poll_egress(now, &mut self.device, &mut self.sockets);
            self.drain_tx();
            let mut i = 0;
            while i < self.tcp_bridges.len() {
                let h = self.tcp_bridges[i].handle;
                let sock = self.sockets.get::<TcpSocket>(h);
                let st = sock.state();
                let tw_done = st == TcpState::TimeWait
                    && self.tcp_bridges[i].closing_since.is_some_and(|t| t.elapsed() > Duration::from_secs(2));
                if st == TcpState::Listen || tw_done || (st == TcpState::Closed && sock.remote_endpoint().is_none()) {
                    self.remove_bridge(h);
                    active = true;
                } else {
                    if st == TcpState::Closed { active = true; }
                    i += 1;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_stack_loop(
    tun_cfg: TunConfig, tunnel: Arc<Tunnel>, mut inbound_rx: InboundRx, tx_sink: TunTxSink,
    rx_pool: Option<Arc<PacketPool>>, handle_udp: bool, exclusive_waker: bool, shutdown: CancellationToken,
) {
    let init_mtu = crate::config::normalize_tun_mtu(tun_cfg.mtu);
    tunnel.tun_mtu.store(init_mtu, Ordering::Release);
    tunnel.config.write().tun.mtu = init_mtu;
    let mut device = VirtualIpDevice::new(tunnel.tun_mtu.clone(), tx_sink.clone());
    let iface = build_smoltcp_interface(&mut device, SmolInstant::from_millis(0));
    let stream_notify = Arc::new(Notify::new());
    let mut shard = SmolShard {
        handle_udp, udp: UdpContext::new(&tun_cfg, tunnel.clone(), tx_sink),
        shutdown: shutdown.clone(), rx_pool, device, iface, sockets: SocketSet::new(Vec::new()),
        tcp_bridges: Vec::new(), active_tcp_keys: HashMap::new(),
        stream_notify: stream_notify.clone(), start: Instant::now(), applied_mtu: init_mtu,
    };
    let (wake_tx, mut wake_rx) = mpsc::unbounded_channel::<()>();
    if exclusive_waker { tunnel.set_tun_stack_waker(Some(wake_tx)); } else { tunnel.add_tun_stack_waker(wake_tx); }
    let (mut cleanup_tick, mut sleep_dl, mut busy_iters) = (
        tokio::time::interval(Duration::from_secs(10)), tokio::time::Instant::now() + Duration::from_millis(50), 0u32,
    );
    let poll_sleep = tokio::time::sleep_until(sleep_dl);
    tokio::pin!(poll_sleep);

    loop {
        shard.refresh_mtu();
        let mut woke_idle = false;
        if shard.device.rx_queue.is_empty() {
            let idle_ms = if shard.tcp_bridges.is_empty() { 1000 } else { 50 };
            let next_ms = shard.iface.poll_delay(shard.now_smol(), &shard.sockets).map(|d| d.total_millis().clamp(1, idle_ms)).unwrap_or(idle_ms);
            let now_t = tokio::time::Instant::now();
            let target = now_t + Duration::from_millis(next_ms);
            if target < sleep_dl || sleep_dl <= now_t { sleep_dl = target; poll_sleep.as_mut().reset(sleep_dl); }
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                batch = async { match &mut inbound_rx { InboundRx::Single(rx) => rx.recv().await.map(|p| vec![p]), InboundRx::Batched(rx) => rx.recv().await } } => {
                    let Some(first) = batch else { break };
                    shard.refresh_mtu();
                    let mut n = 0usize;
                    for p in first { shard.handle_inbound_packet(p); n += 1; }
                    let max_d = if shard.udp.tx_sink.is_udp_active() { 12 } else { 32 };
                    while n < max_d {
                        match &mut inbound_rx {
                            InboundRx::Single(rx) => match rx.try_recv() { Ok(p) => { shard.handle_inbound_packet(p); n += 1; } Err(_) => break },
                            InboundRx::Batched(rx) => match rx.try_recv() { Ok(b) => for p in b { shard.handle_inbound_packet(p); n += 1; } Err(_) => break },
                        }
                    }
                }
                _ = stream_notify.notified() => {}
                Some(_) = wake_rx.recv() => { while wake_rx.try_recv().is_ok() {} }
                _ = &mut poll_sleep => { sleep_dl = tokio::time::Instant::now(); woke_idle = true; }
                _ = cleanup_tick.tick() => {
                    woke_idle = true;
                    if shard.handle_udp { shard.udp.gc(60_000); }
                    if let Some(ref p) = shard.rx_pool { p.push_batch(&mut shard.device.rx_recycle); }
                }
            }
        } else if shutdown.is_cancelled() { break; }

        shard.refresh_mtu();
        let udp_hot = shard.udp.tx_sink.is_udp_active();
        shard.pump(udp_hot);
        shard.device.flush_rx_recycle(shard.rx_pool.as_deref());
        if woke_idle { busy_iters = 0; } else {
            busy_iters += 1;
            if busy_iters >= if udp_hot || shard.udp.tx_sink.is_udp_active() { 1 } else { 12 } {
                busy_iters = 0; tokio::task::yield_now().await;
            }
        }
    }
    if let Some(ref p) = shard.rx_pool { p.push_batch(&mut shard.device.rx_recycle); }
    if exclusive_waker { tunnel.set_tun_stack_waker(None); }
}
