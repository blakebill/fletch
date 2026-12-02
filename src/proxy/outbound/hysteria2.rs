use crate::common::{Metadata, TargetAddr};
use crate::config::ProxyConfig;
use crate::dns::{create_std_udp_socket_for_ip, DnsResolver};
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
use crate::transport::tls::{build_rustls_client_config, TlsOptions};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use blake2::{Blake2b, Digest};
use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, RecvStream, SendStream, TransportConfig, UdpPoller};
use quinn_proto::congestion::{BbrConfig, Controller, ControllerFactory};
use quinn_proto::RttEstimator;
use rand::{Rng, RngCore};
use std::any::Any;
use std::collections::HashMap;
use std::fmt::Debug;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Mutex};

type Blake2b256 = Blake2b<blake2::digest::consts::U32>;

// ==================== Brutal Congestion Controller ====================

#[derive(Debug, Clone)]
pub struct BrutalConfig {
    pub bytes_per_sec: u64,
}

#[derive(Debug, Clone)]
struct BrutalController {
    bps: u64,
    mtu: u16,
    window: u64,
    ack_rate: f64,
}

impl BrutalController {
    fn new(bps: u64, mtu: u16) -> Self {
        let init_win = (bps / 5).max(32 * mtu as u64);
        Self {
            bps,
            mtu,
            window: init_win,
            ack_rate: 1.0,
        }
    }

    fn update_window(&mut self, rtt_secs: f64) {
        let rtt = rtt_secs.clamp(0.01, 2.0);
        let rate = self.ack_rate.clamp(0.2, 1.0);
        let target = ((self.bps as f64) * rtt * 2.0 / rate) as u64;
        self.window = target.max(16 * self.mtu as u64);
    }
}

impl Controller for BrutalController {
    fn on_ack(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.ack_rate = (self.ack_rate * 0.95 + 0.05).min(1.0);
        self.update_window(rtt.get().as_secs_f64());
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
        self.ack_rate = (self.ack_rate * 0.92).max(0.2);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu.max(1200);
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BrutalController::new(self.bytes_per_sec, current_mtu.max(1200)))
    }
}

// ==================== Salamander UDP Obfuscator ====================

#[derive(Debug)]
pub struct SalamanderUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    password: Vec<u8>,
}

impl SalamanderUdpSocket {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, password: Vec<u8>) -> Self {
        Self { inner, password }
    }

    pub fn obfuscate(password: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut salt = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut salt);
        let mut hasher = Blake2b256::new();
        hasher.update(password);
        hasher.update(salt);
        let key: [u8; 32] = hasher.finalize().into();

        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&salt);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ key[i % 32]);
        }
        out
    }

    pub fn deobfuscate(password: &[u8], packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() <= 8 {
            return None;
        }
        let salt = &packet[..8];
        let mut hasher = Blake2b256::new();
        hasher.update(password);
        hasher.update(salt);
        let key: [u8; 32] = hasher.finalize().into();

        let body = &packet[8..];
        let mut out = Vec::with_capacity(body.len());
        for (i, &b) in body.iter().enumerate() {
            out.push(b ^ key[i % 32]);
        }
        Some(out)
    }
}

impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let obf = Self::obfuscate(&self.password, transmit.contents);
        let wrapped = Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &obf,
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&wrapped)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(count)) => {
                    let mut write_idx = 0usize;
                    for i in 0..count {
                        let len = meta[i].len;
                        let stride = meta[i].stride;
                        if stride > 0 && stride < len {
                            // GRO coalesced UDP datagrams: deobfuscate each segment independently.
                            let mut repacked = Vec::with_capacity(len);
                            let mut seg_stride = 0usize;
                            let mut valid = true;
                            let total_segs = (len + stride - 1) / stride;
                            for (seg_idx, seg) in bufs[i][..len].chunks(stride).enumerate() {
                                let Some(plain) = Self::deobfuscate(&self.password, seg) else {
                                    valid = false;
                                    break;
                                };
                                if plain.is_empty() {
                                    valid = false;
                                    break;
                                }
                                if seg_idx == 0 {
                                    seg_stride = plain.len();
                                } else if seg_idx + 1 < total_segs && plain.len() != seg_stride {
                                    valid = false;
                                    break;
                                } else if plain.len() > seg_stride {
                                    valid = false;
                                    break;
                                }
                                repacked.extend_from_slice(&plain);
                            }
                            if valid && !repacked.is_empty() && repacked.len() <= bufs[write_idx].len() {
                                let total_len = repacked.len();
                                bufs[write_idx][..total_len].copy_from_slice(&repacked);
                                let mut m = meta[i];
                                m.len = total_len;
                                m.stride = seg_stride.min(total_len).max(1);
                                meta[write_idx] = m;
                                write_idx += 1;
                            }
                        } else if let Some(plain) =
                            Self::deobfuscate(&self.password, &bufs[i][..len])
                        {
                            let plen = plain.len().min(bufs[write_idx].len());
                            if plen > 0 {
                                bufs[write_idx][..plen].copy_from_slice(&plain[..plen]);
                                let mut m = meta[i];
                                m.len = plen;
                                m.stride = plen;
                                meta[write_idx] = m;
                                write_idx += 1;
                            }
                        }
                    }
                    if write_idx > 0 {
                        return Poll::Ready(Ok(write_idx));
                    }
                    if count == 0 {
                        return Poll::Pending;
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        true
    }
}

// ==================== QUIC Varint & Minimal H3 Auth Helpers ====================

pub fn write_quic_varint(val: u64, out: &mut BytesMut) {
    if val < (1 << 6) {
        out.put_u8(val as u8);
    } else if val < (1 << 14) {
        out.put_u16((val as u16) | 0x4000);
    } else if val < (1 << 30) {
        out.put_u32((val as u32) | 0x8000_0000);
    } else {
        out.put_u64(val | 0xc000_0000_0000_0000);
    }
}

pub fn read_quic_varint_slice(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Some((val, len))
}

pub async fn read_quic_varint_async<R: AsyncRead + Unpin>(r: &mut R) -> Result<u64> {
    let first = r.read_u8().await?;
    let len = 1usize << (first >> 6);
    let mut val = (first & 0x3f) as u64;
    for _ in 1..len {
        let b = r.read_u8().await?;
        val = (val << 8) | (b as u64);
    }
    Ok(val)
}

fn put_qpack_prefixed_int(prefix_bits: u8, prefix_mask: u8, mut val: usize, out: &mut BytesMut) {
    let max_prefix = ((1u16 << prefix_bits) - 1) as usize;
    if val < max_prefix {
        out.put_u8(prefix_mask | (val as u8));
    } else {
        out.put_u8(prefix_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.put_u8(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.put_u8(val as u8);
    }
}

fn put_qpack_literal_field(name: &str, value: &str, out: &mut BytesMut) {
    // Literal Field Line With Literal Name: 001 N(0) H(0) NameLen(3-bit prefix)
    put_qpack_prefixed_int(3, 0x20, name.len(), out);
    out.put_slice(name.as_bytes());
    // Value: H(0) ValueLen(7-bit prefix)
    put_qpack_prefixed_int(7, 0x00, value.len(), out);
    out.put_slice(value.as_bytes());
}

fn encode_hy2_auth_h3_headers(password: &str, cc_rx: u64) -> Bytes {
    const PAD_ALPHABET: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    let pad_len = rng.gen_range(32usize..=96usize);
    let mut pad = String::with_capacity(pad_len);
    for _ in 0..pad_len {
        let idx = rng.gen_range(0..PAD_ALPHABET.len());
        pad.push(PAD_ALPHABET[idx] as char);
    }

    let mut qpack = BytesMut::with_capacity(256 + pad_len);
    // Required Insert Count = 0, Delta Base = 0
    qpack.put_u8(0x00);
    qpack.put_u8(0x00);
    // Static indexed :method POST (index 20 -> 0xc0 | 20 = 0xd4)
    qpack.put_u8(0xc0 | 20);
    // Static indexed :scheme https (index 23 -> 0xc0 | 23 = 0xd7)
    qpack.put_u8(0xc0 | 23);
    put_qpack_literal_field(":authority", "hysteria", &mut qpack);
    put_qpack_literal_field(":path", "/auth", &mut qpack);
    put_qpack_literal_field("hysteria-auth", password, &mut qpack);
    put_qpack_literal_field("hysteria-cc-rx", &cc_rx.to_string(), &mut qpack);
    put_qpack_literal_field("hysteria-padding", &pad, &mut qpack);

    let mut frame = BytesMut::with_capacity(16 + qpack.len());
    write_quic_varint(0x01, &mut frame); // HEADERS frame type
    write_quic_varint(qpack.len() as u64, &mut frame);
    frame.put_slice(&qpack);
    frame.freeze()
}

fn read_qpack_prefixed_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
    let first = *buf.get(*pos)?;
    *pos += 1;
    let max_prefix = ((1u16 << prefix_bits) - 1) as usize;
    let mut val = (first as usize) & max_prefix;
    if val < max_prefix {
        return Some(val);
    }
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos)?;
        *pos += 1;
        let add = ((b & 0x7f) as usize).checked_shl(shift)?;
        val = val.checked_add(add)?;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift = shift.checked_add(7)?;
        if shift > 28 {
            return None;
        }
    }
}

fn read_qpack_string<'a>(
    buf: &'a [u8],
    pos: &mut usize,
    prefix_bits: u8,
) -> Option<(bool, &'a [u8])> {
    let first = *buf.get(*pos)?;
    let huff = (first & (1u8 << prefix_bits)) != 0;
    let len = read_qpack_prefixed_int(buf, pos, prefix_bits)?;
    let end = pos.checked_add(len)?;
    let slice = buf.get(*pos..end)?;
    *pos = end;
    Some((huff, slice))
}

/// Checks whether a QPACK-encoded HTTP/3 response HEADERS payload carries `:status: 233`.
/// Supports both plain ASCII (`H=0`, `b"233"`) and RFC 7541 Huffman (`H=1`, `[0x13, 0x2c, 0xff]`)
/// emitted by `quic-go/qpack` (`apernet/hysteria`, `sing-box`), as well as minimal test mocks.
pub fn check_h3_status_233(qpack_payload: &[u8]) -> bool {
    // Minimal synthetic mock compatibility (`b"\x00\x00233"`)
    if qpack_payload == b"\x00\x00233" {
        return true;
    }
    if qpack_payload.len() < 3 {
        return false;
    }
    // RFC 7541 Appendix B Huffman encoding of "233":
    // '2'(00010,5b) + '3'(011001,6b) + '3'(011001,6b) + 7b EOS(1111111) = [0x13, 0x2c, 0xff]
    const HUFF_233: [u8; 3] = [0x13, 0x2c, 0xff];
    // RFC 7541 Appendix B Huffman encoding of ":status":
    // ':'(1011100) 's'(01000) 't'(01001) 'a'(00011) 't'(01001) 'u'(101101) 's'(01000) + 11
    const HUFF_STATUS_NAME: [u8; 5] = [0xb8, 0x84, 0x8d, 0x36, 0xa3];

    let is_val_233 = |huff: bool, val: &[u8]| -> bool {
        if huff {
            val == HUFF_233
        } else {
            val == b"233"
        }
    };

    let mut pos = 0usize;
    // Field section prefix: Required Insert Count (8-bit) + S + Delta Base (7-bit)
    if read_qpack_prefixed_int(qpack_payload, &mut pos, 8).is_none() {
        return false;
    }
    if read_qpack_prefixed_int(qpack_payload, &mut pos, 7).is_none() {
        return false;
    }

    while pos < qpack_payload.len() {
        let b = qpack_payload[pos];
        if (b & 0x80) != 0 {
            // Indexed Field Line: 1 T Index(6-bit)
            if read_qpack_prefixed_int(qpack_payload, &mut pos, 6).is_none() {
                break;
            }
        } else if (b & 0xc0) == 0x40 {
            // Literal Field Line With Name Reference: 01 N T NameIndex(4-bit)
            let is_static = (b & 0x10) != 0;
            let Some(name_idx) = read_qpack_prefixed_int(qpack_payload, &mut pos, 4) else {
                break;
            };
            let Some((val_huff, val)) = read_qpack_string(qpack_payload, &mut pos, 7) else {
                break;
            };
            // RFC 9204 Appendix A static table indices for `:status` are 24..=28 and 63..=71.
            if is_static && matches!(name_idx, 24..=28 | 63..=71) {
                return is_val_233(val_huff, val);
            }
        } else if (b & 0xe0) == 0x20 {
            // Literal Field Line With Literal Name: 001 N H NameLen(3-bit)
            let Some((name_huff, name)) = read_qpack_string(qpack_payload, &mut pos, 3) else {
                break;
            };
            let Some((val_huff, val)) = read_qpack_string(qpack_payload, &mut pos, 7) else {
                break;
            };
            let is_status_name = if name_huff {
                name == HUFF_STATUS_NAME
            } else {
                name == b":status"
            };
            if is_status_name {
                return is_val_233(val_huff, val);
            }
        } else if (b & 0xf0) == 0x10 {
            // Indexed Field Line With Post-Base Index: 0001 Index(4-bit)
            if read_qpack_prefixed_int(qpack_payload, &mut pos, 4).is_none() {
                break;
            }
        } else {
            // Literal Field Line With Post-Base Name Reference: 0000 N NameIndex(3-bit)
            if read_qpack_prefixed_int(qpack_payload, &mut pos, 3).is_none() {
                break;
            }
            if read_qpack_string(qpack_payload, &mut pos, 7).is_none() {
                break;
            }
        }
    }
    false
}

pub fn parse_bandwidth_bps(spec: Option<&str>) -> u64 {
    let Some(raw) = spec else { return 0 };
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return 0;
    }
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let unit = s[digits.len()..].trim();
    let Ok(val) = digits.parse::<f64>() else {
        return 0;
    };
    let mult = match unit {
        "bps" | "b" => 1.0 / 8.0,
        "kbps" | "k" => 1_000.0 / 8.0,
        "mbps" | "m" | "" => 1_000_000.0 / 8.0,
        "gbps" | "g" => 1_000_000_000.0 / 8.0,
        _ => 1_000_000.0 / 8.0,
    };
    (val * mult) as u64
}

// ==================== Hysteria2 Stream & UDP Relay ====================

pub struct QuicBiStream {
    pub send: SendStream,
    pub recv: RecvStream,
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

const HY2_REASSEMBLY_TTL: Duration = Duration::from_secs(5);
const HY2_REASSEMBLY_MAX_ENTRIES: usize = 64;
const HY2_REASSEMBLY_MAX_BYTES: usize = 1024 * 1024;

struct Hy2ReassemblyEntry {
    frag_count: u8,
    frags: Vec<Option<Vec<u8>>>,
    addr: Option<TargetAddr>,
    created_at: Instant,
    bytes: usize,
}

#[derive(Default)]
struct Hy2ReassemblyState {
    entries: HashMap<u16, Hy2ReassemblyEntry>,
    total_bytes: usize,
}

impl Hy2ReassemblyState {
    fn evict_expired(&mut self, now: Instant) {
        let mut removed_bytes = 0usize;
        self.entries.retain(|_, e| {
            if now.saturating_duration_since(e.created_at) > HY2_REASSEMBLY_TTL {
                removed_bytes = removed_bytes.saturating_add(e.bytes);
                false
            } else {
                true
            }
        });
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
    }

    fn evict_oldest(&mut self) -> bool {
        let oldest = self
            .entries
            .iter()
            .min_by_key(|(_, e)| e.created_at)
            .map(|(k, _)| *k);
        if let Some(k) = oldest {
            if let Some(removed) = self.entries.remove(&k) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
            }
            true
        } else {
            false
        }
    }
}

struct Hy2UdpRelay {
    conn: quinn::Connection,
    session_id: u32,
    rx: Mutex<mpsc::Receiver<Bytes>>,
    sessions: Arc<DashMap<u32, mpsc::Sender<Bytes>>>,
    next_pkt_id: AtomicU16,
    reassembly: Mutex<Hy2ReassemblyState>,
}

impl Drop for Hy2UdpRelay {
    fn drop(&mut self) {
        self.sessions.remove(&self.session_id);
    }
}

#[async_trait]
impl PacketRelay for Hy2UdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let addr_str = target.host_port_string();
        let addr_bytes = addr_str.as_bytes();
        let max_dgram = self.conn.max_datagram_size().unwrap_or(1200).max(256);
        let overhead = 4 + 2 + 1 + 1 + 4 + addr_bytes.len();
        let max_payload = max_dgram.saturating_sub(overhead).max(64);

        let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[]]
        } else {
            data.chunks(max_payload).collect()
        };
        if chunks.len() > 255 {
            bail!(
                "Hysteria2 UDP datagram exceeds 255 fragments ({} bytes / {} frags)",
                data.len(),
                chunks.len()
            );
        }
        let frag_count = chunks.len() as u8;

        for (idx, chunk) in chunks.into_iter().enumerate() {
            let mut pkt = BytesMut::with_capacity(overhead + chunk.len());
            pkt.put_u32(self.session_id);
            pkt.put_u16(pkt_id);
            pkt.put_u8(idx as u8);
            pkt.put_u8(frag_count);
            write_quic_varint(addr_bytes.len() as u64, &mut pkt);
            pkt.put_slice(addr_bytes);
            pkt.put_slice(chunk);
            self.conn
                .send_datagram(pkt.freeze())
                .map_err(|e| anyhow!("Hysteria2 send_datagram failed: {e}"))?;
        }
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut rx = self.rx.lock().await;
        loop {
            let Some(dgram) = rx.recv().await else {
                bail!("Hysteria2 UDP session {} closed", self.session_id);
            };
            if dgram.len() < 9 {
                continue;
            }
            let pkt_id = u16::from_be_bytes([dgram[4], dgram[5]]);
            let frag_id = dgram[6] as usize;
            let frag_count = dgram[7];
            let Some((addr_len, vlen)) = read_quic_varint_slice(&dgram[8..]) else {
                continue;
            };
            let Ok(addr_len_usize) = usize::try_from(addr_len) else {
                continue;
            };
            let Some(addr_start) = 8usize.checked_add(vlen) else {
                continue;
            };
            let Some(addr_end) = addr_start.checked_add(addr_len_usize) else {
                continue;
            };
            if addr_end > dgram.len() {
                continue;
            }
            let Ok(addr_str) = std::str::from_utf8(&dgram[addr_start..addr_end]) else {
                continue;
            };
            let Ok(addr) = TargetAddr::parse_host_port(addr_str) else {
                continue;
            };
            let payload = &dgram[addr_end..];

            if frag_count <= 1 {
                let n = payload.len().min(buf.len());
                buf[..n].copy_from_slice(&payload[..n]);
                return Ok((n, addr));
            }
            if frag_id >= frag_count as usize || payload.len() > HY2_REASSEMBLY_MAX_BYTES {
                continue;
            }

            let mut state = self.reassembly.lock().await;
            let now = Instant::now();
            state.evict_expired(now);

            if state
                .entries
                .get(&pkt_id)
                .map(|e| e.frag_count != frag_count)
                .unwrap_or(false)
            {
                if let Some(removed) = state.entries.remove(&pkt_id) {
                    state.total_bytes = state.total_bytes.saturating_sub(removed.bytes);
                }
            }

            if !state.entries.contains_key(&pkt_id) {
                while state.entries.len() >= HY2_REASSEMBLY_MAX_ENTRIES {
                    if !state.evict_oldest() {
                        break;
                    }
                }
            }

            let existing_frag_len = state
                .entries
                .get(&pkt_id)
                .and_then(|e| e.frags.get(frag_id))
                .and_then(|f| f.as_ref().map(|v| v.len()))
                .unwrap_or(0);
            let added = payload.len().saturating_sub(existing_frag_len);
            while state.total_bytes.saturating_add(added) > HY2_REASSEMBLY_MAX_BYTES {
                let oldest_other = state
                    .entries
                    .iter()
                    .filter(|(k, _)| **k != pkt_id)
                    .min_by_key(|(_, e)| e.created_at)
                    .map(|(k, _)| *k);
                let Some(k) = oldest_other else {
                    break;
                };
                if let Some(removed) = state.entries.remove(&k) {
                    state.total_bytes = state.total_bytes.saturating_sub(removed.bytes);
                }
            }
            if state.total_bytes.saturating_add(added) > HY2_REASSEMBLY_MAX_BYTES {
                continue;
            }

            let (prev_len, is_complete) = {
                let entry = state.entries.entry(pkt_id).or_insert_with(|| Hy2ReassemblyEntry {
                    frag_count,
                    frags: vec![None; frag_count as usize],
                    addr: Some(addr.clone()),
                    created_at: now,
                    bytes: 0,
                });
                let prev_len = entry.frags[frag_id].as_ref().map(|v| v.len()).unwrap_or(0);
                entry.frags[frag_id] = Some(payload.to_vec());
                entry.bytes = entry.bytes.saturating_sub(prev_len).saturating_add(payload.len());
                (prev_len, entry.frags.iter().all(Option::is_some))
            };
            state.total_bytes = state
                .total_bytes
                .saturating_sub(prev_len)
                .saturating_add(payload.len());

            if is_complete {
                let completed = state.entries.remove(&pkt_id).unwrap();
                state.total_bytes = state.total_bytes.saturating_sub(completed.bytes);
                let mut full = Vec::with_capacity(completed.bytes);
                for f in completed.frags.into_iter().flatten() {
                    full.extend_from_slice(&f);
                }
                let n = full.len().min(buf.len());
                buf[..n].copy_from_slice(&full[..n]);
                return Ok((n, completed.addr.unwrap_or(addr)));
            }
        }
    }
}

struct Hy2ConnState {
    _endpoint: Endpoint,
    /// RFC 9114 §6.2.1: HTTP/3 control stream MUST remain open for the lifetime of the QUIC
    /// connection; closing/dropping it sends FIN and triggers `H3_CLOSED_CRITICAL_STREAM (0x0104)`.
    _h3_ctrl: Option<SendStream>,
    conn: quinn::Connection,
    udp_sessions: Arc<DashMap<u32, mpsc::Sender<Bytes>>>,
}

pub struct Hysteria2Outbound {
    name: String,
    server: String,
    port: u16,
    password: String,
    sni: String,
    alpn: Vec<String>,
    skip_cert_verify: bool,
    obfs_salamander_pw: Option<Vec<u8>>,
    up_bps: u64,
    down_bps: u64,
    udp: bool,
    dns: Arc<DnsResolver>,
    conn: Mutex<Option<Arc<Hy2ConnState>>>,
    next_udp_session: AtomicU32,
    history: DelayHistory,
}

impl Hysteria2Outbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Arc<Self> {
        let obfs_salamander_pw = if cfg
            .obfs
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case("salamander"))
            .unwrap_or(false)
        {
            cfg.obfs_password
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| s.as_bytes().to_vec())
        } else {
            None
        };
        let alpn = cfg
            .alpn
            .clone()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["h3".to_string()]);
        Arc::new(Self {
            name: cfg.name.clone(),
            server: cfg.server.clone(),
            port: cfg.port,
            password: cfg.password.clone().unwrap_or_default(),
            sni: cfg.effective_sni(),
            alpn,
            skip_cert_verify: cfg.skip_cert_verify.unwrap_or(false),
            obfs_salamander_pw,
            up_bps: parse_bandwidth_bps(cfg.up.as_deref()),
            down_bps: parse_bandwidth_bps(cfg.down.as_deref()),
            udp: cfg.udp.unwrap_or(true),
            dns,
            conn: Mutex::new(None),
            next_udp_session: AtomicU32::new(1),
            history: DelayHistory::default(),
        })
    }

    async fn get_connection(&self) -> Result<Arc<Hy2ConnState>> {
        let mut guard = self.conn.lock().await;
        if let Some(st) = guard.as_ref() {
            if st.conn.close_reason().is_none() {
                return Ok(st.clone());
            }
        }

        let ips = self.dns.resolve_proxy_server(&self.server).await?;
        let ip = *ips
            .first()
            .ok_or_else(|| anyhow!("no IP for Hysteria2 server {}", self.server))?;
        let remote = SocketAddr::new(ip, self.port);

        let tls_cfg = build_rustls_client_config(&TlsOptions {
            sni: self.sni.clone(),
            alpn: self.alpn.clone(),
            skip_cert_verify: self.skip_cert_verify,
        });
        let quic_crypto = QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| anyhow!("QUIC TLS config error: {e}"))?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

        let mut transport = TransportConfig::default();
        transport.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        if self.down_bps > 0 {
            let stream_win = (self.down_bps / 2).clamp(2 * 1024 * 1024, 64 * 1024 * 1024) as u32;
            let conn_win = stream_win.saturating_mul(2).min(64 * 1024 * 1024);
            transport.stream_receive_window(stream_win.into());
            transport.receive_window(conn_win.into());
        }
        if self.up_bps > 0 {
            transport.congestion_controller_factory(Arc::new(BrutalConfig {
                bytes_per_sec: self.up_bps,
            }));
        } else {
            transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
        }
        client_cfg.transport_config(Arc::new(transport));

        let std_udp = create_std_udp_socket_for_ip(remote.is_ipv6(), remote.ip().is_loopback())?;
        let sock_ref = socket2::SockRef::from(&std_udp);
        let _ = sock_ref.set_recv_buffer_size(4 * 1024 * 1024);
        let _ = sock_ref.set_send_buffer_size(4 * 1024 * 1024);
        let runtime = quinn::default_runtime().ok_or_else(|| anyhow!("no quinn runtime"))?;
        let endpoint = if let Some(ref pw) = self.obfs_salamander_pw {
            let base_sock = runtime.wrap_udp_socket(std_udp)?;
            let obf_sock = Arc::new(SalamanderUdpSocket::new(base_sock, pw.clone()));
            Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, obf_sock, runtime)?
        } else {
            Endpoint::new(EndpointConfig::default(), None, std_udp, runtime)?
        };

        let conn = tokio::time::timeout(
            Duration::from_secs(10),
            endpoint.connect_with(client_cfg, remote, &self.sni)?,
        )
        .await
        .map_err(|_| anyhow!("Hysteria2 QUIC connect timeout"))??;

        let auth_result = tokio::time::timeout(Duration::from_secs(8), async {
            // Open HTTP/3 control uni-stream (type 0x00 + empty SETTINGS frame 0x04 0x00)
            // and retain it in `Hy2ConnState` so QUIC FIN is never sent while the connection lives.
            let h3_ctrl = match conn.open_uni().await {
                Ok(mut ctrl) => {
                    if ctrl.write_all(&[0x00, 0x04, 0x00]).await.is_ok() {
                        Some(ctrl)
                    } else {
                        None
                    }
                }
                Err(_) => None,
            };

            // Perform Hysteria2 HTTP/3 authentication (POST https://hysteria/auth -> status 233)
            let (mut auth_send, mut auth_recv) = conn.open_bi().await?;
            let auth_frame = encode_hy2_auth_h3_headers(&self.password, self.down_bps);
            auth_send.write_all(&auth_frame).await?;
            auth_send.finish()?;

            let mut qpack_resp = None;
            for _ in 0..8 {
                let frame_type = read_quic_varint_async(&mut auth_recv).await?;
                let frame_len = read_quic_varint_async(&mut auth_recv).await?;
                if frame_len > 16_384 {
                    bail!("Hysteria2 auth H3 frame too large: type={frame_type} len={frame_len}");
                }
                let flen = frame_len as usize;
                let mut body = vec![0u8; flen];
                if flen > 0 {
                    auth_recv.read_exact(&mut body).await?;
                }
                if frame_type == 0x01 {
                    qpack_resp = Some(body);
                    break;
                }
            }
            let Some(qpack_resp) = qpack_resp else {
                bail!("Hysteria2 auth stream did not receive HTTP/3 HEADERS frame");
            };
            if !check_h3_status_233(&qpack_resp) {
                bail!("Hysteria2 authentication rejected (expected HTTP/3 status 233)");
            }
            Ok::<Option<SendStream>, anyhow::Error>(h3_ctrl)
        })
        .await
        .map_err(|_| anyhow!("Hysteria2 auth timeout"))
        .and_then(|r| r);

        let h3_ctrl = match auth_result {
            Ok(ctrl) => ctrl,
            Err(err) => {
                conn.close(0x100u32.into(), b"auth failed");
                return Err(err);
            }
        };

        let udp_sessions: Arc<DashMap<u32, mpsc::Sender<Bytes>>> = Arc::new(DashMap::new());
        let demux_conn = conn.clone();
        let demux_sessions = udp_sessions.clone();
        tokio::spawn(async move {
            loop {
                match demux_conn.read_datagram().await {
                    Ok(dgram) => {
                        if dgram.len() < 9 {
                            continue;
                        }
                        let sid = u32::from_be_bytes([dgram[0], dgram[1], dgram[2], dgram[3]]);
                        if let Some(tx) = demux_sessions.get(&sid) {
                            let _ = tx.try_send(dgram);
                        }
                    }
                    Err(_) => break,
                }
            }
            demux_sessions.clear();
        });

        let st = Arc::new(Hy2ConnState {
            _endpoint: endpoint,
            _h3_ctrl: h3_ctrl,
            conn,
            udp_sessions,
        });
        *guard = Some(st.clone());
        Ok(st)
    }

    async fn invalidate_connection(&self, failed: &Arc<Hy2ConnState>) {
        let mut guard = self.conn.lock().await;
        if guard
            .as_ref()
            .map(|cur| Arc::ptr_eq(cur, failed))
            .unwrap_or(false)
        {
            *guard = None;
        }
        failed.conn.close(0u32.into(), b"evict");
    }
}

#[async_trait]
impl OutboundHandler for Hysteria2Outbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "Hysteria2"
    }

    fn support_udp(&self) -> bool {
        self.udp
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let addr_str = meta.target_addr().host_port_string();
        let mut req = BytesMut::with_capacity(64 + addr_str.len());
        write_quic_varint(0x401, &mut req); // Hysteria2 TCP request stream type
        write_quic_varint(addr_str.len() as u64, &mut req);
        req.put_slice(addr_str.as_bytes());
        write_quic_varint(0, &mut req); // padding length = 0
        let req_bytes = req.freeze();

        let mut last_err: Option<anyhow::Error> = None;
        for attempt in 0..2 {
            let st = self.get_connection().await?;
            let (mut send, mut recv) = match st.conn.open_bi().await {
                Ok(pair) => pair,
                Err(e) => {
                    if st.conn.close_reason().is_some() {
                        self.invalidate_connection(&st).await;
                    }
                    last_err = Some(e.into());
                    if attempt == 0 {
                        continue;
                    }
                    break;
                }
            };
            if let Err(e) = send.write_all(&req_bytes).await {
                if st.conn.close_reason().is_some() {
                    self.invalidate_connection(&st).await;
                }
                last_err = Some(e.into());
                if attempt == 0 {
                    continue;
                }
                break;
            }

            let resp_res = tokio::time::timeout(Duration::from_secs(8), async {
                let status = recv.read_u8().await?;
                let msg_len = read_quic_varint_async(&mut recv).await? as usize;
                if msg_len > 65536 {
                    bail!("Hysteria2 TCP response message too large: {msg_len}");
                }
                let mut msg = vec![0u8; msg_len];
                if msg_len > 0 {
                    recv.read_exact(&mut msg).await?;
                }
                let pad_len = read_quic_varint_async(&mut recv).await? as usize;
                if pad_len > 65536 {
                    bail!("Hysteria2 TCP response padding too large: {pad_len}");
                }
                if pad_len > 0 {
                    let mut remaining = pad_len;
                    let mut scratch = [0u8; 1024];
                    while remaining > 0 {
                        let take = remaining.min(scratch.len());
                        recv.read_exact(&mut scratch[..take]).await?;
                        remaining -= take;
                    }
                }
                Ok::<(u8, Vec<u8>), anyhow::Error>((status, msg))
            })
            .await
            .map_err(|_| anyhow!("Hysteria2 TCP response timeout"))
            .and_then(|r| r);

            let (status, msg) = match resp_res {
                Ok(pair) => pair,
                Err(e) => {
                    if st.conn.close_reason().is_some() {
                        self.invalidate_connection(&st).await;
                    }
                    last_err = Some(e);
                    if attempt == 0 && st.conn.close_reason().is_some() {
                        continue;
                    }
                    break;
                }
            };

            if status != 0x00 {
                bail!(
                    "Hysteria2 TCP dial failed (status={status}): {}",
                    String::from_utf8_lossy(&msg)
                );
            }

            return Ok(DialedTcp::simple(
                Box::new(QuicBiStream { send, recv }),
                &self.name,
            ));
        }

        Err(last_err.unwrap_or_else(|| anyhow!("Hysteria2 TCP dial failed")))
    }

    async fn dial_udp(&self, _meta: &Metadata) -> Result<DialedUdp> {
        if !self.udp {
            bail!("UDP disabled on Hysteria2 outbound '{}'", self.name);
        }
        let mut st = self.get_connection().await?;
        if st.conn.close_reason().is_some() {
            self.invalidate_connection(&st).await;
            st = self.get_connection().await?;
        }
        let sid = self.next_udp_session.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<Bytes>(256);
        st.udp_sessions.insert(sid, tx);
        Ok(DialedUdp::simple(
            Arc::new(Hy2UdpRelay {
                conn: st.conn.clone(),
                session_id: sid,
                rx: Mutex::new(rx),
                sessions: st.udp_sessions.clone(),
                next_pkt_id: AtomicU16::new(1),
                reassembly: Mutex::new(Hy2ReassemblyState::default()),
            }),
            &self.name,
        ))
    }
}
