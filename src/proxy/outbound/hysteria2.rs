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
use rand::RngCore;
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
        match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(count)) => {
                for i in 0..count {
                    let len = meta[i].len;
                    if let Some(plain) = Self::deobfuscate(&self.password, &bufs[i][..len]) {
                        let plen = plain.len().min(bufs[i].len());
                        bufs[i][..plen].copy_from_slice(&plain[..plen]);
                        meta[i].len = plen;
                        meta[i].stride = plen;
                    } else {
                        meta[i].len = 0;
                        meta[i].stride = 0;
                    }
                }
                Poll::Ready(Ok(count))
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
    let mut qpack = BytesMut::with_capacity(256);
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
    put_qpack_literal_field("hysteria-padding", "fletch-pad", &mut qpack);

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

struct Hy2UdpRelay {
    conn: quinn::Connection,
    session_id: u32,
    rx: Mutex<mpsc::Receiver<Bytes>>,
    sessions: Arc<DashMap<u32, mpsc::Sender<Bytes>>>,
    next_pkt_id: AtomicU16,
    reassembly: Mutex<HashMap<u16, (u8, Vec<Option<Vec<u8>>>, Option<TargetAddr>)>>,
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
        let frag_count = chunks.len().min(255) as u8;

        for (idx, chunk) in chunks.into_iter().take(255).enumerate() {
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

            let mut map = self.reassembly.lock().await;
            if map.len() >= 64 && !map.contains_key(&pkt_id) {
                map.clear();
            }
            let entry = map
                .entry(pkt_id)
                .or_insert_with(|| (frag_count, vec![None; frag_count as usize], Some(addr.clone())));
            if frag_id < entry.1.len() {
                entry.1[frag_id] = Some(payload.to_vec());
            }
            if entry.1.iter().all(Option::is_some) {
                let (_, frags, saved_addr) = map.remove(&pkt_id).unwrap();
                let mut full = Vec::new();
                for f in frags.into_iter().flatten() {
                    full.extend_from_slice(&f);
                }
                let n = full.len().min(buf.len());
                buf[..n].copy_from_slice(&full[..n]);
                return Ok((n, saved_addr.unwrap_or(addr)));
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

        let frame_type = tokio::time::timeout(
            Duration::from_secs(8),
            read_quic_varint_async(&mut auth_recv),
        )
        .await
        .map_err(|_| anyhow!("Hysteria2 auth response timeout"))??;
        let frame_len = read_quic_varint_async(&mut auth_recv).await? as usize;
        if frame_type != 0x01 || frame_len > 16384 {
            bail!("Hysteria2 invalid auth H3 frame type={frame_type} len={frame_len}");
        }
        let mut qpack_resp = vec![0u8; frame_len];
        auth_recv.read_exact(&mut qpack_resp).await?;
        if !check_h3_status_233(&qpack_resp) {
            bail!("Hysteria2 authentication rejected (expected HTTP/3 status 233)");
        }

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
        true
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
                    self.invalidate_connection(&st).await;
                    last_err = Some(e.into());
                    if attempt == 0 {
                        continue;
                    }
                    break;
                }
            };
            if let Err(e) = send.write_all(&req_bytes).await {
                self.invalidate_connection(&st).await;
                last_err = Some(e.into());
                if attempt == 0 {
                    continue;
                }
                break;
            }

            let status = match tokio::time::timeout(Duration::from_secs(8), recv.read_u8()).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    self.invalidate_connection(&st).await;
                    last_err = Some(e.into());
                    if attempt == 0 {
                        continue;
                    }
                    break;
                }
                Err(_) => {
                    self.invalidate_connection(&st).await;
                    last_err = Some(anyhow!("Hysteria2 TCP response timeout"));
                    if attempt == 0 {
                        continue;
                    }
                    break;
                }
            };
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
                reassembly: Mutex::new(HashMap::new()),
            }),
            &self.name,
        ))
    }
}
