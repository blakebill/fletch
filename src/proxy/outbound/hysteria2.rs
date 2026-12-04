use super::{build_quic_client_config, dial_quic_connection, parse_salamander_pw, QuicBbrFactory, QuicConnSlot, UdpFragReassembler};
use crate::{
    common::{Metadata, TargetAddr}, config::ProxyConfig, dns::DnsResolver,
    proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay}, transport::io_err,
};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use blake2::{Blake2b, Digest};
use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use quinn::{udp::{RecvMeta, Transmit}, AsyncUdpSocket, Endpoint, RecvStream, SendStream, TransportConfig, UdpPoller};
use quinn_proto::{congestion::{BbrConfig, Controller, ControllerFactory}, RttEstimator};
use rand::{Rng, RngCore};
use std::{
    any::Any, io::{self, IoSliceMut}, net::SocketAddr, pin::Pin,
    sync::{atomic::{AtomicU16, AtomicU32, Ordering}, Arc},
    task::{ready, Context, Poll}, time::{Duration, Instant},
};
use tokio::{io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf}, sync::{mpsc, Mutex}};

type Blake2b256 = Blake2b<blake2::digest::consts::U32>;

#[derive(Debug, Clone)]
pub struct BrutalConfig { pub bytes_per_sec: u64 }
#[derive(Debug, Clone)]
struct BrutalController { bps: u64, mtu: u16, window: u64, ack_rate: f64 }

impl Controller for BrutalController {
    fn on_ack(&mut self, _: Instant, _: Instant, _: u64, _: bool, rtt: &RttEstimator) {
        self.ack_rate = (self.ack_rate * 0.95 + 0.05).min(1.0);
        let rtt_s = rtt.get().as_secs_f64().clamp(0.01, 2.0);
        self.window = (((self.bps as f64) * rtt_s * 2.0 / self.ack_rate.clamp(0.2, 1.0)) as u64).max(16 * self.mtu as u64);
    }
    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) { self.ack_rate = (self.ack_rate * 0.92).max(0.2); }
    fn on_mtu_update(&mut self, new_mtu: u16) { self.mtu = new_mtu.max(1200); }
    fn window(&self) -> u64 { self.window }
    fn clone_box(&self) -> Box<dyn Controller> { Box::new(self.clone()) }
    fn initial_window(&self) -> u64 { self.window }
    fn into_any(self: Box<Self>) -> Box<dyn Any> { self }
}
impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, _: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let mtu = current_mtu.max(1200);
        Box::new(BrutalController { bps: self.bytes_per_sec, mtu, window: (self.bytes_per_sec / 5).max(32 * mtu as u64), ack_rate: 1.0 })
    }
}

#[inline]
fn salamander_key(password: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut h = Blake2b256::new();
    h.update(password); h.update(salt);
    h.finalize().into()
}

#[inline]
fn xor_key32_in_place(data: &mut [u8], key: &[u8; 32]) {
    let ks = [0usize, 8, 16, 24].map(|o| u64::from_ne_bytes(key[o..o + 8].try_into().unwrap()));
    let mut chunks = data.chunks_exact_mut(32);
    for c in &mut chunks {
        for (i, &k) in ks.iter().enumerate() {
            let off = i * 8;
            let v = u64::from_ne_bytes(c[off..off + 8].try_into().unwrap()) ^ k;
            c[off..off + 8].copy_from_slice(&v.to_ne_bytes());
        }
    }
    for (b, &kb) in chunks.into_remainder().iter_mut().zip(key.iter()) { *b ^= kb; }
}

#[inline]
fn obfuscate_into(password: &[u8], payload: &[u8], dst: &mut [u8]) {
    rand::thread_rng().fill_bytes(&mut dst[..8]);
    let key = salamander_key(password, &dst[..8]);
    dst[8..].copy_from_slice(payload);
    xor_key32_in_place(&mut dst[8..], &key);
}

#[derive(Debug)]
pub struct SalamanderUdpSocket { inner: Arc<dyn AsyncUdpSocket>, password: Vec<u8> }
impl SalamanderUdpSocket {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, password: Vec<u8>) -> Self { Self { inner, password } }
    pub fn obfuscate(password: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 8 + payload.len()];
        obfuscate_into(password, payload, &mut out);
        out
    }
    pub fn deobfuscate(password: &[u8], packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() <= 8 { return None; }
        let mut out = packet[8..].to_vec();
        xor_key32_in_place(&mut out, &salamander_key(password, &packet[..8]));
        Some(out)
    }
}

impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> { self.inner.clone().create_io_poller() }
    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        let (total, mut stack, mut heap) = (8 + t.contents.len(), [0u8; 2048], Vec::new());
        let obf: &[u8] = if total <= stack.len() {
            obfuscate_into(&self.password, t.contents, &mut stack[..total]); &stack[..total]
        } else {
            heap.resize(total, 0); obfuscate_into(&self.password, t.contents, &mut heap); &heap
        };
        self.inner.try_send(&Transmit { destination: t.destination, ecn: t.ecn, contents: obf, segment_size: None, src_ip: t.src_ip })
    }
    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        loop {
            let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
            let mut widx = 0usize;
            for i in 0..count {
                let (len, stride) = (meta[i].len, meta[i].stride);
                let (out_len, out_stride) = if stride > 0 && stride < len {
                    let (mut off, mut ss, mut ok, segs) = (0usize, 0usize, true, (len + stride - 1) / stride);
                    let sl = &mut bufs[i][..len];
                    for seg in 0..segs {
                        let (s, e) = (seg * stride, ((seg + 1) * stride).min(len));
                        if e - s <= 8 { ok = false; break; }
                        let (key, plen) = (salamander_key(&self.password, &sl[s..s + 8]), e - s - 8);
                        if seg == 0 { ss = plen; } else if (seg + 1 < segs && plen != ss) || plen > ss { ok = false; break; }
                        sl.copy_within(s + 8..e, off);
                        xor_key32_in_place(&mut sl[off..off + plen], &key);
                        off += plen;
                    }
                    if ok && off > 0 { (off, ss.min(off).max(1)) } else { continue; }
                } else if len > 8 {
                    let key = salamander_key(&self.password, &bufs[i][..8]);
                    let plen = len - 8;
                    bufs[i][..len].copy_within(8.., 0);
                    xor_key32_in_place(&mut bufs[i][..plen], &key);
                    (plen, plen)
                } else { continue; };
                let final_len = if widx != i {
                    let (left, right) = bufs.split_at_mut(i);
                    let n = out_len.min(left[widx].len());
                    left[widx][..n].copy_from_slice(&right[0][..n]);
                    n
                } else { out_len };
                let mut m = meta[i];
                m.len = final_len; m.stride = out_stride.min(final_len).max(1);
                meta[widx] = m;
                widx += 1;
            }
            if widx > 0 { return Poll::Ready(Ok(widx)); }
            if count == 0 { return Poll::Pending; }
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> { self.inner.local_addr() }
    fn max_transmit_segments(&self) -> usize { 1 }
    fn max_receive_segments(&self) -> usize { 1 }
    fn may_fragment(&self) -> bool { true }
}

pub fn write_quic_varint(val: u64, out: &mut BytesMut) {
    if val < (1 << 6) { out.put_u8(val as u8); }
    else if val < (1 << 14) { out.put_u16((val as u16) | 0x4000); }
    else if val < (1 << 30) { out.put_u32((val as u32) | 0x8000_0000); }
    else { out.put_u64(val | 0xc000_0000_0000_0000); }
}
pub fn read_quic_varint_slice(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    (buf.len() >= len).then(|| (buf[1..len].iter().fold((first & 0x3f) as u64, |v, &b| (v << 8) | b as u64), len))
}
pub async fn read_quic_varint_async<R: AsyncRead + Unpin>(r: &mut R) -> Result<u64> {
    let first = r.read_u8().await?;
    let mut val = (first & 0x3f) as u64;
    for _ in 1..(1usize << (first >> 6)) { val = (val << 8) | r.read_u8().await? as u64; }
    Ok(val)
}

fn put_qpack_int(bits: u8, mask: u8, mut val: usize, out: &mut BytesMut) {
    let max_p = ((1u16 << bits) - 1) as usize;
    if val < max_p { out.put_u8(mask | val as u8); } else {
        out.put_u8(mask | max_p as u8); val -= max_p;
        while val >= 128 { out.put_u8(((val & 0x7f) as u8) | 0x80); val >>= 7; }
        out.put_u8(val as u8);
    }
}

fn encode_hy2_auth_h3_headers(password: &str, cc_rx: u64) -> Bytes {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    let pad: String = (0..rng.gen_range(32usize..=96usize)).map(|_| ALPHA[rng.gen_range(0..ALPHA.len())] as char).collect();
    let cc = cc_rx.to_string();
    let mut qpack = BytesMut::with_capacity(256 + pad.len());
    qpack.put_slice(&[0x00, 0x00, 0xc0 | 20, 0xc0 | 23]);
    for (k, v) in [(":authority", "hysteria"), (":path", "/auth"), ("hysteria-auth", password), ("hysteria-cc-rx", &cc), ("hysteria-padding", &pad)] {
        put_qpack_int(3, 0x20, k.len(), &mut qpack); qpack.put_slice(k.as_bytes());
        put_qpack_int(7, 0x00, v.len(), &mut qpack); qpack.put_slice(v.as_bytes());
    }
    let mut frame = BytesMut::with_capacity(16 + qpack.len());
    write_quic_varint(0x01, &mut frame); write_quic_varint(qpack.len() as u64, &mut frame); frame.put_slice(&qpack);
    frame.freeze()
}

fn read_qpack_int(buf: &[u8], pos: &mut usize, bits: u8) -> Option<usize> {
    let max_p = ((1u16 << bits) - 1) as usize;
    let mut val = (*buf.get(*pos)? as usize) & max_p;
    *pos += 1;
    if val < max_p { return Some(val); }
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos)?; *pos += 1;
        val = val.checked_add(((b & 0x7f) as usize).checked_shl(shift)?)?;
        if (b & 0x80) == 0 { return Some(val); }
        shift = shift.checked_add(7)?;
        if shift > 28 { return None; }
    }
}
fn read_qpack_str<'a>(buf: &'a [u8], pos: &mut usize, bits: u8) -> Option<(bool, &'a [u8])> {
    let huff = (*buf.get(*pos)? & (1u8 << bits)) != 0;
    let len = read_qpack_int(buf, pos, bits)?;
    let end = pos.checked_add(len)?;
    let s = buf.get(*pos..end)?;
    *pos = end;
    Some((huff, s))
}

pub fn check_h3_status_233(qpack: &[u8]) -> bool {
    if qpack == b"\x00\x00233" { return true; }
    if qpack.len() < 3 { return false; }
    const HUFF_233: [u8; 3] = [0x13, 0x2c, 0xff];
    const HUFF_STATUS: [u8; 5] = [0xb8, 0x84, 0x8d, 0x36, 0xa3];
    let is_233 = |h: bool, v: &[u8]| if h { v == HUFF_233 } else { v == b"233" };
    let mut pos = 0usize;
    if read_qpack_int(qpack, &mut pos, 8).is_none() || read_qpack_int(qpack, &mut pos, 7).is_none() { return false; }
    while pos < qpack.len() {
        let b = qpack[pos];
        if (b & 0x80) != 0 { if read_qpack_int(qpack, &mut pos, 6).is_none() { break; } }
        else if (b & 0xc0) == 0x40 {
            let (is_static, idx) = ((b & 0x10) != 0, match read_qpack_int(qpack, &mut pos, 4) { Some(v) => v, None => break });
            let Some((vh, val)) = read_qpack_str(qpack, &mut pos, 7) else { break };
            if is_static && matches!(idx, 24..=28 | 63..=71) { return is_233(vh, val); }
        } else if (b & 0xe0) == 0x20 {
            let (Some((nh, name)), Some((vh, val))) = (read_qpack_str(qpack, &mut pos, 3), read_qpack_str(qpack, &mut pos, 7)) else { break };
            let is_status = if nh { name == HUFF_STATUS } else { name == b":status" };
            if is_status { return is_233(vh, val); }
        } else if (b & 0xf0) == 0x10 { if read_qpack_int(qpack, &mut pos, 4).is_none() { break; } }
        else if read_qpack_int(qpack, &mut pos, 3).is_none() || read_qpack_str(qpack, &mut pos, 7).is_none() { break; }
    }
    false
}

pub fn parse_bandwidth_bps(spec: Option<&str>) -> u64 {
    let Some(raw) = spec else { return 0 };
    let s = raw.trim().to_ascii_lowercase();
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let Ok(val) = digits.parse::<f64>() else { return 0 };
    let mult = match s[digits.len()..].trim() { "bps" | "b" => 0.125, "kbps" | "k" => 125.0, "gbps" | "g" => 125_000_000.0, _ => 125_000.0 };
    (val * mult) as u64
}

pub struct QuicBiStream { pub send: SendStream, pub recv: RecvStream }
impl AsyncRead for QuicBiStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> { Pin::new(&mut self.recv).poll_read(cx, buf) }
}
impl AsyncWrite for QuicBiStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send).poll_write(cx, buf).map_err(|e| io_err(io::ErrorKind::Other, e))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { Pin::new(&mut self.send).poll_flush(cx) }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { Pin::new(&mut self.send).poll_shutdown(cx) }
}

struct Hy2UdpRelay {
    conn: quinn::Connection, session_id: u32, rx: Mutex<mpsc::Receiver<Bytes>>,
    sessions: Arc<DashMap<u32, mpsc::Sender<Bytes>>>, next_pkt_id: AtomicU16, reassembly: Mutex<UdpFragReassembler>,
}
impl Drop for Hy2UdpRelay { fn drop(&mut self) { self.sessions.remove(&self.session_id); } }

#[async_trait]
impl PacketRelay for Hy2UdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let addr_str = target.host_port_string();
        let (addr_b, overhead) = (addr_str.as_bytes(), 12 + addr_str.len());
        let max_p = self.conn.max_datagram_size().unwrap_or(1200).max(256).saturating_sub(overhead).max(64);
        let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
        let chunks: Vec<&[u8]> = if data.is_empty() { vec![&[]] } else { data.chunks(max_p).collect() };
        if chunks.len() > 255 { bail!("Hysteria2 UDP exceeds 255 fragments"); }
        let frag_count = chunks.len() as u8;
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let mut pkt = BytesMut::with_capacity(overhead + chunk.len());
            pkt.put_u32(self.session_id); pkt.put_u16(pkt_id); pkt.put_u8(idx as u8); pkt.put_u8(frag_count);
            write_quic_varint(addr_b.len() as u64, &mut pkt); pkt.put_slice(addr_b); pkt.put_slice(chunk);
            self.conn.send_datagram(pkt.freeze()).map_err(|e| anyhow!("Hysteria2 send_datagram failed: {e}"))?;
        }
        Ok(data.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut rx = self.rx.lock().await;
        loop {
            let Some(d) = rx.recv().await else { bail!("Hysteria2 UDP session {} closed", self.session_id) };
            if d.len() < 9 { continue; }
            let (pkt_id, frag_id, frag_cnt) = (u16::from_be_bytes([d[4], d[5]]), d[6] as usize, d[7]);
            let Some((alen, vlen)) = read_quic_varint_slice(&d[8..]) else { continue };
            let Some(end) = usize::try_from(alen).ok().and_then(|a| 8usize.checked_add(vlen)?.checked_add(a)).filter(|&e| e <= d.len()) else { continue };
            let Some(addr) = std::str::from_utf8(&d[8 + vlen..end]).ok().and_then(|s| TargetAddr::parse_host_port(s).ok()) else { continue };
            let payload = &d[end..];
            if frag_cnt <= 1 {
                let n = payload.len().min(buf.len());
                buf[..n].copy_from_slice(&payload[..n]);
                return Ok((n, addr));
            }
            if let Some((full, caddr)) = self.reassembly.lock().await.insert(pkt_id, frag_id, frag_cnt, Some(addr.clone()), payload) {
                let n = full.len().min(buf.len());
                buf[..n].copy_from_slice(&full[..n]);
                return Ok((n, caddr.unwrap_or(addr)));
            }
        }
    }
}

struct Hy2ConnState { _endpoint: Endpoint, _h3_ctrl: Option<SendStream>, conn: quinn::Connection, udp_sessions: Arc<DashMap<u32, mpsc::Sender<Bytes>>> }

pub struct Hysteria2Outbound {
    name: String, server: String, port: u16, password: String, sni: String,
    client_cfg: quinn::ClientConfig, obfs_salamander_pw: Option<Vec<u8>>, down_bps: u64,
    udp: bool, dns: Arc<DnsResolver>, slot: QuicConnSlot<Hy2ConnState>, next_udp_session: AtomicU32, history: DelayHistory,
}

impl Hysteria2Outbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Arc<Self> {
        let (sni, alpn) = (cfg.effective_sni(), cfg.alpn.clone().filter(|v| !v.is_empty()).unwrap_or_else(|| vec!["h3".into()]));
        let (up_bps, down_bps) = (parse_bandwidth_bps(cfg.up.as_deref()), parse_bandwidth_bps(cfg.down.as_deref()));
        let mut tr = TransportConfig::default();
        tr.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
        tr.keep_alive_interval(Some(Duration::from_secs(10)));
        tr.max_concurrent_bidi_streams(512u32.into());
        tr.max_concurrent_uni_streams(128u32.into());
        tr.initial_rtt(Duration::from_millis(20));
        tr.send_fairness(false);
        tr.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        let (sw, rw) = if down_bps > 0 {
            let s = (down_bps / 2).clamp(2 * 1024 * 1024, 64 * 1024 * 1024) as u32;
            (s, s.saturating_mul(2).min(64 * 1024 * 1024))
        } else {
            (8 * 1024 * 1024, 32 * 1024 * 1024)
        };
        tr.stream_receive_window(sw.into());
        tr.receive_window(rw.into());
        tr.send_window(if up_bps > 0 { up_bps.clamp(8 * 1024 * 1024, 64 * 1024 * 1024) } else { 32 * 1024 * 1024 });
        if up_bps > 0 {
            tr.congestion_controller_factory(Arc::new(BrutalConfig { bytes_per_sec: up_bps }));
        } else {
            let mut b = BbrConfig::default();
            b.initial_window(256 * 1024);
            tr.congestion_controller_factory(Arc::new(QuicBbrFactory(Arc::new(b))));
        }
        let client_cfg = build_quic_client_config(&sni, &alpn, cfg.skip_cert_verify.unwrap_or(false), tr).expect("valid Hy2 QUIC config");
        Arc::new(Self {
            name: cfg.name.clone(), server: cfg.server.clone(), port: cfg.port, password: cfg.password.clone().unwrap_or_default(),
            sni, client_cfg, obfs_salamander_pw: parse_salamander_pw(cfg), down_bps, udp: cfg.udp.unwrap_or(true),
            dns, slot: QuicConnSlot::new(), next_udp_session: AtomicU32::new(1), history: DelayHistory::default(),
        })
    }

    async fn get_connection(&self) -> Result<Arc<Hy2ConnState>> {
        self.slot.get_or_connect(|st| st.conn.close_reason().is_none(), || async {
            let (ep, conn) = dial_quic_connection(&self.dns, &self.server, self.port, &self.sni, self.client_cfg.clone(), self.obfs_salamander_pw.as_deref(), "Hysteria2").await?;
            let auth_res = tokio::time::timeout(Duration::from_secs(8), async {
                let h3_ctrl = match conn.open_uni().await {
                    Ok(mut ctrl) => if ctrl.write_all(&[0x00, 0x04, 0x00]).await.is_ok() { Some(ctrl) } else { None },
                    _ => None,
                };
                let (mut s, mut r) = conn.open_bi().await?;
                s.write_all(&encode_hy2_auth_h3_headers(&self.password, self.down_bps)).await?;
                s.finish()?;
                let mut qpack = None;
                for _ in 0..8 {
                    let (ft, flen) = (read_quic_varint_async(&mut r).await?, read_quic_varint_async(&mut r).await? as usize);
                    if flen > 16_384 { bail!("Hysteria2 auth H3 frame too large: {flen}"); }
                    let mut body = vec![0u8; flen];
                    if flen > 0 { r.read_exact(&mut body).await?; }
                    if ft == 0x01 { qpack = Some(body); break; }
                }
                let Some(qp) = qpack else { bail!("Hysteria2 auth missing HTTP/3 HEADERS"); };
                if !check_h3_status_233(&qp) { bail!("Hysteria2 auth rejected (expected status 233)"); }
                Ok::<Option<SendStream>, anyhow::Error>(h3_ctrl)
            }).await.map_err(|_| anyhow!("Hysteria2 auth timeout")).and_then(|r| r);
            let h3_ctrl = match auth_res { Ok(c) => c, Err(e) => { conn.close(0x100u32.into(), b"auth failed"); return Err(e); } };
            let udp_sessions: Arc<DashMap<u32, mpsc::Sender<Bytes>>> = Arc::new(DashMap::new());
            let (dc, ds) = (conn.clone(), udp_sessions.clone());
            tokio::spawn(async move {
                while let Ok(d) = dc.read_datagram().await {
                    if d.len() >= 9 { if let Some(tx) = ds.get(&u32::from_be_bytes([d[0], d[1], d[2], d[3]])) { let _ = tx.try_send(d); } }
                }
                ds.clear();
            });
            Ok(Arc::new(Hy2ConnState { _endpoint: ep, _h3_ctrl: h3_ctrl, conn, udp_sessions }))
        }).await
    }

    fn invalidate(&self, st: &Arc<Hy2ConnState>) { self.slot.invalidate(st, |c| c.conn.close(0u32.into(), b"evict")); }
}

#[async_trait]
impl OutboundHandler for Hysteria2Outbound {
    fn name(&self) -> &str { &self.name }
    fn proto_type(&self) -> &str { "Hysteria2" }
    fn support_udp(&self) -> bool { self.udp }
    fn delay_history(&self) -> Option<&DelayHistory> { Some(&self.history) }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let addr_str = meta.target_addr().host_port_string();
        let mut req = BytesMut::with_capacity(64 + addr_str.len());
        write_quic_varint(0x401, &mut req); write_quic_varint(addr_str.len() as u64, &mut req);
        req.put_slice(addr_str.as_bytes()); write_quic_varint(0, &mut req);
        let req_bytes = req.freeze();
        let mut last_err = None;
        for attempt in 0..2 {
            let st = self.get_connection().await?;
            let (mut send, mut recv) = match st.conn.open_bi().await {
                Ok(p) => p,
                Err(e) => {
                    if st.conn.close_reason().is_some() { self.invalidate(&st); }
                    last_err = Some(e.into()); if attempt == 0 { continue; } else { break; }
                }
            };
            if let Err(e) = send.write_all(&req_bytes).await {
                if st.conn.close_reason().is_some() { self.invalidate(&st); }
                last_err = Some(e.into()); if attempt == 0 { continue; } else { break; }
            }
            let resp = tokio::time::timeout(Duration::from_secs(8), async {
                let status = recv.read_u8().await?;
                let mlen_u64 = read_quic_varint_async(&mut recv).await?;
                if mlen_u64 > 65536 { bail!("Hysteria2 TCP response msg too large"); }
                let mut msg = vec![0u8; mlen_u64 as usize];
                if !msg.is_empty() { recv.read_exact(&mut msg).await?; }
                let pad_u64 = read_quic_varint_async(&mut recv).await?;
                if pad_u64 > 65536 { bail!("Hysteria2 TCP response pad too large"); }
                let (mut rem, mut scratch) = (pad_u64 as usize, [0u8; 1024]);
                while rem > 0 { let t = rem.min(1024); recv.read_exact(&mut scratch[..t]).await?; rem -= t; }
                Ok::<(u8, Vec<u8>), anyhow::Error>((status, msg))
            }).await.map_err(|_| anyhow!("Hysteria2 TCP response timeout")).and_then(|r| r);
            match resp {
                Ok((0x00, _)) => return Ok(DialedTcp::simple(Box::new(QuicBiStream { send, recv }), &self.name)),
                Ok((c, msg)) => bail!("Hysteria2 TCP dial failed (status={c}): {}", String::from_utf8_lossy(&msg)),
                Err(e) => {
                    let dead = st.conn.close_reason().is_some();
                    if dead { self.invalidate(&st); }
                    last_err = Some(e); if attempt == 0 && dead { continue; } else { break; }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("Hysteria2 TCP dial failed")))
    }
    async fn dial_udp(&self, _: &Metadata) -> Result<DialedUdp> {
        if !self.udp { bail!("UDP disabled on Hysteria2 outbound '{}'", self.name); }
        let mut st = self.get_connection().await?;
        if st.conn.close_reason().is_some() { self.invalidate(&st); st = self.get_connection().await?; }
        let (sid, (tx, rx)) = (self.next_udp_session.fetch_add(1, Ordering::Relaxed), mpsc::channel(256));
        st.udp_sessions.insert(sid, tx);
        Ok(DialedUdp::simple(Arc::new(Hy2UdpRelay {
            conn: st.conn.clone(), session_id: sid, rx: Mutex::new(rx), sessions: st.udp_sessions.clone(),
            next_pkt_id: AtomicU16::new(1), reassembly: Mutex::new(UdpFragReassembler::default()),
        }), &self.name))
    }
}
