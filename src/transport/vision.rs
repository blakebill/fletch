use crate::common::stream::BoxedStream;
use crate::transport::reality::{poll_drain_tx, read_hs_record, RealityTlsStream, RecordBufs, RECORD_SLAB_CAP};
use crate::transport::{io_err, tls::{build_rustls_client_config, normalize_tls_sni, TlsOptions}};
use anyhow::{anyhow, Result};
use bytes::{Buf, BufMut, BytesMut};
use rustls::{pki_types::ServerName, ClientConnection};
use std::{future::Future, io::{self, Cursor, Read, Write}, pin::Pin, task::{ready, Context, Poll}, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

pub const VISION_FLOW: &str = "xtls-rprx-vision";
pub const VISION_ADDONS: &[u8] = b"\x0a\x10xtls-rprx-vision";
const CMD_CONTINUE: u8 = 0x00;
const CMD_END: u8 = 0x01;
const CMD_DIRECT: u8 = 0x02;
const MAX_VISION_CHUNK: usize = 8170;

#[inline] fn xorshift64(s: &mut u64) -> u64 { let mut x = *s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; *s = x; x }

// ==================== Zero-Alloc Record-Mode Rustls Stream ====================
pub struct RustlsRecordStream<S> { inner: S, conn: ClientConnection, bufs: RecordBufs }

impl<S: AsyncRead + AsyncWrite + Unpin> RustlsRecordStream<S> {
    pub async fn connect(mut inner: S, opts: &TlsOptions, timeout: Duration) -> Result<Self> {
        let sni = normalize_tls_sni(&opts.sni);
        let name = ServerName::try_from(sni.clone()).map_err(|_| anyhow!("invalid TLS SNI: {sni}"))?;
        let mut conn = ClientConnection::new(build_rustls_client_config(opts), name).map_err(|e| anyhow!("rustls init: {e}"))?;
        let (mut raw_in, mut plain_in, mut wbuf) = (BytesMut::with_capacity(RECORD_SLAB_CAP), BytesMut::new(), BytesMut::with_capacity(4096));
        tokio::time::timeout(timeout, async {
            loop {
                while conn.wants_write() { conn.write_tls(&mut (&mut wbuf).writer())?; }
                if !wbuf.is_empty() { inner.write_all(&wbuf).await?; inner.flush().await?; wbuf.clear(); }
                if !conn.is_handshaking() { break; }
                if conn.wants_read() {
                    let total = 5 + read_hs_record(&mut inner, &mut raw_in).await?;
                    let mut cur = Cursor::new(&raw_in[..total]);
                    while (cur.position() as usize) < total && conn.read_tls(&mut cur)? > 0 {}
                    raw_in.advance(total);
                    conn.process_new_packets().map_err(|e| anyhow!("TLS handshake error for {sni}: {e}"))?;
                }
            }
            let mut tmp = [0u8; 4096];
            loop {
                match conn.reader().read(&mut tmp) {
                    Ok(0) => break, Ok(n) => plain_in.extend_from_slice(&tmp[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break, Err(e) => return Err(e.into()),
                }
            }
            Ok::<(), anyhow::Error>(())
        }).await.map_err(|_| anyhow!("TLS handshake timeout for {sni}"))??;
        Ok(Self { inner, conn, bufs: RecordBufs::with_raw(raw_in, plain_in) })
    }
    pub fn switch_rx_to_raw(&mut self) { self.bufs.rx_raw = true; }
    pub fn switch_tx_to_raw(&mut self) { self.bufs.tx_raw = true; }
    #[inline] fn flush_tx(&mut self) -> io::Result<()> { while self.conn.wants_write() { self.conn.write_tls(&mut (&mut self.bufs.write_buf).writer())?; } Ok(()) }
    fn drain_plaintext(&mut self, buf: &mut ReadBuf<'_>) -> io::Result<bool> {
        let mut got = false;
        if buf.remaining() > 0 {
            match self.conn.reader().read(buf.initialize_unfilled()) {
                Ok(0) => { self.bufs.eof = true; return Ok(false); }
                Ok(n) => { buf.advance(n); got = true; }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(e),
            }
        }
        let mut tmp = [0u8; 4096];
        loop {
            match self.conn.reader().read(&mut tmp) {
                Ok(0) => { self.bufs.eof = true; break; }
                Ok(n) => {
                    got = true; let take = n.min(buf.remaining());
                    if take > 0 { buf.put_slice(&tmp[..take]); }
                    if take < n { self.bufs.plain_in.extend_from_slice(&tmp[take..n]); }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break, Err(e) => return Err(e),
            }
        }
        Ok(got)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RustlsRecordStream<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(p) = this.bufs.poll_read_preamble(&mut this.inner, cx, buf) { return p; }
        if this.drain_plaintext(buf)? || this.bufs.eof { return Poll::Ready(Ok(())); }
        loop {
            let Some(rlen) = ready!(this.bufs.poll_record(&mut this.inner, cx))? else { return Poll::Ready(Ok(())); };
            let total = 5 + rlen;
            let mut cur = Cursor::new(&this.bufs.raw_in[..total]);
            while (cur.position() as usize) < total && this.conn.read_tls(&mut cur)? > 0 {}
            this.bufs.raw_in.advance(total);
            let st = this.conn.process_new_packets().map_err(|e| io_err(io::ErrorKind::InvalidData, e))?;
            this.flush_tx()?;
            if !this.bufs.write_buf.is_empty() { let _ = this.bufs.drain_tx(&mut this.inner, cx)?; }
            if st.plaintext_bytes_to_read() > 0 && this.drain_plaintext(buf)? { return Poll::Ready(Ok(())); }
            if st.peer_has_closed() { this.bufs.eof = true; return Poll::Ready(Ok(())); }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RustlsRecordStream<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut(); ready!(this.bufs.drain_tx(&mut this.inner, cx))?;
        if buf.is_empty() { return Poll::Ready(Ok(0)); }
        if this.bufs.tx_raw { return Pin::new(&mut this.inner).poll_write(cx, buf); }
        let n = this.conn.writer().write(buf)?; this.flush_tx()?;
        let _ = this.bufs.drain_tx(&mut this.inner, cx)?; Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.bufs.tx_raw { this.conn.writer().flush()?; this.flush_tx()?; }
        ready!(this.bufs.drain_tx(&mut this.inner, cx))?; Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut(); ready!(this.bufs.drain_tx(&mut this.inner, cx))?;
        if !this.bufs.tx_raw && !this.bufs.closed {
            this.conn.send_close_notify(); this.flush_tx()?; this.bufs.closed = true;
            ready!(this.bufs.drain_tx(&mut this.inner, cx))?;
        }
        ready!(Pin::new(&mut this.inner).poll_flush(cx))?; Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ==================== Outer Splice-Capable Stream ====================
pub enum VisionOuterStream { Reality(RealityTlsStream<BoxedStream>), Rustls(RustlsRecordStream<BoxedStream>) }
macro_rules! fwd_outer { ($s:expr, $m:ident $(,$a:expr)*) => { match $s { Self::Reality(x) => Pin::new(x).$m($($a),*), Self::Rustls(x) => Pin::new(x).$m($($a),*) } }; }
impl VisionOuterStream {
    pub fn switch_rx_to_raw(&mut self) { match self { Self::Reality(s) => s.switch_rx_to_raw(), Self::Rustls(s) => s.switch_rx_to_raw() } }
    pub fn switch_tx_to_raw(&mut self) { match self { Self::Reality(s) => s.switch_tx_to_raw(), Self::Rustls(s) => s.switch_tx_to_raw() } }
}
impl AsyncRead for VisionOuterStream { fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &mut ReadBuf<'_>) -> Poll<io::Result<()>> { fwd_outer!(self.get_mut(), poll_read, cx, b) } }
impl AsyncWrite for VisionOuterStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> { fwd_outer!(self.get_mut(), poll_write, cx, b) }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { fwd_outer!(self.get_mut(), poll_flush, cx) }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { fwd_outer!(self.get_mut(), poll_shutdown, cx) }
}
#[derive(Debug, Default)]
struct TrafficState { tx_packets: u8, rx_packets: u8, is_tls: bool, enable_xtls: bool, tx_probe: [u8; 6], tx_len: u8, rx_probe: Vec<u8> }
impl TrafficState {
    fn new() -> Self { Self { tx_packets: 8, rx_packets: 8, ..Default::default() } }
    fn on_tx_bytes(&mut self, data: &[u8]) {
        if data.is_empty() { return; }
        self.tx_packets = self.tx_packets.saturating_sub(1);
        let cur = self.tx_len as usize;
        if cur < 6 { let n = data.len().min(6 - cur); self.tx_probe[cur..cur + n].copy_from_slice(&data[..n]); self.tx_len = (cur + n) as u8; }
        if self.tx_len >= 6 && self.tx_probe[0] == 0x16 && self.tx_probe[1] == 0x03 && self.tx_probe[5] == 0x01 { self.is_tls = true; }
    }
    fn on_rx_bytes(&mut self, data: &[u8]) {
        if data.is_empty() || self.enable_xtls || (self.rx_probe.is_empty() && data[0] != 0x16) { return; }
        self.rx_packets = self.rx_packets.saturating_sub(1);
        if self.rx_probe.len() < 1024 { let n = data.len().min(1024 - self.rx_probe.len()); self.rx_probe.extend_from_slice(&data[..n]); }
        if self.rx_probe.len() >= 6 && self.rx_probe[0..3] == [0x16, 0x03, 0x03] && self.rx_probe[5] == 0x02 {
            self.is_tls = true;
            let avail = self.rx_probe.len().min(5 + u16::from_be_bytes([self.rx_probe[3], self.rx_probe[4]]) as usize);
            let sid = self.rx_probe.get(43).copied().unwrap_or(0) as usize;
            if avail >= 79 && avail >= 47 + sid && u16::from_be_bytes([self.rx_probe[44 + sid], self.rx_probe[45 + sid]]) != 0x1305
                && self.rx_probe[47 + sid..avail].windows(6).any(|w| w == [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04])
            { self.enable_xtls = true; self.rx_probe = Vec::new(); }
        }
    }
}

fn prefix_complete_tls_records(buf: &[u8]) -> Option<(usize, Option<usize>)> {
    let (mut pos, mut app) = (0usize, None);
    while pos + 5 <= buf.len() {
        let typ = buf[pos];
        if !matches!(typ, 0x14..=0x17) || buf[pos + 1] != 0x03 { break; }
        let Some(next) = pos.checked_add(5 + u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize).filter(|&n| n <= buf.len()) else { break };
        if pos > 0 && next > 32_768 { break; }
        if typ == 0x17 && buf[pos + 2] == 0x03 && app.is_none() { app = Some(pos); }
        pos = next;
    }
    (pos > 0).then_some((pos, app))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VisionMode { Padding, TlsPassthrough, RawDirect }
enum VlessRespState { Header { got: usize, buf: [u8; 2] }, Addons { rem: usize }, Done }

fn poll_outer_read(
    outer: &mut VisionOuterStream, cx: &mut Context<'_>, dst: &mut [u8], filled: &mut usize,
    zero_eof_ok: bool, has_out: bool, msg: &str,
) -> Poll<io::Result<bool>> {
    while *filled < dst.len() {
        let mut rb = ReadBuf::new(&mut dst[*filled..]);
        match Pin::new(&mut *outer).poll_read(cx, &mut rb) {
            Poll::Pending => return if has_out { Poll::Ready(Ok(false)) } else { Poll::Pending },
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => match rb.filled().len() {
                0 => return if has_out || (zero_eof_ok && *filled == 0) { Poll::Ready(Ok(false)) }
                    else { Poll::Ready(Err(io_err(io::ErrorKind::UnexpectedEof, msg))) },
                n => *filled += n,
            },
        }
    }
    Poll::Ready(Ok(true))
}
fn poll_skip_outer(outer: &mut VisionOuterStream, cx: &mut Context<'_>, rem: &mut usize, has_out: bool, msg: &str) -> Poll<io::Result<bool>> {
    let mut scratch = [0u8; 1024];
    while *rem > 0 {
        let (want, mut got) = ((*rem).min(1024), 0);
        let res = poll_outer_read(outer, cx, &mut scratch[..want], &mut got, false, has_out, msg);
        *rem -= got;
        if !ready!(res)? { return Poll::Ready(Ok(false)); }
    }
    Poll::Ready(Ok(true))
}

pub struct VisionStream {
    outer: VisionOuterStream, user_uuid: [u8; 16], prng: u64,
    pending_vless_req: BytesMut, tx_stage: BytesMut,
    pending_tx_raw_switch: bool, write_first_frame: bool, write_mode: VisionMode,
    vless_resp: VlessRespState, read_first_frame: bool, read_mode: VisionMode,
    uuid_buf: [u8; 16], uuid_filled: usize, hdr_buf: [u8; 5], hdr_filled: usize,
    frame_cmd: u8, rem_content: usize, rem_padding: usize,
    traffic: TrafficState, init_read_flush: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl VisionStream {
    pub fn new(outer: VisionOuterStream, user_uuid: [u8; 16], vless_req_header: BytesMut) -> Self {
        Self {
            outer, user_uuid, prng: rand::random::<u64>() | 1, pending_vless_req: vless_req_header,
            tx_stage: BytesMut::with_capacity(2048), pending_tx_raw_switch: false, write_first_frame: true,
            write_mode: VisionMode::Padding, vless_resp: VlessRespState::Header { got: 0, buf: [0; 2] },
            read_first_frame: true, read_mode: VisionMode::Padding, uuid_buf: [0; 16], uuid_filled: 0,
            hdr_buf: [0; 5], hdr_filled: 0, frame_cmd: CMD_CONTINUE, rem_content: 0, rem_padding: 0,
            traffic: TrafficState::new(), init_read_flush: None,
        }
    }

    fn push_vision_frame(&mut self, cmd: u8, content: &[u8], long_padding: bool) {
        let r = (xorshift64(&mut self.prng) as u16) as usize;
        let pad = (if content.len() < 900 && long_padding { (r % 500) + (900 - content.len()) } else { r % 256 }).min(u16::MAX as usize - content.len());
        self.tx_stage.reserve(if self.write_first_frame { 21 } else { 5 } + content.len() + pad);
        if self.write_first_frame { self.tx_stage.put_slice(&self.user_uuid); self.write_first_frame = false; }
        self.tx_stage.put_u8(cmd); self.tx_stage.put_u16(content.len() as u16); self.tx_stage.put_u16(pad as u16); self.tx_stage.put_slice(content);
        if pad > 0 {
            let start = self.tx_stage.len(); self.tx_stage.resize(start + pad, 0);
            let mut chunks = self.tx_stage[start..].chunks_exact_mut(8);
            for ch in &mut chunks { ch.copy_from_slice(&xorshift64(&mut self.prng).to_le_bytes()); }
            let rem = chunks.into_remainder();
            if !rem.is_empty() { rem.copy_from_slice(&xorshift64(&mut self.prng).to_le_bytes()[..rem.len()]); }
        }
    }
    fn push_chunked(&mut self, data: &[u8], final_cmd: u8, long_padding: bool) {
        if data.is_empty() { self.push_vision_frame(final_cmd, &[], long_padding); return; }
        for (i, ch) in data.chunks(MAX_VISION_CHUNK).enumerate() {
            let last = (i + 1) * MAX_VISION_CHUNK >= data.len();
            self.push_vision_frame(if last { final_cmd } else { CMD_CONTINUE }, ch, last && long_padding);
        }
    }
    fn drain_tx_stage(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(poll_drain_tx(&mut self.outer, &mut self.tx_stage, cx))?;
        if self.pending_tx_raw_switch { self.outer.switch_tx_to_raw(); self.write_mode = VisionMode::RawDirect; self.pending_tx_raw_switch = false; }
        Poll::Ready(Ok(()))
    }
    fn poll_strip_vless_resp(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        loop {
            match &mut self.vless_resp {
                VlessRespState::Done => return Poll::Ready(Ok(true)),
                VlessRespState::Header { got, buf } => {
                    if !ready!(poll_outer_read(&mut self.outer, cx, buf, got, true, false, "EOF in VLESS Vision resp"))? { return Poll::Ready(Ok(false)); }
                    if buf[0] != 0 { return Poll::Ready(Err(io_err(io::ErrorKind::InvalidData, format!("VLESS resp ver 0x{:02x}", buf[0])))); }
                    self.vless_resp = if buf[1] == 0 { VlessRespState::Done } else { VlessRespState::Addons { rem: buf[1] as usize } };
                }
                VlessRespState::Addons { rem } => { ready!(poll_skip_outer(&mut self.outer, cx, rem, false, "EOF in VLESS addons"))?; self.vless_resp = VlessRespState::Done; }
            }
        }
    }
}

impl AsyncRead for VisionStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read_mode == VisionMode::RawDirect && this.tx_stage.is_empty() { return Pin::new(&mut this.outer).poll_read(cx, buf); }
        if buf.remaining() == 0 { return Poll::Ready(Ok(())); }
        if !this.pending_vless_req.is_empty() {
            let sleep = this.init_read_flush.get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(5))));
            if sleep.as_mut().poll(cx).is_ready() {
                this.init_read_flush = None;
                this.tx_stage.extend_from_slice(&this.pending_vless_req.split());
                this.push_vision_frame(CMD_CONTINUE, &[], true);
            }
        }
        if !this.tx_stage.is_empty() {
            if let Poll::Ready(r) = this.drain_tx_stage(cx) { r?; let _ = Pin::new(&mut this.outer).poll_flush(cx)?; }
        }
        if !ready!(this.poll_strip_vless_resp(cx))? { return Poll::Ready(Ok(())); }
        if this.read_mode != VisionMode::Padding { return Pin::new(&mut this.outer).poll_read(cx, buf); }

        let init = buf.filled().len();
        loop {
            if this.read_first_frame {
                if !ready!(poll_outer_read(&mut this.outer, cx, &mut this.uuid_buf, &mut this.uuid_filled, true, false, "EOF in Vision UUID"))? { return Poll::Ready(Ok(())); }
                this.read_first_frame = false;
            }
            if this.rem_content > 0 && buf.remaining() > 0 {
                let (before, has_out) = (buf.filled().len(), buf.filled().len() > init);
                let mut sub = ReadBuf::new(buf.initialize_unfilled_to(this.rem_content.min(buf.remaining())));
                match Pin::new(&mut this.outer).poll_read(cx, &mut sub) {
                    Poll::Pending => return if has_out { Poll::Ready(Ok(())) } else { Poll::Pending },
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => match sub.filled().len() {
                        0 => return if has_out { Poll::Ready(Ok(())) } else { Poll::Ready(Err(io_err(io::ErrorKind::UnexpectedEof, "EOF in Vision content"))) },
                        n => {
                            buf.advance(n); this.traffic.on_rx_bytes(&buf.filled()[before..before + n]);
                            this.rem_content -= n;
                            if this.rem_content > 0 { return Poll::Ready(Ok(())); }
                        }
                    },
                }
            }
            let has_out = buf.filled().len() > init;
            if this.rem_content == 0 && this.rem_padding > 0
                && !ready!(poll_skip_outer(&mut this.outer, cx, &mut this.rem_padding, has_out, "EOF in Vision padding"))?
            { return Poll::Ready(Ok(())); }
            if this.hdr_filled == 5 && this.rem_content == 0 && this.rem_padding == 0 {
                this.hdr_filled = 0;
                match this.frame_cmd {
                    CMD_END | CMD_DIRECT => {
                        if this.frame_cmd == CMD_DIRECT { this.outer.switch_rx_to_raw(); this.read_mode = VisionMode::RawDirect; }
                        else { this.read_mode = VisionMode::TlsPassthrough; }
                        return if has_out { Poll::Ready(Ok(())) } else { Pin::new(&mut this.outer).poll_read(cx, buf) };
                    }
                    _ if has_out => return Poll::Ready(Ok(())),
                    _ => {}
                }
            }
            if !ready!(poll_outer_read(&mut this.outer, cx, &mut this.hdr_buf, &mut this.hdr_filled, true, has_out, "EOF in Vision header"))? { return Poll::Ready(Ok(())); }
            let cmd = this.hdr_buf[0];
            if !matches!(cmd, CMD_CONTINUE | CMD_END | CMD_DIRECT) { return Poll::Ready(Err(io_err(io::ErrorKind::InvalidData, format!("invalid Vision cmd 0x{cmd:02x}")))); }
            this.frame_cmd = cmd;
            this.rem_content = u16::from_be_bytes([this.hdr_buf[1], this.hdr_buf[2]]) as usize;
            this.rem_padding = u16::from_be_bytes([this.hdr_buf[3], this.hdr_buf[4]]) as usize;
        }
    }
}

impl AsyncWrite for VisionStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_mode == VisionMode::RawDirect { return Pin::new(&mut this.outer).poll_write(cx, buf); }
        this.init_read_flush = None;
        ready!(this.drain_tx_stage(cx))?;
        if buf.is_empty() { return Poll::Ready(Ok(0)); }
        if this.write_mode != VisionMode::Padding { return Pin::new(&mut this.outer).poll_write(cx, buf); }
        if !this.pending_vless_req.is_empty() { this.tx_stage.extend_from_slice(&this.pending_vless_req.split()); }
        this.traffic.on_tx_bytes(buf);
        let t = buf.len().min(32_768);
        let take = if !this.traffic.is_tls && (this.traffic.tx_len >= 6 || buf[0] != 0x16) {
            this.traffic.tx_packets = 0; this.push_chunked(&buf[..t], CMD_END, true); this.write_mode = VisionMode::TlsPassthrough; t
        } else if this.traffic.enable_xtls {
            if let Some((clen, Some(app_off))) = prefix_complete_tls_records(buf) {
                if app_off > 0 { this.push_chunked(&buf[..app_off], CMD_CONTINUE, true); }
                this.push_chunked(&buf[app_off..clen], CMD_DIRECT, false); this.pending_tx_raw_switch = true; clen
            } else if buf.len() >= 5 && buf[0..3] == [0x17, 0x03, 0x03] {
                this.push_chunked(&buf[..t], CMD_DIRECT, false); this.pending_tx_raw_switch = true; t
            } else { this.push_chunked(&buf[..t], CMD_CONTINUE, true); t }
        } else if this.traffic.tx_packets == 0 {
            this.push_chunked(&buf[..t], CMD_END, true); this.write_mode = VisionMode::TlsPassthrough; t
        } else { this.push_chunked(&buf[..t], CMD_CONTINUE, true); t };
        let _ = this.drain_tx_stage(cx)?;
        Poll::Ready(Ok(take))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.init_read_flush = None;
        if !this.pending_vless_req.is_empty() {
            this.tx_stage.extend_from_slice(&this.pending_vless_req.split());
            this.push_vision_frame(CMD_CONTINUE, &[], true);
        }
        ready!(this.drain_tx_stage(cx))?;
        Pin::new(&mut this.outer).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().outer).poll_shutdown(cx)
    }
}
