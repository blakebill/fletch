use super::{be16, eof_err, inv_err, poll_drain_tx, read_hs_record, reality::RealityTlsStream};
use super::{
    timed,
    tls::{build_rustls_client_config, normalize_tls_sni, TlsOptions},
};
use super::{ReadFlushTimer, RecordBufs, TlsRecordEngine, TlsRecordStream, RECORD_SLAB_CAP};
use std::task::{
    ready, Context as Ctx,
    Poll::{self, Pending, Ready},
};
use std::{
    io::{Cursor, ErrorKind as K, IoSlice, Read, Result as IoRes, Write},
    pin::Pin as Pn,
    time::Duration,
};
use {
    crate::common::stream::BoxedStream,
    anyhow::{anyhow, Result},
    bytes::{Buf, BufMut, BytesMut},
};
use {
    rustls::{pki_types::ServerName, ClientConnection, Connection, ServerConfig, ServerConnection},
    std::sync::Arc,
    tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
};
type P<T> = Poll<IoRes<T>>;
pub const VISION_ADDONS: &[u8] = b"\x0a\x10xtls-rprx-vision";
const CMD_CONT: u8 = 0;
const CMD_END: u8 = 1;
const CMD_DIRECT: u8 = 2;
#[inline]
pub(crate) fn xorshift64(s: &mut u64) -> u64 {
    let mut x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    x
}
#[inline]
pub(crate) fn is_tls_client_hello(b: &[u8]) -> bool {
    b.len() >= 6 && b[0] == 0x16 && b[1] == 0x03 && b[5] == 0x01
}
pub(crate) fn detect_tls13_server_hello(b: &[u8]) -> Option<bool> {
    if b.len() < 6 || b[0..3] != [0x16, 0x03, 0x03] || b[5] != 0x02 {
        return None;
    }
    let (re, sid) = (
        5 + be16(&b[3..]) as usize,
        b.get(43).copied().unwrap_or(0) as usize,
    );
    let av = b.len().min(re);
    if av >= 55 + sid
        && be16(&b[44 + sid..]) != 0x1305
        && b[49 + sid..av]
            .windows(6)
            .any(|w| w == [0, 0x2b, 0, 2, 3, 4])
    {
        return Some(true);
    }
    (b.len() >= re).then_some(false)
}
pub struct RustlsEngine(Connection);
pub type RustlsRecordStream<S> = TlsRecordStream<RustlsEngine, S>;
impl RustlsEngine {
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.0.alpn_protocol()
    }
    pub fn export_keying_material(&self, out: &mut [u8], label: &[u8], ctx: &[u8]) -> IoRes<()> {
        self.0
            .export_keying_material(out, label, Some(ctx))
            .map_err(inv_err)?;
        Ok(())
    }
    fn flush_tx(&mut self, out: &mut BytesMut) -> IoRes<()> {
        while self.0.wants_write() {
            self.0.write_tls(&mut (&mut *out).writer())?;
        }
        Ok(())
    }
    fn feed(&mut self, raw: &mut BytesMut, rl: usize) -> IoRes<rustls::IoState> {
        let (tot, mut cur) = (5 + rl, Cursor::new(&raw[..5 + rl]));
        while (cur.position() as usize) < tot && self.0.read_tls(&mut cur)? > 0 {}
        raw.advance(tot);
        self.0.process_new_packets().map_err(inv_err)
    }
}
impl TlsRecordEngine for RustlsEngine {
    fn drain_pending(&mut self, b: &mut RecordBufs, dst: &mut ReadBuf<'_>) -> IoRes<bool> {
        let mut got = false;
        while dst.remaining() > 0 {
            let unfilled = dst.initialize_unfilled();
            match self.0.reader().read(unfilled) {
                Ok(0) => {
                    b.eof = true;
                    return Ok(got);
                }
                Ok(n) => {
                    dst.advance(n);
                    got = true;
                }
                Err(e) if e.kind() == K::WouldBlock => return Ok(got),
                Err(e) => return Err(e),
            }
        }
        let mut tmp = [0u8; 4096];
        loop {
            match self.0.reader().read(&mut tmp) {
                Ok(0) => {
                    b.eof = true;
                    break;
                }
                Ok(n) => {
                    got = true;
                    b.plain.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == K::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        Ok(got)
    }
    fn on_record(&mut self, rl: usize, b: &mut RecordBufs, dst: &mut ReadBuf<'_>) -> IoRes<bool> {
        let st = self.feed(&mut b.raw, rl)?;
        if !b.tx_raw {
            self.flush_tx(&mut b.wb)?;
        }
        if st.plaintext_bytes_to_read() > 0 && self.drain_pending(b, dst)? {
            return Ok(true);
        }
        if st.peer_has_closed() {
            b.eof = true;
            return Ok(true);
        }
        Ok(false)
    }
    fn write_app(&mut self, b: &[u8], o: &mut BytesMut) -> IoRes<usize> {
        let n = self.0.writer().write(b)?;
        self.flush_tx(o)?;
        Ok(n)
    }
    fn write_app_vectored(&mut self, bufs: &[IoSlice<'_>], o: &mut BytesMut) -> IoRes<usize> {
        let n = self.0.writer().write_vectored(bufs)?;
        self.flush_tx(o)?;
        Ok(n)
    }
    fn close_notify(&mut self, o: &mut BytesMut) -> IoRes<()> {
        self.0.send_close_notify();
        self.flush_tx(o)
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> RustlsRecordStream<S> {
    async fn run_handshake(
        mut inner: S,
        conn: Connection,
        to: Duration,
        label: &str,
    ) -> Result<Self> {
        let (mut eng, mut raw, mut wb) = (
            RustlsEngine(conn),
            BytesMut::with_capacity(RECORD_SLAB_CAP),
            BytesMut::new(),
        );
        timed(
            to,
            async {
                loop {
                    eng.flush_tx(&mut wb)?;
                    if !wb.is_empty() {
                        inner.write_all(&wb).await?;
                        inner.flush().await?;
                        wb.clear();
                    }
                    if !eng.0.is_handshaking() {
                        break;
                    }
                    if eng.0.wants_read() {
                        let rl = read_hs_record(&mut inner, &mut raw).await?;
                        eng.feed(&mut raw, rl)?;
                    }
                }
                Ok::<(), anyhow::Error>(())
            },
            label,
        )
        .await?;
        Ok(TlsRecordStream::new(inner, eng, raw))
    }
    pub async fn connect(inner: S, opts: &TlsOptions, to: Duration) -> Result<Self> {
        let sni = normalize_tls_sni(&opts.sni);
        let name =
            ServerName::try_from(sni.clone()).map_err(|_| anyhow!("invalid TLS SNI: {sni}"))?;
        let conn = ClientConnection::new(build_rustls_client_config(opts), name)
            .map_err(|e| anyhow!("rustls: {e}"))?;
        Self::run_handshake(
            inner,
            Connection::Client(conn),
            to,
            &format!("TLS timeout {sni}"),
        )
        .await
    }
    pub async fn accept(inner: S, cfg: Arc<ServerConfig>, to: Duration) -> Result<Self> {
        let conn = ServerConnection::new(cfg).map_err(|e| anyhow!("rustls server: {e}"))?;
        Self::run_handshake(
            inner,
            Connection::Server(conn),
            to,
            "server TLS record handshake timeout",
        )
        .await
    }
}
#[allow(clippy::large_enum_variant)]
pub enum VisionOuterStream {
    Reality(RealityTlsStream<BoxedStream>),
    Rustls(RustlsRecordStream<BoxedStream>),
}
macro_rules! fwd_o { ($s:expr, $m:ident $(,$a:expr)*) => {
    match $s { Self::Reality(x) => Pn::new(x).$m($($a),*), Self::Rustls(x) => Pn::new(x).$m($($a),*) } }; }
impl VisionOuterStream {
    pub fn switch_rx_to_raw(&mut self) {
        match self {
            Self::Reality(x) => x.switch_rx_to_raw(),
            Self::Rustls(x) => x.switch_rx_to_raw(),
        }
    }
    pub fn switch_tx_to_raw(&mut self) {
        match self {
            Self::Reality(x) => x.switch_tx_to_raw(),
            Self::Rustls(x) => x.switch_tx_to_raw(),
        }
    }
    fn poll_exact(
        &mut self,
        cx: &mut Ctx<'_>,
        dst: &mut [u8],
        f: &mut usize,
        zok: bool,
        ho: bool,
        m: &str,
    ) -> P<bool> {
        while *f < dst.len() {
            let mut rb = ReadBuf::new(&mut dst[*f..]);
            match Pn::new(&mut *self).poll_read(cx, &mut rb) {
                Pending => return if ho { Ready(Ok(false)) } else { Pending },
                Ready(Err(e)) => return Ready(Err(e)),
                Ready(Ok(())) => match rb.filled().len() {
                    0 => {
                        return if ho || (zok && *f == 0) {
                            Ready(Ok(false))
                        } else {
                            Ready(Err(eof_err(m)))
                        }
                    }
                    n => *f += n,
                },
            }
        }
        Ready(Ok(true))
    }
    fn poll_skip(&mut self, cx: &mut Ctx<'_>, rem: &mut usize, ho: bool, m: &str) -> P<bool> {
        let mut sc = [0u8; 1024];
        while *rem > 0 {
            let (w, mut g) = ((*rem).min(1024), 0);
            let r = self.poll_exact(cx, &mut sc[..w], &mut g, false, ho, m);
            *rem -= g;
            if !ready!(r)? {
                return Ready(Ok(false));
            }
        }
        Ready(Ok(true))
    }
}
impl AsyncRead for VisionOuterStream {
    fn poll_read(self: Pn<&mut Self>, cx: &mut Ctx<'_>, b: &mut ReadBuf<'_>) -> P<()> {
        fwd_o!(self.get_mut(), poll_read, cx, b)
    }
}
impl AsyncWrite for VisionOuterStream {
    fn poll_write(self: Pn<&mut Self>, cx: &mut Ctx<'_>, b: &[u8]) -> P<usize> {
        fwd_o!(self.get_mut(), poll_write, cx, b)
    }
    fn poll_flush(self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        fwd_o!(self.get_mut(), poll_flush, cx)
    }
    fn poll_shutdown(self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        fwd_o!(self.get_mut(), poll_shutdown, cx)
    }
}
#[derive(Default)]
struct TrafficState {
    is_server: bool,
    txp: u8,
    rxp: u8,
    is_tls: bool,
    xtls: bool,
    tx_p: [u8; 6],
    tx_n: u8,
    ch_p: [u8; 6],
    ch_n: u8,
    sh_p: Vec<u8>,
    sh_rem: u8,
    th: [u8; 5],
    thl: u8,
    trem: usize,
    tapp: bool,
    desync: bool,
}
impl TrafficState {
    fn feed_ch(&mut self, d: &[u8]) {
        let cur = self.ch_n as usize;
        if cur < 6 {
            let n = d.len().min(6 - cur);
            self.ch_p[cur..cur + n].copy_from_slice(&d[..n]);
            self.ch_n = (cur + n) as u8;
        }
        if is_tls_client_hello(&self.ch_p[..self.ch_n as usize]) {
            self.is_tls = true;
        }
    }
    fn feed_sh(&mut self, d: &[u8]) {
        if d.is_empty() || self.xtls || self.sh_rem == 0 || (self.sh_p.is_empty() && d[0] != 0x16) {
            return;
        }
        self.sh_rem = self.sh_rem.saturating_sub(1);
        let b = &mut self.sh_p;
        if b.len() < 4096 {
            b.extend_from_slice(&d[..d.len().min(4096 - b.len())]);
        }
        if b.len() >= 6 && b[0..3] == [0x16, 0x03, 0x03] && b[5] == 0x02 {
            self.is_tls = true;
            match detect_tls13_server_hello(b) {
                Some(true) => {
                    self.xtls = true;
                    *b = Vec::new();
                }
                Some(false) => *b = Vec::new(),
                None => {}
            }
        }
        if !self.xtls && self.sh_rem == 0 {
            *b = Vec::new();
        }
    }
    fn on_tx(&mut self, d: &[u8]) {
        if d.is_empty() {
            return;
        }
        self.txp = self.txp.saturating_sub(1);
        let cur = self.tx_n as usize;
        if cur < 6 {
            let n = d.len().min(6 - cur);
            self.tx_p[cur..cur + n].copy_from_slice(&d[..n]);
            self.tx_n = (cur + n) as u8;
        }
        if self.is_server {
            self.feed_sh(d);
        } else {
            self.feed_ch(d);
        }
    }
    fn on_rx(&mut self, d: &[u8]) {
        if d.is_empty() {
            return;
        }
        self.rxp = self.rxp.saturating_sub(1);
        if self.is_server {
            self.feed_ch(d);
        } else {
            self.feed_sh(d);
        }
    }
    fn scan_tx(&mut self, buf: &[u8]) -> (Option<usize>, Option<usize>) {
        let (mut pos, mut dend, n) = (0usize, None, buf.len());
        let mut ao = (self.xtls && self.trem > 0 && self.tapp).then_some(0);
        while !self.desync && pos < n {
            if self.trem == 0 {
                let (hl, cp) = (self.thl as usize, (5 - self.thl as usize).min(n - pos));
                self.th[hl..hl + cp].copy_from_slice(&buf[pos..pos + cp]);
                self.thl += cp as u8;
                pos += cp;
                if self.thl < 5 {
                    break;
                }
                self.thl = 0;
                let rl = be16(&self.th[3..]) as usize;
                if !matches!(self.th[0], 0x14..=0x17) || self.th[1] != 0x03 || rl > 16_640 {
                    self.desync = true;
                    break;
                }
                let app = self.th[0] == 0x17 && self.th[2] == 0x03;
                if self.xtls && app && ao.is_none() {
                    ao = Some(pos - cp);
                }
                self.trem = rl;
                self.tapp = app;
            }
            if n - pos < self.trem {
                self.trem -= n - pos;
                break;
            }
            pos += self.trem;
            self.trem = 0;
            let fa = self.tapp;
            self.tapp = false;
            if self.xtls && fa {
                while pos + 5 <= n && buf[pos..pos + 3] == [0x17, 0x03, 0x03] {
                    let rl = be16(&buf[pos + 3..]) as usize;
                    if rl > 16_640 || pos + 5 + rl > n {
                        break;
                    }
                    pos += 5 + rl;
                }
                dend = Some(pos);
                break;
            }
        }
        (ao, dend)
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Mode {
    #[default]
    Padding,
    Passthrough,
    RawDirect,
}
#[derive(Default)]
struct RxState {
    m: Mode,
    rem: i16,
    uok: bool,
    ub: [u8; 16],
    un: usize,
    hb: [u8; 5],
    hn: usize,
    cmd: u8,
    rd: usize,
    rp: usize,
}
pub struct VisionStream {
    o: VisionOuterStream,
    u: [u8; 16],
    prng: u64,
    req: BytesMut,
    ts: BytesMut,
    tm: ReadFlushTimer,
    trp: bool,
    tu: bool,
    tmd: Mode,
    hf: bool,
    rx: RxState,
    tr: TrafficState,
}
impl VisionStream {
    pub fn new(o: VisionOuterStream, u: [u8; 16], req: BytesMut) -> Self {
        Self::new_inner(o, u, req, false)
    }
    pub fn new_server(o: VisionOuterStream, u: [u8; 16], resp_hdr: BytesMut) -> Self {
        Self::new_inner(o, u, resp_hdr, true)
    }
    fn new_inner(o: VisionOuterStream, u: [u8; 16], req: BytesMut, is_server: bool) -> Self {
        Self {
            o,
            u,
            prng: rand::random::<u64>() | 1,
            req,
            ts: BytesMut::with_capacity(2048),
            tm: ReadFlushTimer::new(),
            trp: false,
            tu: false,
            tmd: Mode::Padding,
            hf: false,
            rx: RxState {
                rem: if is_server { 0 } else { -1 },
                ..Default::default()
            },
            tr: TrafficState {
                is_server,
                txp: 8,
                rxp: 8,
                sh_rem: 8,
                ..Default::default()
            },
        }
    }
    fn push_frame(&mut self, cmd: u8, d: &[u8], lp: bool) {
        let r = (xorshift64(&mut self.prng) as u16) as usize;
        let pad = (if d.len() < 900 && lp {
            (r % 500) + 900 - d.len()
        } else {
            r % 256
        })
        .min(u16::MAX as usize - d.len());
        self.ts
            .reserve(if !self.tu { 21 } else { 5 } + d.len() + pad);
        if !self.tu {
            self.ts.put_slice(&self.u);
            self.tu = true;
        }
        self.ts.put_u8(cmd);
        self.ts.put_u16(d.len() as u16);
        self.ts.put_u16(pad as u16);
        self.ts.put_slice(d);
        if pad > 0 {
            let s = self.ts.len();
            self.ts.resize(s + pad, 0);
            for c in self.ts[s..].chunks_mut(8) {
                c.copy_from_slice(&xorshift64(&mut self.prng).to_le_bytes()[..c.len()]);
            }
        }
    }
    fn push_chunked(&mut self, d: &[u8], fc: u8, lp: bool) {
        if d.is_empty() {
            self.push_frame(fc, &[], lp);
            return;
        }
        for (i, ch) in d.chunks(8170).enumerate() {
            let last = (i + 1) * 8170 >= d.len();
            self.push_frame(if last { fc } else { CMD_CONT }, ch, last && lp);
        }
    }
    fn drain_tx(&mut self, cx: &mut Ctx<'_>) -> P<()> {
        ready!(poll_drain_tx(&mut self.o, &mut self.ts, cx))?;
        if self.trp {
            ready!(Pn::new(&mut self.o).poll_flush(cx))?;
            self.o.switch_tx_to_raw();
            self.tmd = Mode::RawDirect;
            self.trp = false;
        }
        Ready(Ok(()))
    }
}
impl AsyncRead for VisionStream {
    fn poll_read(self: Pn<&mut Self>, cx: &mut Ctx<'_>, buf: &mut ReadBuf<'_>) -> P<()> {
        let t = self.get_mut();
        if t.rx.m == Mode::RawDirect && t.ts.is_empty() && !t.hf {
            return Pn::new(&mut t.o).poll_read(cx, buf);
        }
        if buf.remaining() == 0 {
            return Ready(Ok(()));
        }
        if !t.req.is_empty() && t.tm.poll_ready(cx) {
            t.tm.disarm();
            t.ts.put_slice(&t.req.split());
            t.push_frame(CMD_CONT, &[], true);
            t.hf = true;
        }
        if (t.hf || !t.ts.is_empty())
            && t.drain_tx(cx)?.is_ready()
            && t.hf
            && Pn::new(&mut t.o).poll_flush(cx)?.is_ready()
        {
            t.hf = false;
        }
        let rx = &mut t.rx;
        if rx.rem < 0 {
            if !ready!(t
                .o
                .poll_exact(cx, &mut rx.hb[..2], &mut rx.hn, true, false, "EOF VLESS"))?
            {
                return Ready(Ok(()));
            }
            rx.hn = 0;
            if rx.hb[0] != 0 {
                return Ready(Err(inv_err(format!("VLESS v{}", rx.hb[0]))));
            }
            rx.rem = rx.hb[1] as i16;
        }
        if rx.rem > 0 {
            let mut rem = rx.rem as usize;
            let r = t.o.poll_skip(cx, &mut rem, false, "EOF addons");
            rx.rem = rem as i16;
            ready!(r)?;
        }
        if rx.m != Mode::Padding {
            return Pn::new(&mut t.o).poll_read(cx, buf);
        }
        let init = buf.filled().len();
        loop {
            if !rx.uok {
                if !ready!(t
                    .o
                    .poll_exact(cx, &mut rx.ub, &mut rx.un, true, false, "EOF UUID"))?
                {
                    return Ready(Ok(()));
                }
                if rx.ub != t.u {
                    return Ready(Err(inv_err("Vision UUID mismatch")));
                }
                rx.uok = true;
            }
            if rx.rd > 0 && buf.remaining() > 0 {
                let (bf, ho) = (buf.filled().len(), buf.filled().len() > init);
                let mut sub = ReadBuf::new(buf.initialize_unfilled_to(rx.rd.min(buf.remaining())));
                match Pn::new(&mut t.o).poll_read(cx, &mut sub) {
                    Pending => return if ho { Ready(Ok(())) } else { Pending },
                    Ready(Err(e)) => return Ready(Err(e)),
                    Ready(Ok(())) => match sub.filled().len() {
                        0 => {
                            return if ho {
                                Ready(Ok(()))
                            } else {
                                Ready(Err(eof_err("EOF Vision data")))
                            }
                        }
                        n => {
                            buf.advance(n);
                            t.tr.on_rx(&buf.filled()[bf..bf + n]);
                            rx.rd -= n;
                            if rx.rd > 0 {
                                return Ready(Ok(()));
                            }
                        }
                    },
                }
            }
            let ho = buf.filled().len() > init;
            if rx.rd == 0 && rx.rp > 0 && !ready!(t.o.poll_skip(cx, &mut rx.rp, ho, "EOF pad"))? {
                return Ready(Ok(()));
            }
            if rx.hn == 5 && rx.rd == 0 && rx.rp == 0 {
                rx.hn = 0;
                if rx.cmd != CMD_CONT {
                    rx.m = if rx.cmd == CMD_DIRECT {
                        t.o.switch_rx_to_raw();
                        Mode::RawDirect
                    } else {
                        Mode::Passthrough
                    };
                    return if ho {
                        Ready(Ok(()))
                    } else {
                        Pn::new(&mut t.o).poll_read(cx, buf)
                    };
                }
                if ho {
                    return Ready(Ok(()));
                }
            }
            if !ready!(t
                .o
                .poll_exact(cx, &mut rx.hb, &mut rx.hn, true, ho, "EOF Vision hdr"))?
            {
                return Ready(Ok(()));
            }
            if rx.hb[0] > CMD_DIRECT {
                return Ready(Err(inv_err(format!("Vision cmd 0x{:02x}", rx.hb[0]))));
            }
            rx.cmd = rx.hb[0];
            rx.rd = be16(&rx.hb[1..]) as usize;
            rx.rp = be16(&rx.hb[3..]) as usize;
        }
    }
}
impl AsyncWrite for VisionStream {
    fn poll_write(self: Pn<&mut Self>, cx: &mut Ctx<'_>, buf: &[u8]) -> P<usize> {
        let t = self.get_mut();
        if t.tmd == Mode::RawDirect {
            return Pn::new(&mut t.o).poll_write(cx, buf);
        }
        t.tm.disarm();
        t.hf = false;
        ready!(t.drain_tx(cx))?;
        if buf.is_empty() {
            return Ready(Ok(0));
        }
        if t.tmd != Mode::Padding {
            return Pn::new(&mut t.o).poll_write(cx, buf);
        }
        if !t.req.is_empty() {
            t.ts.put_slice(&t.req.split());
        }
        let n = buf.len().min(32_768);
        t.tr.on_tx(&buf[..n]);
        let take = if !t.tr.is_tls && (t.tr.tx_n >= 6 || t.tr.tx_p[0] != 0x16) {
            t.tr.txp = 0;
            t.push_chunked(&buf[..n], CMD_END, true);
            t.tmd = Mode::Passthrough;
            n
        } else {
            let (ao, dend) = t.tr.scan_tx(&buf[..n]);
            let (en, end_p) = (t.tr.xtls, (!t.tr.xtls || t.tr.desync) && t.tr.txp == 0);
            if let Some(a) = dend.map(|_| ao.unwrap_or(0)).or(ao.filter(|_| en)) {
                if a > 0 {
                    t.push_chunked(&buf[..a], CMD_CONT, true);
                }
                let (d, cmd) = dend.map_or((n, CMD_CONT), |d| (d, CMD_DIRECT));
                t.push_chunked(&buf[a..d], cmd, false);
                t.trp = dend.is_some();
                d
            } else {
                let cmd = if end_p {
                    t.tmd = Mode::Passthrough;
                    CMD_END
                } else {
                    CMD_CONT
                };
                t.push_chunked(&buf[..n], cmd, true);
                n
            }
        };
        let _ = t.drain_tx(cx)?;
        Ready(Ok(take))
    }
    fn poll_flush(self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        let t = self.get_mut();
        t.tm.disarm();
        t.hf = false;
        if !t.req.is_empty() {
            t.ts.put_slice(&t.req.split());
            t.push_frame(CMD_CONT, &[], true);
        }
        ready!(t.drain_tx(cx))?;
        Pn::new(&mut t.o).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pn::new(&mut self.get_mut().o).poll_shutdown(cx)
    }
}
