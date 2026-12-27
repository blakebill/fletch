pub mod h2;
pub mod h3;
pub mod halo;
pub mod reality;
pub mod tls;
pub mod vision;
pub mod ws;
pub mod tcp {
    pub use super::{dial_direct_tcp, dial_ips_tcp, dial_proxy_tcp};
}
use crate::{
    common::stream::BoxedStream as BoxS,
    config::{ProxyConfig, ProxyIpVersion},
    dns::{dial_physical_tcp, DnsResolver},
};
use std::{
    future::Future,
    io::{self, ErrorKind as K, Result as IoRes},
    net::{IpAddr, Ipv6Addr},
    pin::Pin as Pn,
};
use std::{
    task::{
        ready, Context as Ctx,
        Poll::{self, Ready},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};
use tokio_util::io::poll_read_buf;
use {
    anyhow::{anyhow, bail, Result},
    bytes::{Buf, BytesMut},
    futures_util::future::select_ok,
    rand::RngCore,
};
type P<T> = Poll<IoRes<T>>;
pub(crate) use crate::common::{parse_ip_literal, timed, unix_secs};
pub async fn dial_proxy_tcp_with_ip_version(
    d: &DnsResolver,
    h: &str,
    p: u16,
    c: bool,
    to: Duration,
    ip_ver: ProxyIpVersion,
) -> Result<TcpStream> {
    let resolved = match parse_ip_literal(h) {
        Some(i) => vec![i],
        None => d.resolve_proxy_server(h).await?,
    };
    let filtered = ip_ver.apply(resolved);
    if filtered.is_empty() {
        bail!("no {} IP address for proxy server {h}", ip_ver.label());
    }
    dial_ips_tcp(&filtered, p, c, to).await
}
pub async fn dial_proxy_tcp(
    d: &DnsResolver,
    h: &str,
    p: u16,
    c: bool,
    to: Duration,
) -> Result<TcpStream> {
    dial_proxy_tcp_with_ip_version(d, h, p, c, to, ProxyIpVersion::Dual).await
}
pub async fn dial_direct_tcp(
    d: &DnsResolver,
    h: &str,
    dst: Option<IpAddr>,
    p: u16,
    c: bool,
    to: Duration,
) -> Result<TcpStream> {
    let ips = match dst.or_else(|| parse_ip_literal(h)) {
        Some(i) => vec![i],
        None => d.resolve_direct(h).await?,
    };
    dial_ips_tcp(&ips, p, c, to).await
}
pub async fn dial_ips_tcp(
    ips: &[IpAddr],
    port: u16,
    conc: bool,
    to: Duration,
) -> Result<TcpStream> {
    let mut err = anyhow!("no destination IP addresses to dial");
    for ch in ips.chunks(if conc { 4 } else { 1 }) {
        let r = if ch.len() == 1 {
            dial_physical_tcp((ch[0], port).into(), to).await
        } else {
            select_ok(
                ch.iter()
                    .map(|&ip| Box::pin(dial_physical_tcp((ip, port).into(), to))),
            )
            .await
            .map(|(s, _)| s)
        };
        match r {
            Ok(s) => return Ok(s),
            Err(e) => err = e,
        }
    }
    Err(err)
}
pub(crate) async fn relay_tcp_fallback<S: AsyncRead + AsyncWrite + Unpin>(
    mut client: S,
    buffered: &[u8],
    target: &crate::common::TargetAddr,
    dns: &DnsResolver,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<()> {
    let (host, ip, port) = match target {
        crate::common::TargetAddr::Ip(sa) => (String::new(), Some(sa.ip()), sa.port()),
        crate::common::TargetAddr::Domain(h, p) => (h.clone(), None, *p),
    };
    let mut up = dial_direct_tcp(dns, &host, ip, port, true, Duration::from_secs(8)).await?;
    if !buffered.is_empty() {
        up.write_all(buffered).await?;
        up.flush().await?;
    }
    let _ = crate::common::stream::relay_bidirectional(&mut client, &mut up, cancel).await;
    Ok(())
}
#[inline]
pub(crate) fn rand_bytes(b: &mut [u8]) {
    rand::thread_rng().fill_bytes(b);
}
#[inline]
pub(crate) fn io_err(k: K, m: impl ToString) -> io::Error {
    io::Error::new(k, m.to_string())
}
#[inline]
pub(crate) fn inv_err(m: impl ToString) -> io::Error {
    io_err(K::InvalidData, m)
}
#[inline]
pub(crate) fn oth_err(m: impl ToString) -> io::Error {
    io_err(K::Other, m)
}
#[inline]
pub(crate) fn eof_err(m: impl ToString) -> io::Error {
    io_err(K::UnexpectedEof, m)
}
#[inline]
pub(crate) fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
#[inline]
pub(crate) fn arr<const N: usize>(b: &[u8]) -> [u8; N] {
    b[..N].try_into().unwrap()
}
#[inline]
pub(crate) fn copy_buf(s: &mut BytesMut, d: &mut ReadBuf<'_>) -> bool {
    if s.is_empty() {
        return false;
    }
    let n = s.len().min(d.remaining());
    d.put_slice(&s[..n]);
    s.advance(n);
    if s.is_empty() {
        s.clear();
    }
    true
}
#[inline]
pub(crate) fn put_or_spill(s: &[u8], sp: &mut BytesMut, d: &mut ReadBuf<'_>) {
    let n = s.len().min(d.remaining());
    d.put_slice(&s[..n]);
    if n < s.len() {
        sp.extend_from_slice(&s[n..]);
    }
}
#[inline]
pub(crate) fn clean_path(p: &str) -> String {
    if p.starts_with('/') {
        p.into()
    } else {
        format!("/{p}")
    }
}
#[inline]
pub(crate) fn format_uri_host(host: &str) -> String {
    let h = host.trim();
    if h.contains(':') && !h.starts_with('[') && h.parse::<Ipv6Addr>().is_ok() {
        format!("[{h}]")
    } else {
        h.into()
    }
}
pub(crate) fn http_status(h: &[u8]) -> (Option<u16>, &str) {
    let l = std::str::from_utf8(&h[..h.windows(2).position(|w| w == b"\r\n").unwrap_or(h.len())])
        .unwrap_or("")
        .trim();
    (
        l.strip_prefix("HTTP/")
            .and_then(|_| l.split_whitespace().nth(1)?.parse().ok()),
        l,
    )
}
pub(crate) async fn read_http_raw<S: AsyncRead + Unpin>(
    s: &mut S,
    mx: usize,
    ef: &str,
) -> Result<(Vec<u8>, usize)> {
    let (mut h, mut tmp) = (Vec::with_capacity(512), [0u8; 4096]);
    while h.len() < mx {
        let (prev, n) = (h.len(), s.read(&mut tmp).await?);
        if n == 0 {
            bail!("{ef}");
        }
        h.extend_from_slice(&tmp[..n]);
        let sc = prev.saturating_sub(3);
        if let Some(p) = h[sc..].windows(4).position(|w| w == b"\r\n\r\n") {
            return Ok((h, sc + p + 4));
        }
    }
    bail!("HTTP header > {mx}B")
}
pub(crate) async fn read_http_headers<S: AsyncRead + Unpin>(
    s: &mut S,
    mx: usize,
    ef: &str,
) -> Result<(Option<u16>, String, Vec<u8>)> {
    let (h, e) = read_http_raw(s, mx, ef).await?;
    let (c, l) = http_status(&h[..e]);
    Ok((c, l.into(), h[e..].to_vec()))
}
pub(crate) struct ReadFlushTimer(Option<Pn<Box<tokio::time::Sleep>>>);
impl ReadFlushTimer {
    pub(crate) const fn new() -> Self {
        Self(None)
    }
    pub(crate) fn disarm(&mut self) {
        self.0 = None;
    }
    pub(crate) fn poll_ready(&mut self, cx: &mut Ctx<'_>) -> bool {
        self.0
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(5))))
            .as_mut()
            .poll(cx)
            .is_ready()
    }
}
pub(crate) const RECORD_SLAB_CAP: usize = 18 * 1024;
pub(crate) const RECORD_BATCH_SLAB_CAP: usize = 64 * 1024;
#[derive(Default)]
pub(crate) struct RecordBufs {
    pub raw: BytesMut,
    pub plain: BytesMut,
    pub wb: BytesMut,
    pub rx_raw: bool,
    pub tx_raw: bool,
    pub batch_records: bool,
    pub eof: bool,
    pub closed: bool,
}
pub(crate) fn poll_drain_tx<S: AsyncWrite + Unpin>(
    s: &mut S,
    b: &mut BytesMut,
    cx: &mut Ctx<'_>,
) -> P<()> {
    while !b.is_empty() {
        match ready!(Pn::new(&mut *s).poll_write(cx, b))? {
            0 => return Ready(Err(io_err(K::WriteZero, "write zero"))),
            n => b.advance(n),
        }
    }
    b.clear();
    Ready(Ok(()))
}
pub(crate) fn poll_tls_rec_with_cap<S: AsyncRead + Unpin>(
    s: &mut S,
    raw: &mut BytesMut,
    eof: &mut bool,
    slab_cap: usize,
    cx: &mut Ctx<'_>,
) -> P<Option<usize>> {
    loop {
        let rl = (raw.len() >= 5).then(|| be16(&raw[3..]) as usize);
        if let Some(l) = rl {
            if l > 16_640 {
                return Ready(Err(inv_err("TLS record oversized")));
            }
            if raw.len() >= 5 + l {
                return Ready(Ok(Some(l)));
            }
        }
        if raw.is_empty() {
            raw.clear();
        }
        let need = rl.map_or(5, |l| 5 + l);
        let min_spare = need.saturating_sub(raw.len()).max(4096);
        if raw.capacity() - raw.len() < min_spare {
            raw.reserve(need.max(slab_cap));
        }
        if ready!(poll_read_buf(Pn::new(&mut *s), cx, raw))? == 0 {
            return if raw.is_empty() {
                *eof = true;
                Ready(Ok(None))
            } else {
                Ready(Err(eof_err("truncated TLS record")))
            };
        }
    }
}
pub(crate) fn poll_tls_rec<S: AsyncRead + Unpin>(
    s: &mut S,
    raw: &mut BytesMut,
    eof: &mut bool,
    cx: &mut Ctx<'_>,
) -> P<Option<usize>> {
    poll_tls_rec_with_cap(s, raw, eof, RECORD_SLAB_CAP, cx)
}
pub(crate) async fn read_hs_record<S: AsyncRead + Unpin>(
    s: &mut S,
    raw: &mut BytesMut,
) -> Result<usize> {
    let mut eof = false;
    std::future::poll_fn(|cx| poll_tls_rec(s, raw, &mut eof, cx))
        .await?
        .ok_or_else(|| anyhow!("EOF in TLS hs"))
}
pub(crate) trait TlsRecordEngine: Unpin {
    fn drain_pending(&mut self, _: &mut RecordBufs, _: &mut ReadBuf<'_>) -> IoRes<bool> {
        Ok(false)
    }
    fn on_record(&mut self, rl: usize, b: &mut RecordBufs, dst: &mut ReadBuf<'_>) -> IoRes<bool>;
    fn write_app(&mut self, buf: &[u8], out: &mut BytesMut) -> IoRes<usize>;
    fn write_app_vectored(&mut self, bufs: &[io::IoSlice<'_>], out: &mut BytesMut) -> IoRes<usize> {
        match bufs.iter().find(|b| !b.is_empty()) {
            Some(b) => self.write_app(b, out),
            None => Ok(0),
        }
    }
    fn close_notify(&mut self, out: &mut BytesMut) -> IoRes<()>;
}
pub struct TlsRecordStream<E, S> {
    s: S,
    e: E,
    b: RecordBufs,
}
impl<E, S> TlsRecordStream<E, S> {
    pub(crate) fn new(s: S, e: E, raw: BytesMut) -> Self {
        Self {
            s,
            e,
            b: RecordBufs {
                raw,
                wb: BytesMut::with_capacity(RECORD_SLAB_CAP),
                ..Default::default()
            },
        }
    }
    pub(crate) fn engine(&self) -> &E {
        &self.e
    }
    pub fn switch_rx_to_raw(&mut self) {
        self.b.rx_raw = true;
    }
    pub fn switch_tx_to_raw(&mut self) {
        self.b.tx_raw = true;
        self.b.wb.clear();
    }
    pub fn set_batch_records(&mut self, enable: bool) {
        self.b.batch_records = enable;
    }
}
impl<E: TlsRecordEngine, S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsRecordStream<E, S> {
    fn poll_read(self: Pn<&mut Self>, cx: &mut Ctx<'_>, dst: &mut ReadBuf<'_>) -> P<()> {
        let t = self.get_mut();
        let (b, s) = (&mut t.b, &mut t.s);
        if !b.tx_raw && !b.wb.is_empty() {
            let _ = poll_drain_tx(s, &mut b.wb, cx)?;
        }
        if dst.remaining() == 0 || copy_buf(&mut b.plain, dst) {
            return Ready(Ok(()));
        }
        if b.rx_raw {
            return if copy_buf(&mut b.raw, dst) {
                Ready(Ok(()))
            } else {
                Pn::new(s).poll_read(cx, dst)
            };
        }
        if b.eof || t.e.drain_pending(b, dst)? || b.eof {
            return Ready(Ok(()));
        }
        let slab = if b.batch_records {
            RECORD_BATCH_SLAB_CAP
        } else {
            RECORD_SLAB_CAP
        };
        loop {
            let Some(rl) = ready!(poll_tls_rec_with_cap(s, &mut b.raw, &mut b.eof, slab, cx))?
            else {
                return Ready(Ok(()));
            };
            let mut done = t.e.on_record(rl, b, dst)?;
            if b.batch_records && !b.eof && !b.rx_raw {
                while !b.eof && !b.rx_raw && dst.remaining() > 0 && b.raw.len() >= 5 {
                    let nrl = be16(&b.raw[3..]) as usize;
                    if nrl > 16_640 || b.raw.len() < 5 + nrl {
                        break;
                    }
                    if t.e.on_record(nrl, b, dst)? {
                        done = true;
                    }
                }
            }
            if !b.tx_raw && !b.wb.is_empty() {
                let _ = poll_drain_tx(s, &mut b.wb, cx)?;
            }
            if done || b.eof {
                return Ready(Ok(()));
            }
        }
    }
}
impl<E: TlsRecordEngine, S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsRecordStream<E, S> {
    fn poll_write(self: Pn<&mut Self>, cx: &mut Ctx<'_>, buf: &[u8]) -> P<usize> {
        let t = self.get_mut();
        if t.b.tx_raw {
            if buf.is_empty() {
                return Ready(Ok(0));
            }
            return Pn::new(&mut t.s).poll_write(cx, buf);
        }
        ready!(poll_drain_tx(&mut t.s, &mut t.b.wb, cx))?;
        if buf.is_empty() {
            return Ready(Ok(0));
        }
        let n = t.e.write_app(buf, &mut t.b.wb)?;
        let _ = poll_drain_tx(&mut t.s, &mut t.b.wb, cx)?;
        Ready(Ok(n))
    }
    fn poll_write_vectored(
        self: Pn<&mut Self>,
        cx: &mut Ctx<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> P<usize> {
        let t = self.get_mut();
        if t.b.tx_raw {
            if bufs.iter().all(|b| b.is_empty()) {
                return Ready(Ok(0));
            }
            return Pn::new(&mut t.s).poll_write_vectored(cx, bufs);
        }
        ready!(poll_drain_tx(&mut t.s, &mut t.b.wb, cx))?;
        if bufs.iter().all(|b| b.is_empty()) {
            return Ready(Ok(0));
        }
        let n = t.e.write_app_vectored(bufs, &mut t.b.wb)?;
        let _ = poll_drain_tx(&mut t.s, &mut t.b.wb, cx)?;
        Ready(Ok(n))
    }
    fn is_write_vectored(&self) -> bool {
        true
    }
    fn poll_flush(self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        let t = self.get_mut();
        if !t.b.tx_raw {
            ready!(poll_drain_tx(&mut t.s, &mut t.b.wb, cx))?;
        }
        Pn::new(&mut t.s).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        let t = self.as_mut().get_mut();
        if !t.b.tx_raw && !t.b.closed {
            t.e.close_notify(&mut t.b.wb)?;
            t.b.closed = true;
        }
        ready!(self.as_mut().poll_flush(cx))?;
        Pn::new(&mut self.get_mut().s).poll_shutdown(cx)
    }
}
pub(crate) enum RespHeaderMode {
    None,
    HttpObfs,
    Vless(Option<usize>),
}
pub struct LazyHeaderStream<S> {
    s: S,
    wb: BytesMut,
    armed: bool,
    fl: bool,
    tm: ReadFlushTimer,
    m: RespHeaderMode,
    rb: BytesMut,
}
impl<S> LazyHeaderStream<S> {
    pub(crate) fn new(s: S, req: BytesMut, m: RespHeaderMode) -> Self {
        let rb = BytesMut::with_capacity(if matches!(m, RespHeaderMode::None) {
            0
        } else {
            256
        });
        Self {
            s,
            armed: !req.is_empty(),
            wb: req,
            fl: false,
            tm: ReadFlushTimer::new(),
            m,
            rb,
        }
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for LazyHeaderStream<S> {
    fn poll_read(self: Pn<&mut Self>, cx: &mut Ctx<'_>, dst: &mut ReadBuf<'_>) -> P<()> {
        use RespHeaderMode::*;
        let t = self.get_mut();
        if t.armed && t.tm.poll_ready(cx) {
            t.armed = false;
            t.fl = true;
            t.tm.disarm();
        }
        if t.fl
            && poll_drain_tx(&mut t.s, &mut t.wb, cx)?.is_ready()
            && Pn::new(&mut t.s).poll_flush(cx)?.is_ready()
        {
            t.fl = false;
        }
        while !matches!(t.m, None) {
            t.rb.reserve(256);
            if ready!(poll_read_buf(Pn::new(&mut t.s), cx, &mut t.rb))? == 0 {
                return if matches!(t.m, HttpObfs) && t.rb.is_empty() {
                    Ready(Ok(()))
                } else {
                    Ready(Err(eof_err("EOF before resp")))
                };
            }
            match &mut t.m {
                HttpObfs => {
                    if let Some(p) = t.rb.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr = t.rb.split_to(p + 4);
                        let (c, l) = http_status(&hdr);
                        if !matches!(c, Some(100..=299)) {
                            return Ready(Err(io_err(
                                K::ConnectionRefused,
                                format!("HTTP obfs: '{l}'"),
                            )));
                        }
                        t.m = None;
                    } else if t.rb.len() >= 8192 {
                        return Ready(Err(inv_err("HTTP obfs > 8192B")));
                    }
                }
                Vless(sa) => {
                    if sa.is_none() && t.rb.len() >= 2 {
                        if t.rb[0] != 0 {
                            return Ready(Err(inv_err(format!("VLESS v{}", t.rb[0]))));
                        }
                        *sa = Some(t.rb[1] as usize);
                        t.rb.advance(2);
                    }
                    if sa.is_some_and(|n| t.rb.len() >= n) {
                        t.rb.advance(sa.unwrap());
                        t.m = None;
                    }
                }
                None => {}
            }
        }
        if copy_buf(&mut t.rb, dst) {
            Ready(Ok(()))
        } else {
            Pn::new(&mut t.s).poll_read(cx, dst)
        }
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for LazyHeaderStream<S> {
    fn poll_write(self: Pn<&mut Self>, cx: &mut Ctx<'_>, buf: &[u8]) -> P<usize> {
        let t = self.get_mut();
        t.fl = false;
        t.tm.disarm();
        if t.armed {
            t.armed = false;
            let n = buf.len().min(64 * 1024);
            t.wb.extend_from_slice(&buf[..n]);
            let _ = poll_drain_tx(&mut t.s, &mut t.wb, cx)?;
            return Ready(Ok(n));
        }
        ready!(poll_drain_tx(&mut t.s, &mut t.wb, cx))?;
        Pn::new(&mut t.s).poll_write(cx, buf)
    }
    fn poll_flush(self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        let t = self.get_mut();
        t.armed = false;
        t.fl = false;
        t.tm.disarm();
        ready!(poll_drain_tx(&mut t.s, &mut t.wb, cx))?;
        Pn::new(&mut t.s).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pn::new(&mut self.get_mut().s).poll_shutdown(cx)
    }
}
#[derive(Debug, Clone)]
pub struct StreamTransportOptions {
    pub network: String,
    pub tls: bool,
    pub sni: String,
    pub alpn: Vec<String>,
    pub skip_cert_verify: bool,
    pub tcp_concurrent: bool,
    m: String,
    h: String,
    p: String,
    hs: Vec<(String, String)>,
}
fn find_host_hdr(h: &[(String, String)]) -> Option<String> {
    h.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.clone())
}
impl StreamTransportOptions {
    pub fn from_proxy_with_concurrency(
        cfg: &ProxyConfig,
        force_tls: bool,
        tcp_concurrent: bool,
    ) -> Self {
        let (net, tls, sni) = (
            cfg.effective_network().trim().to_ascii_lowercase(),
            force_tls || cfg.tls.unwrap_or(false),
            cfg.effective_sni(),
        );
        let mut alpn = cfg.alpn.clone().unwrap_or_default();
        if alpn.is_empty() {
            match (net.as_str(), tls) {
                ("h2" | "grpc", _) => alpn.push("h2".into()),
                ("ws" | "httpupgrade", true) => alpn.push("http/1.1".into()),
                _ => {}
            }
        }
        let (mut m, mut h, mut p, mut hs) = ("GET".into(), sni.clone(), "/".into(), Vec::new());
        let ne = |s: &str, d: &str| if s.is_empty() { d.into() } else { s.into() };
        if matches!(net.as_str(), "http" | "httpupgrade") {
            if let Some(o) = &cfg.http_opts {
                m = ne(&o.method, "GET");
                p = o.path.first().cloned().unwrap_or_else(|| "/".into());
                for (k, v) in &o.headers {
                    if let Some(x) = v.as_vec().into_iter().next() {
                        if k.eq_ignore_ascii_case("host") {
                            h = x;
                        } else {
                            hs.push((k.clone(), x));
                        }
                    }
                }
            }
        }
        match net.as_str() {
            "ws" | "httpupgrade" => {
                if let Some(w) = &cfg.ws_opts {
                    p = ne(&w.path, "/");
                    hs = w
                        .headers
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    h = find_host_hdr(&hs).unwrap_or_else(|| sni.clone());
                }
            }
            "h2" => {
                if let Some(o) = &cfg.h2_opts {
                    if let Some(v) = o.host.first() {
                        h = v.clone();
                    }
                    p = ne(&o.path, "/");
                }
            }
            "grpc" => {
                p = cfg.grpc_opts.as_ref().map_or_else(
                    || "GunService".into(),
                    |g| ne(&g.grpc_service_name, "GunService"),
                )
            }
            _ => {}
        }
        Self {
            network: net,
            tls,
            sni,
            alpn,
            skip_cert_verify: cfg.skip_cert_verify.unwrap_or(false),
            tcp_concurrent,
            m,
            h,
            p,
            hs,
        }
    }
    pub fn validate_network(&self) -> Result<()> {
        if matches!(
            self.network.as_str(),
            "" | "tcp" | "ws" | "h2" | "grpc" | "http" | "httpupgrade"
        ) {
            Ok(())
        } else {
            bail!("unsupported network '{}'", self.network)
        }
    }
}
fn host_with_port(base: &str, port: u16, tls: bool) -> String {
    let h = format_uri_host(base);
    if (tls && port == 443) || (!tls && port == 80) || (!h.ends_with(']') && h.contains(':')) {
        h
    } else {
        format!("{h}:{port}")
    }
}
pub(crate) async fn wrap_stream_network(
    s: BoxS,
    srv: &str,
    p: u16,
    o: &StreamTransportOptions,
    tls: bool,
    to: Duration,
) -> Result<BoxS> {
    match o.network.as_str() {
        "" | "tcp" => Ok(s),
        "ws" => {
            let h = find_host_hdr(&o.hs).unwrap_or_else(|| {
                host_with_port(if o.sni.is_empty() { srv } else { &o.sni }, p, tls)
            });
            Ok(Box::new(ws::connect_ws(s, &h, &o.p, &o.hs, tls, to).await?))
        }
        "h2" => Ok(Box::new(h2::connect_h2(s, &o.h, &o.p, to).await?)),
        "grpc" => Ok(Box::new(h2::connect_grpc(s, &o.sni, &o.p, to).await?)),
        "http" => Ok(Box::new(h2::connect_http_obfs(s, &o.m, &o.h, &o.p, &o.hs))),
        "httpupgrade" => {
            h2::connect_http_upgrade_with_headers(s, &o.m, &o.h, &o.p, &o.hs, to).await
        }
        other => bail!("unsupported network '{other}'"),
    }
}
pub async fn wrap_stream_transport(
    mut s: BoxS,
    srv: &str,
    p: u16,
    o: &StreamTransportOptions,
    to: Duration,
) -> Result<BoxS> {
    o.validate_network()?;
    if o.tls {
        let opts = tls::TlsOptions {
            sni: o.sni.clone(),
            alpn: o.alpn.clone(),
            skip_cert_verify: o.skip_cert_verify,
        };
        s = Box::new(tls::connect_tls(s, &opts, to).await?);
    }
    wrap_stream_network(s, srv, p, o, o.tls, to).await
}
pub async fn dial_stream_transport_with_ip_version(
    dns: &DnsResolver,
    srv: &str,
    p: u16,
    o: &StreamTransportOptions,
    to: Duration,
    ip_ver: ProxyIpVersion,
) -> Result<BoxS> {
    o.validate_network()?;
    let tcp = dial_proxy_tcp_with_ip_version(dns, srv, p, o.tcp_concurrent, to, ip_ver).await?;
    wrap_stream_transport(Box::new(tcp), srv, p, o, to).await
}
pub async fn dial_stream_transport(
    dns: &DnsResolver,
    srv: &str,
    p: u16,
    o: &StreamTransportOptions,
    to: Duration,
) -> Result<BoxS> {
    dial_stream_transport_with_ip_version(dns, srv, p, o, to, ProxyIpVersion::Dual).await
}
