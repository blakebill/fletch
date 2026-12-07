pub mod h2;
pub mod reality;
pub mod tcp;
pub mod tls;
pub mod vision;
pub mod ws;

use crate::{common::stream::BoxedStream, config::ProxyConfig, dns::DnsResolver};
use anyhow::{bail, Result};
use bytes::{Buf, BytesMut};
use std::{io, pin::Pin, task::{ready, Context, Poll}, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

macro_rules! delegate_async_io {
    ($ty:ty, $f:tt) => {
        impl tokio::io::AsyncRead for $ty {
            fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, b: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.$f).poll_read(cx, b)
            }
        }
        impl tokio::io::AsyncWrite for $ty {
            fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, b: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
                std::pin::Pin::new(&mut self.$f).poll_write(cx, b)
            }
            fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.$f).poll_flush(cx)
            }
            fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.$f).poll_shutdown(cx)
            }
        }
    };
}
pub(crate) use delegate_async_io;

#[inline]
pub(crate) fn io_err(kind: io::ErrorKind, msg: impl ToString) -> io::Error {
    io::Error::new(kind, msg.to_string())
}
#[inline]
pub(crate) fn copy_bytes_to_read_buf(src: &mut BytesMut, dst: &mut ReadBuf<'_>) -> bool {
    if src.is_empty() { return false; }
    let n = src.len().min(dst.remaining());
    dst.put_slice(&src[..n]);
    src.advance(n);
    true
}
#[inline]
pub(crate) fn clean_path(path: &str) -> String {
    if path.starts_with('/') { path.to_string() } else { format!("/{path}") }
}
#[inline]
pub(crate) fn format_uri_host(host: &str) -> String {
    let h = host.trim();
    if h.contains(':') && !h.starts_with('[') && h.parse::<std::net::Ipv6Addr>().is_ok() { format!("[{h}]") } else { h.into() }
}

pub(crate) async fn read_http_headers<S: AsyncRead + Unpin>(
    stream: &mut S, max_bytes: usize, eof_msg: &str,
) -> Result<(String, Vec<u8>)> {
    let (mut hdr, mut tmp) = (Vec::with_capacity(512), [0u8; 512]);
    while hdr.len() < max_bytes {
        let prev = hdr.len();
        let n = stream.read(&mut tmp).await?;
        if n == 0 { bail!("{eof_msg}"); }
        hdr.extend_from_slice(&tmp[..n]);
        let scan = prev.saturating_sub(3);
        if let Some(pos) = hdr[scan..].windows(4).position(|w| w == b"\r\n\r\n") {
            let end = scan + pos + 4;
            let line = std::str::from_utf8(&hdr[..end]).unwrap_or("").lines().next().unwrap_or("").trim();
            return Ok((line.into(), hdr[end..].to_vec()));
        }
    }
    bail!("HTTP response header exceeded {max_bytes} bytes")
}

pub(crate) enum RespHeaderMode { None, HttpObfs, Vless { skip_addons: Option<usize> } }

pub(crate) struct LazyHeaderStream<S> {
    inner: S,
    pending_req: BytesMut,
    write_buf: BytesMut,
    header_flush_by_read: bool,
    resp_mode: RespHeaderMode,
    resp_buf: BytesMut,
}

impl<S> LazyHeaderStream<S> {
    pub(crate) fn new(inner: S, req_header: BytesMut, resp_mode: RespHeaderMode) -> Self {
        let cap = match resp_mode { RespHeaderMode::None => 0, RespHeaderMode::HttpObfs => 512, _ => 64 };
        Self {
            inner, pending_req: req_header, write_buf: BytesMut::new(),
            header_flush_by_read: false, resp_mode, resp_buf: BytesMut::with_capacity(cap),
        }
    }
}

impl<S: AsyncWrite + Unpin> LazyHeaderStream<S> {
    fn drain_write_buf(&mut self, cx: &mut Context<'_>, msg: &str) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io_err(io::ErrorKind::WriteZero, msg))),
                Poll::Ready(Ok(n)) => self.write_buf.advance(n),
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for LazyHeaderStream<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.pending_req.is_empty() { this.header_flush_by_read = true; }
        if this.header_flush_by_read {
            if !this.pending_req.is_empty() { this.write_buf.extend_from_slice(&this.pending_req.split()); }
            if let Poll::Ready(res) = this.drain_write_buf(cx, "lazy header write zero") {
                res?;
                if let Poll::Ready(fr) = Pin::new(&mut this.inner).poll_flush(cx) {
                    fr?;
                    this.header_flush_by_read = false;
                }
            }
        }
        if matches!(this.resp_mode, RespHeaderMode::None) {
            return if copy_bytes_to_read_buf(&mut this.resp_buf, buf) { Poll::Ready(Ok(())) }
            else { Pin::new(&mut this.inner).poll_read(cx, buf) };
        }
        loop {
            this.resp_buf.reserve(if matches!(this.resp_mode, RespHeaderMode::HttpObfs) { 512 } else { 256 });
            match ready!(tokio_util::io::poll_read_buf(Pin::new(&mut this.inner), cx, &mut this.resp_buf))? {
                0 => return match this.resp_mode {
                    RespHeaderMode::HttpObfs if this.resp_buf.is_empty() => Poll::Ready(Ok(())),
                    RespHeaderMode::HttpObfs => Poll::Ready(Err(io_err(io::ErrorKind::UnexpectedEof, "EOF before HTTP obfs header"))),
                    _ => Poll::Ready(Err(io_err(io::ErrorKind::UnexpectedEof, "EOF before VLESS response header"))),
                },
                _ => match &mut this.resp_mode {
                    RespHeaderMode::HttpObfs => {
                        if let Some(pos) = this.resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let hdr = this.resp_buf.split_to(pos + 4);
                            let line = std::str::from_utf8(&hdr).unwrap_or("").lines().next().unwrap_or("").trim();
                            let code = line.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok());
                            if !line.starts_with("HTTP/") || !matches!(code, Some(100..=299)) {
                                return Poll::Ready(Err(io_err(io::ErrorKind::ConnectionRefused, format!("HTTP obfs status: '{line}'"))));
                            }
                            this.resp_mode = RespHeaderMode::None;
                        } else if this.resp_buf.len() >= 8192 {
                            return Poll::Ready(Err(io_err(io::ErrorKind::InvalidData, "HTTP obfs header > 8192B")));
                        } else { continue; }
                    }
                    RespHeaderMode::Vless { skip_addons } => {
                        if skip_addons.is_none() {
                            if this.resp_buf.len() < 2 { continue; }
                            if this.resp_buf[0] != 0x00 {
                                return Poll::Ready(Err(io_err(io::ErrorKind::InvalidData, format!("VLESS resp ver 0x{:02x}", this.resp_buf[0]))));
                            }
                            *skip_addons = Some(this.resp_buf[1] as usize);
                            this.resp_buf.advance(2);
                        }
                        let need = skip_addons.unwrap();
                        if this.resp_buf.len() < need { continue; }
                        this.resp_buf.advance(need);
                        this.resp_mode = RespHeaderMode::None;
                    }
                    RespHeaderMode::None => {}
                },
            }
            return if copy_bytes_to_read_buf(&mut this.resp_buf, buf) { Poll::Ready(Ok(())) }
            else { Pin::new(&mut this.inner).poll_read(cx, buf) };
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for LazyHeaderStream<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.header_flush_by_read = false;
        ready!(this.drain_write_buf(cx, "lazy header write zero"))?;
        if !this.pending_req.is_empty() {
            let take = buf.len().min(16 * 1024);
            this.write_buf.reserve(this.pending_req.len() + take);
            this.write_buf.extend_from_slice(&this.pending_req.split());
            this.write_buf.extend_from_slice(&buf[..take]);
            if let Poll::Ready(Err(e)) = this.drain_write_buf(cx, "lazy header write zero") { return Poll::Ready(Err(e)); }
            return Poll::Ready(Ok(take));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.pending_req.is_empty() { this.write_buf.extend_from_slice(&this.pending_req.split()); }
        ready!(this.drain_write_buf(cx, "lazy header flush zero"))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[derive(Debug, Clone)]
pub struct StreamTransportOptions {
    pub network: String, pub tls: bool, pub sni: String, pub alpn: Vec<String>, pub skip_cert_verify: bool,
    pub ws_path: String, pub ws_headers: Vec<(String, String)>, pub ws_max_early_data: usize, pub has_ws_opts: bool,
    pub h2_path: String, pub h2_hosts: Vec<String>, pub http_method: String, pub http_path: String,
    pub http_hosts: Vec<String>, pub http_headers: Vec<(String, String)>, pub grpc_service_name: String, pub tcp_concurrent: bool,
}

impl StreamTransportOptions {
    pub fn from_proxy(cfg: &ProxyConfig, force_tls: bool) -> Self { Self::from_proxy_with_concurrency(cfg, force_tls, true) }
    pub fn from_proxy_with_concurrency(cfg: &ProxyConfig, force_tls: bool, tcp_concurrent: bool) -> Self {
        let (network, tls, sni) = (cfg.effective_network().trim().to_ascii_lowercase(), force_tls || cfg.tls.unwrap_or(false), cfg.effective_sni());
        let mut alpn = cfg.alpn.clone().unwrap_or_default();
        if alpn.is_empty() {
            if matches!(network.as_str(), "h2" | "grpc") { alpn.push("h2".into()); }
            else if matches!(network.as_str(), "ws" | "httpupgrade") && tls { alpn.push("http/1.1".into()); }
        }
        let ne = |s: &str, d: &str| if s.is_empty() { d.to_string() } else { s.to_string() };
        let (ws_path, ws_headers, ws_max_early_data) = cfg.ws_opts.as_ref().map_or_else(
            || ("/".into(), Vec::new(), 0),
            |w| (ne(&w.path, "/"), w.headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect(), w.max_early_data),
        );
        let (h2_path, h2_hosts) = cfg.h2_opts.as_ref().map_or_else(|| ("/".into(), vec![sni.clone()]), |h| (ne(&h.path, "/"), h.host.clone()));
        let (http_method, http_path, http_hosts, http_headers) = cfg.http_opts.as_ref().map_or_else(
            || ("GET".into(), "/".into(), vec![sni.clone()], Vec::new()),
            |h| {
                let hosts = h.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("host")).map(|(_, v)| v.as_vec()).unwrap_or_else(|| vec![sni.clone()]);
                let extra = h.headers.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
                    .filter_map(|(k, v)| v.as_vec().into_iter().next().map(|val| (k.clone(), val))).collect();
                (ne(&h.method, "GET"), h.path.first().cloned().unwrap_or_else(|| "/".into()), hosts, extra)
            },
        );
        Self {
            network, tls, sni, alpn, skip_cert_verify: cfg.skip_cert_verify.unwrap_or(false),
            ws_path, ws_headers, ws_max_early_data, has_ws_opts: cfg.ws_opts.is_some(), h2_path, h2_hosts,
            http_method, http_path, http_hosts, http_headers,
            grpc_service_name: cfg.grpc_opts.as_ref().map(|g| g.grpc_service_name.clone()).unwrap_or_default(), tcp_concurrent,
        }
    }
    pub fn validate_network(&self) -> Result<()> {
        match self.network.as_str() {
            "" | "tcp" | "ws" | "h2" | "grpc" | "http" | "httpupgrade" => Ok(()),
            other => bail!("unsupported stream transport network '{other}'"),
        }
    }
}

fn host_with_nondefault_port(base: &str, port: u16, is_tls: bool) -> String {
    let t = base.trim();
    if (is_tls && port == 443) || (!is_tls && port == 80) { return t.into(); }
    if let Some(end) = t.starts_with('[').then(|| t.find(']')).flatten() {
        return if t[end + 1..].starts_with(':') { t.into() } else { format!("{t}:{port}") };
    }
    if t.parse::<std::net::Ipv6Addr>().is_ok() { format!("[{t}]:{port}") }
    else if t.contains(':') { t.into() } else { format!("{t}:{port}") }
}

pub async fn wrap_stream_transport(
    mut stream: BoxedStream, server: &str, port: u16, opts: &StreamTransportOptions, timeout: Duration,
) -> Result<BoxedStream> {
    opts.validate_network()?;
    if opts.tls {
        let t = tls::TlsOptions { sni: opts.sni.clone(), alpn: opts.alpn.clone(), skip_cert_verify: opts.skip_cert_verify };
        stream = Box::new(tls::connect_tls(stream, &t, timeout).await?);
    }
    let find_host = |h: &[(String, String)]| h.iter().find(|(k, _)| k.eq_ignore_ascii_case("host")).map(|(_, v)| v.clone());
    match opts.network.as_str() {
        "ws" => {
            let host = find_host(&opts.ws_headers).unwrap_or_else(|| {
                host_with_nondefault_port(if opts.sni.is_empty() { server } else { &opts.sni }, port, opts.tls)
            });
            Ok(Box::new(ws::connect_ws(stream, &host, &opts.ws_path, &opts.ws_headers, opts.tls, timeout).await?))
        }
        "h2" => Ok(Box::new(h2::connect_h2(stream, opts.h2_hosts.first().map(String::as_str).unwrap_or(&opts.sni), &opts.h2_path, timeout).await?)),
        "grpc" => Ok(Box::new(h2::connect_grpc(stream, &opts.sni, if opts.grpc_service_name.is_empty() { "GunService" } else { &opts.grpc_service_name }, timeout).await?)),
        "http" => Ok(Box::new(h2::connect_http_obfs(stream, &opts.http_method, opts.http_hosts.first().map(String::as_str).unwrap_or(&opts.sni), &opts.http_path, &opts.http_headers))),
        "httpupgrade" => {
            let (host, path, extra) = if opts.has_ws_opts {
                (find_host(&opts.ws_headers).unwrap_or_else(|| opts.sni.clone()), &opts.ws_path, &opts.ws_headers)
            } else {
                (opts.http_hosts.first().cloned().unwrap_or_else(|| opts.sni.clone()), &opts.http_path, &opts.http_headers)
            };
            h2::connect_http_upgrade_with_headers(stream, &opts.http_method, &host, path, extra, timeout).await
        }
        "" | "tcp" => Ok(stream),
        other => bail!("unsupported stream transport network '{other}'"),
    }
}

pub async fn dial_stream_transport(
    dns: &DnsResolver, server: &str, port: u16, opts: &StreamTransportOptions, timeout: Duration,
) -> Result<BoxedStream> {
    opts.validate_network()?;
    let tcp = tcp::dial_proxy_tcp(dns, server, port, opts.tcp_concurrent, timeout).await?;
    wrap_stream_transport(Box::new(tcp), server, port, opts, timeout).await
}
