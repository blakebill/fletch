use super::{
    clean_path, copy_bytes_to_read_buf, delegate_async_io, format_uri_host, io_err,
    read_http_headers, LazyHeaderStream, RespHeaderMode,
};
use crate::common::stream::{BoxedStream, PrefixedStream};
use anyhow::{anyhow, bail, Result};
use bytes::{BufMut, Bytes, BytesMut};
use http::{Method, Request};
use parking_lot::Mutex;
use std::{future::Future, io, pin::Pin, task::{ready, Context, Poll}, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

struct H2Core { send: h2::SendStream<Bytes>, resp_fut: Option<Mutex<h2::client::ResponseFuture>>, recv: Option<h2::RecvStream> }

impl H2Core {
    async fn connect(stream: BoxedStream, req: Request<()>, timeout: Duration, label: &str) -> Result<Self> {
        let (client, conn) = tokio::time::timeout(timeout, h2::client::handshake(stream))
            .await.map_err(|_| anyhow!("{label} HTTP/2 handshake timeout"))??;
        tokio::spawn(async move { let _ = conn.await; });
        let mut client = tokio::time::timeout(timeout, client.ready())
            .await.map_err(|_| anyhow!("{label} HTTP/2 ready timeout"))??;
        let (resp_fut, send) = client.send_request(req, false)?;
        Ok(Self { send, resp_fut: Some(Mutex::new(resp_fut)), recv: None })
    }

    fn poll_data_chunk(&mut self, cx: &mut Context<'_>, label: &str) -> Poll<io::Result<Option<Bytes>>> {
        if self.recv.is_none() {
            let Some(fut) = self.resp_fut.as_mut() else { return Poll::Ready(Ok(None)); };
            let resp = ready!(Pin::new(fut.get_mut()).poll(cx));
            self.resp_fut = None;
            let resp = resp.map_err(|e| io_err(io::ErrorKind::Other, e))?;
            if !resp.status().is_success() {
                return Poll::Ready(Err(io_err(io::ErrorKind::ConnectionRefused, format!("{label} status {}", resp.status()))));
            }
            self.recv = Some(resp.into_body());
        }
        let recv = self.recv.as_mut().unwrap();
        match ready!(recv.poll_data(cx)) {
            None => Poll::Ready(Ok(None)),
            Some(Err(e)) => Poll::Ready(Err(io_err(io::ErrorKind::Other, e))),
            Some(Ok(c)) => { let _ = recv.flow_control().release_capacity(c.len()); Poll::Ready(Ok(Some(c))) }
        }
    }

    fn poll_capacity(&mut self, cx: &mut Context<'_>, want: usize, label: &str) -> Poll<io::Result<usize>> {
        if want == 0 { return Poll::Ready(Ok(0)); }
        if self.send.capacity() < want { self.send.reserve_capacity(want); }
        loop {
            let cap = self.send.capacity();
            if cap > 0 { return Poll::Ready(Ok(cap)); }
            match ready!(self.send.poll_capacity(cx)) {
                None => return Poll::Ready(Err(io_err(io::ErrorKind::BrokenPipe, format!("{label} stream closed")))),
                Some(Err(e)) => return Poll::Ready(Err(io_err(io::ErrorKind::Other, e))),
                Some(Ok(0)) => continue,
                Some(Ok(cap)) => return Poll::Ready(Ok(cap)),
            }
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>, pending: &mut BytesMut, label: &str) -> Poll<io::Result<()>> {
        while !pending.is_empty() {
            let cap = ready!(self.poll_capacity(cx, pending.len(), label))?;
            let n = cap.min(pending.len());
            self.send.send_data(pending.split_to(n).freeze(), false).map_err(|e| io_err(io::ErrorKind::Other, e))?;
        }
        Poll::Ready(Ok(()))
    }
}

pub struct H2ByteStream { core: H2Core, read_buf: BytesMut }

pub async fn connect_h2(stream: BoxedStream, host: &str, path: &str, timeout: Duration) -> Result<H2ByteStream> {
    let req = Request::builder().method(Method::PUT)
        .uri(format!("https://{}{}", format_uri_host(host), clean_path(path))).body(())?;
    Ok(H2ByteStream { core: H2Core::connect(stream, req, timeout, "HTTP/2").await?, read_buf: BytesMut::with_capacity(8192) })
}

impl AsyncRead for H2ByteStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if copy_bytes_to_read_buf(&mut this.read_buf, buf) { return Poll::Ready(Ok(())); }
        loop {
            match ready!(this.core.poll_data_chunk(cx, "HTTP/2"))? {
                None => return Poll::Ready(Ok(())),
                Some(c) if c.is_empty() => continue,
                Some(c) => {
                    let n = c.len().min(buf.remaining());
                    buf.put_slice(&c[..n]);
                    if n < c.len() { this.read_buf.extend_from_slice(&c[n..]); }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for H2ByteStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() { return Poll::Ready(Ok(0)); }
        let cap = ready!(this.core.poll_capacity(cx, buf.len().min(16384), "h2"))?;
        let n = cap.min(buf.len());
        this.core.send.send_data(Bytes::copy_from_slice(&buf[..n]), false).map_err(|e| io_err(io::ErrorKind::Other, e))?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> { Poll::Ready(Ok(())) }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.get_mut().core.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

pub struct GrpcGunStream {
    core: H2Core, raw_in: BytesMut, decoded_out: BytesMut, pending_out: BytesMut, data_eof: bool, trailers_checked: bool,
}

pub async fn connect_grpc(stream: BoxedStream, host: &str, service_name: &str, timeout: Duration) -> Result<GrpcGunStream> {
    let req = Request::builder().method(Method::POST)
        .uri(format!("https://{}/{}/Tun", format_uri_host(host), service_name.trim_matches('/')))
        .header("content-type", "application/grpc").header("te", "trailers").header("user-agent", "grpc-go/1.64.0").body(())?;
    Ok(GrpcGunStream {
        core: H2Core::connect(stream, req, timeout, "gRPC").await?,
        raw_in: BytesMut::with_capacity(8192), decoded_out: BytesMut::with_capacity(8192),
        pending_out: BytesMut::new(), data_eof: false, trailers_checked: false,
    })
}

pub fn decode_grpc_gun_frames(raw_in: &mut BytesMut, decoded_out: &mut BytesMut) -> io::Result<()> {
    let inv = |msg: &str| io_err(io::ErrorKind::InvalidData, msg);
    while raw_in.len() >= 5 {
        if raw_in[0] != 0x00 { return Err(io_err(io::ErrorKind::InvalidData, format!("gRPC flag 0x{:02x}", raw_in[0]))); }
        let grpc_len = u32::from_be_bytes([raw_in[1], raw_in[2], raw_in[3], raw_in[4]]) as usize;
        if grpc_len > 4 * 1024 * 1024 { return Err(inv("gRPC frame length exceeds cap")); }
        let total = 5usize.checked_add(grpc_len).ok_or_else(|| inv("gRPC len overflow"))?;
        if raw_in.len() < total { break; }
        let frame = raw_in.split_to(total);
        let body = &frame[5..];
        if body.is_empty() { continue; }
        if body[0] != 0x0a { return Err(inv("invalid gRPC Gun protobuf tag")); }
        let (mut plen, mut shift, mut vlen) = (0usize, 0u32, 0usize);
        for (i, &b) in body[1..].iter().enumerate() {
            plen |= ((b & 0x7f) as usize).checked_shl(shift).ok_or_else(|| inv("gRPC varint overflow"))?;
            if (b & 0x80) == 0 { vlen = i + 1; break; }
            shift += 7;
            if shift >= usize::BITS { return Err(inv("gRPC varint overflow")); }
        }
        if vlen == 0 { return Err(inv("invalid gRPC Gun varint")); }
        let end = 1usize.checked_add(vlen).and_then(|s| s.checked_add(plen)).ok_or_else(|| inv("gRPC Gun overflow"))?;
        if end > body.len() { return Err(inv("truncated gRPC Gun payload")); }
        decoded_out.extend_from_slice(&body[1 + vlen..end]);
    }
    Ok(())
}

impl AsyncRead for GrpcGunStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if copy_bytes_to_read_buf(&mut this.decoded_out, buf) { return Poll::Ready(Ok(())); }
        loop {
            if !this.data_eof {
                match ready!(this.core.poll_data_chunk(cx, "gRPC"))? {
                    None => {
                        this.data_eof = true;
                        if !this.raw_in.is_empty() { return Poll::Ready(Err(io_err(io::ErrorKind::UnexpectedEof, "truncated gRPC frame"))); }
                    }
                    Some(c) => {
                        this.raw_in.extend_from_slice(&c);
                        decode_grpc_gun_frames(&mut this.raw_in, &mut this.decoded_out)?;
                        if copy_bytes_to_read_buf(&mut this.decoded_out, buf) { return Poll::Ready(Ok(())); }
                        continue;
                    }
                }
            }
            if !this.trailers_checked {
                let Some(recv) = this.core.recv.as_mut() else { this.trailers_checked = true; return Poll::Ready(Ok(())); };
                let res = ready!(recv.poll_trailers(cx));
                this.trailers_checked = true;
                if let Some(t) = res.map_err(|e| io_err(io::ErrorKind::Other, e))? {
                    if let Some(st) = t.get("grpc-status").and_then(|v| v.to_str().ok()).filter(|s| s.trim() != "0") {
                        let msg = t.get("grpc-message").and_then(|v| v.to_str().ok()).unwrap_or("");
                        return Poll::Ready(Err(io_err(io::ErrorKind::Other, format!("gRPC trailer {st}: {msg}"))));
                    }
                }
            }
            return Poll::Ready(Ok(()));
        }
    }
}

impl AsyncWrite for GrpcGunStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() { return Poll::Ready(Ok(0)); }
        ready!(this.core.poll_drain(cx, &mut this.pending_out, "gRPC"))?;
        let chunk_len = buf.len().min(16384);
        let (mut vlen, mut t) = (1usize, chunk_len);
        while t >= 0x80 { t >>= 7; vlen += 1; }
        let pb_len = 1 + vlen + chunk_len;
        let cap = ready!(this.core.poll_capacity(cx, 5 + pb_len, "gRPC"))?;
        let mut framed = BytesMut::with_capacity(5 + pb_len);
        framed.put_u8(0x00); framed.put_u32(pb_len as u32); framed.put_u8(0x0a);
        let mut rem = chunk_len;
        loop { let b = (rem & 0x7f) as u8; rem >>= 7; framed.put_u8(if rem != 0 { b | 0x80 } else { b }); if rem == 0 { break; } }
        framed.put_slice(&buf[..chunk_len]);
        let n = cap.min(framed.len());
        this.core.send.send_data(framed.split_to(n).freeze(), false).map_err(|e| io_err(io::ErrorKind::Other, e))?;
        if !framed.is_empty() { this.pending_out = framed; }
        Poll::Ready(Ok(chunk_len))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.core.poll_drain(cx, &mut this.pending_out, "gRPC")
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        let _ = self.get_mut().core.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

fn build_http_req(method: &str, host: &str, path: &str, conn: &str, upgrade: bool, extra: &[(String, String)]) -> String {
    let m = if method.trim().is_empty() { "GET" } else { method.trim() };
    let mut req = format!("{m} {} HTTP/1.1\r\nHost: {}\r\nConnection: {conn}\r\n", clean_path(path), format_uri_host(host));
    if upgrade { req.push_str("Upgrade: websocket\r\n"); }
    for (k, v) in extra {
        let kl = k.trim();
        if !kl.is_empty() && !kl.eq_ignore_ascii_case("host") && !kl.eq_ignore_ascii_case("connection") && !(upgrade && kl.eq_ignore_ascii_case("upgrade")) {
            req.push_str(&format!("{kl}: {}\r\n", v.trim()));
        }
    }
    req.push_str("\r\n");
    req
}

pub struct HttpObfsStream(LazyHeaderStream<BoxedStream>);
impl HttpObfsStream {
    pub fn new(inner: BoxedStream, method: &str, host: &str, path: &str) -> Self { Self::with_headers(inner, method, host, path, &[]) }
    pub fn with_headers(inner: BoxedStream, method: &str, host: &str, path: &str, extra: &[(String, String)]) -> Self {
        Self(LazyHeaderStream::new(inner, BytesMut::from(build_http_req(method, host, path, "keep-alive", false, extra).as_bytes()), RespHeaderMode::HttpObfs))
    }
}
delegate_async_io!(HttpObfsStream, 0);

pub fn connect_http_obfs(inner: BoxedStream, method: &str, host: &str, path: &str, extra: &[(String, String)]) -> HttpObfsStream {
    HttpObfsStream::with_headers(inner, method, host, path, extra)
}
pub async fn connect_http_upgrade(stream: BoxedStream, method: &str, host: &str, path: &str, timeout: Duration) -> Result<BoxedStream> {
    connect_http_upgrade_with_headers(stream, method, host, path, &[], timeout).await
}
pub async fn connect_http_upgrade_with_headers(
    mut stream: BoxedStream, method: &str, host: &str, path: &str, extra: &[(String, String)], timeout: Duration,
) -> Result<BoxedStream> {
    let req = build_http_req(method, host, path, "Upgrade", true, extra);
    let left = tokio::time::timeout(timeout, async {
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;
        let (line, left) = read_http_headers(&mut stream, 8192, "EOF waiting for HTTPUpgrade 101 response").await?;
        if !line.starts_with("HTTP/") || line.split_whitespace().nth(1) != Some("101") { bail!("HTTPUpgrade rejected: {line}"); }
        Ok::<Vec<u8>, anyhow::Error>(left)
    }).await.map_err(|_| anyhow!("HTTPUpgrade handshake timeout"))??;
    Ok(if left.is_empty() { stream } else { Box::new(PrefixedStream::new(left, stream)) })
}
