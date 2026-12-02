use crate::common::stream::{BoxedStream, PrefixedStream};
use anyhow::{anyhow, bail, Result};
use bytes::{BufMut, Bytes, BytesMut};
use http::{Method, Request};
use parking_lot::Mutex;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_GRPC_FRAME_LEN: usize = 4 * 1024 * 1024;

fn format_uri_host(host: &str) -> String {
    let h = host.trim();
    if h.contains(':') && !h.starts_with('[') && h.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{h}]")
    } else {
        h.to_string()
    }
}

/// Bidirectional byte stream over an HTTP/2 request/response body pair (`h2-opts`).
/// Resolves HTTP/2 response headers lazily on first read so servers that wait for the inner
/// proxy handshake before sending response headers never deadlock.
pub struct H2ByteStream {
    send: h2::SendStream<Bytes>,
    resp_fut: Option<Mutex<h2::client::ResponseFuture>>,
    recv: Option<h2::RecvStream>,
    read_buf: BytesMut,
}

pub async fn connect_h2(
    stream: BoxedStream,
    host: &str,
    path: &str,
    timeout: Duration,
) -> Result<H2ByteStream> {
    let (client, conn) = tokio::time::timeout(timeout, h2::client::handshake(stream))
        .await
        .map_err(|_| anyhow!("HTTP/2 handshake timeout"))??;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut client = tokio::time::timeout(timeout, client.ready())
        .await
        .map_err(|_| anyhow!("HTTP/2 ready timeout"))??;

    let clean_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let authority = format_uri_host(host);
    let req = Request::builder()
        .method(Method::PUT)
        .uri(format!("https://{authority}{clean_path}"))
        .body(())?;

    let (resp_fut, send) = client.send_request(req, false)?;
    Ok(H2ByteStream {
        send,
        resp_fut: Some(Mutex::new(resp_fut)),
        recv: None,
        read_buf: BytesMut::with_capacity(8192),
    })
}

impl AsyncRead for H2ByteStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.read_buf.is_empty() {
            let n = this.read_buf.len().min(buf.remaining());
            buf.put_slice(&this.read_buf.split_to(n));
            return Poll::Ready(Ok(()));
        }
        if this.recv.is_none() {
            let Some(fut_lock) = this.resp_fut.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            match Pin::new(fut_lock.get_mut()).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    this.resp_fut = None;
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
                }
                Poll::Ready(Ok(resp)) => {
                    this.resp_fut = None;
                    if !resp.status().is_success() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            format!("HTTP/2 unexpected status {}", resp.status()),
                        )));
                    }
                    this.recv = Some(resp.into_body());
                }
            }
        }
        let recv = this.recv.as_mut().unwrap();
        loop {
            match recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = recv.flow_control().release_capacity(chunk.len());
                    if chunk.is_empty() {
                        continue;
                    }
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    if n < chunk.len() {
                        this.read_buf.extend_from_slice(&chunk[n..]);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
                }
            }
        }
    }
}

impl AsyncWrite for H2ByteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.send.reserve_capacity(buf.len().min(16384));
        match self.send.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2 stream closed",
            ))),
            Poll::Ready(Some(Err(e))) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())))
            }
            Poll::Ready(Some(Ok(cap))) => {
                if cap == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let n = cap.min(buf.len());
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

/// Gun gRPC stream over HTTP/2 (`POST /{service_name}/Tun`).
/// Wire chunk format: `[0x00][4B BE grpc_len][0x0a][protobuf varint payload_len][payload]`.
pub struct GrpcGunStream {
    send: h2::SendStream<Bytes>,
    resp_fut: Option<Mutex<h2::client::ResponseFuture>>,
    recv: Option<h2::RecvStream>,
    raw_in: BytesMut,
    decoded_out: BytesMut,
    pending_out: BytesMut,
    data_eof: bool,
    trailers_checked: bool,
}

pub async fn connect_grpc(
    stream: BoxedStream,
    host: &str,
    service_name: &str,
    timeout: Duration,
) -> Result<GrpcGunStream> {
    let (client, conn) = tokio::time::timeout(timeout, h2::client::handshake(stream))
        .await
        .map_err(|_| anyhow!("gRPC HTTP/2 handshake timeout"))??;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut client = tokio::time::timeout(timeout, client.ready())
        .await
        .map_err(|_| anyhow!("gRPC HTTP/2 ready timeout"))??;

    let clean_svc = service_name.trim_matches('/');
    let path = format!("/{clean_svc}/Tun");
    let authority = format_uri_host(host);
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{authority}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.64.0")
        .body(())?;

    let (resp_fut, send) = client.send_request(req, false)?;
    Ok(GrpcGunStream {
        send,
        resp_fut: Some(Mutex::new(resp_fut)),
        recv: None,
        raw_in: BytesMut::with_capacity(8192),
        decoded_out: BytesMut::with_capacity(8192),
        pending_out: BytesMut::new(),
        data_eof: false,
        trailers_checked: false,
    })
}

fn varint_len(mut n: usize) -> usize {
    let mut len = 1;
    while n >= 0x80 {
        n >>= 7;
        len += 1;
    }
    len
}

fn encode_varint(mut n: usize, out: &mut BytesMut) {
    loop {
        let mut b = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            b |= 0x80;
        }
        out.put_u8(b);
        if n == 0 {
            break;
        }
    }
}

fn decode_varint(buf: &[u8]) -> Option<(usize, usize)> {
    let mut val = 0usize;
    let mut shift = 0u32;
    for (i, &b) in buf.iter().enumerate() {
        let part = ((b & 0x7f) as usize).checked_shl(shift)?;
        val |= part;
        if (b & 0x80) == 0 {
            return Some((val, i + 1));
        }
        shift += 7;
        if shift >= usize::BITS {
            return None;
        }
    }
    None
}

/// Decodes zero or more complete gRPC Gun frames from `raw_in` into `decoded_out`,
/// rejecting oversized frames and checked-arithmetic overflows without panicking.
pub fn decode_grpc_gun_frames(raw_in: &mut BytesMut, decoded_out: &mut BytesMut) -> io::Result<()> {
    while raw_in.len() >= 5 {
        if raw_in[0] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported gRPC compression flag 0x{:02x}", raw_in[0]),
            ));
        }
        let grpc_len = u32::from_be_bytes([raw_in[1], raw_in[2], raw_in[3], raw_in[4]]) as usize;
        if grpc_len > MAX_GRPC_FRAME_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("gRPC frame length exceeds cap: {grpc_len}"),
            ));
        }
        let Some(total_len) = 5usize.checked_add(grpc_len) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "gRPC frame length overflow",
            ));
        };
        if raw_in.len() < total_len {
            break;
        }
        let frame = raw_in.split_to(total_len);
        let body = &frame[5..];
        if body.is_empty() {
            continue;
        }
        if body[0] != 0x0a {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid gRPC Gun protobuf tag",
            ));
        }
        let Some((plen, vlen)) = decode_varint(&body[1..]) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid gRPC Gun protobuf varint",
            ));
        };
        let Some(start) = 1usize.checked_add(vlen) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "gRPC Gun header offset overflow",
            ));
        };
        let Some(end) = start.checked_add(plen) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "gRPC Gun payload length overflow",
            ));
        };
        if end > body.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated gRPC Gun payload",
            ));
        }
        decoded_out.extend_from_slice(&body[start..end]);
    }
    Ok(())
}

impl GrpcGunStream {
    fn try_decode_frames(&mut self) -> io::Result<()> {
        decode_grpc_gun_frames(&mut self.raw_in, &mut self.decoded_out)
    }
}

impl AsyncRead for GrpcGunStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.decoded_out.is_empty() {
            let n = this.decoded_out.len().min(buf.remaining());
            buf.put_slice(&this.decoded_out.split_to(n));
            return Poll::Ready(Ok(()));
        }
        if this.recv.is_none() {
            let Some(fut_lock) = this.resp_fut.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            match Pin::new(fut_lock.get_mut()).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    this.resp_fut = None;
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
                }
                Poll::Ready(Ok(resp)) => {
                    this.resp_fut = None;
                    if !resp.status().is_success() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            format!("gRPC unexpected HTTP/2 status {}", resp.status()),
                        )));
                    }
                    this.recv = Some(resp.into_body());
                }
            }
        }
        loop {
            if !this.data_eof {
                let poll_res = this.recv.as_mut().unwrap().poll_data(cx);
                match poll_res {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(None) => {
                        this.data_eof = true;
                        if !this.raw_in.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated gRPC Gun frame before EOF",
                            )));
                        }
                    }
                    Poll::Ready(Some(Ok(chunk))) => {
                        let _ = this
                            .recv
                            .as_mut()
                            .unwrap()
                            .flow_control()
                            .release_capacity(chunk.len());
                        this.raw_in.extend_from_slice(&chunk);
                        this.try_decode_frames()?;
                        if !this.decoded_out.is_empty() {
                            let n = this.decoded_out.len().min(buf.remaining());
                            buf.put_slice(&this.decoded_out.split_to(n));
                            return Poll::Ready(Ok(()));
                        }
                        continue;
                    }
                    Poll::Ready(Some(Err(e))) => {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
                    }
                }
            }

            if !this.trailers_checked {
                match this.recv.as_mut().unwrap().poll_trailers(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        this.trailers_checked = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::Other,
                            e.to_string(),
                        )));
                    }
                    Poll::Ready(Ok(Some(trailers))) => {
                        this.trailers_checked = true;
                        if let Some(st) = trailers
                            .get("grpc-status")
                            .and_then(|v| v.to_str().ok())
                        {
                            if st.trim() != "0" {
                                let msg = trailers
                                    .get("grpc-message")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("");
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::Other,
                                    format!("gRPC trailer error status {st}: {msg}"),
                                )));
                            }
                        }
                    }
                    Poll::Ready(Ok(None)) => {
                        this.trailers_checked = true;
                    }
                }
            }
            return Poll::Ready(Ok(()));
        }
    }
}

impl AsyncWrite for GrpcGunStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // First drain any partial tail from a previously accepted frame before touching `buf`.
        while !this.pending_out.is_empty() {
            let want = this.pending_out.len();
            this.send.reserve_capacity(want);
            match this.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "gRPC stream closed",
                    )));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
                }
                Poll::Ready(Some(Ok(cap))) => {
                    if cap == 0 {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    let n = cap.min(this.pending_out.len());
                    let data = this.pending_out.split_to(n).freeze();
                    this.send
                        .send_data(data, false)
                        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                }
            }
        }

        // Only frame and accept `buf[..chunk_len]` once H2 send capacity is actually available,
        // preventing double-framing when `poll_capacity` returns `Poll::Pending`.
        let chunk_len = buf.len().min(16384);
        let framed_len = 5 + 1 + varint_len(chunk_len) + chunk_len;
        this.send.reserve_capacity(framed_len);
        match this.send.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "gRPC stream closed",
            ))),
            Poll::Ready(Some(Err(e))) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())))
            }
            Poll::Ready(Some(Ok(cap))) => {
                if cap == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let mut pb = BytesMut::with_capacity(1 + 5 + chunk_len);
                pb.put_u8(0x0a);
                encode_varint(chunk_len, &mut pb);
                pb.put_slice(&buf[..chunk_len]);

                let mut framed = BytesMut::with_capacity(5 + pb.len());
                framed.put_u8(0x00);
                framed.put_u32(pb.len() as u32);
                framed.put_slice(&pb);

                let n = cap.min(framed.len());
                let head = framed.split_to(n).freeze();
                this.send
                    .send_data(head, false)
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                if !framed.is_empty() {
                    this.pending_out = framed;
                }
                Poll::Ready(Ok(chunk_len))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.pending_out.is_empty() {
            let want = this.pending_out.len();
            this.send.reserve_capacity(want);
            match this.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "gRPC stream closed",
                    )));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
                }
                Poll::Ready(Some(Ok(cap))) => {
                    if cap == 0 {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    let n = cap.min(this.pending_out.len());
                    let data = this.pending_out.split_to(n).freeze();
                    this.send
                        .send_data(data, false)
                        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let _ = self.get_mut().send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

/// Lazy HTTP/1.1 header-obfs wrapper (`network: http` / `http-opts`):
/// prepends the HTTP request header on the first write and strips the HTTP response header
/// lazily on the first read so servers expecting inner proxy bytes first never deadlock.
pub struct HttpObfsStream {
    inner: BoxedStream,
    pending_req: BytesMut,
    write_buf: BytesMut,
    header_flush_by_read: bool,
    resp_header_done: bool,
    resp_buf: BytesMut,
}

impl HttpObfsStream {
    pub fn new(inner: BoxedStream, method: &str, host: &str, path: &str) -> Self {
        Self::with_headers(inner, method, host, path, &[])
    }

    pub fn with_headers(
        inner: BoxedStream,
        method: &str,
        host: &str,
        path: &str,
        extra_headers: &[(String, String)],
    ) -> Self {
        let clean_path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let authority = format_uri_host(host);
        let mut req = format!(
            "{method} {clean_path} HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive\r\n"
        );
        for (k, v) in extra_headers {
            let kl = k.trim();
            if kl.is_empty()
                || kl.eq_ignore_ascii_case("host")
                || kl.eq_ignore_ascii_case("connection")
            {
                continue;
            }
            req.push_str(&format!("{kl}: {}\r\n", v.trim()));
        }
        req.push_str("\r\n");
        Self {
            inner,
            pending_req: BytesMut::from(req.as_bytes()),
            write_buf: BytesMut::new(),
            header_flush_by_read: false,
            resp_header_done: false,
            resp_buf: BytesMut::with_capacity(512),
        }
    }

    fn flush_pending_write_nonblocking(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        if !self.pending_req.is_empty() {
            self.write_buf.extend_from_slice(&self.pending_req.split());
        }
        while !self.write_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Pending => return Ok(false),
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Ready(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "http obfs write zero",
                    ))
                }
                Poll::Ready(Ok(n)) => {
                    let _ = self.write_buf.split_to(n);
                }
            }
        }
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => Ok(false),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Ready(Ok(())) => Ok(true),
        }
    }
}

impl AsyncRead for HttpObfsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.pending_req.is_empty() {
            this.header_flush_by_read = true;
        }
        if this.header_flush_by_read {
            if this.flush_pending_write_nonblocking(cx)? {
                this.header_flush_by_read = false;
            }
        }
        if this.resp_header_done {
            if !this.resp_buf.is_empty() {
                let n = this.resp_buf.len().min(buf.remaining());
                buf.put_slice(&this.resp_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        loop {
            this.resp_buf.reserve(512);
            match tokio_util::io::poll_read_buf(Pin::new(&mut this.inner), cx, &mut this.resp_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    if !this.resp_buf.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF before HTTP obfs response header completed",
                        )));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(_)) => {
                    if let Some(pos) = this.resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr = this.resp_buf.split_to(pos + 4);
                        let status_line = std::str::from_utf8(&hdr)
                            .unwrap_or("")
                            .lines()
                            .next()
                            .unwrap_or("")
                            .trim();
                        let code = status_line
                            .split_whitespace()
                            .nth(1)
                            .and_then(|s| s.parse::<u16>().ok());
                        let status_ok = status_line.starts_with("HTTP/")
                            && matches!(code, Some(c) if (100..300).contains(&c));
                        if !status_ok {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                format!("HTTP obfs unexpected response status: '{status_line}'"),
                            )));
                        }
                        this.resp_header_done = true;
                        if !this.resp_buf.is_empty() {
                            let n = this.resp_buf.len().min(buf.remaining());
                            buf.put_slice(&this.resp_buf.split_to(n));
                            return Poll::Ready(Ok(()));
                        }
                        return Pin::new(&mut this.inner).poll_read(cx, buf);
                    }
                    if this.resp_buf.len() >= 8192 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "HTTP obfs response header exceeded 8192 bytes",
                        )));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for HttpObfsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.header_flush_by_read = false;
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "http obfs write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
            }
        }
        if !this.pending_req.is_empty() {
            let take = buf.len().min(16 * 1024);
            this.write_buf.reserve(this.pending_req.len() + take);
            this.write_buf.extend_from_slice(&this.pending_req.split());
            this.write_buf.extend_from_slice(&buf[..take]);
            while !this.write_buf.is_empty() {
                match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                    Poll::Pending => break,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "http obfs write zero",
                        )))
                    }
                    Poll::Ready(Ok(n)) => {
                        let _ = this.write_buf.split_to(n);
                    }
                }
            }
            return Poll::Ready(Ok(take));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.pending_req.is_empty() {
            this.write_buf.extend_from_slice(&this.pending_req.split());
        }
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "http obfs flush zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Real HTTPUpgrade transport (`network: httpupgrade`): performs an explicit `HTTP/1.1 101`
/// upgrade handshake with timeout and status validation.
pub async fn connect_http_upgrade(
    stream: BoxedStream,
    method: &str,
    host: &str,
    path: &str,
    timeout: Duration,
) -> Result<BoxedStream> {
    connect_http_upgrade_with_headers(stream, method, host, path, &[], timeout).await
}

pub async fn connect_http_upgrade_with_headers(
    mut stream: BoxedStream,
    method: &str,
    host: &str,
    path: &str,
    extra_headers: &[(String, String)],
    timeout: Duration,
) -> Result<BoxedStream> {
    let clean_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let authority = format_uri_host(host);
    let m = if method.trim().is_empty() {
        "GET"
    } else {
        method.trim()
    };
    let mut req = format!(
        "{m} {clean_path} HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
    );
    for (k, v) in extra_headers {
        let kl = k.trim();
        if kl.is_empty()
            || kl.eq_ignore_ascii_case("host")
            || kl.eq_ignore_ascii_case("connection")
            || kl.eq_ignore_ascii_case("upgrade")
        {
            continue;
        }
        req.push_str(&format!("{kl}: {}\r\n", v.trim()));
    }
    req.push_str("\r\n");

    let leftover = tokio::time::timeout(timeout, async {
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut header_buf = Vec::with_capacity(512);
        let mut tmp = [0u8; 512];
        let mut end_pos = None;
        while header_buf.len() < 8192 {
            let prev_len = header_buf.len();
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                bail!("EOF waiting for HTTPUpgrade 101 response");
            }
            header_buf.extend_from_slice(&tmp[..n]);
            let scan_from = prev_len.saturating_sub(3);
            if let Some(pos) = header_buf[scan_from..]
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
            {
                end_pos = Some(scan_from + pos + 4);
                break;
            }
        }
        let Some(end_idx) = end_pos else {
            bail!("HTTPUpgrade response header exceeded 8192 bytes");
        };
        let status_line = std::str::from_utf8(&header_buf[..end_idx])
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("")
            .trim();
        let status_code = status_line.split_whitespace().nth(1).unwrap_or("");
        if !status_line.starts_with("HTTP/") || status_code != "101" {
            bail!("HTTPUpgrade rejected: {status_line}");
        }
        Ok::<Vec<u8>, anyhow::Error>(header_buf[end_idx..].to_vec())
    })
    .await
    .map_err(|_| anyhow!("HTTPUpgrade handshake timeout"))??;
    if leftover.is_empty() {
        Ok(stream)
    } else {
        Ok(Box::new(PrefixedStream::new(leftover, stream)))
    }
}
