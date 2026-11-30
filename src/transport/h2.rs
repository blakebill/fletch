use crate::common::stream::BoxedStream;
use anyhow::{anyhow, Result};
use bytes::{BufMut, Bytes, BytesMut};
use http::{Method, Request};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Bidirectional byte stream over an HTTP/2 request/response body pair (`h2-opts`).
pub struct H2ByteStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    read_buf: BytesMut,
}

pub async fn connect_h2(
    stream: BoxedStream,
    host: &str,
    path: &str,
    timeout: Duration,
) -> Result<H2ByteStream> {
    let (mut client, conn) = tokio::time::timeout(timeout, h2::client::handshake(stream))
        .await
        .map_err(|_| anyhow!("HTTP/2 handshake timeout"))??;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let clean_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let req = Request::builder()
        .method(Method::PUT)
        .uri(format!("https://{host}{clean_path}"))
        .header("host", host)
        .body(())?;

    let (resp_fut, send) = client.send_request(req, false)?;
    let resp = tokio::time::timeout(timeout, resp_fut)
        .await
        .map_err(|_| anyhow!("HTTP/2 response headers timeout"))??;
    let recv = resp.into_body();
    Ok(H2ByteStream {
        send,
        recv,
        read_buf: BytesMut::with_capacity(8192),
    })
}

impl AsyncRead for H2ByteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf.split_to(n));
            return Poll::Ready(Ok(()));
        }
        loop {
            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    if chunk.is_empty() {
                        continue;
                    }
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.read_buf.extend_from_slice(&chunk[n..]);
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

/// V2Ray/Mihomo Gun gRPC stream over HTTP/2 (`POST /{service_name}/Tun`).
/// Wire chunk format: `[0x00][4B BE grpc_len][0x0a][protobuf varint payload_len][payload]`.
pub struct GrpcGunStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    raw_in: BytesMut,
    decoded_out: BytesMut,
    pending_out: BytesMut,
}

pub async fn connect_grpc(
    stream: BoxedStream,
    host: &str,
    service_name: &str,
    timeout: Duration,
) -> Result<GrpcGunStream> {
    let (mut client, conn) = tokio::time::timeout(timeout, h2::client::handshake(stream))
        .await
        .map_err(|_| anyhow!("gRPC HTTP/2 handshake timeout"))??;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let clean_svc = service_name.trim_matches('/');
    let path = format!("/{clean_svc}/Tun");
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{host}{path}"))
        .header("host", host)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.64.0")
        .body(())?;

    let (resp_fut, send) = client.send_request(req, false)?;
    let resp = tokio::time::timeout(timeout, resp_fut)
        .await
        .map_err(|_| anyhow!("gRPC response headers timeout"))??;
    let recv = resp.into_body();
    Ok(GrpcGunStream {
        send,
        recv,
        raw_in: BytesMut::with_capacity(8192),
        decoded_out: BytesMut::with_capacity(8192),
        pending_out: BytesMut::new(),
    })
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
        val |= ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Some((val, i + 1));
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

impl GrpcGunStream {
    fn try_decode_frames(&mut self) -> io::Result<()> {
        while self.raw_in.len() >= 5 {
            let grpc_len = u32::from_be_bytes([
                self.raw_in[1],
                self.raw_in[2],
                self.raw_in[3],
                self.raw_in[4],
            ]) as usize;
            if self.raw_in.len() < 5 + grpc_len {
                break;
            }
            let frame = self.raw_in.split_to(5 + grpc_len);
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
            let start = 1 + vlen;
            if start + plen > body.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated gRPC Gun payload",
                ));
            }
            self.decoded_out.extend_from_slice(&body[start..start + plen]);
        }
        Ok(())
    }
}

impl AsyncRead for GrpcGunStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.decoded_out.is_empty() {
            let n = self.decoded_out.len().min(buf.remaining());
            buf.put_slice(&self.decoded_out.split_to(n));
            return Poll::Ready(Ok(()));
        }
        loop {
            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    self.raw_in.extend_from_slice(&chunk);
                    self.try_decode_frames()?;
                    if !self.decoded_out.is_empty() {
                        let n = self.decoded_out.len().min(buf.remaining());
                        buf.put_slice(&self.decoded_out.split_to(n));
                        return Poll::Ready(Ok(()));
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
                }
            }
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
        if this.pending_out.is_empty() {
            let chunk_len = buf.len().min(16384);
            let mut pb = BytesMut::with_capacity(1 + 5 + chunk_len);
            pb.put_u8(0x0a);
            encode_varint(chunk_len, &mut pb);
            pb.put_slice(&buf[..chunk_len]);

            let mut framed = BytesMut::with_capacity(5 + pb.len());
            framed.put_u8(0x00);
            framed.put_u32(pb.len() as u32);
            framed.put_slice(&pb);
            this.pending_out = framed;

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
                    let n = cap.min(this.pending_out.len());
                    let data = this.pending_out.split_to(n).freeze();
                    this.send
                        .send_data(data, false)
                        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                    return Poll::Ready(Ok(chunk_len));
                }
            }
        } else {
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
                    let n = cap.min(this.pending_out.len());
                    let data = this.pending_out.split_to(n).freeze();
                    this.send
                        .send_data(data, false)
                        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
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

/// HTTP/1.1 header framing transport (`http-opts` / HTTPUpgrade).
pub async fn connect_http_upgrade(
    mut stream: BoxedStream,
    method: &str,
    host: &str,
    path: &str,
) -> Result<BoxedStream> {
    let clean_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let req = format!(
        "{method} {clean_path} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    // Read HTTP response headers up to \r\n\r\n
    let mut header_buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while header_buf.len() < 8192 {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            break;
        }
        header_buf.push(byte[0]);
        if header_buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    Ok(stream)
}
