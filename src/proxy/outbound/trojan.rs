use crate::common::stream::BoxedStream;
use crate::common::{Metadata, TargetAddr};
use crate::config::ProxyConfig;
use crate::dns::DnsResolver;
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
use crate::transport::{dial_stream_transport, wrap_stream_transport, StreamTransportOptions};
use anyhow::{bail, Result};
use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use sha2::{Digest, Sha224};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;

/// Coalesces the Trojan request header with the first client payload write into a single TLS record,
/// while still flushing the header immediately if `poll_read` runs first (server-speaks-first protocols).
pub struct TrojanStream {
    inner: BoxedStream,
    pending_req_header: BytesMut,
    write_buf: BytesMut,
    header_flush_by_read: bool,
}

impl TrojanStream {
    pub fn new(inner: BoxedStream, req_header: BytesMut) -> Self {
        Self {
            inner,
            pending_req_header: req_header,
            write_buf: BytesMut::new(),
            header_flush_by_read: false,
        }
    }

    fn flush_pending_write_nonblocking(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        if !self.pending_req_header.is_empty() {
            self.write_buf.extend_from_slice(&self.pending_req_header.split());
        }
        while !self.write_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Pending => return Ok(false),
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Ready(Ok(0)) => {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "trojan write zero"))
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

impl AsyncRead for TrojanStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.pending_req_header.is_empty() {
            this.header_flush_by_read = true;
        }
        if this.header_flush_by_read {
            if this.flush_pending_write_nonblocking(cx)? {
                this.header_flush_by_read = false;
            }
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TrojanStream {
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
                        "trojan write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
            }
        }

        if !this.pending_req_header.is_empty() {
            let take = buf.len().min(16 * 1024);
            this.write_buf.reserve(this.pending_req_header.len() + take);
            this.write_buf.extend_from_slice(&this.pending_req_header.split());
            this.write_buf.extend_from_slice(&buf[..take]);
            while !this.write_buf.is_empty() {
                match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                    Poll::Pending => break,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "trojan write zero",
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
        if !this.pending_req_header.is_empty() {
            this.write_buf.extend_from_slice(&this.pending_req_header.split());
        }
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "trojan flush zero",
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

pub struct TrojanOutbound {
    name: String,
    server: String,
    port: u16,
    password_hash: [u8; 56],
    transport: StreamTransportOptions,
    udp: bool,
    dns: Arc<DnsResolver>,
    history: DelayHistory,
}

impl TrojanOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Arc<Self> {
        Self::from_config_with_concurrency(cfg, dns, true)
    }

    pub fn from_config_with_concurrency(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        tcp_concurrent: bool,
    ) -> Arc<Self> {
        let pw = cfg.password.as_deref().unwrap_or("");
        let digest = Sha224::digest(pw.as_bytes());
        let hex_str = hex::encode(digest);
        let mut password_hash = [0u8; 56];
        password_hash.copy_from_slice(&hex_str.as_bytes()[..56]);

        let force_tls = cfg.tls.unwrap_or(true);
        let transport =
            StreamTransportOptions::from_proxy_with_concurrency(cfg, force_tls, tcp_concurrent);
        Arc::new(Self {
            name: cfg.name.clone(),
            server: cfg.server.clone(),
            port: cfg.port,
            password_hash,
            transport,
            udp: cfg.udp.unwrap_or(true),
            dns,
            history: DelayHistory::default(),
        })
    }

    fn build_header(&self, cmd: u8, target: &TargetAddr) -> Result<BytesMut> {
        let mut buf = BytesMut::with_capacity(96);
        buf.put_slice(&self.password_hash);
        buf.put_slice(b"\r\n");
        buf.put_u8(cmd);
        target.write_socks5(&mut buf)?;
        buf.put_slice(b"\r\n");
        Ok(buf)
    }
}

struct TrojanUdpRelay {
    rx: Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
    writer: Mutex<tokio::io::WriteHalf<BoxedStream>>,
    cancel: CancellationToken,
}

impl Drop for TrojanUdpRelay {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl TrojanUdpRelay {
    fn spawn(stream: BoxedStream) -> Self {
        let (mut r, w) = tokio::io::split(stream);
        let (tx, rx) = mpsc::channel::<(Vec<u8>, TargetAddr)>(128);
        let cancel = CancellationToken::new();
        let cancel_r = cancel.clone();
        tokio::spawn(async move {
            loop {
                let read_res = tokio::select! {
                    biased;
                    _ = cancel_r.cancelled() => break,
                    res = async {
                        let addr = TargetAddr::read_socks5(&mut r).await?;
                        let len = r.read_u16().await? as usize;
                        let mut crlf = [0u8; 2];
                        r.read_exact(&mut crlf).await?;
                        if crlf != *b"\r\n" {
                            bail!("invalid Trojan UDP frame delimiter");
                        }
                        let mut payload = vec![0u8; len];
                        r.read_exact(&mut payload).await?;
                        Ok::<(Vec<u8>, TargetAddr), anyhow::Error>((payload, addr))
                    } => res,
                };
                let Ok(pkt) = read_res else {
                    break;
                };
                if tx.send(pkt).await.is_err() {
                    break;
                }
            }
        });
        Self {
            rx: Mutex::new(rx),
            writer: Mutex::new(w),
            cancel,
        }
    }
}

#[async_trait]
impl PacketRelay for TrojanUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        if data.len() > u16::MAX as usize {
            bail!("Trojan UDP datagram too large: {} bytes", data.len());
        }
        let mut pkt = BytesMut::with_capacity(64 + data.len());
        target.write_socks5(&mut pkt)?;
        pkt.put_u16(data.len() as u16);
        pkt.put_slice(b"\r\n");
        pkt.put_slice(data);
        let mut w = self.writer.lock().await;
        w.write_all(&pkt).await?;
        w.flush().await?;
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut rx = self.rx.lock().await;
        let Some((payload, addr)) = rx.recv().await else {
            bail!("Trojan UDP stream closed");
        };
        let copy_len = payload.len().min(buf.len());
        buf[..copy_len].copy_from_slice(&payload[..copy_len]);
        Ok((copy_len, addr))
    }
}

#[async_trait]
impl OutboundHandler for TrojanOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "Trojan"
    }

    fn support_udp(&self) -> bool {
        self.udp
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    fn relay_endpoint(&self, _meta: &Metadata) -> Option<(String, u16)> {
        Some((self.server.clone(), self.port))
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let stream = dial_stream_transport(
            &self.dns,
            &self.server,
            self.port,
            &self.transport,
            Duration::from_secs(10),
        )
        .await?;
        let hdr = self.build_header(0x01, &meta.target_addr())?;
        Ok(DialedTcp {
            stream: Box::new(TrojanStream::new(stream, hdr)),
            chain: vec![self.name.clone()],
            needs_handshake_on_first_write: true,
        })
    }

    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        let wrapped = wrap_stream_transport(
            stream,
            &self.server,
            self.port,
            &self.transport,
            Duration::from_secs(10),
        )
        .await?;
        let hdr = self.build_header(0x01, &meta.target_addr())?;
        Ok(DialedTcp {
            stream: Box::new(TrojanStream::new(wrapped, hdr)),
            chain: vec![self.name.clone()],
            needs_handshake_on_first_write: true,
        })
    }

    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        if !self.udp {
            bail!("UDP disabled on Trojan outbound '{}'", self.name);
        }
        let mut stream = dial_stream_transport(
            &self.dns,
            &self.server,
            self.port,
            &self.transport,
            Duration::from_secs(10),
        )
        .await?;
        let hdr = self.build_header(0x03, &meta.target_addr())?;
        stream.write_all(&hdr).await?;
        stream.flush().await?;
        Ok(DialedUdp::simple(
            Arc::new(TrojanUdpRelay::spawn(stream)),
            &self.name,
        ))
    }
}
