use crate::common::stream::BoxedStream;
use crate::common::{Metadata, TargetAddr};
use crate::config::ProxyConfig;
use crate::dns::DnsResolver;
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
use crate::transport::{dial_stream_transport, wrap_stream_transport, StreamTransportOptions};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex};
use tokio_util::io::poll_read_buf;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub struct VlessStream {
    inner: BoxedStream,
    pending_req_header: BytesMut,
    write_buf: BytesMut,
    header_flush_by_read: bool,
    resp_header_parsed: bool,
    hdr_buf: BytesMut,
    skip_addons: Option<usize>,
}

impl VlessStream {
    pub fn new(inner: BoxedStream) -> Self {
        Self::with_request_header(inner, BytesMut::new())
    }

    pub fn with_request_header(inner: BoxedStream, req_header: BytesMut) -> Self {
        Self {
            inner,
            pending_req_header: req_header,
            write_buf: BytesMut::new(),
            header_flush_by_read: false,
            resp_header_parsed: false,
            hdr_buf: BytesMut::with_capacity(64),
            skip_addons: None,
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
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "vless write zero"))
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

impl AsyncRead for VlessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Server-speaks-first safety: transmit buffered VLESS request header before awaiting response
        // without touching `inner`'s write waker slot once normal `poll_write` takes ownership.
        if !this.pending_req_header.is_empty() {
            this.header_flush_by_read = true;
        }
        if this.header_flush_by_read {
            if this.flush_pending_write_nonblocking(cx)? {
                this.header_flush_by_read = false;
            }
        }

        if this.resp_header_parsed {
            if !this.hdr_buf.is_empty() {
                let n = this.hdr_buf.len().min(buf.remaining());
                buf.put_slice(&this.hdr_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        loop {
            this.hdr_buf.reserve(256);
            match poll_read_buf(Pin::new(&mut this.inner), cx, &mut this.hdr_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF before VLESS response header",
                    )));
                }
                Poll::Ready(Ok(_)) => {
                    if this.skip_addons.is_none() {
                        if this.hdr_buf.len() < 2 {
                            continue;
                        }
                        if this.hdr_buf[0] != 0x00 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected VLESS response version 0x{:02x}", this.hdr_buf[0]),
                            )));
                        }
                        let addons_len = this.hdr_buf[1] as usize;
                        let _ = this.hdr_buf.split_to(2);
                        this.skip_addons = Some(addons_len);
                    }
                    let need = this.skip_addons.unwrap();
                    if this.hdr_buf.len() < need {
                        continue;
                    }
                    if need > 0 {
                        let _ = this.hdr_buf.split_to(need);
                    }
                    this.resp_header_parsed = true;
                    if !this.hdr_buf.is_empty() {
                        let n = this.hdr_buf.len().min(buf.remaining());
                        buf.put_slice(&this.hdr_buf.split_to(n));
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
            }
        }
    }
}

impl AsyncWrite for VlessStream {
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
                        "vless write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                }
            }
        }

        if !this.pending_req_header.is_empty() {
            // Coalesce VLESS request header + first client payload into a single TLS record / TCP write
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
                            "vless write zero",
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
                        "vless flush zero",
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

const MAX_VLESS_UDP_TARGETS: usize = 32;

struct VlessUdpRelay {
    outbound: VlessDialParams,
    writers: Mutex<HashMap<TargetAddr, Arc<Mutex<tokio::io::WriteHalf<VlessStream>>>>>,
    rx_tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
    rx: Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
    cancel: CancellationToken,
}

#[derive(Clone)]
struct VlessDialParams {
    server: String,
    port: u16,
    uuid: [u8; 16],
    transport: StreamTransportOptions,
    dns: Arc<DnsResolver>,
}

impl VlessDialParams {
    fn build_request_header(&self, cmd: u8, target: &TargetAddr) -> Result<BytesMut> {
        let mut buf = BytesMut::with_capacity(64);
        buf.put_u8(0x00); // version 0
        buf.put_slice(&self.uuid);
        buf.put_u8(0x00); // addons length = 0
        buf.put_u8(cmd); // 0x01 TCP, 0x02 UDP
        target.write_vless(&mut buf)?;
        Ok(buf)
    }

    async fn open_udp_substream(&self, target: &TargetAddr) -> Result<VlessStream> {
        let mut stream = dial_stream_transport(
            &self.dns,
            &self.server,
            self.port,
            &self.transport,
            Duration::from_secs(10),
        )
        .await?;
        let hdr = self.build_request_header(0x02, target)?;
        stream.write_all(&hdr).await?;
        stream.flush().await?;
        Ok(VlessStream::new(stream))
    }
}

impl Drop for VlessUdpRelay {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl VlessUdpRelay {
    fn spawn_substream_reader(
        mut r: tokio::io::ReadHalf<VlessStream>,
        target: TargetAddr,
        tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
        cancel: CancellationToken,
    ) {
        tokio::spawn(async move {
            loop {
                let read_res = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    res = async {
                        let len = r.read_u16().await? as usize;
                        let mut payload = vec![0u8; len];
                        r.read_exact(&mut payload).await?;
                        Ok::<Vec<u8>, io::Error>(payload)
                    } => res,
                };
                let Ok(payload) = read_res else {
                    break;
                };
                if tx.send((payload, target.clone())).await.is_err() {
                    break;
                }
            }
        });
    }

    fn new_with_initial(
        outbound: VlessDialParams,
        initial_target: TargetAddr,
        initial_stream: VlessStream,
    ) -> Self {
        let (rx_tx, rx) = mpsc::channel::<(Vec<u8>, TargetAddr)>(128);
        let cancel = CancellationToken::new();
        let (r, w) = tokio::io::split(initial_stream);
        Self::spawn_substream_reader(r, initial_target.clone(), rx_tx.clone(), cancel.clone());
        let mut writers = HashMap::new();
        writers.insert(initial_target, Arc::new(Mutex::new(w)));
        Self {
            outbound,
            writers: Mutex::new(writers),
            rx_tx,
            rx: Mutex::new(rx),
            cancel,
        }
    }

    async fn get_or_open_writer(
        &self,
        target: &TargetAddr,
    ) -> Result<Arc<Mutex<tokio::io::WriteHalf<VlessStream>>>> {
        {
            let map = self.writers.lock().await;
            if let Some(w) = map.get(target) {
                return Ok(w.clone());
            }
            if map.len() >= MAX_VLESS_UDP_TARGETS {
                bail!("VLESS UDP relay exceeded max {MAX_VLESS_UDP_TARGETS} concurrent targets");
            }
        }
        let stream = self.outbound.open_udp_substream(target).await?;
        let (r, w) = tokio::io::split(stream);
        let writer = Arc::new(Mutex::new(w));
        let mut map = self.writers.lock().await;
        if let Some(existing) = map.get(target) {
            return Ok(existing.clone());
        }
        Self::spawn_substream_reader(r, target.clone(), self.rx_tx.clone(), self.cancel.clone());
        map.insert(target.clone(), writer.clone());
        Ok(writer)
    }
}

#[async_trait]
impl PacketRelay for VlessUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        if data.len() > u16::MAX as usize {
            bail!("VLESS UDP datagram too large: {} bytes", data.len());
        }
        let writer = self.get_or_open_writer(target).await?;
        let mut pkt = BytesMut::with_capacity(2 + data.len());
        pkt.put_u16(data.len() as u16);
        pkt.put_slice(data);
        let mut w = writer.lock().await;
        if let Err(err) = async {
            w.write_all(&pkt).await?;
            w.flush().await
        }
        .await
        {
            drop(w);
            self.writers.lock().await.remove(target);
            return Err(err.into());
        }
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut rx = self.rx.lock().await;
        let Some((payload, addr)) = rx.recv().await else {
            bail!("VLESS UDP relay closed");
        };
        let copy_len = payload.len().min(buf.len());
        buf[..copy_len].copy_from_slice(&payload[..copy_len]);
        Ok((copy_len, addr))
    }
}

pub struct VlessOutbound {
    name: String,
    params: VlessDialParams,
    udp: bool,
    history: DelayHistory,
}

impl VlessOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Result<Arc<Self>> {
        Self::from_config_with_concurrency(cfg, dns, true)
    }

    pub fn from_config_with_concurrency(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        tcp_concurrent: bool,
    ) -> Result<Arc<Self>> {
        let uuid_str = cfg.uuid.as_deref().unwrap_or("");
        let parsed = Uuid::parse_str(uuid_str.trim())
            .map_err(|e| anyhow!("invalid VLESS UUID '{}': {e}", uuid_str))?;
        if let Some(flow) = cfg.flow.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            bail!(
                "VLESS proxy '{}' specifies unsupported flow '{}' (XTLS Vision is not supported)",
                cfg.name,
                flow
            );
        }
        if cfg
            .extra
            .get("reality-opts")
            .is_some_and(|v| !v.is_null())
        {
            bail!(
                "VLESS proxy '{}' uses reality-opts which is not supported",
                cfg.name
            );
        }
        let transport =
            StreamTransportOptions::from_proxy_with_concurrency(cfg, false, tcp_concurrent);
        transport.validate_network()?;
        Ok(Arc::new(Self {
            name: cfg.name.clone(),
            params: VlessDialParams {
                server: cfg.server.clone(),
                port: cfg.port,
                uuid: *parsed.as_bytes(),
                transport,
                dns,
            },
            udp: cfg.udp.unwrap_or(true),
            history: DelayHistory::default(),
        }))
    }
}

#[async_trait]
impl OutboundHandler for VlessOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "Vless"
    }

    fn support_udp(&self) -> bool {
        self.udp
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    fn relay_endpoint(&self, _meta: &Metadata) -> Option<(String, u16)> {
        Some((self.params.server.clone(), self.params.port))
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let stream = dial_stream_transport(
            &self.params.dns,
            &self.params.server,
            self.params.port,
            &self.params.transport,
            Duration::from_secs(10),
        )
        .await?;
        let hdr = self.params.build_request_header(0x01, &meta.target_addr())?;
        Ok(DialedTcp {
            stream: Box::new(VlessStream::with_request_header(stream, hdr)),
            chain: vec![self.name.clone()],
            needs_handshake_on_first_write: true,
        })
    }

    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        let wrapped = wrap_stream_transport(
            stream,
            &self.params.server,
            self.params.port,
            &self.params.transport,
            Duration::from_secs(10),
        )
        .await?;
        let hdr = self.params.build_request_header(0x01, &meta.target_addr())?;
        Ok(DialedTcp {
            stream: Box::new(VlessStream::with_request_header(wrapped, hdr)),
            chain: vec![self.name.clone()],
            needs_handshake_on_first_write: true,
        })
    }

    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        if !self.udp {
            bail!("UDP disabled on VLESS outbound '{}'", self.name);
        }
        let target = meta.target_addr();
        let initial_stream = self.params.open_udp_substream(&target).await?;
        Ok(DialedUdp::simple(
            Arc::new(VlessUdpRelay::new_with_initial(
                self.params.clone(),
                target,
                initial_stream,
            )),
            &self.name,
        ))
    }
}
