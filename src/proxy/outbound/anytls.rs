use crate::common::stream::BoxedStream;
use crate::common::{Metadata, TargetAddr};
use crate::config::ProxyConfig;
use crate::dns::DnsResolver;
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
use crate::transport::tcp::dial_proxy_tcp;
use crate::transport::tls::{connect_tls, TlsOptions};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use md5::Md5;
use sha2::{Digest, Sha256};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::{CancellationToken, PollSender};

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;

const DEFAULT_PADDING_SCHEME: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

fn encode_frame(cmd: u8, sid: u32, data: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(7 + data.len());
    buf.put_u8(cmd);
    buf.put_u32(sid);
    buf.put_u16(data.len() as u16);
    buf.put_slice(data);
    buf.freeze()
}

/// Encodes a `TargetAddr` using sing-box / mihomo UoT address family bytes:
/// `0x00` = IPv4, `0x01` = IPv6, `0x02` = FQDN (1-byte len + bytes), followed by 2-byte BE port.
pub fn write_uot_addr(target: &TargetAddr, out: &mut BytesMut) -> Result<()> {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.put_u8(0x00);
            out.put_slice(&v4.ip().octets());
            out.put_u16(v4.port());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.put_u8(0x01);
            out.put_slice(&v6.ip().octets());
            out.put_u16(v6.port());
        }
        TargetAddr::Domain(host, port) => {
            let b = host.as_bytes();
            if b.len() > 255 {
                bail!("UoT domain too long: {}", b.len());
            }
            out.put_u8(0x02);
            out.put_u8(b.len() as u8);
            out.put_slice(b);
            out.put_u16(*port);
        }
    }
    Ok(())
}

/// Decodes a UoT address (`0x00` IPv4, `0x01` IPv6, `0x02` FQDN) from an async stream.
pub async fn read_uot_addr<R: AsyncRead + Unpin>(r: &mut R) -> Result<TargetAddr> {
    let atyp = r.read_u8().await?;
    match atyp {
        0x00 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(ip)),
                port,
            )))
        }
        0x01 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(TargetAddr::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(ip)),
                port,
            )))
        }
        0x02 => {
            let len = r.read_u8().await? as usize;
            let mut domain = vec![0u8; len];
            r.read_exact(&mut domain).await?;
            let port = r.read_u16().await?;
            let host = String::from_utf8(domain)
                .map_err(|_| anyhow!("invalid UTF-8 domain in UoT packet"))?;
            Ok(TargetAddr::Domain(host, port))
        }
        other => bail!("unsupported UoT address type: 0x{other:02x}"),
    }
}

struct AnyTlsSession {
    write_tx: mpsc::Sender<Bytes>,
    streams: Arc<DashMap<u32, mpsc::Sender<Bytes>>>,
    next_sid: AtomicU32,
    closed: Arc<AtomicBool>,
    cancel: CancellationToken,
    created_at: Instant,
}

impl AnyTlsSession {
    async fn connect(
        dns: &DnsResolver,
        server: &str,
        port: u16,
        password_sha256: &[u8; 32],
        tls_opts: &TlsOptions,
    ) -> Result<Arc<Self>> {
        let tcp = dial_proxy_tcp(dns, server, port, true, Duration::from_secs(10)).await?;
        let mut tls = connect_tls(tcp, tls_opts, Duration::from_secs(10)).await?;

        // Initial AnyTLS auth: SHA256(password) + padding_len(2B BE) + zero padding
        let pad_len: u16 = 30;
        let mut auth = BytesMut::with_capacity(32 + 2 + pad_len as usize);
        auth.put_slice(password_sha256);
        auth.put_u16(pad_len);
        auth.put_bytes(0u8, pad_len as usize);
        tls.write_all(&auth).await?;

        let md5_hex = hex::encode(Md5::digest(DEFAULT_PADDING_SCHEME.as_bytes()));
        let settings_payload = format!(
            "v=2\nclient=fletch/{}\npadding-md5={md5_hex}",
            crate::cli::FLETCH_VERSION
        );
        let settings_frame = encode_frame(CMD_SETTINGS, 0, settings_payload.as_bytes());
        tls.write_all(&settings_frame).await?;
        tls.flush().await?;

        let (mut reader, mut writer) = tokio::io::split(tls);
        let (write_tx, mut write_rx) = mpsc::channel::<Bytes>(512);
        let streams: Arc<DashMap<u32, mpsc::Sender<Bytes>>> = Arc::new(DashMap::new());
        let closed = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();

        let closed_w = closed.clone();
        let cancel_w = cancel.clone();
        let streams_w = streams.clone();
        tokio::spawn(async move {
            loop {
                let frame = tokio::select! {
                    biased;
                    _ = cancel_w.cancelled() => break,
                    item = write_rx.recv() => match item {
                        Some(f) => f,
                        None => break,
                    }
                };
                if writer.write_all(&frame).await.is_err() {
                    break;
                }
                // Drain queued frames before flushing
                let mut ok = true;
                while let Ok(more) = write_rx.try_recv() {
                    if writer.write_all(&more).await.is_err() {
                        ok = false;
                        break;
                    }
                }
                if !ok || writer.flush().await.is_err() {
                    break;
                }
            }
            closed_w.store(true, Ordering::Release);
            cancel_w.cancel();
            streams_w.clear();
            let _ = writer.shutdown().await;
        });

        let streams_r = streams.clone();
        let closed_r = closed.clone();
        let cancel_r = cancel.clone();
        let write_tx_r = write_tx.clone();
        tokio::spawn(async move {
            let mut hdr = [0u8; 7];
            loop {
                let read_res = tokio::select! {
                    biased;
                    _ = cancel_r.cancelled() => break,
                    res = reader.read_exact(&mut hdr) => res,
                };
                if read_res.is_err() {
                    break;
                }
                let cmd = hdr[0];
                let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut payload = vec![0u8; len];
                if len > 0 && reader.read_exact(&mut payload).await.is_err() {
                    break;
                }
                match cmd {
                    CMD_PSH => {
                        // Clone Sender out of DashMap before awaiting so shard lock is never held across `.await`.
                        let tx_opt = streams_r.get(&sid).map(|r| r.value().clone());
                        if let Some(tx) = tx_opt {
                            if tx.send(Bytes::from(payload)).await.is_err() {
                                streams_r.remove(&sid);
                            }
                        }
                    }
                    CMD_FIN => {
                        streams_r.remove(&sid);
                    }
                    CMD_HEART_REQUEST => {
                        let _ = write_tx_r.try_send(encode_frame(CMD_HEART_RESPONSE, sid, &[]));
                    }
                    CMD_ALERT => {
                        break;
                    }
                    CMD_WASTE | CMD_SYNACK | CMD_SERVER_SETTINGS | CMD_UPDATE_PADDING_SCHEME
                    | CMD_HEART_RESPONSE => {}
                    _ => {}
                }
            }
            closed_r.store(true, Ordering::Release);
            cancel_r.cancel();
            streams_r.clear();
        });

        Ok(Arc::new(Self {
            write_tx,
            streams,
            next_sid: AtomicU32::new(1),
            closed,
            cancel,
            created_at: Instant::now(),
        }))
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.cancel.is_cancelled()
    }

    async fn open_stream(&self, target: &TargetAddr) -> Result<AnyTlsStream> {
        if self.is_closed() {
            bail!("AnyTLS session is closed");
        }
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        let (rx_tx, rx) = mpsc::channel(256);
        self.streams.insert(sid, rx_tx);

        if let Err(_) = self.write_tx.send(encode_frame(CMD_SYN, sid, &[])).await {
            self.streams.remove(&sid);
            bail!("AnyTLS session writer closed");
        }

        let mut addr_buf = BytesMut::with_capacity(64);
        target.write_socks5(&mut addr_buf)?;
        if let Err(_) = self
            .write_tx
            .send(encode_frame(CMD_PSH, sid, &addr_buf))
            .await
        {
            self.streams.remove(&sid);
            bail!("AnyTLS session writer closed");
        }

        Ok(AnyTlsStream {
            sid,
            write_poll: PollSender::new(self.write_tx.clone()),
            write_tx: self.write_tx.clone(),
            streams: self.streams.clone(),
            rx,
            read_buf: BytesMut::new(),
            eof: false,
            fin_sent: false,
        })
    }
}

pub struct AnyTlsStream {
    sid: u32,
    write_poll: PollSender<Bytes>,
    write_tx: mpsc::Sender<Bytes>,
    streams: Arc<DashMap<u32, mpsc::Sender<Bytes>>>,
    rx: mpsc::Receiver<Bytes>,
    read_buf: BytesMut,
    eof: bool,
    fin_sent: bool,
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        self.streams.remove(&self.sid);
        if !self.fin_sent {
            let _ = self.write_tx.try_send(encode_frame(CMD_FIN, self.sid, &[]));
        }
    }
}

impl AsyncRead for AnyTlsStream {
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
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(data)) => {
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    self.read_buf.extend_from_slice(&data[n..]);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.write_poll.poll_reserve(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(_)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "AnyTLS session closed",
                )))
            }
            Poll::Ready(Ok(())) => {}
        }
        let chunk = &buf[..buf.len().min(16384)];
        let sid = self.sid;
        self.write_poll
            .send_item(encode_frame(CMD_PSH, sid, chunk))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "AnyTLS session closed"))?;
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.fin_sent {
            match self.write_poll.poll_reserve(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    let sid = self.sid;
                    let _ = self.write_poll.send_item(encode_frame(CMD_FIN, sid, &[]));
                    self.fin_sent = true;
                }
                Poll::Ready(Err(_)) => {
                    self.fin_sent = true;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

struct AnyTlsUotRelay {
    reader: Mutex<tokio::io::ReadHalf<BoxedStream>>,
    writer: Mutex<tokio::io::WriteHalf<BoxedStream>>,
}

#[async_trait]
impl PacketRelay for AnyTlsUotRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        if data.len() > u16::MAX as usize {
            bail!("AnyTLS UoT datagram too large: {} bytes", data.len());
        }
        let mut pkt = BytesMut::with_capacity(64 + data.len());
        write_uot_addr(target, &mut pkt)?;
        pkt.put_u16(data.len() as u16);
        pkt.put_slice(data);
        let mut w = self.writer.lock().await;
        w.write_all(&pkt).await?;
        w.flush().await?;
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut r = self.reader.lock().await;
        let addr = read_uot_addr(&mut *r).await?;
        let len = r.read_u16().await? as usize;
        let mut payload = vec![0u8; len];
        r.read_exact(&mut payload).await?;
        let copy_len = len.min(buf.len());
        buf[..copy_len].copy_from_slice(&payload[..copy_len]);
        Ok((copy_len, addr))
    }
}

pub struct AnyTlsOutbound {
    name: String,
    server: String,
    port: u16,
    password_sha256: [u8; 32],
    tls_opts: TlsOptions,
    udp: bool,
    disable_reuse: bool,
    idle_timeout: Duration,
    dns: Arc<DnsResolver>,
    session: Mutex<Option<Arc<AnyTlsSession>>>,
    history: DelayHistory,
}

impl AnyTlsOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Arc<Self> {
        let pw = cfg.password.as_deref().unwrap_or("");
        let password_sha256: [u8; 32] = Sha256::digest(pw.as_bytes()).into();
        let tls_opts = TlsOptions {
            sni: cfg.effective_sni(),
            alpn: cfg.alpn.clone().unwrap_or_default(),
            skip_cert_verify: cfg.skip_cert_verify.unwrap_or(false),
        };
        Arc::new(Self {
            name: cfg.name.clone(),
            server: cfg.server.clone(),
            port: cfg.port,
            password_sha256,
            tls_opts,
            udp: cfg.udp.unwrap_or(true),
            disable_reuse: cfg.disable_reuse.unwrap_or(false),
            idle_timeout: Duration::from_secs(cfg.idle_session_timeout.unwrap_or(30).max(5)),
            dns,
            session: Mutex::new(None),
            history: DelayHistory::default(),
        })
    }

    async fn acquire_session(&self) -> Result<Arc<AnyTlsSession>> {
        if self.disable_reuse {
            return AnyTlsSession::connect(
                &self.dns,
                &self.server,
                self.port,
                &self.password_sha256,
                &self.tls_opts,
            )
            .await;
        }
        let mut guard = self.session.lock().await;
        if let Some(existing) = guard.as_ref() {
            if !existing.is_closed() && existing.created_at.elapsed() < self.idle_timeout * 10 {
                return Ok(existing.clone());
            }
        }
        let fresh = AnyTlsSession::connect(
            &self.dns,
            &self.server,
            self.port,
            &self.password_sha256,
            &self.tls_opts,
        )
        .await?;
        *guard = Some(fresh.clone());
        Ok(fresh)
    }

    async fn invalidate_session(&self, failed: &Arc<AnyTlsSession>) {
        if self.disable_reuse {
            return;
        }
        let mut guard = self.session.lock().await;
        if guard
            .as_ref()
            .map(|cur| Arc::ptr_eq(cur, failed))
            .unwrap_or(false)
        {
            *guard = None;
        }
        failed.cancel.cancel();
    }
}

#[async_trait]
impl OutboundHandler for AnyTlsOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "AnyTLS"
    }

    fn support_udp(&self) -> bool {
        self.udp
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let target = meta.target_addr();
        let sess = self.acquire_session().await?;
        let stream = match sess.open_stream(&target).await {
            Ok(s) => s,
            Err(_) if !self.disable_reuse => {
                self.invalidate_session(&sess).await;
                let fresh = self.acquire_session().await?;
                fresh.open_stream(&target).await?
            }
            Err(e) => return Err(e),
        };
        Ok(DialedTcp::simple(Box::new(stream), &self.name))
    }

    async fn dial_udp(&self, _meta: &Metadata) -> Result<DialedUdp> {
        if !self.udp {
            bail!("UDP disabled on AnyTLS outbound '{}'", self.name);
        }
        let uot_target = TargetAddr::Domain("sp.v2.udp-over-tcp.arpa".to_string(), 0);
        let sess = self.acquire_session().await?;
        let raw_stream = match sess.open_stream(&uot_target).await {
            Ok(s) => s,
            Err(_) if !self.disable_reuse => {
                self.invalidate_session(&sess).await;
                let fresh = self.acquire_session().await?;
                fresh.open_stream(&uot_target).await?
            }
            Err(e) => return Err(e),
        };
        let mut stream: BoxedStream = Box::new(raw_stream);
        // UoT v2 request header: isConnect = 0 (multi-destination packet mode) + UoT destination 0.0.0.0:0
        let mut uot_hdr = BytesMut::with_capacity(8);
        uot_hdr.put_u8(0x00); // isConnect = 0
        write_uot_addr(
            &TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
            &mut uot_hdr,
        )?;
        stream.write_all(&uot_hdr).await?;
        stream.flush().await?;
        let (r, w) = tokio::io::split(stream);
        Ok(DialedUdp::simple(
            Arc::new(AnyTlsUotRelay {
                reader: Mutex::new(r),
                writer: Mutex::new(w),
            }),
            &self.name,
        ))
    }
}
