use crate::common::stream::BoxedStream;
use crate::common::{Metadata, TargetAddr};
use crate::config::ProxyConfig;
use crate::dns::DnsResolver;
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
use crate::transport::tcp::dial_proxy_tcp;
use crate::transport::tls::{connect_tls, TlsOptions};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use md5::Md5;
use parking_lot::RwLock;
use sha2::{Digest, Sha256};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex, Notify};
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

#[inline]
fn mono_ms() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

#[inline]
fn encode_frame_into(cmd: u8, sid: u32, data: &[u8], out: &mut BytesMut) {
    out.reserve(7 + data.len());
    out.put_u8(cmd);
    out.put_u32(sid);
    out.put_u16(data.len() as u16);
    out.put_slice(data);
}

fn encode_frame(cmd: u8, sid: u32, data: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(7 + data.len());
    encode_frame_into(cmd, sid, data, &mut buf);
    buf.freeze()
}

/// Encodes a `TargetAddr` using standard UoT address family bytes:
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
    active_streams: Arc<AtomicUsize>,
    last_used_ms: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
    cancel: CancellationToken,
}

struct SessionLease {
    session: Arc<AnyTlsSession>,
    claimed: bool,
}

impl SessionLease {
    fn new_claimed(session: Arc<AnyTlsSession>) -> Self {
        Self {
            session,
            claimed: true,
        }
    }

    fn take_claim(&mut self) -> Arc<AnyTlsSession> {
        self.claimed = false;
        self.session.clone()
    }
}

impl Drop for SessionLease {
    fn drop(&mut self) {
        if self.claimed {
            self.session.active_streams.fetch_sub(1, Ordering::AcqRel);
            self.session.touch();
        }
    }
}

struct ConnectingGuard<'a> {
    counter: &'a AtomicUsize,
    notify: &'a Notify,
}

impl<'a> ConnectingGuard<'a> {
    fn enter(counter: &'a AtomicUsize, notify: &'a Notify) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self { counter, notify }
    }
}

impl Drop for ConnectingGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
        self.notify.notify_waiters();
    }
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

        // Initial AnyTLS auth + CMD_SETTINGS coalesced into a single TLS 1.3 record
        let pad_len: u16 = 30;
        let md5_hex = hex::encode(Md5::digest(DEFAULT_PADDING_SCHEME.as_bytes()));
        let settings_payload = format!(
            "v=2\nclient=fletch/{}\npadding-md5={md5_hex}",
            crate::cli::FLETCH_VERSION
        );
        let mut handshake = BytesMut::with_capacity(32 + 2 + pad_len as usize + 7 + settings_payload.len());
        handshake.put_slice(password_sha256);
        handshake.put_u16(pad_len);
        handshake.put_bytes(0u8, pad_len as usize);
        encode_frame_into(CMD_SETTINGS, 0, settings_payload.as_bytes(), &mut handshake);
        tls.write_all(&handshake).await?;
        tls.flush().await?;

        let (mut reader, mut writer) = tokio::io::split(tls);
        let (write_tx, mut write_rx) = mpsc::channel::<Bytes>(512);
        let streams: Arc<DashMap<u32, mpsc::Sender<Bytes>>> = Arc::new(DashMap::new());
        let active_streams = Arc::new(AtomicUsize::new(0));
        let last_used_ms = Arc::new(AtomicU64::new(mono_ms()));
        let closed = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();

        let closed_w = closed.clone();
        let cancel_w = cancel.clone();
        let streams_w = streams.clone();
        tokio::spawn(async move {
            const COALESCE_CAP: usize = 64 * 1024;
            let mut write_buf = BytesMut::with_capacity(COALESCE_CAP);
            loop {
                let frame = tokio::select! {
                    biased;
                    _ = cancel_w.cancelled() => break,
                    item = write_rx.recv() => match item {
                        Some(f) => f,
                        None => break,
                    }
                };

                // Fast path: if no second frame is immediately ready or first frame is already large,
                // write directly without copying; otherwise coalesce queued frames into one TLS record.
                if frame.len() >= COALESCE_CAP / 2 {
                    if writer.write_all(&frame).await.is_err() {
                        break;
                    }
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
                } else {
                    match write_rx.try_recv() {
                        Err(_) => {
                            if writer.write_all(&frame).await.is_err()
                                || writer.flush().await.is_err()
                            {
                                break;
                            }
                        }
                        Ok(second) => {
                            write_buf.clear();
                            write_buf.extend_from_slice(&frame);
                            write_buf.extend_from_slice(&second);
                            while write_buf.len() < COALESCE_CAP {
                                match write_rx.try_recv() {
                                    Ok(more) => write_buf.extend_from_slice(&more),
                                    Err(_) => break,
                                }
                            }
                            if writer.write_all(&write_buf).await.is_err()
                                || writer.flush().await.is_err()
                            {
                                break;
                            }
                        }
                    }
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
            let mut slab = BytesMut::with_capacity(256 * 1024);
            'read: loop {
                loop {
                    if slab.len() < 7 {
                        break;
                    }
                    let cmd = slab[0];
                    let sid = u32::from_be_bytes([slab[1], slab[2], slab[3], slab[4]]);
                    let len = u16::from_be_bytes([slab[5], slab[6]]) as usize;
                    if slab.len() < 7 + len {
                        break;
                    }
                    slab.advance(7);
                    let payload = if len > 0 {
                        slab.split_to(len).freeze()
                    } else {
                        Bytes::new()
                    };
                    match cmd {
                        CMD_PSH => {
                            // Clone Sender out of DashMap before awaiting so shard lock is never held across `.await`.
                            let tx_opt = streams_r.get(&sid).map(|r| r.value().clone());
                            if let Some(tx) = tx_opt {
                                if tx.send(payload).await.is_err() {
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
                            break 'read;
                        }
                        CMD_WASTE | CMD_SYNACK | CMD_SERVER_SETTINGS
                        | CMD_UPDATE_PADDING_SCHEME | CMD_HEART_RESPONSE => {}
                        _ => {}
                    }
                }

                if slab.capacity() - slab.len() < 65536 {
                    slab.reserve(256 * 1024);
                }
                let read_res = tokio::select! {
                    biased;
                    _ = cancel_r.cancelled() => break 'read,
                    res = reader.read_buf(&mut slab) => res,
                };
                match read_res {
                    Ok(0) | Err(_) => break 'read,
                    Ok(_) => {}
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
            active_streams,
            last_used_ms,
            closed,
            cancel,
        }))
    }

    #[inline]
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.cancel.is_cancelled()
    }

    #[inline]
    fn active_count(&self) -> usize {
        self.active_streams.load(Ordering::Acquire)
    }

    #[inline]
    fn touch(&self) {
        self.last_used_ms.store(mono_ms(), Ordering::Relaxed);
    }

    #[inline]
    fn last_used(&self) -> u64 {
        self.last_used_ms.load(Ordering::Relaxed)
    }

    fn open_stream_with_lease(mut lease: SessionLease, target: &TargetAddr) -> Result<AnyTlsStream> {
        if lease.session.is_closed() {
            bail!("AnyTLS session is closed");
        }
        let mut addr_buf = BytesMut::with_capacity(64);
        target.write_socks5(&mut addr_buf)?;

        let sid = lease.session.next_sid.fetch_add(1, Ordering::Relaxed);
        let (rx_tx, rx) = mpsc::channel(256);
        lease.session.streams.insert(sid, rx_tx);

        // Coalesce CMD_SYN + CMD_PSH(addr) into a single buffer; first poll_write appends
        // CMD_PSH(first_payload) so stream open + target + request fly in ONE TLS 1.3 record.
        let mut pending_init = BytesMut::with_capacity(7 + 7 + addr_buf.len() + 64);
        encode_frame_into(CMD_SYN, sid, &[], &mut pending_init);
        encode_frame_into(CMD_PSH, sid, &addr_buf, &mut pending_init);

        let sess = lease.take_claim();
        sess.touch();

        Ok(AnyTlsStream {
            sid,
            write_poll: PollSender::new(sess.write_tx.clone()),
            write_tx: sess.write_tx.clone(),
            streams: sess.streams.clone(),
            active_streams: sess.active_streams.clone(),
            last_used_ms: sess.last_used_ms.clone(),
            rx,
            read_buf: BytesMut::new(),
            pending_init,
            init_read_flush: None,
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
    active_streams: Arc<AtomicUsize>,
    last_used_ms: Arc<AtomicU64>,
    rx: mpsc::Receiver<Bytes>,
    read_buf: BytesMut,
    pending_init: BytesMut,
    init_read_flush: Option<Pin<Box<tokio::time::Sleep>>>,
    eof: bool,
    fin_sent: bool,
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        self.streams.remove(&self.sid);
        if !self.fin_sent && self.pending_init.is_empty() {
            let _ = self.write_tx.try_send(encode_frame(CMD_FIN, self.sid, &[]));
        }
        self.active_streams.fetch_sub(1, Ordering::AcqRel);
        self.last_used_ms.store(mono_ms(), Ordering::Relaxed);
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
        // Server-speaks-first compatibility: do NOT flush immediately on first poll_read
        // (BidirectionalRelay polls both directions on tick 0), only if client stays silent for 5ms.
        if !self.pending_init.is_empty() {
            let timer = self
                .init_read_flush
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(5))));
            if timer.as_mut().poll(cx).is_ready() {
                match self.write_poll.poll_reserve(cx) {
                    Poll::Ready(Ok(())) => {
                        let init_bytes = self.pending_init.split().freeze();
                        let _ = self.write_poll.send_item(init_bytes);
                        self.init_read_flush = None;
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_init.clear();
                        self.init_read_flush = None;
                    }
                    Poll::Pending => {}
                }
            }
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
        let chunk = &buf[..buf.len().min(u16::MAX as usize)];
        let sid = self.sid;
        let frame = if !self.pending_init.is_empty() {
            self.init_read_flush = None;
            encode_frame_into(CMD_PSH, sid, chunk, &mut self.pending_init);
            self.pending_init.split().freeze()
        } else {
            encode_frame(CMD_PSH, sid, chunk)
        };
        self.write_poll
            .send_item(frame)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "AnyTLS session closed"))?;
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.pending_init.is_empty() {
            match self.write_poll.poll_reserve(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "AnyTLS session closed",
                    )))
                }
                Poll::Ready(Ok(())) => {
                    self.init_read_flush = None;
                    let init_bytes = self.pending_init.split().freeze();
                    self.write_poll.send_item(init_bytes).map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "AnyTLS session closed")
                    })?;
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.fin_sent {
            match self.write_poll.poll_reserve(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    let sid = self.sid;
                    let frame = if !self.pending_init.is_empty() {
                        self.init_read_flush = None;
                        encode_frame_into(CMD_FIN, sid, &[], &mut self.pending_init);
                        self.pending_init.split().freeze()
                    } else {
                        encode_frame(CMD_FIN, sid, &[])
                    };
                    let _ = self.write_poll.send_item(frame);
                    self.fin_sent = true;
                }
                Poll::Ready(Err(_)) => {
                    self.pending_init.clear();
                    self.init_read_flush = None;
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
    min_idle: usize,
    max_sessions: usize,
    idle_timeout: Duration,
    dns: Arc<DnsResolver>,
    sessions: RwLock<Vec<Arc<AnyTlsSession>>>,
    connecting: AtomicUsize,
    connect_notify: Notify,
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
        let min_idle = cfg.min_idle_session.unwrap_or(0);
        let max_sessions = cfg.min_idle_session.unwrap_or(4).max(8).min(32);
        Arc::new(Self {
            name: cfg.name.clone(),
            server: cfg.server.clone(),
            port: cfg.port,
            password_sha256,
            tls_opts,
            udp: cfg.udp.unwrap_or(true),
            disable_reuse: cfg.disable_reuse.unwrap_or(false),
            min_idle,
            max_sessions,
            idle_timeout: Duration::from_secs(cfg.idle_session_timeout.unwrap_or(30).max(5)),
            dns,
            sessions: RwLock::new(Vec::with_capacity(max_sessions)),
            connecting: AtomicUsize::new(0),
            connect_notify: Notify::new(),
            history: DelayHistory::default(),
        })
    }

    fn prune_sessions_locked(&self, pool: &mut Vec<Arc<AnyTlsSession>>) {
        pool.retain(|s| !s.is_closed());
        let keep_idle = self.min_idle.max(2);
        let idle_count = pool.iter().filter(|s| s.active_count() == 0).count();
        if idle_count <= keep_idle {
            return;
        }
        let now = mono_ms();
        let timeout_ms = self.idle_timeout.as_millis() as u64;
        let mut remaining_idle = idle_count;
        pool.retain(|s| {
            if remaining_idle > keep_idle
                && s.active_count() == 0
                && now.saturating_sub(s.last_used()) > timeout_ms
            {
                s.cancel.cancel();
                remaining_idle -= 1;
                false
            } else {
                true
            }
        });
    }

    async fn acquire_session(&self) -> Result<SessionLease> {
        if self.disable_reuse {
            let fresh = AnyTlsSession::connect(
                &self.dns,
                &self.server,
                self.port,
                &self.password_sha256,
                &self.tls_opts,
            )
            .await?;
            fresh.active_streams.store(1, Ordering::Release);
            fresh.touch();
            return Ok(SessionLease::new_claimed(fresh));
        }

        loop {
            let (should_dial, best_busy, wait_notified) = {
                let pool = self.sessions.read();
                // 1. Prefer the most-recently-used idle session (active_streams 0 -> 1 via CAS).
                let mut idle_indices: Vec<(u64, usize)> = pool
                    .iter()
                    .enumerate()
                    .filter_map(|(i, s)| {
                        if !s.is_closed() && s.active_count() == 0 {
                            Some((s.last_used(), i))
                        } else {
                            None
                        }
                    })
                    .collect();
                idle_indices.sort_unstable_by(|a, b| b.0.cmp(&a.0));
                for (_, idx) in idle_indices {
                    let s = &pool[idx];
                    if s.active_streams
                        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed)
                        .is_ok()
                    {
                        if !s.is_closed() {
                            s.touch();
                            return Ok(SessionLease::new_claimed(s.clone()));
                        }
                        s.active_streams.fetch_sub(1, Ordering::AcqRel);
                    }
                }

                // 2. No idle session available: count healthy sessions & find least-loaded fallback.
                let mut healthy_count = 0usize;
                let mut least: Option<(usize, Arc<AnyTlsSession>)> = None;
                for s in pool.iter() {
                    if s.is_closed() {
                        continue;
                    }
                    healthy_count += 1;
                    let cnt = s.active_count();
                    if least.as_ref().map(|(c, _)| cnt < *c).unwrap_or(true) {
                        least = Some((cnt, s.clone()));
                    }
                }

                let in_flight = self.connecting.load(Ordering::Acquire);
                if healthy_count + in_flight < self.max_sessions {
                    (true, None, None)
                } else if let Some((_, s)) = least {
                    (false, Some(s), None)
                } else {
                    (false, None, Some(self.connect_notify.notified()))
                }
            };

            if let Some(s) = best_busy {
                s.active_streams.fetch_add(1, Ordering::AcqRel);
                if !s.is_closed() {
                    s.touch();
                    return Ok(SessionLease::new_claimed(s));
                }
                s.active_streams.fetch_sub(1, Ordering::AcqRel);
                continue;
            }

            if let Some(notified) = wait_notified {
                let _ = tokio::time::timeout(Duration::from_millis(50), notified).await;
                continue;
            }

            if should_dial {
                let _cguard = ConnectingGuard::enter(&self.connecting, &self.connect_notify);
                let fresh = AnyTlsSession::connect(
                    &self.dns,
                    &self.server,
                    self.port,
                    &self.password_sha256,
                    &self.tls_opts,
                )
                .await?;
                fresh.active_streams.store(1, Ordering::Release);
                fresh.touch();
                {
                    let mut pool = self.sessions.write();
                    self.prune_sessions_locked(&mut pool);
                    pool.push(fresh.clone());
                }
                return Ok(SessionLease::new_claimed(fresh));
            }
        }
    }

    fn invalidate_session(&self, failed: &Arc<AnyTlsSession>) {
        if self.disable_reuse {
            failed.cancel.cancel();
            return;
        }
        {
            let mut pool = self.sessions.write();
            pool.retain(|cur| !Arc::ptr_eq(cur, failed) && !cur.is_closed());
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
        let lease = self.acquire_session().await?;
        let sess_ref = lease.session.clone();
        let stream = match AnyTlsSession::open_stream_with_lease(lease, &target) {
            Ok(s) => s,
            Err(_) if !self.disable_reuse => {
                self.invalidate_session(&sess_ref);
                let fresh = self.acquire_session().await?;
                AnyTlsSession::open_stream_with_lease(fresh, &target)?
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
        let lease = self.acquire_session().await?;
        let sess_ref = lease.session.clone();
        let raw_stream = match AnyTlsSession::open_stream_with_lease(lease, &uot_target) {
            Ok(s) => s,
            Err(_) if !self.disable_reuse => {
                self.invalidate_session(&sess_ref);
                let fresh = self.acquire_session().await?;
                AnyTlsSession::open_stream_with_lease(fresh, &uot_target)?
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
