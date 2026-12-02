use crate::common::stream::BoxedStream;
use crate::common::{Metadata, TargetAddr};
use crate::config::ProxyConfig;
use crate::dns::DnsResolver;
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
use crate::transport::tcp::dial_proxy_tcp;
use crate::transport::tls::{connect_tls, TlsOptions};
use anyhow::{anyhow, bail, Result};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use md5::Md5;
use parking_lot::RwLock;
use rand::Rng;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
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
const READ_SLAB_CAP: usize = 128 * 1024;
const ZERO_COPY_FRAME_MIN: usize = 4096;
const MAX_STREAM_QUEUE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
struct PaddingScheme {
    stop: u32,
    rules: HashMap<u32, (usize, usize)>,
}

impl PaddingScheme {
    fn parse(spec: &str) -> Option<Self> {
        let mut stop = 0u32;
        let mut rules = HashMap::new();
        for line in spec.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("stop") {
                if let Ok(n) = v.parse::<u32>() {
                    stop = n.min(64);
                }
            } else if let Ok(idx) = k.parse::<u32>() {
                for token in v.split(',') {
                    let t = token.trim();
                    if t.is_empty() || t.eq_ignore_ascii_case("c") {
                        continue;
                    }
                    if let Some((a, b)) = t.split_once('-') {
                        if let (Ok(lo), Ok(hi)) = (a.trim().parse::<usize>(), b.trim().parse::<usize>()) {
                            let lo = lo.min(u16::MAX as usize);
                            let hi = hi.max(lo).min(u16::MAX as usize);
                            rules.insert(idx, (lo, hi));
                            break;
                        }
                    } else if let Ok(exact) = t.parse::<usize>() {
                        let exact = exact.min(u16::MAX as usize);
                        rules.insert(idx, (exact, exact));
                        break;
                    }
                }
            }
        }
        Some(Self { stop, rules })
    }

    fn default_scheme() -> Self {
        Self::parse(DEFAULT_PADDING_SCHEME).unwrap_or(Self {
            stop: 0,
            rules: HashMap::new(),
        })
    }

    fn target_len_for(&self, pkt_idx: u32) -> Option<usize> {
        if pkt_idx >= self.stop {
            return None;
        }
        let &(lo, hi) = self.rules.get(&pkt_idx)?;
        if lo >= hi {
            Some(lo)
        } else {
            Some(rand::thread_rng().gen_range(lo..=hi))
        }
    }
}

enum StreamMsg {
    Data(Bytes),
    Error(String),
}

struct StreamChan {
    tx: mpsc::UnboundedSender<StreamMsg>,
    queued_bytes: Arc<AtomicUsize>,
}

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
    ctrl_tx: mpsc::UnboundedSender<Bytes>,
    streams: Arc<DashMap<u32, StreamChan>>,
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
        tcp_concurrent: bool,
    ) -> Result<Arc<Self>> {
        let tcp = dial_proxy_tcp(dns, server, port, tcp_concurrent, Duration::from_secs(10)).await?;
        let mut tls = connect_tls(tcp, tls_opts, Duration::from_secs(10)).await?;

        // Initial AnyTLS auth + CMD_SETTINGS coalesced into a single TLS 1.3 record
        let pad_len: u16 = 30;
        let md5_hex = hex::encode(Md5::digest(DEFAULT_PADDING_SCHEME.as_bytes()));
        let settings_payload = format!(
            "v=2\nclient=fletch/{}\npadding-md5={md5_hex}",
            crate::cli::FLETCH_VERSION
        );
        let mut handshake =
            BytesMut::with_capacity(32 + 2 + pad_len as usize + 7 + settings_payload.len());
        handshake.put_slice(password_sha256);
        handshake.put_u16(pad_len);
        handshake.put_bytes(0u8, pad_len as usize);
        encode_frame_into(CMD_SETTINGS, 0, settings_payload.as_bytes(), &mut handshake);
        tls.write_all(&handshake).await?;
        tls.flush().await?;

        let (mut reader, mut writer) = tokio::io::split(tls);
        let (write_tx, mut write_rx) = mpsc::channel::<Bytes>(512);
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<Bytes>();
        let streams: Arc<DashMap<u32, StreamChan>> = Arc::new(DashMap::new());
        let active_streams = Arc::new(AtomicUsize::new(0));
        let last_used_ms = Arc::new(AtomicU64::new(mono_ms()));
        let closed = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();
        let padding_scheme = Arc::new(ArcSwap::from_pointee(PaddingScheme::default_scheme()));

        let closed_w = closed.clone();
        let cancel_w = cancel.clone();
        let streams_w = streams.clone();
        let padding_w = padding_scheme.clone();
        tokio::spawn(async move {
            const COALESCE_CAP: usize = 64 * 1024;
            let mut write_buf = BytesMut::with_capacity(COALESCE_CAP);
            let mut pkt_idx: u32 = 1;
            let zero_pad = vec![0u8; 4096];
            loop {
                let (frame, is_ctrl) = tokio::select! {
                    biased;
                    _ = cancel_w.cancelled() => break,
                    ctrl = ctrl_rx.recv() => match ctrl {
                        Some(f) => (f, true),
                        None => break,
                    },
                    item = write_rx.recv() => match item {
                        Some(f) => (f, false),
                        None => break,
                    }
                };

                let pad_target = if !is_ctrl {
                    let scheme = padding_w.load();
                    let t = scheme.target_len_for(pkt_idx);
                    if pkt_idx < scheme.stop {
                        pkt_idx = pkt_idx.saturating_add(1);
                    }
                    t
                } else {
                    None
                };

                if pad_target.is_none() && frame.len() >= COALESCE_CAP / 2 {
                    if writer.write_all(&frame).await.is_err() {
                        break;
                    }
                    let mut ok = true;
                    while let Ok(more) = ctrl_rx.try_recv() {
                        if writer.write_all(&more).await.is_err() {
                            ok = false;
                            break;
                        }
                    }
                    while ok {
                        match write_rx.try_recv() {
                            Ok(more) => {
                                if writer.write_all(&more).await.is_err() {
                                    ok = false;
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    if !ok || writer.flush().await.is_err() {
                        break;
                    }
                } else {
                    write_buf.clear();
                    write_buf.extend_from_slice(&frame);
                    while write_buf.len() < COALESCE_CAP {
                        if let Ok(more) = ctrl_rx.try_recv() {
                            write_buf.extend_from_slice(&more);
                        } else if let Ok(more) = write_rx.try_recv() {
                            write_buf.extend_from_slice(&more);
                        } else {
                            break;
                        }
                    }
                    if let Some(target_len) = pad_target {
                        if write_buf.len() < target_len {
                            let mut remaining = target_len
                                .saturating_sub(write_buf.len() + 7)
                                .min(u16::MAX as usize);
                            if remaining <= zero_pad.len() {
                                encode_frame_into(
                                    CMD_WASTE,
                                    0,
                                    &zero_pad[..remaining],
                                    &mut write_buf,
                                );
                            } else {
                                write_buf.reserve(7 + remaining);
                                write_buf.put_u8(CMD_WASTE);
                                write_buf.put_u32(0);
                                write_buf.put_u16(remaining as u16);
                                while remaining > 0 {
                                    let chunk = remaining.min(zero_pad.len());
                                    write_buf.extend_from_slice(&zero_pad[..chunk]);
                                    remaining -= chunk;
                                }
                            }
                        }
                    }
                    if writer.write_all(&write_buf).await.is_err()
                        || writer.flush().await.is_err()
                    {
                        break;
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
        let ctrl_tx_r = ctrl_tx.clone();
        let padding_r = padding_scheme;
        tokio::spawn(async move {
            let mut slab = BytesMut::with_capacity(READ_SLAB_CAP);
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
                    let payload = if len == 0 {
                        Bytes::new()
                    } else if len < ZERO_COPY_FRAME_MIN {
                        // Detach small frames from the rolling slab so idle/slow streams never pin 128 KiB slabs.
                        let b = Bytes::copy_from_slice(&slab[..len]);
                        slab.advance(len);
                        b
                    } else {
                        slab.split_to(len).freeze()
                    };
                    match cmd {
                        CMD_PSH => {
                            let chan_opt = streams_r
                                .get(&sid)
                                .map(|r| (r.tx.clone(), r.queued_bytes.clone()));
                            if let Some((tx, queued_bytes)) = chan_opt {
                                let plen = payload.len();
                                let new_total =
                                    queued_bytes.fetch_add(plen, Ordering::AcqRel) + plen;
                                if new_total > MAX_STREAM_QUEUE_BYTES {
                                    queued_bytes.fetch_sub(plen, Ordering::AcqRel);
                                    streams_r.remove(&sid);
                                    let _ = ctrl_tx_r.send(encode_frame(CMD_FIN, sid, &[]));
                                } else if tx.send(StreamMsg::Data(payload)).is_err() {
                                    queued_bytes.fetch_sub(plen, Ordering::AcqRel);
                                    streams_r.remove(&sid);
                                }
                            }
                        }
                        CMD_SYNACK => {
                            if !payload.is_empty() {
                                let msg = String::from_utf8_lossy(&payload).into_owned();
                                if let Some((_, chan)) = streams_r.remove(&sid) {
                                    let _ = chan.tx.send(StreamMsg::Error(msg));
                                }
                            }
                        }
                        CMD_FIN => {
                            streams_r.remove(&sid);
                        }
                        CMD_HEART_REQUEST => {
                            let _ = ctrl_tx_r.send(encode_frame(CMD_HEART_RESPONSE, sid, &[]));
                        }
                        CMD_UPDATE_PADDING_SCHEME => {
                            if let Ok(spec) = std::str::from_utf8(&payload) {
                                if let Some(parsed) = PaddingScheme::parse(spec) {
                                    padding_r.store(Arc::new(parsed));
                                }
                            }
                        }
                        CMD_ALERT => {
                            break 'read;
                        }
                        CMD_WASTE | CMD_SERVER_SETTINGS | CMD_HEART_RESPONSE => {}
                        _ => {}
                    }
                }

                if slab.capacity() - slab.len() < 65_544 {
                    slab.reserve(READ_SLAB_CAP);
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
            ctrl_tx,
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

    fn allocate_sid(&self) -> Result<u32> {
        for _ in 0..65_536 {
            let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
            if sid == 0 {
                continue;
            }
            if !self.streams.contains_key(&sid) {
                return Ok(sid);
            }
        }
        bail!("AnyTLS session exhausted available stream IDs")
    }

    fn open_stream_with_lease(mut lease: SessionLease, target: &TargetAddr) -> Result<AnyTlsStream> {
        if lease.session.is_closed() {
            bail!("AnyTLS session is closed");
        }
        let mut addr_buf = BytesMut::with_capacity(64);
        target.write_socks5(&mut addr_buf)?;

        let sid = lease.session.allocate_sid()?;
        let (rx_tx, rx) = mpsc::unbounded_channel();
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        lease.session.streams.insert(
            sid,
            StreamChan {
                tx: rx_tx,
                queued_bytes: queued_bytes.clone(),
            },
        );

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
            ctrl_tx: sess.ctrl_tx.clone(),
            streams: sess.streams.clone(),
            active_streams: sess.active_streams.clone(),
            last_used_ms: sess.last_used_ms.clone(),
            queued_bytes,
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
    ctrl_tx: mpsc::UnboundedSender<Bytes>,
    streams: Arc<DashMap<u32, StreamChan>>,
    active_streams: Arc<AtomicUsize>,
    last_used_ms: Arc<AtomicU64>,
    queued_bytes: Arc<AtomicUsize>,
    rx: mpsc::UnboundedReceiver<StreamMsg>,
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
            let _ = self.ctrl_tx.send(encode_frame(CMD_FIN, self.sid, &[]));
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
            Poll::Ready(Some(StreamMsg::Error(msg))) => {
                self.eof = true;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("AnyTLS stream rejected: {msg}"),
                )))
            }
            Poll::Ready(Some(StreamMsg::Data(data))) => {
                self.queued_bytes.fetch_sub(data.len(), Ordering::AcqRel);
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
            if !self.pending_init.is_empty() {
                match self.write_poll.poll_reserve(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(())) => {
                        let sid = self.sid;
                        self.init_read_flush = None;
                        encode_frame_into(CMD_FIN, sid, &[], &mut self.pending_init);
                        let frame = self.pending_init.split().freeze();
                        let _ = self.write_poll.send_item(frame);
                        self.fin_sent = true;
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_init.clear();
                        self.init_read_flush = None;
                        self.fin_sent = true;
                    }
                }
            } else {
                let _ = self.ctrl_tx.send(encode_frame(CMD_FIN, self.sid, &[]));
                self.fin_sent = true;
            }
        }
        Poll::Ready(Ok(()))
    }
}

struct AnyTlsUotRelay {
    rx: Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
    writer: Mutex<tokio::io::WriteHalf<BoxedStream>>,
    cancel: CancellationToken,
}

impl Drop for AnyTlsUotRelay {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl AnyTlsUotRelay {
    fn new(stream: BoxedStream) -> Self {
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
                        let addr = read_uot_addr(&mut r).await?;
                        let len = r.read_u16().await? as usize;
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
        let mut rx = self.rx.lock().await;
        let Some((payload, addr)) = rx.recv().await else {
            bail!("AnyTLS UoT relay closed");
        };
        let copy_len = payload.len().min(buf.len());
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
    tcp_concurrent: bool,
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
        Self::from_config_with_concurrency(cfg, dns, true)
    }

    pub fn from_config_with_concurrency(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        tcp_concurrent: bool,
    ) -> Arc<Self> {
        let pw = cfg.password.as_deref().unwrap_or("");
        let password_sha256: [u8; 32] = Sha256::digest(pw.as_bytes()).into();
        let tls_opts = TlsOptions {
            sni: cfg.effective_sni(),
            alpn: cfg.alpn.clone().unwrap_or_default(),
            skip_cert_verify: cfg.skip_cert_verify.unwrap_or(false),
        };
        let min_idle = cfg.min_idle_session.unwrap_or(0);
        let max_sessions = min_idle.saturating_add(8).clamp(8, 32);
        Arc::new(Self {
            name: cfg.name.clone(),
            server: cfg.server.clone(),
            port: cfg.port,
            password_sha256,
            tls_opts,
            udp: cfg.udp.unwrap_or(true),
            tcp_concurrent,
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
        let keep_idle = self.min_idle;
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
                self.tcp_concurrent,
            )
            .await?;
            fresh.active_streams.store(1, Ordering::Release);
            fresh.touch();
            return Ok(SessionLease::new_claimed(fresh));
        }

        loop {
            let notified = self.connect_notify.notified();
            tokio::pin!(notified);
            let (should_dial, best_busy, should_wait, needs_prune) = {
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
                let now = mono_ms();
                let timeout_ms = self.idle_timeout.as_millis() as u64;
                let keep_idle = self.min_idle;
                let needs_prune = pool.iter().any(|s| s.is_closed())
                    || (idle_indices.len() > keep_idle
                        && idle_indices
                            .iter()
                            .skip(keep_idle)
                            .any(|(last, _)| now.saturating_sub(*last) > timeout_ms));
                for (_, idx) in idle_indices {
                    let s = &pool[idx];
                    if s.active_streams
                        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed)
                        .is_ok()
                    {
                        if !s.is_closed() {
                            let chosen = s.clone();
                            chosen.touch();
                            drop(pool);
                            if needs_prune {
                                if let Some(mut wpool) = self.sessions.try_write() {
                                    self.prune_sessions_locked(&mut wpool);
                                }
                            }
                            return Ok(SessionLease::new_claimed(chosen));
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
                    (true, None, false, needs_prune)
                } else if let Some((_, s)) = least {
                    (false, Some(s), false, needs_prune)
                } else {
                    notified.as_mut().enable();
                    (false, None, true, needs_prune)
                }
            };

            if let Some(s) = best_busy {
                if needs_prune {
                    if let Some(mut wpool) = self.sessions.try_write() {
                        self.prune_sessions_locked(&mut wpool);
                    }
                }
                s.active_streams.fetch_add(1, Ordering::AcqRel);
                if !s.is_closed() {
                    s.touch();
                    return Ok(SessionLease::new_claimed(s));
                }
                s.active_streams.fetch_sub(1, Ordering::AcqRel);
                continue;
            }

            if should_wait {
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
                    self.tcp_concurrent,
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
        Ok(DialedUdp::simple(
            Arc::new(AnyTlsUotRelay::new(stream)),
            &self.name,
        ))
    }
}
