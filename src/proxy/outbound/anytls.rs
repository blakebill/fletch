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
const MAX_TOTAL_SESSIONS: usize = 256;
const MAX_IDLE_SESSIONS: usize = 32;
const HEARTBEAT_IDLE_MS: u64 = 12_000;
const HEARTBEAT_TIMEOUT_MS: u64 = 8_000;
const DEFAULT_REUSED_STREAM_OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_FRESH_STREAM_OPEN_TIMEOUT: Duration = Duration::from_secs(10);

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
    SynAck,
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
    idle_since_ms: Arc<AtomicU64>,
    last_rx_ms: Arc<AtomicU64>,
    rx_seq: Arc<AtomicU64>,
    awaiting_pong_ms: Arc<AtomicU64>,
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
            if self.session.active_streams.fetch_sub(1, Ordering::AcqRel) == 1 {
                self.session
                    .idle_since_ms
                    .store(mono_ms(), Ordering::Release);
            }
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
        let now_ms = mono_ms();
        let idle_since_ms = Arc::new(AtomicU64::new(now_ms));
        let last_rx_ms = Arc::new(AtomicU64::new(now_ms));
        let rx_seq = Arc::new(AtomicU64::new(0));
        let awaiting_pong_ms = Arc::new(AtomicU64::new(0));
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
        let last_rx_ms_r = last_rx_ms.clone();
        let rx_seq_r = rx_seq.clone();
        let awaiting_pong_ms_r = awaiting_pong_ms.clone();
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
                            if payload.is_empty() {
                                if let Some(r) = streams_r.get(&sid) {
                                    let _ = r.tx.send(StreamMsg::SynAck);
                                }
                            } else {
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
                        CMD_HEART_RESPONSE => {
                            awaiting_pong_ms_r.store(0, Ordering::Relaxed);
                        }
                        CMD_WASTE | CMD_SERVER_SETTINGS => {}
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
                    Ok(_) => {
                        last_rx_ms_r.store(mono_ms(), Ordering::Relaxed);
                        rx_seq_r.fetch_add(1, Ordering::Release);
                        awaiting_pong_ms_r.store(0, Ordering::Relaxed);
                    }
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
            idle_since_ms,
            last_rx_ms,
            rx_seq,
            awaiting_pong_ms,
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
    fn idle_since(&self) -> u64 {
        self.idle_since_ms.load(Ordering::Acquire)
    }

    #[inline]
    fn mark_busy(&self) {
        self.idle_since_ms.store(0, Ordering::Release);
    }

    #[inline]
    fn last_rx(&self) -> u64 {
        self.last_rx_ms.load(Ordering::Relaxed)
    }

    #[inline]
    fn awaiting_pong(&self) -> u64 {
        self.awaiting_pong_ms.load(Ordering::Relaxed)
    }

    #[inline]
    fn mark_dead(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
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

    fn open_stream_with_lease(
        mut lease: SessionLease,
        target: &TargetAddr,
        open_timeout_budget: Duration,
    ) -> Result<AnyTlsStream> {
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
        sess.mark_busy();

        Ok(AnyTlsStream {
            sid,
            write_poll: PollSender::new(sess.write_tx.clone()),
            ctrl_tx: sess.ctrl_tx.clone(),
            streams: sess.streams.clone(),
            active_streams: sess.active_streams.clone(),
            idle_since_ms: sess.idle_since_ms.clone(),
            session_closed: sess.closed.clone(),
            session_cancel: sess.cancel.clone(),
            session_rx_seq: sess.rx_seq.clone(),
            queued_bytes,
            rx,
            read_buf: BytesMut::new(),
            pending_init,
            init_read_flush: None,
            open_timeout_budget,
            established: false,
            open_rx_seq: None,
            open_timeout: None,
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
    idle_since_ms: Arc<AtomicU64>,
    session_closed: Arc<AtomicBool>,
    session_cancel: CancellationToken,
    session_rx_seq: Arc<AtomicU64>,
    queued_bytes: Arc<AtomicUsize>,
    rx: mpsc::UnboundedReceiver<StreamMsg>,
    read_buf: BytesMut,
    pending_init: BytesMut,
    init_read_flush: Option<Pin<Box<tokio::time::Sleep>>>,
    open_timeout_budget: Duration,
    established: bool,
    open_rx_seq: Option<u64>,
    open_timeout: Option<Pin<Box<tokio::time::Sleep>>>,
    eof: bool,
    fin_sent: bool,
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        self.streams.remove(&self.sid);
        if !self.fin_sent && self.pending_init.is_empty() {
            let _ = self.ctrl_tx.send(encode_frame(CMD_FIN, self.sid, &[]));
        }
        if self.active_streams.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.idle_since_ms.store(mono_ms(), Ordering::Release);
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
                        if !self.established && self.open_rx_seq.is_none() {
                            self.open_rx_seq = Some(self.session_rx_seq.load(Ordering::Acquire));
                        }
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_init.clear();
                        self.init_read_flush = None;
                        self.eof = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "AnyTLS session closed",
                        )));
                    }
                    Poll::Pending => {}
                }
            }
        }
        loop {
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(StreamMsg::SynAck)) => {
                    self.established = true;
                    self.open_timeout = None;
                    continue;
                }
                Poll::Ready(None) => {
                    self.eof = true;
                    self.open_timeout = None;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(StreamMsg::Error(msg))) => {
                    self.eof = true;
                    self.open_timeout = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("AnyTLS stream rejected: {msg}"),
                    )));
                }
                Poll::Ready(Some(StreamMsg::Data(data))) => {
                    self.established = true;
                    self.open_timeout = None;
                    self.queued_bytes.fetch_sub(data.len(), Ordering::AcqRel);
                    let n = data.len().min(buf.remaining());
                    buf.put_slice(&data[..n]);
                    if n < data.len() {
                        self.read_buf.extend_from_slice(&data[n..]);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => {
                    if !self.established && !self.open_timeout_budget.is_zero() {
                        if let Some(open_seq) = self.open_rx_seq {
                            let budget = self.open_timeout_budget;
                            let timer = self
                                .open_timeout
                                .get_or_insert_with(|| Box::pin(tokio::time::sleep(budget)));
                            if timer.as_mut().poll(cx).is_ready() {
                                if self.session_rx_seq.load(Ordering::Acquire) == open_seq {
                                    self.session_closed.store(true, Ordering::Release);
                                    self.session_cancel.cancel();
                                }
                                self.eof = true;
                                self.open_timeout = None;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "AnyTLS stream response timed out",
                                )));
                            }
                        }
                    }
                    return Poll::Pending;
                }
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
            if !self.established && self.open_rx_seq.is_none() {
                self.open_rx_seq = Some(self.session_rx_seq.load(Ordering::Acquire));
            }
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
                    if !self.established && self.open_rx_seq.is_none() {
                        self.open_rx_seq = Some(self.session_rx_seq.load(Ordering::Acquire));
                    }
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

struct SessionPoolState {
    sessions: RwLock<Vec<Arc<AnyTlsSession>>>,
    min_idle: usize,
    idle_timeout_ms: u64,
}

impl SessionPoolState {
    fn prune_locked(&self, pool: &mut Vec<Arc<AnyTlsSession>>, now: u64) {
        pool.retain(|s| {
            if s.is_closed() {
                return false;
            }
            let ping_at = s.awaiting_pong();
            if ping_at != 0 && now.saturating_sub(ping_at) > HEARTBEAT_TIMEOUT_MS {
                s.mark_dead();
                return false;
            }
            true
        });

        let max_idle = MAX_IDLE_SESSIONS.max(self.min_idle);
        let mut idle_ranked: Vec<(u64, usize)> = pool
            .iter()
            .enumerate()
            .filter_map(|(i, s)| {
                if s.active_count() == 0 {
                    Some((s.idle_since(), i))
                } else {
                    None
                }
            })
            .collect();
        idle_ranked.sort_unstable_by(|a, b| b.0.cmp(&a.0));

        let mut to_evict = vec![false; pool.len()];
        let mut any_evict = false;
        for (rank, (idle_since, idx)) in idle_ranked.into_iter().enumerate() {
            let over_cap = rank >= max_idle;
            let expired = rank >= self.min_idle
                && idle_since != 0
                && now.saturating_sub(idle_since) >= self.idle_timeout_ms;
            if over_cap || expired {
                pool[idx].mark_dead();
                to_evict[idx] = true;
                any_evict = true;
            }
        }
        if any_evict {
            let mut idx = 0usize;
            pool.retain(|_| {
                let keep = !to_evict[idx];
                idx += 1;
                keep
            });
        }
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
    pool_state: Arc<SessionPoolState>,
    reused_stream_open_timeout: Duration,
    fresh_stream_open_timeout: Duration,
    dns: Arc<DnsResolver>,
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
        let disable_reuse = cfg.disable_reuse.unwrap_or(false);
        let min_idle = cfg.min_idle_session.unwrap_or(0);
        let idle_timeout_ms =
            Duration::from_secs(cfg.idle_session_timeout.unwrap_or(30).max(5)).as_millis() as u64;
        let check_interval =
            Duration::from_secs(cfg.idle_session_check_interval.unwrap_or(30).max(5));
        let pool_state = Arc::new(SessionPoolState {
            sessions: RwLock::new(Vec::with_capacity(MAX_IDLE_SESSIONS.max(min_idle))),
            min_idle,
            idle_timeout_ms,
        });

        if !disable_reuse {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let weak = Arc::downgrade(&pool_state);
                let tick_dur = (check_interval / 2)
                    .clamp(Duration::from_secs(5), Duration::from_secs(15));
                handle.spawn(async move {
                    let mut ticker = tokio::time::interval(tick_dur);
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    ticker.tick().await;
                    loop {
                        ticker.tick().await;
                        let Some(state) = weak.upgrade() else {
                            break;
                        };
                        let now = mono_ms();
                        let mut pool = state.sessions.write();
                        state.prune_locked(&mut pool, now);
                        for s in pool.iter() {
                            if !s.is_closed()
                                && s.awaiting_pong() == 0
                                && now.saturating_sub(s.last_rx()) >= HEARTBEAT_IDLE_MS
                            {
                                s.awaiting_pong_ms.store(now, Ordering::Relaxed);
                                let _ = s.ctrl_tx.send(encode_frame(CMD_HEART_REQUEST, 0, &[]));
                            }
                        }
                    }
                });
            }
        }

        Arc::new(Self {
            name: cfg.name.clone(),
            server: cfg.server.clone(),
            port: cfg.port,
            password_sha256,
            tls_opts,
            udp: cfg.udp.unwrap_or(true),
            tcp_concurrent,
            disable_reuse,
            pool_state,
            reused_stream_open_timeout: DEFAULT_REUSED_STREAM_OPEN_TIMEOUT,
            fresh_stream_open_timeout: DEFAULT_FRESH_STREAM_OPEN_TIMEOUT,
            dns,
            connecting: AtomicUsize::new(0),
            connect_notify: Notify::new(),
            history: DelayHistory::default(),
        })
    }

    async fn acquire_session(&self) -> Result<(SessionLease, bool)> {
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
            fresh.mark_busy();
            return Ok((SessionLease::new_claimed(fresh), false));
        }

        loop {
            let notified = self.connect_notify.notified();
            tokio::pin!(notified);

            // Prune closed, heartbeat-timed-out, and expired idle sessions BEFORE selecting a candidate.
            let needs_pre_prune = {
                let pool = self.pool_state.sessions.read();
                let now = mono_ms();
                let timeout_ms = self.pool_state.idle_timeout_ms;
                pool.iter().any(|s| {
                    if s.is_closed() {
                        return true;
                    }
                    let ping_at = s.awaiting_pong();
                    if ping_at != 0 && now.saturating_sub(ping_at) > HEARTBEAT_TIMEOUT_MS {
                        return true;
                    }
                    if s.active_count() == 0 {
                        let idle_since = s.idle_since();
                        if idle_since != 0 && now.saturating_sub(idle_since) >= timeout_ms {
                            return true;
                        }
                    }
                    false
                })
            };
            if needs_pre_prune {
                let mut wpool = self.pool_state.sessions.write();
                self.pool_state.prune_locked(&mut wpool, mono_ms());
            }

            let (should_dial, best_busy, should_wait) = {
                let pool = self.pool_state.sessions.read();
                let now = mono_ms();
                let timeout_ms = self.pool_state.idle_timeout_ms;

                // 1. Prefer the most-recently-active valid idle session (active_streams 0 -> 1 via CAS).
                let mut idle_indices: Vec<(u64, usize)> = pool
                    .iter()
                    .enumerate()
                    .filter_map(|(i, s)| {
                        if s.is_closed() || s.active_count() != 0 || s.awaiting_pong() != 0 {
                            return None;
                        }
                        let idle_since = s.idle_since();
                        let fresh_idle = idle_since == 0
                            || now.saturating_sub(idle_since) < timeout_ms
                            || now.saturating_sub(s.last_rx()) < HEARTBEAT_IDLE_MS;
                        if fresh_idle {
                            Some((idle_since, i))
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
                            let chosen = s.clone();
                            chosen.mark_busy();
                            return Ok((SessionLease::new_claimed(chosen), true));
                        }
                        if s.active_streams.fetch_sub(1, Ordering::AcqRel) == 1 {
                            s.idle_since_ms.store(mono_ms(), Ordering::Release);
                        }
                    }
                }

                // 2. No valid idle session available: follow sing-anytls idle-only reuse by
                //    dialing a fresh TLS session up to MAX_TOTAL_SESSIONS to prevent cross-stream HoL blocking.
                let mut healthy_count = 0usize;
                let mut least: Option<(usize, Arc<AnyTlsSession>)> = None;
                for s in pool.iter() {
                    if s.is_closed() {
                        continue;
                    }
                    healthy_count += 1;
                    if s.awaiting_pong() != 0 {
                        continue;
                    }
                    let cnt = s.active_count();
                    if least.as_ref().map(|(c, _)| cnt < *c).unwrap_or(true) {
                        least = Some((cnt, s.clone()));
                    }
                }

                let in_flight = self.connecting.load(Ordering::Acquire);
                if healthy_count + in_flight < MAX_TOTAL_SESSIONS {
                    (true, None, false)
                } else if let Some((_, s)) = least {
                    (false, Some(s), false)
                } else {
                    notified.as_mut().enable();
                    (false, None, true)
                }
            };

            if let Some(s) = best_busy {
                s.active_streams.fetch_add(1, Ordering::AcqRel);
                if !s.is_closed() {
                    s.mark_busy();
                    return Ok((SessionLease::new_claimed(s), true));
                }
                if s.active_streams.fetch_sub(1, Ordering::AcqRel) == 1 {
                    s.idle_since_ms.store(mono_ms(), Ordering::Release);
                }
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
                fresh.mark_busy();
                {
                    let mut pool = self.pool_state.sessions.write();
                    self.pool_state.prune_locked(&mut pool, mono_ms());
                    pool.push(fresh.clone());
                }
                return Ok((SessionLease::new_claimed(fresh), false));
            }
        }
    }

    fn invalidate_session(&self, failed: &Arc<AnyTlsSession>) {
        if self.disable_reuse {
            failed.mark_dead();
            return;
        }
        {
            let mut pool = self.pool_state.sessions.write();
            pool.retain(|cur| !Arc::ptr_eq(cur, failed) && !cur.is_closed());
        }
        failed.mark_dead();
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
        let (lease, reused) = self.acquire_session().await?;
        let sess_ref = lease.session.clone();
        let budget = if reused {
            self.reused_stream_open_timeout
        } else {
            self.fresh_stream_open_timeout
        };
        let stream = match AnyTlsSession::open_stream_with_lease(lease, &target, budget) {
            Ok(s) => s,
            Err(_) if !self.disable_reuse => {
                self.invalidate_session(&sess_ref);
                let (fresh, fresh_reused) = self.acquire_session().await?;
                let fresh_budget = if fresh_reused {
                    self.reused_stream_open_timeout
                } else {
                    self.fresh_stream_open_timeout
                };
                AnyTlsSession::open_stream_with_lease(fresh, &target, fresh_budget)?
            }
            Err(e) => return Err(e),
        };
        Ok(DialedTcp {
            stream: Box::new(stream),
            chain: vec![self.name.clone()],
            needs_handshake_on_first_write: true,
        })
    }

    async fn dial_udp(&self, _meta: &Metadata) -> Result<DialedUdp> {
        if !self.udp {
            bail!("UDP disabled on AnyTLS outbound '{}'", self.name);
        }
        let uot_target = TargetAddr::Domain("sp.v2.udp-over-tcp.arpa".to_string(), 0);
        let (lease, _reused) = self.acquire_session().await?;
        let sess_ref = lease.session.clone();
        let raw_stream = match AnyTlsSession::open_stream_with_lease(lease, &uot_target, Duration::ZERO) {
            Ok(s) => s,
            Err(_) if !self.disable_reuse => {
                self.invalidate_session(&sess_ref);
                let (fresh, _) = self.acquire_session().await?;
                AnyTlsSession::open_stream_with_lease(fresh, &uot_target, Duration::ZERO)?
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::Network;
    use crate::geodata::GeoDatabase;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn make_self_signed_acceptor() -> TlsAcceptor {
        crate::init_crypto_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.cert.der().clone()],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(
                        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
                    ),
                )
                .unwrap(),
        );
        TlsAcceptor::from(srv_cfg)
    }

    fn make_test_outbound(
        port: u16,
        idle_timeout_ms: u64,
        reused_timeout: Duration,
        fresh_timeout: Duration,
    ) -> Arc<AnyTlsOutbound> {
        let dir = tempfile::tempdir().unwrap();
        let geo = Arc::new(GeoDatabase::open(dir.path()));
        let dns = DnsResolver::new(&Default::default(), &Default::default(), geo, false);
        let cfg: ProxyConfig = serde_yaml::from_str(&format!(
            "name: test-anytls\ntype: anytls\nserver: 127.0.0.1\nport: {port}\npassword: pw\nsni: localhost\nskip-cert-verify: true"
        ))
        .unwrap();
        let pw = cfg.password.as_deref().unwrap_or("");
        let password_sha256: [u8; 32] = Sha256::digest(pw.as_bytes()).into();
        let tls_opts = TlsOptions {
            sni: cfg.effective_sni(),
            alpn: cfg.alpn.clone().unwrap_or_default(),
            skip_cert_verify: cfg.skip_cert_verify.unwrap_or(false),
        };
        let pool_state = Arc::new(SessionPoolState {
            sessions: RwLock::new(Vec::new()),
            min_idle: 0,
            idle_timeout_ms,
        });
        Arc::new(AnyTlsOutbound {
            name: cfg.name,
            server: cfg.server,
            port: cfg.port,
            password_sha256,
            tls_opts,
            udp: true,
            tcp_concurrent: true,
            disable_reuse: false,
            pool_state,
            reused_stream_open_timeout: reused_timeout,
            fresh_stream_open_timeout: fresh_timeout,
            dns,
            connecting: AtomicUsize::new(0),
            connect_notify: Notify::new(),
            history: DelayHistory::default(),
        })
    }

    async fn spawn_mock_anytls_server(
        stall_second_stream_on_first_session: bool,
        send_synack: bool,
    ) -> (SocketAddr, Arc<AtomicUsize>) {
        let acceptor = make_self_signed_acceptor();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_c = accepted.clone();

        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let sess_idx = accepted_c.fetch_add(1, Ordering::AcqRel);
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let mut pw = [0u8; 32];
                    if tls.read_exact(&mut pw).await.is_err() {
                        return;
                    }
                    let Ok(pad_len) = tls.read_u16().await else {
                        return;
                    };
                    let mut pad = vec![0u8; pad_len as usize];
                    if tls.read_exact(&mut pad).await.is_err() {
                        return;
                    }

                    let mut seen_addr: HashMap<u32, bool> = HashMap::new();
                    let mut stream_opens = 0usize;
                    let mut hdr = [0u8; 7];
                    while tls.read_exact(&mut hdr).await.is_ok() {
                        let cmd = hdr[0];
                        let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                        let mut payload = vec![0u8; len];
                        if len > 0 && tls.read_exact(&mut payload).await.is_err() {
                            break;
                        }
                        match cmd {
                            CMD_SYN => {
                                stream_opens += 1;
                                seen_addr.insert(sid, false);
                                if stall_second_stream_on_first_session
                                    && sess_idx == 0
                                    && stream_opens >= 2
                                {
                                    // Simulate silent NAT/middlebox freeze: stop responding without FIN/RST.
                                    tokio::time::sleep(Duration::from_secs(30)).await;
                                    break;
                                }
                                if send_synack {
                                    let frame = encode_frame(CMD_SYNACK, sid, &[]);
                                    if tls.write_all(&frame).await.is_err()
                                        || tls.flush().await.is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                            CMD_PSH => {
                                let got = seen_addr.entry(sid).or_insert(false);
                                if !*got {
                                    *got = true;
                                } else {
                                    let frame = encode_frame(CMD_PSH, sid, &payload);
                                    if tls.write_all(&frame).await.is_err()
                                        || tls.flush().await.is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                            CMD_FIN => {
                                seen_addr.remove(&sid);
                            }
                            CMD_HEART_REQUEST => {
                                let frame = encode_frame(CMD_HEART_RESPONSE, sid, &[]);
                                if tls.write_all(&frame).await.is_err()
                                    || tls.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                });
            }
        });

        (addr, accepted)
    }

    #[tokio::test]
    async fn concurrent_streams_open_separate_sessions_beyond_eight() {
        let (addr, accepted) = spawn_mock_anytls_server(false, true).await;
        let ob = make_test_outbound(
            addr.port(),
            30_000,
            Duration::from_secs(5),
            Duration::from_secs(10),
        );
        let meta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Domain("i.ytimg.com".to_string(), 443),
        );

        let mut streams = Vec::new();
        for i in 0..10u8 {
            let mut dialed = ob.dial_tcp(&meta).await.unwrap();
            assert!(
                dialed.needs_handshake_on_first_write,
                "AnyTLS dial_tcp must defer Smart success until first response byte"
            );
            let msg = [b'a' + i; 4];
            dialed.stream.write_all(&msg).await.unwrap();
            dialed.stream.flush().await.unwrap();
            let mut resp = [0u8; 4];
            dialed.stream.read_exact(&mut resp).await.unwrap();
            assert_eq!(resp, msg);
            streams.push(dialed);
        }

        assert_eq!(
            accepted.load(Ordering::Acquire),
            10,
            "10 concurrent active streams must allocate 10 dedicated TLS sessions (no 8-session HoL cap)"
        );
        drop(streams);
    }

    #[tokio::test]
    async fn expired_idle_session_is_pruned_before_reuse() {
        let (addr, accepted) = spawn_mock_anytls_server(false, false).await;
        let ob = make_test_outbound(
            addr.port(),
            80,
            Duration::from_secs(5),
            Duration::from_secs(10),
        );
        let meta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Domain("i.ytimg.com".to_string(), 443),
        );

        {
            let mut d1 = ob.dial_tcp(&meta).await.unwrap();
            d1.stream.write_all(b"one").await.unwrap();
            let mut r = [0u8; 3];
            d1.stream.read_exact(&mut r).await.unwrap();
            assert_eq!(&r, b"one");
        }
        assert_eq!(accepted.load(Ordering::Acquire), 1);

        // Wait past idle_timeout_ms (80ms) so the idle session expires.
        tokio::time::sleep(Duration::from_millis(140)).await;

        {
            let mut d2 = ob.dial_tcp(&meta).await.unwrap();
            d2.stream.write_all(b"two").await.unwrap();
            let mut r = [0u8; 3];
            d2.stream.read_exact(&mut r).await.unwrap();
            assert_eq!(&r, b"two");
        }
        assert_eq!(
            accepted.load(Ordering::Acquire),
            2,
            "expired idle session must be pruned before reuse and replaced with a fresh session"
        );
    }

    #[tokio::test]
    async fn stalled_reused_session_times_out_evicts_and_recovers() {
        let (addr, accepted) = spawn_mock_anytls_server(true, true).await;
        let ob = make_test_outbound(
            addr.port(),
            30_000,
            Duration::from_millis(180),
            Duration::from_secs(5),
        );
        let meta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Domain("i.ytimg.com".to_string(), 443),
        );

        // 1. First stream succeeds with CMD_SYNACK + echo, then returns session #1 to idle pool.
        {
            let mut d1 = ob.dial_tcp(&meta).await.unwrap();
            d1.stream.write_all(b"ok1").await.unwrap();
            let mut r = [0u8; 3];
            d1.stream.read_exact(&mut r).await.unwrap();
            assert_eq!(&r, b"ok1");
        }
        assert_eq!(accepted.load(Ordering::Acquire), 1);

        // 2. Second stream reuses session #1, which silently stalls -> must fail with TimedOut and invalidate session #1.
        {
            let mut d2 = ob.dial_tcp(&meta).await.unwrap();
            d2.stream.write_all(b"bad").await.unwrap();
            let mut r = [0u8; 3];
            let err = d2.stream.read_exact(&mut r).await.unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::TimedOut,
                "stalled reused session must return TimedOut instead of hanging forever"
            );
        }

        // 3. Third stream must dial a fresh healthy session (#2) and succeed cleanly.
        {
            let mut d3 = ob.dial_tcp(&meta).await.unwrap();
            d3.stream.write_all(b"ok3").await.unwrap();
            let mut r = [0u8; 3];
            d3.stream.read_exact(&mut r).await.unwrap();
            assert_eq!(&r, b"ok3");
        }
        assert_eq!(
            accepted.load(Ordering::Acquire),
            2,
            "dead session must be evicted so next dial opens a fresh session"
        );
    }
}
