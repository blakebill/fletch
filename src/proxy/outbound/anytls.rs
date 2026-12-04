use super::{FramedStreamUdpRelay, ReadFlushTimer, UdpStreamCodec};
use crate::{
    common::{stream::BoxedStream, Metadata, TargetAddr}, config::ProxyConfig, dns::DnsResolver,
    proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler},
    transport::{copy_bytes_to_read_buf, io_err, tcp::dial_proxy_tcp, tls::{connect_tls, TlsOptions}},
};
use anyhow::{anyhow, bail, Result};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use md5::Md5;
use parking_lot::RwLock;
use rand::Rng;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap, future::Future, io, net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr}, pin::Pin,
    sync::{atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering}, Arc, OnceLock},
    task::{ready, Context, Poll}, time::{Duration, Instant},
};
use tokio::{io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf}, sync::{mpsc, Notify}};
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

const DEFAULT_PADDING_SCHEME: &str = concat!(
    "stop=8\n0=30-30\n1=100-400\n",
    "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n",
    "3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000",
);
const READ_SLAB_CAP: usize = 128 * 1024;
const SMALL_FRAME_COPY_CAP: usize = 4096;
const MAX_STREAM_QUEUE_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOTAL_SESSIONS: usize = 256;
const MAX_IDLE_SESSIONS: usize = 32;
const HEARTBEAT_IDLE_MS: u64 = 12_000;
const HEARTBEAT_TIMEOUT_MS: u64 = 8_000;

#[derive(Debug, Clone)]
struct PaddingScheme { stop: u32, rules: HashMap<u32, (usize, usize)> }
impl PaddingScheme {
    fn parse(spec: &str) -> Option<Self> {
        let (mut stop, mut rules) = (0u32, HashMap::new());
        for line in spec.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let Some((k, v)) = line.split_once('=') else { continue };
            let (k, v) = (k.trim(), v.trim());
            if k.eq_ignore_ascii_case("stop") { if let Ok(n) = v.parse::<u32>() { stop = n.min(64); } }
            else if let Ok(idx) = k.parse::<u32>() {
                for t in v.split(',').map(str::trim).filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("c")) {
                    if let Some((lo, hi)) = t.split_once('-').and_then(|(a, b)| Some((a.trim().parse::<usize>().ok()?, b.trim().parse::<usize>().ok()?))) {
                        let lo = lo.min(u16::MAX as usize);
                        rules.insert(idx, (lo, hi.max(lo).min(u16::MAX as usize)));
                        break;
                    } else if let Ok(e) = t.parse::<usize>() {
                        let e = e.min(u16::MAX as usize);
                        rules.insert(idx, (e, e));
                        break;
                    }
                }
            }
        }
        Some(Self { stop, rules })
    }
    fn target_len_for(&self, idx: u32) -> Option<usize> {
        let &(lo, hi) = (idx < self.stop).then(|| self.rules.get(&idx)).flatten()?;
        Some(if lo >= hi { lo } else { rand::thread_rng().gen_range(lo..=hi) })
    }
}

enum StreamMsg { SynAck, Data(Bytes), Error(String) }
struct StreamChan { tx: mpsc::UnboundedSender<StreamMsg>, queued_bytes: Arc<AtomicUsize> }

#[inline]
fn mono_ms() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}
#[inline]
fn encode_frame_into(cmd: u8, sid: u32, data: &[u8], out: &mut BytesMut) {
    out.reserve(7 + data.len());
    out.put_u8(cmd); out.put_u32(sid); out.put_u16(data.len() as u16); out.put_slice(data);
}
#[inline]
fn encode_frame(cmd: u8, sid: u32, data: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(7 + data.len());
    encode_frame_into(cmd, sid, data, &mut b);
    b.freeze()
}

pub fn write_uot_addr(target: &TargetAddr, out: &mut BytesMut) -> Result<()> {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => { out.put_u8(0x00); out.put_slice(&v4.ip().octets()); out.put_u16(v4.port()); }
        TargetAddr::Ip(SocketAddr::V6(v6)) => { out.put_u8(0x01); out.put_slice(&v6.ip().octets()); out.put_u16(v6.port()); }
        TargetAddr::Domain(host, port) => {
            let b = host.as_bytes();
            if b.len() > 255 { bail!("UoT domain too long: {}", b.len()); }
            out.put_slice(&[0x02, b.len() as u8]); out.put_slice(b); out.put_u16(*port);
        }
    }
    Ok(())
}

pub async fn read_uot_addr<R: AsyncRead + Unpin>(r: &mut R) -> Result<TargetAddr> {
    match r.read_u8().await? {
        0x00 => { let mut ip = [0u8; 4]; r.read_exact(&mut ip).await?; Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), r.read_u16().await?))) }
        0x01 => { let mut ip = [0u8; 16]; r.read_exact(&mut ip).await?; Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), r.read_u16().await?))) }
        0x02 => {
            let mut dom = vec![0u8; r.read_u8().await? as usize];
            r.read_exact(&mut dom).await?;
            let port = r.read_u16().await?;
            Ok(TargetAddr::Domain(String::from_utf8(dom).map_err(|_| anyhow!("invalid UTF-8 UoT domain"))?, port))
        }
        other => bail!("unsupported UoT address type: 0x{other:02x}"),
    }
}

struct SessionShared {
    ctrl_tx: mpsc::UnboundedSender<Bytes>, streams: DashMap<u32, StreamChan>, active_streams: AtomicUsize,
    idle_since_ms: AtomicU64, last_rx_ms: AtomicU64, rx_seq: AtomicU64, awaiting_pong_ms: AtomicU64,
    egress_gen: u64, closed: AtomicBool, cancel: CancellationToken,
}
impl SessionShared {
    /// Sessions dialed before a physical egress change count as closed: never reused, killed once idle.
    #[inline] fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.cancel.is_cancelled()
            || self.egress_gen != crate::dns::current_egress_generation()
    }
    #[inline] fn mark_dead(&self) { self.closed.store(true, Ordering::Release); self.cancel.cancel(); }
    #[inline] fn release_active(&self) {
        if self.active_streams.fetch_sub(1, Ordering::AcqRel) == 1 {
            if self.is_closed() { self.mark_dead(); } else { self.idle_since_ms.store(mono_ms(), Ordering::Release); }
        }
    }
}

struct AnyTlsSession { write_tx: mpsc::Sender<Bytes>, next_sid: AtomicU32, shared: Arc<SessionShared> }
struct SessionLease { session: Arc<AnyTlsSession>, claimed: bool }
impl SessionLease {
    fn new_claimed(session: Arc<AnyTlsSession>) -> Self { Self { session, claimed: true } }
    fn take_claim(&mut self) -> Arc<AnyTlsSession> { self.claimed = false; self.session.clone() }
}
impl Drop for SessionLease { fn drop(&mut self) { if self.claimed { self.session.shared.release_active(); } } }

struct ConnectingGuard<'a>(&'a AtomicUsize, &'a Notify);
impl<'a> ConnectingGuard<'a> { fn enter(c: &'a AtomicUsize, n: &'a Notify) -> Self { c.fetch_add(1, Ordering::AcqRel); Self(c, n) } }
impl Drop for ConnectingGuard<'_> { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::AcqRel); self.1.notify_waiters(); } }

impl AnyTlsSession {
    async fn connect(
        dns: &DnsResolver, server: &str, port: u16, pw_sha256: &[u8; 32], tls_opts: &TlsOptions, tcp_conc: bool,
    ) -> Result<Arc<Self>> {
        let egress_gen = crate::dns::current_egress_generation();
        let tcp = dial_proxy_tcp(dns, server, port, tcp_conc, Duration::from_secs(10)).await?;
        let mut tls = connect_tls(tcp, tls_opts, Duration::from_secs(10)).await?;
        let md5_hex = hex::encode(Md5::digest(DEFAULT_PADDING_SCHEME.as_bytes()));
        let settings = format!("v=2\nclient=fletch/{}\npadding-md5={md5_hex}", crate::cli::FLETCH_VERSION);
        let mut hs = BytesMut::with_capacity(71 + settings.len());
        hs.put_slice(pw_sha256); hs.put_u16(30); hs.put_bytes(0u8, 30);
        encode_frame_into(CMD_SETTINGS, 0, settings.as_bytes(), &mut hs);
        tls.write_all(&hs).await?;
        tls.flush().await?;

        let ((mut reader, mut writer), (write_tx, mut write_rx), (ctrl_tx, mut ctrl_rx)) =
            (tokio::io::split(tls), mpsc::channel::<Bytes>(512), mpsc::unbounded_channel::<Bytes>());
        let now = mono_ms();
        let shared = Arc::new(SessionShared {
            ctrl_tx, streams: DashMap::new(), active_streams: AtomicUsize::new(0), idle_since_ms: AtomicU64::new(now),
            last_rx_ms: AtomicU64::new(now), rx_seq: AtomicU64::new(0), awaiting_pong_ms: AtomicU64::new(0),
            egress_gen, closed: AtomicBool::new(false), cancel: CancellationToken::new(),
        });
        let padding = Arc::new(ArcSwap::from_pointee(
            PaddingScheme::parse(DEFAULT_PADDING_SCHEME).unwrap_or(PaddingScheme { stop: 0, rules: HashMap::new() }),
        ));

        let (sw, pw) = (shared.clone(), padding.clone());
        tokio::spawn(async move {
            const COALESCE_CAP: usize = 64 * 1024;
            static ZERO_PAD: [u8; 4096] = [0u8; 4096];
            let (mut wbuf, mut pkt_idx) = (BytesMut::new(), 1u32);
            loop {
                let (frame, is_ctrl) = tokio::select! {
                    biased;
                    _ = sw.cancel.cancelled() => break,
                    c = ctrl_rx.recv() => match c { Some(f) => (f, true), None => break },
                    d = write_rx.recv() => match d { Some(f) => (f, false), None => break },
                };
                let pad_target = (!is_ctrl).then(|| {
                    let sc = pw.load();
                    let t = sc.target_len_for(pkt_idx);
                    if pkt_idx < sc.stop { pkt_idx = pkt_idx.saturating_add(1); }
                    t
                }).flatten();
                if pad_target.is_none() && (frame.len() >= COALESCE_CAP / 2 || (ctrl_rx.is_empty() && write_rx.is_empty())) {
                    if writer.write_all(&frame).await.is_err() { break; }
                    let mut ok = true;
                    while let Ok(m) = ctrl_rx.try_recv() { if writer.write_all(&m).await.is_err() { ok = false; break; } }
                    while ok { match write_rx.try_recv() { Ok(m) => if writer.write_all(&m).await.is_err() { ok = false; break; }, Err(_) => break } }
                    if !ok || writer.flush().await.is_err() { break; }
                } else {
                    wbuf.clear();
                    wbuf.extend_from_slice(&frame);
                    while wbuf.len() < COALESCE_CAP {
                        if let Ok(m) = ctrl_rx.try_recv() { wbuf.extend_from_slice(&m); }
                        else if let Ok(m) = write_rx.try_recv() { wbuf.extend_from_slice(&m); }
                        else { break; }
                    }
                    if let Some(target_len) = pad_target {
                        if wbuf.len() < target_len {
                            let mut rem = target_len.saturating_sub(wbuf.len() + 7).min(u16::MAX as usize);
                            wbuf.reserve(7 + rem);
                            wbuf.put_u8(CMD_WASTE); wbuf.put_u32(0); wbuf.put_u16(rem as u16);
                            while rem > 0 { let c = rem.min(ZERO_PAD.len()); wbuf.extend_from_slice(&ZERO_PAD[..c]); rem -= c; }
                        }
                    }
                    if writer.write_all(&wbuf).await.is_err() || writer.flush().await.is_err() { break; }
                }
            }
            sw.mark_dead(); sw.streams.clear();
            let _ = writer.shutdown().await;
        });

        let (sr, pr) = (shared.clone(), padding);
        tokio::spawn(async move {
            let mut slab = BytesMut::with_capacity(READ_SLAB_CAP);
            'read: loop {
                while slab.len() >= 7 {
                    let (cmd, sid, len) = (slab[0], u32::from_be_bytes([slab[1], slab[2], slab[3], slab[4]]), u16::from_be_bytes([slab[5], slab[6]]) as usize);
                    if slab.len() < 7 + len { break; }
                    slab.advance(7);
                    let payload = if len == 0 { Bytes::new() }
                    else if len < SMALL_FRAME_COPY_CAP { let b = Bytes::copy_from_slice(&slab[..len]); slab.advance(len); b }
                    else { slab.split_to(len).freeze() };
                    match cmd {
                        CMD_PSH => {
                            if let Some((tx, qb)) = sr.streams.get(&sid).map(|r| (r.tx.clone(), r.queued_bytes.clone())) {
                                let plen = payload.len();
                                if qb.fetch_add(plen, Ordering::AcqRel) + plen > MAX_STREAM_QUEUE_BYTES {
                                    qb.fetch_sub(plen, Ordering::AcqRel); sr.streams.remove(&sid);
                                    let _ = sr.ctrl_tx.send(encode_frame(CMD_FIN, sid, &[]));
                                } else if tx.send(StreamMsg::Data(payload)).is_err() {
                                    qb.fetch_sub(plen, Ordering::AcqRel); sr.streams.remove(&sid);
                                }
                            }
                        }
                        CMD_SYNACK => {
                            if payload.is_empty() { if let Some(r) = sr.streams.get(&sid) { let _ = r.tx.send(StreamMsg::SynAck); } }
                            else if let Some((_, ch)) = sr.streams.remove(&sid) { let _ = ch.tx.send(StreamMsg::Error(String::from_utf8_lossy(&payload).into_owned())); }
                        }
                        CMD_FIN => { sr.streams.remove(&sid); }
                        CMD_HEART_REQUEST => { let _ = sr.ctrl_tx.send(encode_frame(CMD_HEART_RESPONSE, sid, &[])); }
                        CMD_UPDATE_PADDING_SCHEME => { if let Some(p) = std::str::from_utf8(&payload).ok().and_then(PaddingScheme::parse) { pr.store(Arc::new(p)); } }
                        CMD_ALERT => break 'read,
                        CMD_HEART_RESPONSE => sr.awaiting_pong_ms.store(0, Ordering::Relaxed),
                        CMD_WASTE | CMD_SERVER_SETTINGS => {}
                        _ => {}
                    }
                }
                if slab.capacity() - slab.len() < 65_544 { slab.reserve(READ_SLAB_CAP); }
                let res = tokio::select! { biased; _ = sr.cancel.cancelled() => break 'read, r = reader.read_buf(&mut slab) => r };
                match res {
                    Ok(0) | Err(_) => break 'read,
                    Ok(_) => {
                        sr.last_rx_ms.store(mono_ms(), Ordering::Relaxed);
                        sr.rx_seq.fetch_add(1, Ordering::Release);
                        sr.awaiting_pong_ms.store(0, Ordering::Relaxed);
                    }
                }
            }
            sr.mark_dead(); sr.streams.clear();
        });
        Ok(Arc::new(Self { write_tx, next_sid: AtomicU32::new(1), shared }))
    }

    fn open_stream_with_lease(mut lease: SessionLease, target: &TargetAddr, open_timeout_budget: Duration) -> Result<AnyTlsStream> {
        if lease.session.shared.is_closed() { bail!("AnyTLS session is closed"); }
        let mut addr_buf = BytesMut::with_capacity(64);
        target.write_socks5(&mut addr_buf)?;
        let sid = (0..65_536).map(|_| lease.session.next_sid.fetch_add(1, Ordering::Relaxed))
            .find(|&id| id != 0 && !lease.session.shared.streams.contains_key(&id))
            .ok_or_else(|| anyhow!("AnyTLS session exhausted stream IDs"))?;
        let ((rx_tx, rx), queued_bytes) = (mpsc::unbounded_channel(), Arc::new(AtomicUsize::new(0)));
        lease.session.shared.streams.insert(sid, StreamChan { tx: rx_tx, queued_bytes: queued_bytes.clone() });
        let mut pending_init = BytesMut::with_capacity(78 + addr_buf.len());
        encode_frame_into(CMD_SYN, sid, &[], &mut pending_init);
        encode_frame_into(CMD_PSH, sid, &addr_buf, &mut pending_init);
        let sess = lease.take_claim();
        sess.shared.idle_since_ms.store(0, Ordering::Release);
        Ok(AnyTlsStream {
            sid, write_poll: PollSender::new(sess.write_tx.clone()), shared: sess.shared.clone(),
            queued_bytes, rx, read_buf: BytesMut::new(), pending_init, init_read_flush: ReadFlushTimer::new(),
            open_timeout_budget, established: false, open_rx_seq: None, open_timeout: None, eof: false, fin_sent: false,
        })
    }
}

pub struct AnyTlsStream {
    sid: u32, write_poll: PollSender<Bytes>, shared: Arc<SessionShared>, queued_bytes: Arc<AtomicUsize>,
    rx: mpsc::UnboundedReceiver<StreamMsg>, read_buf: BytesMut, pending_init: BytesMut,
    init_read_flush: ReadFlushTimer, open_timeout_budget: Duration,
    established: bool, open_rx_seq: Option<u64>, open_timeout: Option<Pin<Box<tokio::time::Sleep>>>,
    eof: bool, fin_sent: bool,
}

impl AnyTlsStream {
    #[inline] fn arm_open_seq(&mut self) {
        if !self.established && self.open_rx_seq.is_none() { self.open_rx_seq = Some(self.shared.rx_seq.load(Ordering::Acquire)); }
    }
    #[inline] fn poll_reserve_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_poll.poll_reserve(cx).map_err(|_| io_err(io::ErrorKind::BrokenPipe, "AnyTLS session closed"))
    }
}
impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        self.shared.streams.remove(&self.sid);
        if !self.fin_sent && self.pending_init.is_empty() { let _ = self.shared.ctrl_tx.send(encode_frame(CMD_FIN, self.sid, &[])); }
        self.shared.release_active();
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if copy_bytes_to_read_buf(&mut self.read_buf, buf) || self.eof { return Poll::Ready(Ok(())); }
        if !self.pending_init.is_empty() && self.init_read_flush.poll_ready(cx) {
            match self.poll_reserve_tx(cx) {
                Poll::Ready(Ok(())) => {
                    let b = self.pending_init.split().freeze();
                    let _ = self.write_poll.send_item(b);
                    self.init_read_flush.disarm(); self.arm_open_seq();
                }
                Poll::Ready(Err(e)) => { self.pending_init.clear(); self.init_read_flush.disarm(); self.eof = true; return Poll::Ready(Err(e)); }
                Poll::Pending => {}
            }
        }
        loop {
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(StreamMsg::SynAck)) => { self.established = true; self.open_timeout = None; }
                Poll::Ready(None) => { self.eof = true; self.open_timeout = None; return Poll::Ready(Ok(())); }
                Poll::Ready(Some(StreamMsg::Error(m))) => {
                    self.eof = true; self.open_timeout = None;
                    return Poll::Ready(Err(io_err(io::ErrorKind::ConnectionRefused, format!("AnyTLS rejected: {m}"))));
                }
                Poll::Ready(Some(StreamMsg::Data(data))) => {
                    self.established = true; self.open_timeout = None;
                    self.queued_bytes.fetch_sub(data.len(), Ordering::AcqRel);
                    let n = data.len().min(buf.remaining());
                    buf.put_slice(&data[..n]);
                    if n < data.len() { self.read_buf.extend_from_slice(&data[n..]); }
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => {
                    if !self.established && !self.open_timeout_budget.is_zero() {
                        if let Some(open_seq) = self.open_rx_seq {
                            let budget = self.open_timeout_budget;
                            let t = self.open_timeout.get_or_insert_with(|| Box::pin(tokio::time::sleep(budget)));
                            if t.as_mut().poll(cx).is_ready() {
                                if self.shared.rx_seq.load(Ordering::Acquire) == open_seq { self.shared.mark_dead(); }
                                self.eof = true; self.open_timeout = None;
                                return Poll::Ready(Err(io_err(io::ErrorKind::TimedOut, "AnyTLS stream response timed out")));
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
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() { return Poll::Ready(Ok(0)); }
        ready!(self.poll_reserve_tx(cx))?;
        let (chunk, sid) = (&buf[..buf.len().min(u16::MAX as usize)], self.sid);
        let frame = if !self.pending_init.is_empty() {
            self.init_read_flush.disarm(); self.arm_open_seq();
            encode_frame_into(CMD_PSH, sid, chunk, &mut self.pending_init);
            self.pending_init.split().freeze()
        } else { encode_frame(CMD_PSH, sid, chunk) };
        self.write_poll.send_item(frame).map_err(|_| io_err(io::ErrorKind::BrokenPipe, "AnyTLS session closed"))?;
        Poll::Ready(Ok(chunk.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.pending_init.is_empty() {
            ready!(self.poll_reserve_tx(cx))?;
            self.init_read_flush.disarm(); self.arm_open_seq();
            let b = self.pending_init.split().freeze();
            self.write_poll.send_item(b).map_err(|_| io_err(io::ErrorKind::BrokenPipe, "AnyTLS session closed"))?;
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
                        self.init_read_flush.disarm();
                        encode_frame_into(CMD_FIN, sid, &[], &mut self.pending_init);
                        let f = self.pending_init.split().freeze();
                        let _ = self.write_poll.send_item(f);
                    }
                    Poll::Ready(Err(_)) => { self.pending_init.clear(); self.init_read_flush.disarm(); }
                }
            } else { let _ = self.shared.ctrl_tx.send(encode_frame(CMD_FIN, self.sid, &[])); }
            self.fin_sent = true;
        }
        Poll::Ready(Ok(()))
    }
}

struct SessionPoolState { sessions: RwLock<Vec<Arc<AnyTlsSession>>>, min_idle: usize, idle_timeout_ms: u64 }
impl SessionPoolState {
    fn prune_locked(&self, pool: &mut Vec<Arc<AnyTlsSession>>, now: u64) {
        pool.retain(|s| {
            if s.shared.is_closed() {
                if s.shared.active_streams.load(Ordering::Acquire) == 0 { s.shared.mark_dead(); }
                return false;
            }
            let ping = s.shared.awaiting_pong_ms.load(Ordering::Relaxed);
            if ping != 0 && now.saturating_sub(ping) > HEARTBEAT_TIMEOUT_MS { s.shared.mark_dead(); return false; }
            true
        });
        let max_idle = MAX_IDLE_SESSIONS.max(self.min_idle);
        let mut idle: Vec<(u64, usize)> = pool.iter().enumerate()
            .filter_map(|(i, s)| (s.shared.active_streams.load(Ordering::Acquire) == 0).then(|| (s.shared.idle_since_ms.load(Ordering::Acquire), i)))
            .collect();
        idle.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        let (mut evict, mut any) = (vec![false; pool.len()], false);
        for (rank, (since, idx)) in idle.into_iter().enumerate() {
            if rank >= max_idle || (rank >= self.min_idle && since != 0 && now.saturating_sub(since) >= self.idle_timeout_ms) {
                pool[idx].shared.mark_dead(); evict[idx] = true; any = true;
            }
        }
        if any { let mut i = 0; pool.retain(|_| { let k = !evict[i]; i += 1; k }); }
    }
}

pub struct AnyTlsOutbound {
    name: String, server: String, port: u16, password_sha256: [u8; 32], tls_opts: TlsOptions,
    udp: bool, tcp_concurrent: bool, disable_reuse: bool, pool_state: Arc<SessionPoolState>,
    reused_stream_open_timeout: Duration, fresh_stream_open_timeout: Duration,
    dns: Arc<DnsResolver>, connecting: AtomicUsize, connect_notify: Notify, history: DelayHistory,
}

impl AnyTlsOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Arc<Self> { Self::from_config_with_concurrency(cfg, dns, true) }
    pub fn from_config_with_concurrency(cfg: &ProxyConfig, dns: Arc<DnsResolver>, tcp_concurrent: bool) -> Arc<Self> {
        let idle_ms = Duration::from_secs(cfg.idle_session_timeout.unwrap_or(30).max(5)).as_millis() as u64;
        Self::build_inner(cfg, dns, tcp_concurrent, idle_ms, Duration::from_secs(5), Duration::from_secs(10))
    }
    pub fn with_timeouts_for_test(
        cfg: &ProxyConfig, dns: Arc<DnsResolver>, idle_timeout_ms: u64,
        reused_timeout: Duration, fresh_timeout: Duration,
    ) -> Result<Arc<Self>> {
        Ok(Self::build_inner(cfg, dns, true, idle_timeout_ms, reused_timeout, fresh_timeout))
    }

    fn build_inner(
        cfg: &ProxyConfig, dns: Arc<DnsResolver>, tcp_concurrent: bool, idle_timeout_ms: u64,
        reused_stream_open_timeout: Duration, fresh_stream_open_timeout: Duration,
    ) -> Arc<Self> {
        let password_sha256: [u8; 32] = Sha256::digest(cfg.password.as_deref().unwrap_or("").as_bytes()).into();
        let tls_opts = TlsOptions {
            sni: cfg.effective_sni(), alpn: cfg.alpn.clone().unwrap_or_default(),
            skip_cert_verify: cfg.skip_cert_verify.unwrap_or(false),
        };
        let (disable_reuse, min_idle) = (cfg.disable_reuse.unwrap_or(false), cfg.min_idle_session.unwrap_or(0));
        let pool_state = Arc::new(SessionPoolState {
            sessions: RwLock::new(Vec::with_capacity(MAX_IDLE_SESSIONS.max(min_idle))),
            min_idle, idle_timeout_ms,
        });
        if !disable_reuse {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let weak = Arc::downgrade(&pool_state);
                let tick = (Duration::from_secs(cfg.idle_session_check_interval.unwrap_or(30).max(5)) / 2).clamp(Duration::from_secs(5), Duration::from_secs(15));
                handle.spawn(async move {
                    let mut ticker = tokio::time::interval(tick);
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    ticker.tick().await;
                    loop {
                        ticker.tick().await;
                        let Some(st) = weak.upgrade() else { break };
                        let (now, mut pool) = (mono_ms(), st.sessions.write());
                        st.prune_locked(&mut pool, now);
                        for s in pool.iter() {
                            if !s.shared.is_closed() && s.shared.awaiting_pong_ms.load(Ordering::Relaxed) == 0
                                && now.saturating_sub(s.shared.last_rx_ms.load(Ordering::Relaxed)) >= HEARTBEAT_IDLE_MS
                            {
                                s.shared.awaiting_pong_ms.store(now, Ordering::Relaxed);
                                let _ = s.shared.ctrl_tx.send(encode_frame(CMD_HEART_REQUEST, 0, &[]));
                            }
                        }
                    }
                });
            }
        }
        Arc::new(Self {
            name: cfg.name.clone(), server: cfg.server.clone(), port: cfg.port, password_sha256, tls_opts,
            udp: cfg.udp.unwrap_or(true), tcp_concurrent, disable_reuse, pool_state,
            reused_stream_open_timeout, fresh_stream_open_timeout, dns,
            connecting: AtomicUsize::new(0), connect_notify: Notify::new(), history: DelayHistory::default(),
        })
    }

    async fn acquire_session(&self) -> Result<(SessionLease, bool)> {
        if self.disable_reuse {
            let s = AnyTlsSession::connect(&self.dns, &self.server, self.port, &self.password_sha256, &self.tls_opts, self.tcp_concurrent).await?;
            s.shared.active_streams.store(1, Ordering::Release); s.shared.idle_since_ms.store(0, Ordering::Release);
            return Ok((SessionLease::new_claimed(s), false));
        }
        loop {
            let notified = self.connect_notify.notified();
            tokio::pin!(notified);
            let pre_prune = {
                let (pool, now, tmo) = (self.pool_state.sessions.read(), mono_ms(), self.pool_state.idle_timeout_ms);
                pool.iter().any(|s| {
                    s.shared.is_closed()
                        || matches!(s.shared.awaiting_pong_ms.load(Ordering::Relaxed), p if p != 0 && now.saturating_sub(p) > HEARTBEAT_TIMEOUT_MS)
                        || (s.shared.active_streams.load(Ordering::Acquire) == 0
                            && matches!(s.shared.idle_since_ms.load(Ordering::Acquire), i if i != 0 && now.saturating_sub(i) >= tmo))
                })
            };
            if pre_prune { self.pool_state.prune_locked(&mut self.pool_state.sessions.write(), mono_ms()); }
            let (dial, busy, wait) = {
                let (pool, now, tmo) = (self.pool_state.sessions.read(), mono_ms(), self.pool_state.idle_timeout_ms);
                let mut idle: Vec<(u64, usize)> = pool.iter().enumerate().filter_map(|(i, s)| {
                    if s.shared.is_closed() || s.shared.active_streams.load(Ordering::Acquire) != 0 || s.shared.awaiting_pong_ms.load(Ordering::Relaxed) != 0 { return None; }
                    let since = s.shared.idle_since_ms.load(Ordering::Acquire);
                    (since == 0 || now.saturating_sub(since) < tmo || now.saturating_sub(s.shared.last_rx_ms.load(Ordering::Relaxed)) < HEARTBEAT_IDLE_MS).then_some((since, i))
                }).collect();
                idle.sort_unstable_by(|a, b| b.0.cmp(&a.0));
                for (_, idx) in idle {
                    let s = &pool[idx];
                    if s.shared.active_streams.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                        if !s.shared.is_closed() { s.shared.idle_since_ms.store(0, Ordering::Release); return Ok((SessionLease::new_claimed(s.clone()), true)); }
                        s.shared.release_active();
                    }
                }
                let (mut healthy, mut least): (usize, Option<(usize, Arc<AnyTlsSession>)>) = (0, None);
                for s in pool.iter() {
                    if s.shared.is_closed() { continue; }
                    healthy += 1;
                    if s.shared.awaiting_pong_ms.load(Ordering::Relaxed) != 0 { continue; }
                    let c = s.shared.active_streams.load(Ordering::Acquire);
                    if least.as_ref().map_or(true, |(m, _)| c < *m) { least = Some((c, s.clone())); }
                }
                if healthy + self.connecting.load(Ordering::Acquire) < MAX_TOTAL_SESSIONS { (true, None, false) }
                else if let Some((_, s)) = least { (false, Some(s), false) }
                else { notified.as_mut().enable(); (false, None, true) }
            };
            if let Some(s) = busy {
                s.shared.active_streams.fetch_add(1, Ordering::AcqRel);
                if !s.shared.is_closed() { s.shared.idle_since_ms.store(0, Ordering::Release); return Ok((SessionLease::new_claimed(s), true)); }
                s.shared.release_active();
            } else if wait {
                let _ = tokio::time::timeout(Duration::from_millis(50), notified).await;
            } else if dial {
                let _cg = ConnectingGuard::enter(&self.connecting, &self.connect_notify);
                let s = AnyTlsSession::connect(&self.dns, &self.server, self.port, &self.password_sha256, &self.tls_opts, self.tcp_concurrent).await?;
                s.shared.active_streams.store(1, Ordering::Release); s.shared.idle_since_ms.store(0, Ordering::Release);
                let mut pool = self.pool_state.sessions.write();
                self.pool_state.prune_locked(&mut pool, mono_ms());
                pool.push(s.clone());
                return Ok((SessionLease::new_claimed(s), false));
            }
        }
    }

    async fn open_stream_with_retry(&self, target: &TargetAddr, use_open_timeout: bool) -> Result<AnyTlsStream> {
        let budget = |r: bool| if !use_open_timeout { Duration::ZERO } else if r { self.reused_stream_open_timeout } else { self.fresh_stream_open_timeout };
        let (lease, reused) = self.acquire_session().await?;
        let sess_ref = lease.session.clone();
        match AnyTlsSession::open_stream_with_lease(lease, target, budget(reused)) {
            Ok(s) => Ok(s),
            Err(_) if !self.disable_reuse => {
                self.pool_state.sessions.write().retain(|c| !Arc::ptr_eq(c, &sess_ref) && !c.shared.is_closed());
                sess_ref.shared.mark_dead();
                let (fresh, r2) = self.acquire_session().await?;
                AnyTlsSession::open_stream_with_lease(fresh, target, budget(r2))
            }
            Err(e) => Err(e),
        }
    }
}

#[async_trait]
impl OutboundHandler for AnyTlsOutbound {
    fn name(&self) -> &str { &self.name }
    fn proto_type(&self) -> &str { "AnyTLS" }
    fn support_udp(&self) -> bool { self.udp }
    fn delay_history(&self) -> Option<&DelayHistory> { Some(&self.history) }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        Ok(DialedTcp { stream: Box::new(self.open_stream_with_retry(&meta.target_addr(), true).await?), chain: vec![self.name.clone()], needs_handshake_on_first_write: true })
    }
    async fn dial_udp(&self, _: &Metadata) -> Result<DialedUdp> {
        if !self.udp { bail!("UDP disabled on AnyTLS outbound '{}'", self.name); }
        let mut s: BoxedStream = Box::new(self.open_stream_with_retry(&TargetAddr::Domain("sp.v2.udp-over-tcp.arpa".into(), 0), false).await?);
        let mut hdr = BytesMut::with_capacity(8);
        hdr.put_u8(0x00);
        write_uot_addr(&TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)), &mut hdr)?;
        s.write_all(&hdr).await?;
        s.flush().await?;
        Ok(DialedUdp::simple(Arc::new(FramedStreamUdpRelay::spawn(s, UdpStreamCodec::AnyTlsUot)), &self.name))
    }
}
