pub mod anytls;
pub mod direct;
pub mod hysteria2;
pub mod shadowsocks;
pub mod socks5;
pub mod trojan;
pub mod tuic;
pub mod vless;
pub mod vmess;

use crate::{
    common::{stream::BoxedStream, TargetAddr}, config::ProxyConfig,
    dns::{create_std_udp_socket_for_ip, DnsResolver},
    proxy::{OutboundHandler, PacketRelay},
    transport::{copy_bytes_to_read_buf, tls::{build_rustls_client_config, TlsOptions}},
};
use anyhow::{anyhow, bail, Result};
use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use bytes::{Buf, BufMut, BytesMut};
use quinn::{crypto::rustls::QuicClientConfig, Endpoint, EndpointConfig, TransportConfig};
use quinn_proto::{congestion::{Bbr, BbrConfig, Controller, ControllerFactory, ControllerMetrics}, RttEstimator};
use ring::aead::{Aad, Algorithm, LessSafeKey, Nonce as RingNonce, UnboundKey};
use std::{
    any::Any, collections::HashMap, future::Future, io, net::SocketAddr, pin::Pin,
    sync::Arc, task::{ready, Context, Poll}, time::{Duration, Instant},
};
use tokio::{io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf}, sync::{mpsc, Mutex}};
use tokio_util::sync::CancellationToken;

pub fn build_outbound(cfg: &ProxyConfig, dns: Arc<DnsResolver>, tcp_concurrent: bool) -> Result<Arc<dyn OutboundHandler>> {
    match cfg.proto.trim().to_ascii_lowercase().as_str() {
        "direct" => Ok(direct::DirectOutbound::new(&cfg.name, dns, tcp_concurrent)),
        "reject" | "reject-drop" => Ok(direct::RejectOutbound::new(&cfg.name)),
        "socks5" | "socks" => Ok(socks5::Socks5Outbound::from_config_with_concurrency(cfg, dns, tcp_concurrent)),
        "http" | "https" => Ok(socks5::HttpOutbound::from_config_with_concurrency(cfg, dns, tcp_concurrent)),
        "ss" | "shadowsocks" => Ok(shadowsocks::ShadowsocksOutbound::from_config_with_concurrency(cfg, dns, tcp_concurrent)?),
        "trojan" => Ok(trojan::TrojanOutbound::from_config_with_concurrency(cfg, dns, tcp_concurrent)),
        "vless" => Ok(vless::VlessOutbound::from_config_with_concurrency(cfg, dns, tcp_concurrent)?),
        "vmess" => Ok(vmess::VmessOutbound::from_config_with_concurrency(cfg, dns, tcp_concurrent)?),
        "anytls" => Ok(anytls::AnyTlsOutbound::from_config_with_concurrency(cfg, dns, tcp_concurrent)),
        "hysteria2" | "hy2" => Ok(hysteria2::Hysteria2Outbound::from_config(cfg, dns)),
        "tuic" => Ok(tuic::TuicOutbound::from_config(cfg, dns)?),
        other => bail!("proxy '{}' uses unsupported protocol type '{other}'", cfg.name),
    }
}

#[inline]
pub(crate) fn is_transient_udp_err(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted)
        || matches!(e.raw_os_error(), Some(10040) | Some(10054))
}

// ==================== Shared AEAD Chunk Core ====================

pub(crate) const AEAD_TAG_LEN: usize = 16;
pub(crate) const WRITE_BATCH_SIZE: usize = 64 * 1024 - 256;

#[inline]
pub(crate) fn inc_nonce_le(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        let (next, overflow) = b.overflowing_add(1);
        *b = next;
        if !overflow { break; }
    }
}

pub(crate) struct RingAead(LessSafeKey);
impl RingAead {
    pub(crate) fn new(alg: &'static Algorithm, key: &[u8]) -> Result<Self> {
        Ok(Self(LessSafeKey::new(UnboundKey::new(alg, key).map_err(|_| anyhow!("invalid AEAD key"))?)))
    }
    #[inline]
    pub(crate) fn seal_in_place_append(&self, nonce: [u8; 12], aad: &[u8], buf: &mut BytesMut, off: usize) -> Result<()> {
        let tag = self.0.seal_in_place_separate_tag(RingNonce::assume_unique_for_key(nonce), Aad::from(aad), &mut buf[off..])
            .map_err(|_| anyhow!("AEAD encrypt failed"))?;
        buf.extend_from_slice(tag.as_ref());
        Ok(())
    }
    #[inline]
    pub(crate) fn open_in_place<'a>(&self, nonce: [u8; 12], aad: &[u8], chunk: &'a mut [u8]) -> Result<&'a [u8]> {
        if chunk.len() < AEAD_TAG_LEN { bail!("AEAD chunk shorter than tag"); }
        self.0.open_in_place(RingNonce::assume_unique_for_key(nonce), Aad::from(aad), chunk)
            .map_err(|_| anyhow!("AEAD decrypt failed")).map(|p| &*p)
    }
}

pub(crate) struct AeadChunkCore {
    pub(crate) write_buf: BytesMut,
    pub(crate) raw_in: BytesMut,
    pub(crate) plain_in: BytesMut,
    pub(crate) pending_chunk_len: Option<usize>,
    pub(crate) pending_read_err: Option<io::Error>,
    pub(crate) bytes_read_total: u64,
}

impl AeadChunkCore {
    pub(crate) fn new() -> Self {
        Self { write_buf: BytesMut::new(), raw_in: BytesMut::new(), plain_in: BytesMut::new(), pending_chunk_len: None, pending_read_err: None, bytes_read_total: 0 }
    }
    #[inline]
    pub(crate) fn balanced_chunk_size(total: usize, max_chunk: usize) -> (usize, usize) {
        let n = (total + max_chunk - 1) / max_chunk;
        (n, (total + n - 1) / n)
    }
    pub(crate) fn poll_drain_write<S: AsyncWrite + Unpin>(&mut self, inner: &mut S, cx: &mut Context<'_>, msg: &str) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            match Pin::new(&mut *inner).poll_write(cx, &self.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, msg))),
                Poll::Ready(Ok(n)) => self.write_buf.advance(n),
            }
        }
        Poll::Ready(Ok(()))
    }
    pub(crate) fn try_drain_write<S: AsyncWrite + Unpin>(&mut self, inner: &mut S, cx: &mut Context<'_>, msg: &str) -> io::Result<bool> {
        match self.poll_drain_write(inner, cx, msg) { Poll::Pending => Ok(false), Poll::Ready(r) => r.map(|()| true) }
    }
    pub(crate) fn try_drain_and_flush<S: AsyncWrite + Unpin>(&mut self, inner: &mut S, cx: &mut Context<'_>, msg: &str) -> io::Result<bool> {
        if !self.try_drain_write(inner, cx, msg)? { return Ok(false); }
        match Pin::new(inner).poll_flush(cx) { Poll::Pending => Ok(false), Poll::Ready(r) => r.map(|()| true) }
    }
    pub(crate) fn poll_read_framed<S: AsyncRead + Unpin, F>(
        &mut self, inner: &mut S, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>,
        initial_filled: usize, is_udp: bool, tag_extra: usize, mut process: F,
    ) -> Poll<io::Result<bool>>
    where F: FnMut(&mut Self, &mut ReadBuf<'_>, usize) -> std::result::Result<bool, (io::Error, bool)> {
        let reserve = if self.bytes_read_total >= 256 * 1024 && !is_udp { 128 * 1024 } else { buf.remaining().clamp(16 * 1024, 64 * 1024) };
        let mut first = !self.raw_in.is_empty();
        loop {
            if !first {
                let need = self.pending_chunk_len.map_or(0, |l| (l + tag_extra).saturating_sub(self.raw_in.len())).max(reserve);
                self.raw_in.reserve(need);
                match tokio_util::io::poll_read_buf(Pin::new(&mut *inner), cx, &mut self.raw_in) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => return Poll::Ready(Ok(true)),
                    Poll::Ready(Ok(n)) => self.bytes_read_total += n as u64,
                }
            }
            first = false;
            match process(self, buf, initial_filled) {
                Ok(true) => return Poll::Ready(Ok(false)),
                Ok(false) => {}
                Err((err, true)) => { self.pending_read_err = Some(err); return Poll::Ready(Ok(false)); }
                Err((err, false)) => return Poll::Ready(Err(err)),
            }
        }
    }
}

pub(crate) struct ReadFlushTimer(Option<Pin<Box<tokio::time::Sleep>>>);
impl ReadFlushTimer {
    pub(crate) const fn new() -> Self { Self(None) }
    pub(crate) fn disarm(&mut self) { self.0 = None; }
    pub(crate) fn poll_ready(&mut self, cx: &mut Context<'_>) -> bool {
        self.0.get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(5))))
            .as_mut().poll(cx).is_ready()
    }
}

pub(crate) trait AeadCodec: Unpin + Send {
    const TAG_EXTRA: usize;
    fn is_udp(&self) -> bool { false }
    fn is_eof(&self) -> bool { false }
    fn pop_udp(&mut self, _buf: &mut ReadBuf<'_>) -> bool { false }
    fn poll_pre_read<S: AsyncWrite + Unpin>(
        &mut self, _core: &mut AeadChunkCore, _inner: &mut S, _cx: &mut Context<'_>,
    ) -> io::Result<()> { Ok(()) }
    fn process_incoming(&mut self, core: &mut AeadChunkCore, dst: &mut ReadBuf<'_>, init: usize) -> io::Result<()>;
    fn on_raw_eof(&mut self, core: &AeadChunkCore) -> io::Result<()>;
    fn on_before_write(&mut self) {}
    fn encode_write(&mut self, buf: &[u8], wb: &mut BytesMut) -> io::Result<usize>;
    fn on_before_flush(&mut self, _wb: &mut BytesMut) -> io::Result<()> { Ok(()) }
    fn on_before_shutdown(&mut self, _wb: &mut BytesMut) -> io::Result<()> { Ok(()) }
}

pub struct AeadStream<C> { inner: BoxedStream, core: AeadChunkCore, pub(crate) st: C }
impl<C> AeadStream<C> {
    pub(crate) fn new_stream(inner: BoxedStream, st: C) -> Self { Self { inner, core: AeadChunkCore::new(), st } }
}

impl<C: AeadCodec> AsyncRead for AeadStream<C> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 { return Poll::Ready(Ok(())); }
        let (init, is_udp) = (buf.filled().len(), this.st.is_udp());
        if is_udp {
            if this.st.pop_udp(buf) { return Poll::Ready(Ok(())); }
        } else if copy_bytes_to_read_buf(&mut this.core.plain_in, buf) {
            if buf.remaining() > 0 && !this.core.raw_in.is_empty() && this.core.pending_read_err.is_none() {
                if let Err(e) = this.st.process_incoming(&mut this.core, buf, init) {
                    this.core.pending_read_err = Some(e);
                }
            }
            return Poll::Ready(Ok(()));
        }
        if let Some(e) = this.core.pending_read_err.take() { return Poll::Ready(Err(e)); }
        if this.st.is_eof() { return Poll::Ready(Ok(())); }
        this.st.poll_pre_read(&mut this.core, &mut this.inner, cx)?;
        let (st, core, inner) = (&mut this.st, &mut this.core, &mut this.inner);
        match ready!(core.poll_read_framed(inner, cx, buf, init, is_udp, C::TAG_EXTRA, |c, d, i| {
            let res = st.process_incoming(c, d, i);
            let delivered = if is_udp { st.pop_udp(d) } else { d.filled().len() > i };
            match res { Ok(()) => Ok(delivered || st.is_eof()), Err(e) => Err((e, delivered)) }
        }))? {
            true => Poll::Ready(st.on_raw_eof(core)),
            false => Poll::Ready(Ok(())),
        }
    }
}

impl<C: AeadCodec> AsyncWrite for AeadStream<C> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.st.on_before_write();
        ready!(this.core.poll_drain_write(&mut this.inner, cx, "write zero"))?;
        let take = this.st.encode_write(buf, &mut this.core.write_buf)?;
        if !this.core.write_buf.is_empty() { let _ = this.core.try_drain_write(&mut this.inner, cx, "write zero")?; }
        Poll::Ready(Ok(take))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.st.on_before_flush(&mut this.core.write_buf)?;
        ready!(this.core.poll_drain_write(&mut this.inner, cx, "write zero on flush"))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.st.on_before_shutdown(&mut this.core.write_buf)?;
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

// ==================== Shared Stream UDP Relays ====================

pub(crate) type SubstreamDialer<S> =
    Box<dyn Fn(TargetAddr) -> Pin<Box<dyn Future<Output = Result<S>> + Send>> + Send + Sync>;

pub(crate) struct PerTargetStreamUdpRelay<S> {
    dialer: SubstreamDialer<S>,
    writers: Mutex<HashMap<TargetAddr, Arc<Mutex<WriteHalf<S>>>>>,
    rx_tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
    rx: Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
    cancel: CancellationToken,
    len_prefixed: bool,
    max_payload: usize,
    label: &'static str,
}
impl<S> Drop for PerTargetStreamUdpRelay<S> { fn drop(&mut self) { self.cancel.cancel(); } }

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> PerTargetStreamUdpRelay<S> {
    fn spawn_reader(mut r: ReadHalf<S>, target: TargetAddr, tx: mpsc::Sender<(Vec<u8>, TargetAddr)>, cancel: CancellationToken, len_prefixed: bool) {
        tokio::spawn(async move {
            let mut pkt_buf = if len_prefixed { Vec::new() } else { vec![0u8; 65_536] };
            loop {
                let pkt = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    res = async {
                        if len_prefixed {
                            let mut p = vec![0u8; r.read_u16().await? as usize];
                            r.read_exact(&mut p).await?;
                            Ok::<Option<Vec<u8>>, io::Error>(Some(p))
                        } else {
                            let n = r.read(&mut pkt_buf).await?;
                            Ok((n > 0).then(|| pkt_buf[..n].to_vec()))
                        }
                    } => match res { Ok(Some(p)) => p, _ => break }
                };
                if tx.send((pkt, target.clone())).await.is_err() { break; }
            }
        });
    }

    pub(crate) fn new_with_initial(
        dialer: SubstreamDialer<S>, init_target: TargetAddr, init_stream: S,
        len_prefixed: bool, max_payload: usize, label: &'static str,
    ) -> Self {
        let ((rx_tx, rx), cancel, (r, w)) = (mpsc::channel(128), CancellationToken::new(), tokio::io::split(init_stream));
        Self::spawn_reader(r, init_target.clone(), rx_tx.clone(), cancel.clone(), len_prefixed);
        let mut writers = HashMap::new();
        writers.insert(init_target, Arc::new(Mutex::new(w)));
        Self { dialer, writers: Mutex::new(writers), rx_tx, rx: Mutex::new(rx), cancel, len_prefixed, max_payload, label }
    }

    async fn get_or_open_writer(&self, target: &TargetAddr) -> Result<Arc<Mutex<WriteHalf<S>>>> {
        {
            let map = self.writers.lock().await;
            if let Some(w) = map.get(target) { return Ok(w.clone()); }
            if map.len() >= 32 { bail!("{} UDP relay exceeded 32 targets", self.label); }
        }
        let (r, w) = tokio::io::split((self.dialer)(target.clone()).await?);
        let writer = Arc::new(Mutex::new(w));
        let mut map = self.writers.lock().await;
        if let Some(ex) = map.get(target) { return Ok(ex.clone()); }
        Self::spawn_reader(r, target.clone(), self.rx_tx.clone(), self.cancel.clone(), self.len_prefixed);
        map.insert(target.clone(), writer.clone());
        Ok(writer)
    }
}

#[async_trait]
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> PacketRelay for PerTargetStreamUdpRelay<S> {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        if data.len() > self.max_payload { bail!("{} UDP datagram > {}B", self.label, self.max_payload); }
        let writer = self.get_or_open_writer(target).await?;
        let mut pkt = BytesMut::new();
        let slice = if self.len_prefixed {
            pkt.reserve(2 + data.len());
            pkt.put_u16(data.len() as u16);
            pkt.put_slice(data);
            &pkt[..]
        } else { data };
        let mut w = writer.lock().await;
        if let Err(err) = async { w.write_all(slice).await?; w.flush().await }.await {
            drop(w);
            self.writers.lock().await.remove(target);
            return Err(err.into());
        }
        Ok(data.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let Some((p, addr)) = self.rx.lock().await.recv().await else { bail!("{} UDP relay closed", self.label) };
        let n = p.len().min(buf.len());
        buf[..n].copy_from_slice(&p[..n]);
        Ok((n, addr))
    }
}

#[derive(Clone, Copy)]
pub(crate) enum UdpStreamCodec { Trojan, AnyTlsUot }

pub(crate) struct FramedStreamUdpRelay {
    rx: Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
    writer: Mutex<WriteHalf<BoxedStream>>,
    cancel: CancellationToken,
    codec: UdpStreamCodec,
}
impl Drop for FramedStreamUdpRelay { fn drop(&mut self) { self.cancel.cancel(); } }

impl FramedStreamUdpRelay {
    pub(crate) fn spawn(stream: BoxedStream, codec: UdpStreamCodec) -> Self {
        let ((mut r, w), (tx, rx), cancel) = (tokio::io::split(stream), mpsc::channel(128), CancellationToken::new());
        let cancel_r = cancel.clone();
        tokio::spawn(async move {
            loop {
                let pkt = tokio::select! {
                    biased;
                    _ = cancel_r.cancelled() => break,
                    res = async {
                        let (addr, len) = match codec {
                            UdpStreamCodec::Trojan => {
                                let (a, l) = (TargetAddr::read_socks5(&mut r).await?, r.read_u16().await? as usize);
                                let mut crlf = [0u8; 2];
                                r.read_exact(&mut crlf).await?;
                                if crlf != *b"\r\n" { bail!("invalid Trojan UDP delimiter"); }
                                (a, l)
                            }
                            UdpStreamCodec::AnyTlsUot => (anytls::read_uot_addr(&mut r).await?, r.read_u16().await? as usize),
                        };
                        let mut p = vec![0u8; len];
                        r.read_exact(&mut p).await?;
                        Ok::<(Vec<u8>, TargetAddr), anyhow::Error>((p, addr))
                    } => match res { Ok(v) => v, Err(_) => break }
                };
                if tx.send(pkt).await.is_err() { break; }
            }
        });
        Self { rx: Mutex::new(rx), writer: Mutex::new(w), cancel, codec }
    }
}

#[async_trait]
impl PacketRelay for FramedStreamUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        if data.len() > u16::MAX as usize { bail!("framed UDP datagram > 65535B"); }
        let mut pkt = BytesMut::with_capacity(64 + data.len());
        match self.codec {
            UdpStreamCodec::Trojan => { target.write_socks5(&mut pkt)?; pkt.put_u16(data.len() as u16); pkt.put_slice(b"\r\n"); }
            UdpStreamCodec::AnyTlsUot => { anytls::write_uot_addr(target, &mut pkt)?; pkt.put_u16(data.len() as u16); }
        }
        pkt.put_slice(data);
        let mut w = self.writer.lock().await;
        w.write_all(&pkt).await?;
        w.flush().await?;
        Ok(data.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let Some((p, addr)) = self.rx.lock().await.recv().await else { bail!("framed UDP stream closed") };
        let n = p.len().min(buf.len());
        buf[..n].copy_from_slice(&p[..n]);
        Ok((n, addr))
    }
}

// ==================== Shared QUIC Reassembler, Pool & Dialer ====================

pub(crate) struct QuicBbrFactory(pub(crate) Arc<BbrConfig>);
#[derive(Clone)]
struct QuicBbrController { inner: Bbr, min_floor: u64 }

impl Controller for QuicBbrController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last: u64) { self.inner.on_sent(now, bytes, last); }
    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, app_lim: bool, rtt: &RttEstimator) {
        self.inner.on_ack(now, sent, bytes, app_lim, rtt);
    }
    fn on_end_acks(&mut self, now: Instant, in_flight: u64, app_lim: bool, largest: Option<u64>) {
        self.inner.on_end_acks(now, in_flight, app_lim, largest);
    }
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, pers: bool, lost: u64) {
        self.inner.on_congestion_event(now, sent, pers, lost);
    }
    fn on_mtu_update(&mut self, new_mtu: u16) {
        let mtu = new_mtu.max(1200);
        self.min_floor = 64 * mtu as u64;
        self.inner.on_mtu_update(mtu);
    }
    fn window(&self) -> u64 { self.inner.window().max(self.min_floor) }
    fn metrics(&self) -> ControllerMetrics {
        let mut m = self.inner.metrics();
        m.congestion_window = m.congestion_window.max(self.min_floor);
        m
    }
    fn clone_box(&self) -> Box<dyn Controller> { Box::new(self.clone()) }
    fn initial_window(&self) -> u64 { self.inner.initial_window().max(self.min_floor) }
    fn into_any(self: Box<Self>) -> Box<dyn Any> { self }
}

impl ControllerFactory for QuicBbrFactory {
    fn build(self: Arc<Self>, _: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let mtu = current_mtu.max(1200);
        Box::new(QuicBbrController { inner: Bbr::new(self.0.clone(), mtu), min_floor: 64 * mtu as u64 })
    }
}

struct FragEntry { frag_total: u8, frags: Vec<Option<Vec<u8>>>, addr: Option<TargetAddr>, created_at: Instant, bytes: usize }
#[derive(Default)]
pub(crate) struct UdpFragReassembler { entries: HashMap<u16, FragEntry>, total_bytes: usize }

impl UdpFragReassembler {
    fn evict_oldest_except(&mut self, keep: Option<u16>) -> bool {
        let Some(k) = self.entries.iter().filter(|(k, _)| Some(**k) != keep).min_by_key(|(_, e)| e.created_at).map(|(k, _)| *k) else { return false; };
        if let Some(e) = self.entries.remove(&k) { self.total_bytes = self.total_bytes.saturating_sub(e.bytes); }
        true
    }
    pub(crate) fn insert(&mut self, pkt_id: u16, frag_id: usize, frag_total: u8, addr: Option<TargetAddr>, payload: &[u8]) -> Option<(Vec<u8>, Option<TargetAddr>)> {
        const MAX_B: usize = 1024 * 1024;
        if frag_id >= frag_total as usize || payload.len() > MAX_B { return None; }
        let (now, mut expired) = (Instant::now(), 0usize);
        self.entries.retain(|_, e| if now.saturating_duration_since(e.created_at) > Duration::from_secs(5) { expired += e.bytes; false } else { true });
        self.total_bytes = self.total_bytes.saturating_sub(expired);
        if self.entries.get(&pkt_id).is_some_and(|e| e.frag_total != frag_total) {
            if let Some(r) = self.entries.remove(&pkt_id) { self.total_bytes = self.total_bytes.saturating_sub(r.bytes); }
        }
        if !self.entries.contains_key(&pkt_id) {
            while self.entries.len() >= 64 && self.evict_oldest_except(None) {}
        }
        let prev_f = self.entries.get(&pkt_id).and_then(|e| e.frags.get(frag_id)?.as_ref().map(Vec::len)).unwrap_or(0);
        let added = payload.len().saturating_sub(prev_f);
        while self.total_bytes.saturating_add(added) > MAX_B && self.evict_oldest_except(Some(pkt_id)) {}
        if self.total_bytes.saturating_add(added) > MAX_B { return None; }
        let (prev_len, complete) = {
            let e = self.entries.entry(pkt_id).or_insert_with(|| FragEntry { frag_total, frags: vec![None; frag_total as usize], addr: None, created_at: now, bytes: 0 });
            if let Some(a) = addr { e.addr = Some(a); }
            let prev = e.frags[frag_id].as_ref().map_or(0, Vec::len);
            e.frags[frag_id] = Some(payload.to_vec());
            e.bytes = e.bytes.saturating_sub(prev).saturating_add(payload.len());
            (prev, e.frags.iter().all(Option::is_some))
        };
        self.total_bytes = self.total_bytes.saturating_sub(prev_len).saturating_add(payload.len());
        if !complete { return None; }
        let done = self.entries.remove(&pkt_id)?;
        self.total_bytes = self.total_bytes.saturating_sub(done.bytes);
        let mut full = Vec::with_capacity(done.bytes);
        for f in done.frags.into_iter().flatten() { full.extend_from_slice(&f); }
        Some((full, done.addr))
    }
}

/// Single pooled QUIC connection, tagged with the egress generation it was dialed on.
pub(crate) struct QuicConnSlot<S> { conn: ArcSwapOption<(Arc<S>, u64)>, lock: Mutex<()> }
impl<S> QuicConnSlot<S> {
    pub(crate) fn new() -> Self { Self { conn: ArcSwapOption::empty(), lock: Mutex::new(()) } }
    pub(crate) async fn get_or_connect<F, Fut>(&self, is_alive: impl Fn(&S) -> bool, dial: F) -> Result<Arc<S>>
    where F: FnOnce() -> Fut, Fut: Future<Output = Result<Arc<S>>> {
        let live = || self.conn.load_full()
            .filter(|t| t.1 == crate::dns::current_egress_generation() && is_alive(&t.0)).map(|t| t.0.clone());
        if let Some(st) = live() { return Ok(st); }
        let _g = self.lock.lock().await;
        if let Some(st) = live() { return Ok(st); }
        let gen = crate::dns::current_egress_generation();
        let st = dial().await?;
        self.conn.store(Some(Arc::new((st.clone(), gen))));
        Ok(st)
    }
    pub(crate) fn invalidate(&self, failed: &Arc<S>, close: impl FnOnce(&S)) {
        let cur = self.conn.load();
        if cur.as_ref().is_some_and(|c| Arc::ptr_eq(&c.0, failed)) {
            self.conn.compare_and_swap(&cur, None::<Arc<(Arc<S>, u64)>>);
        }
        close(failed);
    }
}

pub(crate) fn parse_salamander_pw(cfg: &ProxyConfig) -> Option<Vec<u8>> {
    cfg.obfs.as_deref().is_some_and(|s| s.eq_ignore_ascii_case("salamander"))
        .then(|| cfg.obfs_password.as_deref().filter(|s| !s.is_empty()).map(|s| s.as_bytes().to_vec())).flatten()
}

pub(crate) fn build_quic_client_config(sni: &str, alpn: &[String], skip_cert_verify: bool, tr: TransportConfig) -> Result<quinn::ClientConfig> {
    let tls = build_rustls_client_config(&TlsOptions { sni: sni.into(), alpn: alpn.to_vec(), skip_cert_verify });
    let mut cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).map_err(|e| anyhow!("QUIC TLS: {e}"))?));
    cfg.transport_config(Arc::new(tr));
    Ok(cfg)
}

pub(crate) async fn dial_quic_connection(
    dns: &DnsResolver, server: &str, port: u16, sni: &str,
    client_cfg: quinn::ClientConfig, salamander_pw: Option<&[u8]>, label: &str,
) -> Result<(Endpoint, quinn::Connection)> {
    let ips = dns.resolve_proxy_server(server).await?;
    let remote = SocketAddr::new(*ips.first().ok_or_else(|| anyhow!("no IP for {label} server {server}"))?, port);
    let std_udp = create_std_udp_socket_for_ip(remote.is_ipv6(), remote.ip().is_loopback())?;
    let sr = socket2::SockRef::from(&std_udp);
    let _ = sr.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sr.set_send_buffer_size(4 * 1024 * 1024);
    let rt = quinn::default_runtime().ok_or_else(|| anyhow!("no quinn runtime"))?;
    let ep = if let Some(pw) = salamander_pw {
        let obf = Arc::new(hysteria2::SalamanderUdpSocket::new(rt.wrap_udp_socket(std_udp)?, pw.to_vec()));
        Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, obf, rt)?
    } else {
        Endpoint::new(EndpointConfig::default(), None, std_udp, rt)?
    };
    let conn = tokio::time::timeout(Duration::from_secs(10), ep.connect_with(client_cfg, remote, sni)?)
        .await.map_err(|_| anyhow!("{label} QUIC connect timeout"))??;
    Ok((ep, conn))
}
