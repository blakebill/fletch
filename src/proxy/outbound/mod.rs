pub mod anytls;
pub mod direct;
pub mod halo;
pub mod hysteria2;
pub mod shadowsocks;
pub mod socks5;
pub mod trojan;
pub mod tuic;
pub mod vless;
pub mod vmess;
pub(crate) mod prelude {
    pub(crate) use super::{copy_out, impl_outbound_core, is_transient_udp_err, OutboundCore};
    pub(crate) use ext::*;
    pub(crate) mod ext {
        pub(crate) use crate::transport::{
            arr, be16, copy_buf, dial_proxy_tcp, eof_err, inv_err, io_err, oth_err,
        };
        pub(crate) use crate::transport::{
            poll_drain_tx, put_or_spill, rand_bytes, timed, unix_secs,
        };
        pub(crate) use crate::transport::{LazyHeaderStream, ReadFlushTimer, RespHeaderMode};
        pub(crate) use crate::{
            common::{stream::BoxedStream as BoxS, Metadata, TargetAddr},
            config::ProxyConfig,
        };
        pub(crate) use crate::{
            dns::DnsResolver,
            proxy::{DialedTcp, DialedUdp, OutboundHandler, PacketRelay},
        };
        pub(crate) use std::task::{
            ready, Context as Ctx,
            Poll::{self, Pending, Ready},
        };
        pub(crate) use std::{
            io::{ErrorKind as K, Result as IoRes},
            net::SocketAddr,
            pin::Pin,
            sync::Arc,
            time::Duration,
        };
        pub(crate) use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
        pub(crate) use {
            anyhow::{anyhow, bail, Result},
            async_trait::async_trait,
            bytes::{Buf, BufMut, Bytes, BytesMut},
        };
        pub(crate) type P<T> = Poll<IoRes<T>>;
        #[inline]
        pub(crate) fn secs(n: u64) -> Duration {
            Duration::from_secs(n)
        }
    }
}
use crate::transport::tls::{normalize_tls_sni, TlsOptions};
use crate::transport::{dial_stream_transport, wrap_stream_transport, StreamTransportOptions};
use crate::{dns::create_std_udp_socket_for_ip, proxy::DelayHistory};
use prelude::ext::*;
use quinn::{
    crypto::rustls::QuicClientConfig, Endpoint, EndpointConfig, RecvStream, SendStream,
    TransportConfig,
};
use quinn_proto::{
    congestion::{
        Bbr, BbrConfig, Controller, ControllerFactory, ControllerMetrics, CubicConfig,
        NewRenoConfig,
    },
    RttEstimator,
};
use tokio::{
    io::{ReadHalf, WriteHalf},
    sync::{mpsc, Mutex},
};
use {
    arc_swap::ArcSwapOption,
    ring::aead::{Aad, Algorithm, LessSafeKey, Nonce as RingNonce, UnboundKey},
};
use {
    std::{
        any::Any,
        collections::HashMap,
        future::Future,
        sync::atomic::{AtomicUsize, Ordering::AcqRel},
        time::Instant,
    },
    tokio_util::sync::CancellationToken,
};
pub(crate) struct OutboundCore {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub udp: bool,
    pub history: DelayHistory,
}
impl OutboundCore {
    pub(crate) fn from_config(cfg: &ProxyConfig, udp: bool) -> Self {
        Self {
            name: cfg.name.clone(),
            server: cfg.server.clone(),
            port: cfg.port,
            udp: cfg.udp.unwrap_or(udp),
            history: Default::default(),
        }
    }
    pub(crate) fn local(name: &str, udp: bool) -> Self {
        Self {
            name: name.into(),
            server: String::new(),
            port: 0,
            udp,
            history: Default::default(),
        }
    }
    pub(crate) fn require_udp(&self, p: &str) -> Result<()> {
        if !self.udp {
            bail!("UDP disabled on {p} '{}'", self.name);
        }
        Ok(())
    }
    pub(crate) fn lazy_tcp(&self, stream: BoxS) -> DialedTcp {
        DialedTcp {
            stream,
            chain: vec![self.name.clone()],
            needs_handshake_on_first_write: true,
        }
    }
    pub(crate) async fn resolve_first(&self, dns: &DnsResolver, p: &str) -> Result<SocketAddr> {
        let ips = dns.resolve_proxy_server(&self.server).await?;
        Ok(SocketAddr::new(
            *ips.first()
                .ok_or_else(|| anyhow!("no IP for {p} {}", self.server))?,
            self.port,
        ))
    }
    pub(crate) async fn dial_stream(
        &self,
        d: &DnsResolver,
        tr: &StreamTransportOptions,
    ) -> Result<BoxS> {
        dial_stream_transport(d, &self.server, self.port, tr, secs(10)).await
    }
    pub(crate) async fn wrap_stream(&self, s: BoxS, tr: &StreamTransportOptions) -> Result<BoxS> {
        wrap_stream_transport(s, &self.server, self.port, tr, secs(10)).await
    }
}
macro_rules! impl_outbound_core {
    ($($f:ident).+, $p:expr) => {
        fn name(&self) -> &str { &self.$($f).+.name } fn proto_type(&self) -> &str { $p }
        fn support_udp(&self) -> bool { self.$($f).+.udp }
        fn delay_history(&self) -> Option<&crate::proxy::DelayHistory> { Some(&self.$($f).+.history) } };
    (relay $($f:ident).+, $p:expr) => { impl_outbound_core!($($f).+, $p);
        fn relay_endpoint(&self, _: &Metadata) -> Option<(String, u16)> {
            Some((self.$($f).+.server.clone(), self.$($f).+.port)) } }; }
pub(crate) use impl_outbound_core;
#[inline]
pub(crate) fn copy_out(src: &[u8], dst: &mut [u8]) -> usize {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    n
}
pub fn build_outbound(
    cfg: &ProxyConfig,
    dns: Arc<DnsResolver>,
    conc: bool,
) -> Result<Arc<dyn OutboundHandler>> {
    build_outbound_with_context(cfg, dns, None, None, None, conc)
}
pub(crate) fn build_outbound_with_context(
    cfg: &ProxyConfig,
    dns: Arc<DnsResolver>,
    dns_view: Option<Arc<crate::dns::DnsConfigView>>,
    local_ports: Option<Arc<parking_lot::RwLock<std::collections::HashSet<u16>>>>,
    rule_sets: Option<Arc<dyn crate::rules::RuleSetLookup>>,
    conc: bool,
) -> Result<Arc<dyn OutboundHandler>> {
    match cfg.proto.trim().to_ascii_lowercase().as_str() {
        "direct" => Ok(direct::DirectOutbound::with_context(
            &cfg.name,
            dns,
            conc,
            local_ports,
            dns_view,
            rule_sets,
        )),
        "reject" | "reject-drop" => Ok(direct::RejectOutbound::new(&cfg.name)),
        "socks5" | "socks" => Ok(socks5::Socks5Outbound::from_config_with_concurrency(
            cfg, dns, conc,
        )),
        "http" | "https" => Ok(socks5::HttpOutbound::from_config_with_concurrency(
            cfg, dns, conc,
        )),
        "ss" | "shadowsocks" => {
            Ok(shadowsocks::ShadowsocksOutbound::from_config_with_concurrency(cfg, dns, conc)?)
        }
        "trojan" => Ok(trojan::TrojanOutbound::from_config_with_concurrency(
            cfg, dns, conc,
        )?),
        "vless" => Ok(vless::VlessOutbound::from_config_with_concurrency(
            cfg, dns, conc,
        )?),
        "vmess" => Ok(vmess::VmessOutbound::from_config_with_concurrency(
            cfg, dns, conc,
        )?),
        "anytls" => Ok(anytls::AnyTlsOutbound::from_config_with_concurrency(
            cfg, dns, conc,
        )),
        "halo" => Ok(halo::HaloOutbound::from_config_with_concurrency(
            cfg, dns, conc,
        )?),
        "hysteria2" | "hy2" => Ok(hysteria2::Hysteria2Outbound::from_config(cfg, dns)),
        "tuic" => Ok(tuic::TuicOutbound::from_config(cfg, dns)?),
        other => bail!(
            "proxy '{}' uses unsupported protocol type '{other}'",
            cfg.name
        ),
    }
}
pub(crate) use crate::common::is_transient_udp_err;
pub(crate) const AEAD_TAG_LEN: usize = 16;
pub(crate) const WRITE_BATCH_SIZE: usize = 128 * 1024;
#[inline]
pub(crate) fn inc_nonce_le(n: &mut [u8; 12]) {
    let lo = u64::from_le_bytes(arr(n)).wrapping_add(1);
    n[..8].copy_from_slice(&lo.to_le_bytes());
    if lo == 0 {
        let hi = u32::from_le_bytes(arr(&n[8..])).wrapping_add(1);
        n[8..12].copy_from_slice(&hi.to_le_bytes());
    }
}
pub(crate) struct RingAead(LessSafeKey);
impl RingAead {
    pub(crate) fn new(alg: &'static Algorithm, key: &[u8]) -> Result<Self> {
        Ok(Self(LessSafeKey::new(
            UnboundKey::new(alg, key).map_err(|_| anyhow!("invalid AEAD key"))?,
        )))
    }
    #[inline]
    pub(crate) fn seal_in_place_append(
        &self,
        n: [u8; 12],
        aad: &[u8],
        b: &mut BytesMut,
        off: usize,
    ) -> Result<()> {
        let t = self
            .0
            .seal_in_place_separate_tag(
                RingNonce::assume_unique_for_key(n),
                Aad::from(aad),
                &mut b[off..],
            )
            .map_err(|_| anyhow!("AEAD encrypt failed"))?;
        b.put_slice(t.as_ref());
        Ok(())
    }
    #[inline]
    pub(crate) fn open_in_place<'a>(
        &self,
        n: [u8; 12],
        aad: &[u8],
        c: &'a mut [u8],
    ) -> Result<&'a [u8]> {
        self.0
            .open_in_place(RingNonce::assume_unique_for_key(n), Aad::from(aad), c)
            .map_err(|_| anyhow!("AEAD decrypt failed"))
            .map(|p| &*p)
    }
}
#[derive(Default)]
pub(crate) struct AeadChunkCore {
    pub(crate) write_buf: BytesMut,
    pub(crate) raw_in: BytesMut,
    pub(crate) plain_in: BytesMut,
    pub(crate) pend_len: Option<usize>,
    pub(crate) pend_err: Option<std::io::Error>,
    pub(crate) rx_bytes: u64,
}
impl AeadChunkCore {
    #[inline]
    pub(crate) fn balanced_chunk_size(total: usize, max_c: usize) -> (usize, usize) {
        if total <= max_c {
            return (1, total);
        }
        let n = total.div_ceil(max_c);
        (n, total.div_ceil(n))
    }
}
pub(crate) trait AeadCodec: Unpin + Send {
    const TAG_EXTRA: usize;
    fn is_udp(&self) -> bool {
        false
    }
    fn is_eof(&self) -> bool {
        false
    }
    fn pop_udp(&mut self, _: &mut ReadBuf<'_>) -> bool {
        false
    }
    fn poll_pre_read<S: AsyncWrite + Unpin>(
        &mut self,
        _: &mut AeadChunkCore,
        _: &mut S,
        _: &mut Ctx<'_>,
    ) -> IoRes<()> {
        Ok(())
    }
    fn process_incoming(
        &mut self,
        core: &mut AeadChunkCore,
        dst: &mut ReadBuf<'_>,
        init: usize,
    ) -> IoRes<()>;
    fn on_raw_eof(&mut self, core: &AeadChunkCore) -> IoRes<()>;
    fn encode_write(&mut self, buf: &[u8], wb: &mut BytesMut) -> IoRes<usize>;
    fn on_before_write(&mut self) {}
    fn on_before_flush(&mut self, _: &mut BytesMut) -> IoRes<()> {
        Ok(())
    }
    fn on_before_shutdown(&mut self, _: &mut BytesMut) -> IoRes<()> {
        Ok(())
    }
}
pub struct AeadStream<C> {
    inner: BoxS,
    core: AeadChunkCore,
    pub(crate) st: C,
}
impl<C> AeadStream<C> {
    pub(crate) fn new_stream(inner: BoxS, st: C) -> Self {
        Self {
            inner,
            core: Default::default(),
            st,
        }
    }
}
impl<C: AeadCodec> AsyncRead for AeadStream<C> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Ctx<'_>, buf: &mut ReadBuf<'_>) -> P<()> {
        let t = self.get_mut();
        let (c, st, io) = (&mut t.core, &mut t.st, &mut t.inner);
        if buf.remaining() == 0 {
            return Ready(Ok(()));
        }
        let (init, udp) = (buf.filled().len(), st.is_udp());
        if udp {
            if st.pop_udp(buf) {
                return Ready(Ok(()));
            }
        } else if copy_buf(&mut c.plain_in, buf) {
            if buf.remaining() > 0 && !c.raw_in.is_empty() && c.pend_err.is_none() {
                if let Err(e) = st.process_incoming(c, buf, init) {
                    c.pend_err = Some(e);
                }
            }
            return Ready(Ok(()));
        }
        if let Some(e) = c.pend_err.take() {
            return Ready(Err(e));
        } else if st.is_eof() {
            return Ready(Ok(()));
        }
        st.poll_pre_read(c, io, cx)?;
        let resv = if c.rx_bytes >= 256 * 1024 && !udp {
            128 * 1024
        } else {
            buf.remaining().clamp(16 * 1024, 64 * 1024)
        };
        let mut first = !c.raw_in.is_empty();
        loop {
            if !std::mem::take(&mut first) {
                if c.raw_in.is_empty() {
                    c.raw_in.clear();
                }
                let need = c
                    .pend_len
                    .map_or(0, |l| (l + C::TAG_EXTRA).saturating_sub(c.raw_in.len()))
                    .max(resv);
                c.raw_in.reserve(need);
                match ready!(tokio_util::io::poll_read_buf(
                    Pin::new(&mut *io),
                    cx,
                    &mut c.raw_in
                ))? {
                    0 => return Ready(st.on_raw_eof(c)),
                    n => c.rx_bytes += n as u64,
                }
            }
            let r = st.process_incoming(c, buf, init);
            let deliv = if udp {
                st.pop_udp(buf)
            } else {
                buf.filled().len() > init
            };
            match r {
                Ok(()) if deliv || st.is_eof() => return Ready(Ok(())),
                Ok(()) => {}
                Err(e) if deliv => {
                    c.pend_err = Some(e);
                    return Ready(Ok(()));
                }
                Err(e) => return Ready(Err(e)),
            }
        }
    }
}
impl<C: AeadCodec> AsyncWrite for AeadStream<C> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Ctx<'_>, buf: &[u8]) -> P<usize> {
        let t = self.get_mut();
        t.st.on_before_write();
        ready!(poll_drain_tx(&mut t.inner, &mut t.core.write_buf, cx))?;
        let n = t.st.encode_write(buf, &mut t.core.write_buf)?;
        let _ = poll_drain_tx(&mut t.inner, &mut t.core.write_buf, cx)?;
        Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        let t = self.get_mut();
        t.st.on_before_flush(&mut t.core.write_buf)?;
        ready!(poll_drain_tx(&mut t.inner, &mut t.core.write_buf, cx))?;
        Pin::new(&mut t.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        let t = self.as_mut().get_mut();
        t.st.on_before_shutdown(&mut t.core.write_buf)?;
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
async fn recv_pkt(
    rx: &Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
    buf: &mut [u8],
    l: &str,
) -> Result<(usize, TargetAddr)> {
    let Some((p, a)) = rx.lock().await.recv().await else {
        bail!("{l} UDP closed")
    };
    Ok((copy_out(&p, buf), a))
}
pub(crate) type SubstreamDialer<S> =
    Box<dyn Fn(TargetAddr) -> Pin<Box<dyn Future<Output = Result<S>> + Send>> + Send + Sync>;
type FramedWriter<S> = Arc<Mutex<(WriteHalf<S>, BytesMut)>>;
type Writers<S> = Arc<Mutex<HashMap<TargetAddr, FramedWriter<S>>>>;
async fn drain_udp_write_buf<W: AsyncWrite + Unpin>(
    w: &mut W,
    buf: &mut BytesMut,
    label: &str,
) -> Result<()> {
    while !buf.is_empty() {
        let n = w.write(buf).await?;
        if n == 0 {
            bail!("{label} UDP write zero");
        }
        buf.advance(n);
    }
    buf.clear();
    Ok(())
}
async fn evict_writer<S>(ws: &Writers<S>, t: &TargetAddr, w: &FramedWriter<S>) {
    let mut m = ws.lock().await;
    if m.get(t).is_some_and(|x| Arc::ptr_eq(x, w)) {
        m.remove(t);
    }
}
pub(crate) struct PerTargetStreamUdpRelay<S> {
    dialer: SubstreamDialer<S>,
    ws: Writers<S>,
    rx_tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
    rx: Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
    cancel: CancellationToken,
    lp: bool,
    max_p: usize,
    label: &'static str,
}
impl<S> Drop for PerTargetStreamUdpRelay<S> {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> PerTargetStreamUdpRelay<S> {
    fn spawn_reader(&self, mut r: ReadHalf<S>, target: TargetAddr, writer: FramedWriter<S>) {
        let (tx, cancel, lp, ws) = (
            self.rx_tx.clone(),
            self.cancel.clone(),
            self.lp,
            self.ws.clone(),
        );
        tokio::spawn(async move {
            let mut buf = vec![0u8; if lp { 0 } else { 65_536 }];
            loop {
                let res = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    r = async {
                        if lp {
                            let l = r.read_u16().await? as usize;
                            buf.resize(l, 0);
                            r.read_exact(&mut buf).await?;
                            Ok(l)
                        } else {
                            r.read(&mut buf).await
                        }
                    } => r,
                };
                let Ok(n) = res else {
                    break;
                };
                if (!lp && n == 0) || tx.send((buf[..n].to_vec(), target.clone())).await.is_err() {
                    break;
                }
            }
            evict_writer(&ws, &target, &writer).await;
        });
    }
    pub(crate) fn new_with_initial(
        dialer: SubstreamDialer<S>,
        init_t: TargetAddr,
        init_s: S,
        lp: bool,
        max_p: usize,
        label: &'static str,
    ) -> Self {
        let ((rx_tx, rx), (r, w)) = (mpsc::channel(128), tokio::io::split(init_s));
        let w = Arc::new(Mutex::new((w, BytesMut::with_capacity(2048))));
        let ws = Arc::new(Mutex::new(HashMap::from([(init_t.clone(), w.clone())])));
        let me = Self {
            dialer,
            ws,
            rx_tx,
            rx: Mutex::new(rx),
            cancel: CancellationToken::new(),
            lp,
            max_p,
            label,
        };
        me.spawn_reader(r, init_t, w);
        me
    }
    async fn get_or_open(&self, t: &TargetAddr) -> Result<FramedWriter<S>> {
        {
            let m = self.ws.lock().await;
            if let Some(w) = m.get(t) {
                return Ok(w.clone());
            }
            if m.len() >= 32 {
                bail!("{} UDP > 32 targets", self.label);
            }
        }
        let (r, w) = tokio::io::split((self.dialer)(t.clone()).await?);
        let (w, mut m) = (
            Arc::new(Mutex::new((w, BytesMut::with_capacity(2048)))),
            self.ws.lock().await,
        );
        Ok(m.entry(t.clone())
            .or_insert_with(|| {
                self.spawn_reader(r, t.clone(), w.clone());
                w
            })
            .clone())
    }
}
#[async_trait]
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> PacketRelay
    for PerTargetStreamUdpRelay<S>
{
    async fn send_to(&self, data: &[u8], t: &TargetAddr) -> Result<usize> {
        if data.len() > self.max_p {
            bail!("{} UDP > {}B", self.label, self.max_p);
        }
        let writer = self.get_or_open(t).await?;
        let mut guard = writer.lock().await;
        let (w, pkt) = &mut *guard;
        let res = async {
            drain_udp_write_buf(w, pkt, self.label).await?;
            pkt.reserve(self.lp as usize * 2 + data.len());
            if self.lp {
                pkt.put_u16(data.len() as u16);
            }
            pkt.put_slice(data);
            drain_udp_write_buf(w, pkt, self.label).await?;
            w.flush().await?;
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Err(err) = res {
            drop(guard);
            evict_writer(&self.ws, t, &writer).await;
            return Err(err);
        }
        Ok(data.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        recv_pkt(&self.rx, buf, self.label).await
    }
}
#[derive(Clone, Copy)]
pub(crate) enum UdpStreamCodec {
    Trojan,
    AnyTlsUot,
}
pub(crate) struct FramedStreamUdpRelay {
    rx: Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
    writer: Mutex<(WriteHalf<BoxS>, BytesMut)>,
    cancel: CancellationToken,
    codec: UdpStreamCodec,
}
impl Drop for FramedStreamUdpRelay {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
impl FramedStreamUdpRelay {
    pub(crate) fn spawn(stream: BoxS, codec: UdpStreamCodec) -> Self {
        let ((mut r, w), (tx, rx), cancel) = (
            tokio::io::split(stream),
            mpsc::channel(128),
            CancellationToken::new(),
        );
        let cr = cancel.clone();
        tokio::spawn(async move {
            let mut pbuf = Vec::new();
            loop {
                let res = tokio::select! {
                    biased;
                    _ = cr.cancelled() => break,
                    r = async {
                        let (a, l) = match codec {
                            UdpStreamCodec::Trojan => {
                                let (a, l) = (
                                    TargetAddr::read_socks5(&mut r).await?,
                                    r.read_u16().await? as usize,
                                );
                                if r.read_u16().await? != 0x0d0a {
                                    bail!("bad Trojan UDP");
                                }
                                (a, l)
                            }
                            UdpStreamCodec::AnyTlsUot => (
                                anytls::read_uot_addr(&mut r).await?,
                                r.read_u16().await? as usize,
                            ),
                        };
                        pbuf.resize(l, 0);
                        r.read_exact(&mut pbuf).await?;
                        Ok::<_, anyhow::Error>((pbuf.clone(), a))
                    } => r,
                };
                let Ok(pkt) = res else {
                    break;
                };
                if tx.send(pkt).await.is_err() {
                    break;
                }
            }
        });
        Self {
            rx: Mutex::new(rx),
            writer: Mutex::new((w, BytesMut::with_capacity(2048))),
            cancel,
            codec,
        }
    }
}
#[async_trait]
impl PacketRelay for FramedStreamUdpRelay {
    async fn send_to(&self, data: &[u8], t: &TargetAddr) -> Result<usize> {
        if data.len() > u16::MAX as usize {
            bail!("framed UDP > 65535B");
        }
        let mut guard = self.writer.lock().await;
        let (w, pkt) = &mut *guard;
        drain_udp_write_buf(w, pkt, "framed").await?;
        let prev_len = pkt.len();
        pkt.reserve(64 + data.len());
        let enc_res = match self.codec {
            UdpStreamCodec::Trojan => t.write_socks5(pkt).map(|()| {
                pkt.put_u16(data.len() as u16);
                pkt.put_u16(0x0d0a);
            }),
            UdpStreamCodec::AnyTlsUot => anytls::write_uot_addr(t, pkt).map(|()| {
                pkt.put_u16(data.len() as u16);
            }),
        };
        if let Err(e) = enc_res {
            pkt.truncate(prev_len);
            return Err(e);
        }
        pkt.put_slice(data);
        drain_udp_write_buf(w, pkt, "framed").await?;
        w.flush().await?;
        Ok(data.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        recv_pkt(&self.rx, buf, "framed").await
    }
}
pub(crate) const PRIORITY_LOW_LAT: i32 = 20;
const PRIORITY_INIT: i32 = 10;
const PRIORITY_BULK: i32 = 0;
const BULK_RATE_WINDOW: Duration = Duration::from_millis(500);
const BULK_IDLE_DEMOTE: Duration = Duration::from_millis(1000);
const BULK_PROMOTE_BYTES: u64 = 128 * 1024;
const BULK_QUIET_BYTES: u64 = 32 * 1024;
const HEALTH_MIN_BULK_BYTES: u64 = 256 * 1024;
pub struct QuicBiStream {
    pub send: SendStream,
    pub recv: RecvStream,
}
impl Drop for QuicBiStream {
    fn drop(&mut self) {
        let _ = self.recv.stop(0u32.into());
    }
}
impl AsyncRead for QuicBiStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>, b: &mut ReadBuf<'_>) -> P<()> {
        Pin::new(&mut self.recv).poll_read(cx, b)
    }
}
impl AsyncWrite for QuicBiStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>, b: &[u8]) -> P<usize> {
        Pin::new(&mut self.send).poll_write(cx, b).map_err(oth_err)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        Pin::new(&mut self.send).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}
pub(crate) struct OwnedQuicBiStream<S> {
    inner: QuicBiStream,
    _conn: Arc<QuicConn<S>>,
}
impl<S> OwnedQuicBiStream<S> {
    pub(crate) fn new(inner: QuicBiStream, conn: Arc<QuicConn<S>>) -> Self {
        Self { inner, _conn: conn }
    }
}
impl<S: Unpin> AsyncRead for OwnedQuicBiStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>, b: &mut ReadBuf<'_>) -> P<()> {
        Pin::new(&mut self.inner).poll_read(cx, b)
    }
}
impl<S: Unpin> AsyncWrite for OwnedQuicBiStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>, b: &[u8]) -> P<usize> {
        Pin::new(&mut self.inner).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
pub(crate) trait QuicStreamHealthSink: Send + Sync + 'static {
    fn on_first_rx(&self, ttfb_ms: u64);
    fn on_bulk_sample(&self, rx_bytes: u64, elapsed_ms: u64, max_rx_gap_ms: u64);
}
const HEALTH_WINDOW: Duration = Duration::from_millis(250);
pub(crate) struct PriorityQuicBiStream {
    inner: QuicBiStream,
    _owner: Option<Arc<dyn Any + Send + Sync>>,
    counters: Option<(Arc<AtomicUsize>, Arc<AtomicUsize>)>,
    rate_win_start: Instant,
    rate_win_bytes: u64,
    low_lat: bool,
    demoted: bool,
    pinned_bulk: bool,
    halo_fast_bytes: bool,
    health_sink: Option<Arc<dyn QuicStreamHealthSink>>,
    created_at: Option<Instant>,
    first_io_at: Option<Instant>,
    first_rx_reported: bool,
    rx_bytes: u64,
    window_start: Option<Instant>,
    last_rx_at: Option<Instant>,
    max_rx_gap_ms: u64,
}
impl PriorityQuicBiStream {
    pub(crate) fn new(
        send: SendStream,
        recv: RecvStream,
        low_lat: bool,
        counters: Option<(Arc<AtomicUsize>, Arc<AtomicUsize>)>,
    ) -> Self {
        let _ = send.set_priority(if low_lat {
            PRIORITY_LOW_LAT
        } else {
            PRIORITY_INIT
        });
        if let Some((active, _)) = &counters {
            active.fetch_add(1, AcqRel);
        }
        Self {
            inner: QuicBiStream { send, recv },
            _owner: None,
            counters,
            rate_win_start: Instant::now(),
            rate_win_bytes: 0,
            low_lat,
            demoted: false,
            pinned_bulk: false,
            halo_fast_bytes: false,
            health_sink: None,
            created_at: None,
            first_io_at: None,
            first_rx_reported: false,
            rx_bytes: 0,
            window_start: None,
            last_rx_at: None,
            max_rx_gap_ms: 0,
        }
    }
    pub(crate) fn with_immediate_bulk(mut self) -> Self {
        if !self.low_lat {
            self.pinned_bulk = true;
            if !self.demoted {
                self.demoted = true;
                let _ = self.inner.send.set_priority(PRIORITY_BULK);
                if let Some((_, bulk)) = &self.counters {
                    bulk.fetch_add(1, AcqRel);
                }
            }
        }
        self
    }
    pub(crate) fn with_owner(mut self, owner: Arc<dyn Any + Send + Sync>) -> Self {
        self._owner = Some(owner);
        self
    }
    pub(crate) fn with_health_sink(mut self, sink: Arc<dyn QuicStreamHealthSink>) -> Self {
        self.health_sink = Some(sink);
        self.created_at = Some(Instant::now());
        self
    }
    pub(crate) fn with_halo_fast_bytes(mut self) -> Self {
        self.halo_fast_bytes = true;
        self
    }
    #[inline]
    fn account_bytes(&mut self, n: usize) {
        if self.low_lat || self.pinned_bulk || n == 0 {
            return;
        }
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.rate_win_start);
        if elapsed >= BULK_RATE_WINDOW {
            if self.demoted
                && (self.rate_win_bytes < BULK_QUIET_BYTES || elapsed >= BULK_IDLE_DEMOTE)
            {
                self.demoted = false;
                let _ = self.inner.send.set_priority(PRIORITY_INIT);
                if let Some((_, bulk)) = &self.counters {
                    bulk.fetch_sub(1, AcqRel);
                }
            }
            self.rate_win_start = now;
            self.rate_win_bytes = 0;
        }
        self.rate_win_bytes = self.rate_win_bytes.saturating_add(n as u64);
        if !self.demoted && self.rate_win_bytes >= BULK_PROMOTE_BYTES {
            self.demoted = true;
            let _ = self.inner.send.set_priority(PRIORITY_BULK);
            if let Some((_, bulk)) = &self.counters {
                bulk.fetch_add(1, AcqRel);
            }
        }
    }
    #[inline]
    fn reset_rx_health_window(&mut self) {
        self.rx_bytes = 0;
        self.window_start = None;
        self.last_rx_at = None;
        self.max_rx_gap_ms = 0;
    }
    fn record_rx_health(&mut self, n: usize) {
        if self.health_sink.is_none() {
            return;
        }
        let now = Instant::now();
        if !self.first_rx_reported {
            self.first_rx_reported = true;
            let origin = self.first_io_at.or(self.created_at).unwrap_or(now);
            let ttfb_ms = now.saturating_duration_since(origin).as_millis() as u64;
            if let Some(sink) = &self.health_sink {
                sink.on_first_rx(ttfb_ms);
            }
        }
        if self
            .last_rx_at
            .is_some_and(|prev| now.saturating_duration_since(prev) >= Duration::from_millis(1500))
            && self.rx_bytes < HEALTH_MIN_BULK_BYTES
        {
            self.rx_bytes = n as u64;
            self.window_start = Some(now);
            self.last_rx_at = Some(now);
            self.max_rx_gap_ms = 0;
            return;
        }
        if let Some(prev) = self.last_rx_at {
            let gap = now.saturating_duration_since(prev).as_millis() as u64;
            if gap > self.max_rx_gap_ms {
                self.max_rx_gap_ms = gap;
            }
        }
        self.last_rx_at = Some(now);
        if self.window_start.is_none() {
            self.window_start = Some(now);
        }
        self.rx_bytes = self.rx_bytes.saturating_add(n as u64);
        if self.rx_bytes >= HEALTH_MIN_BULK_BYTES {
            if let Some(ws) = self.window_start {
                let elapsed = now.saturating_duration_since(ws);
                if elapsed >= HEALTH_WINDOW {
                    let elapsed_ms = (elapsed.as_millis() as u64).max(1);
                    if let Some(sink) = &self.health_sink {
                        sink.on_bulk_sample(self.rx_bytes, elapsed_ms, self.max_rx_gap_ms);
                    }
                    self.rx_bytes = 0;
                    self.window_start = Some(now);
                    self.last_rx_at = Some(now);
                    self.max_rx_gap_ms = 0;
                }
            }
        }
    }
    fn flush_rx_health(&mut self) {
        if self.health_sink.is_none() || self.rx_bytes < HEALTH_MIN_BULK_BYTES {
            return;
        }
        let now = Instant::now();
        let mut max_gap = self.max_rx_gap_ms;
        let end = if let Some(prev) = self.last_rx_at {
            let gap = now.saturating_duration_since(prev);
            if gap < Duration::from_millis(500) {
                let gap_ms = gap.as_millis() as u64;
                if gap_ms > max_gap {
                    max_gap = gap_ms;
                }
                now
            } else {
                prev
            }
        } else {
            now
        };
        let elapsed_ms = self
            .window_start
            .map(|ws| end.saturating_duration_since(ws).as_millis() as u64)
            .unwrap_or(1)
            .max(1);
        if let Some(sink) = &self.health_sink {
            sink.on_bulk_sample(self.rx_bytes, elapsed_ms, max_gap);
        }
        self.rx_bytes = 0;
        self.max_rx_gap_ms = 0;
    }
}
impl Drop for PriorityQuicBiStream {
    fn drop(&mut self) {
        self.flush_rx_health();
        if let Some((active, bulk)) = &self.counters {
            active.fetch_sub(1, AcqRel);
            if self.demoted {
                bulk.fetch_sub(1, AcqRel);
            }
        }
    }
}
impl AsyncRead for PriorityQuicBiStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>, b: &mut ReadBuf<'_>) -> P<()> {
        let before = b.filled().len();
        let had_cap = b.remaining() > 0;
        let res = Pin::new(&mut self.inner).poll_read(cx, b);
        if matches!(res, Ready(Ok(()))) {
            let n = b.filled().len().saturating_sub(before);
            if n > 0 {
                if self.halo_fast_bytes {
                    crate::transport::halo::HaloTelemetry::global()
                        .bytes_fast_stream
                        .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                }
                self.account_bytes(n);
                self.record_rx_health(n);
            } else if had_cap {
                self.flush_rx_health();
            }
        }
        res
    }
}
impl AsyncWrite for PriorityQuicBiStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>, b: &[u8]) -> P<usize> {
        if self.health_sink.is_some() && self.first_io_at.is_none() && !b.is_empty() {
            self.first_io_at = Some(Instant::now());
        }
        let res = Pin::new(&mut self.inner).poll_write(cx, b);
        if let Ready(Ok(n)) = res {
            if n > 0 && self.halo_fast_bytes {
                crate::transport::halo::HaloTelemetry::global()
                    .bytes_fast_stream
                    .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
            }
            self.account_bytes(n);
            if n > 0
                && self.health_sink.is_some()
                && (self
                    .last_rx_at
                    .is_some_and(|t| t.elapsed() >= Duration::from_millis(80))
                    || self.rx_bytes < HEALTH_MIN_BULK_BYTES)
            {
                self.reset_rx_health_window();
            }
        }
        res
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
const BBR_BW_ROUNDS: usize = 8;
const BBR_MAX_BDP_FLOOR: u64 = 32 << 20;
pub(crate) struct QuicBbrFactory(pub(crate) Arc<BbrConfig>);
#[derive(Clone)]
struct QuicBbrController {
    b: Bbr,
    mtu: u16,
    min: u64,
    min_rtt: Duration,
    srtt: Duration,
    max_sent_pn: u64,
    round_end_pn: u64,
    round_start: Option<Instant>,
    round_acked: u64,
    round_lost: u64,
    round_idx: usize,
    bw_samples: [f64; BBR_BW_ROUNDS],
    bw_max_bps: f64,
    plateau_loss_rounds: u8,
    bdp_floor: u64,
    bloat_cap: u64,
    persistent_cong: bool,
    bloated: bool,
}
impl QuicBbrController {
    #[inline]
    fn update_min_window(&mut self) {
        let m = self.mtu as u64;
        self.min = if self.srtt.is_zero() {
            32 * m
        } else if self.srtt < Duration::from_millis(2) {
            128 * m
        } else if self.srtt < Duration::from_millis(10) {
            24 * m
        } else if self.bloated || self.persistent_cong {
            8 * m
        } else if self.srtt >= Duration::from_millis(150) {
            48 * m
        } else {
            24 * m
        };
    }
    #[inline]
    fn effective_window(&self) -> u64 {
        self.b
            .window()
            .min(self.bloat_cap)
            .max(self.bdp_floor)
            .max(self.min)
    }
}
impl Controller for QuicBbrController {
    fn on_sent(&mut self, n: Instant, b: u64, l: u64) {
        self.b.on_sent(n, b, l);
        if l > self.max_sent_pn {
            self.max_sent_pn = l;
        }
        if self.round_start.is_none() {
            self.round_start = Some(n);
        }
    }
    fn on_ack(&mut self, n: Instant, s: Instant, b: u64, al: bool, r: &RttEstimator) {
        self.b.on_ack(n, s, b, al, r);
        self.round_acked = self.round_acked.saturating_add(b);
        let srtt = r.get();
        let rmin = r.min();
        self.srtt = srtt;
        if !rmin.is_zero() {
            self.min_rtt = rmin;
        }
        self.bloated = !self.min_rtt.is_zero()
            && self.min_rtt >= Duration::from_millis(5)
            && srtt >= self.min_rtt + Duration::from_millis(20)
            && srtt.as_nanos() * 10 > self.min_rtt.as_nanos() * 16;
        self.update_min_window();
        if self.bloated {
            self.bdp_floor = 0;
            if self.bw_max_bps > 0.0 {
                let cap = (self.bw_max_bps * self.min_rtt.as_secs_f64() * 1.35)
                    .clamp(0.0, BBR_MAX_BDP_FLOOR as f64) as u64;
                self.bloat_cap = cap.max(self.min).max(16 * self.mtu as u64);
            } else {
                self.bloat_cap = u64::MAX;
            }
        } else {
            self.bloat_cap = u64::MAX;
        }
    }
    fn on_end_acks(&mut self, n: Instant, f: u64, al: bool, lg: Option<u64>) {
        self.b.on_end_acks(n, f, al, lg);
        if self.round_acked == 0 || !lg.is_some_and(|p| p > self.round_end_pn) {
            return;
        }
        let dt = self
            .round_start
            .map(|t| n.saturating_duration_since(t))
            .unwrap_or(Duration::ZERO);
        let min_r = if self.min_rtt.is_zero() {
            self.srtt
        } else {
            self.min_rtt
        };
        let min_sample_dt = (min_r / 2).max(Duration::from_millis(1));
        let prev_max = self.bw_max_bps;
        let mut sampled_bw: Option<f64> = None;
        if dt >= min_sample_dt {
            let eff_dt = dt.max(min_r).max(Duration::from_millis(1));
            let bw = self.round_acked as f64 / eff_dt.as_secs_f64();
            sampled_bw = Some(bw);
            if !al || bw >= self.bw_max_bps {
                self.bw_samples[self.round_idx] = bw;
                self.round_idx = (self.round_idx + 1) % BBR_BW_ROUNDS;
                let mut mx = 0.0f64;
                for &v in &self.bw_samples {
                    if v > mx {
                        mx = v;
                    }
                }
                self.bw_max_bps = mx;
            }
        }
        let total = self.round_acked.saturating_add(self.round_lost);
        let loss_ratio = if total > 0 {
            self.round_lost as f64 / total as f64
        } else {
            0.0
        };
        if let Some(bw) = sampled_bw {
            if loss_ratio >= 0.08 && prev_max > 0.0 && bw <= prev_max * 1.05 {
                self.plateau_loss_rounds = self.plateau_loss_rounds.saturating_add(1).min(8);
            } else if loss_ratio < 0.04 || (prev_max > 0.0 && bw > prev_max * 1.08) {
                self.plateau_loss_rounds = 0;
            }
        }
        if self.persistent_cong && !self.bloated {
            self.persistent_cong = false;
            self.update_min_window();
        }
        if self.bloated || self.persistent_cong || min_r.is_zero() {
            self.bdp_floor = 0;
            if self.bloated && self.bw_max_bps > 0.0 && !min_r.is_zero() {
                let cap = (self.bw_max_bps * min_r.as_secs_f64() * 1.35)
                    .clamp(0.0, BBR_MAX_BDP_FLOOR as f64) as u64;
                self.bloat_cap = cap.max(self.min).max(16 * self.mtu as u64);
            } else {
                self.bloat_cap = u64::MAX;
            }
        } else {
            self.bloat_cap = u64::MAX;
            let gain = if self.plateau_loss_rounds >= 3 {
                1.08
            } else if self.plateau_loss_rounds >= 2 {
                1.15
            } else if self.srtt >= Duration::from_millis(150) {
                if loss_ratio <= 0.01 {
                    1.95
                } else if loss_ratio <= 0.15 {
                    2.35
                } else if loss_ratio <= 0.30 {
                    1.85
                } else {
                    1.30
                }
            } else if loss_ratio <= 0.01 {
                1.65
            } else if loss_ratio <= 0.15 {
                2.0
            } else if loss_ratio <= 0.30 {
                1.75
            } else {
                1.25
            };
            let target = self.bw_max_bps * min_r.as_secs_f64() * gain;
            self.bdp_floor = target.clamp(0.0, BBR_MAX_BDP_FLOOR as f64) as u64;
        }
        self.round_end_pn = self.max_sent_pn;
        self.round_start = Some(n);
        self.round_acked = 0;
        self.round_lost = 0;
    }
    fn on_congestion_event(&mut self, n: Instant, s: Instant, p: bool, l: u64) {
        self.b.on_congestion_event(n, s, p, l);
        self.round_lost = self.round_lost.saturating_add(l);
        if p {
            self.persistent_cong = true;
            self.bdp_floor = 0;
            self.bloat_cap = u64::MAX;
            self.bw_samples = [0.0; BBR_BW_ROUNDS];
            self.bw_max_bps = 0.0;
            self.plateau_loss_rounds = 0;
            self.update_min_window();
        }
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        let m = mtu.max(1200);
        self.mtu = m;
        self.update_min_window();
        self.b.on_mtu_update(m);
    }
    fn window(&self) -> u64 {
        self.effective_window()
    }
    fn initial_window(&self) -> u64 {
        self.b.initial_window().max(self.min)
    }
    fn metrics(&self) -> ControllerMetrics {
        let mut m = self.b.metrics();
        m.congestion_window = self.effective_window();
        m
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}
impl ControllerFactory for QuicBbrFactory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        let m = mtu.max(1200);
        Box::new(QuicBbrController {
            b: Bbr::new(self.0.clone(), m),
            mtu: m,
            min: 32 * m as u64,
            min_rtt: Duration::ZERO,
            srtt: Duration::ZERO,
            max_sent_pn: 0,
            round_end_pn: 0,
            round_start: Some(now),
            round_acked: 0,
            round_lost: 0,
            round_idx: 0,
            bw_samples: [0.0; BBR_BW_ROUNDS],
            bw_max_bps: 0.0,
            plateau_loss_rounds: 0,
            bdp_floor: 0,
            bloat_cap: u64::MAX,
            persistent_cong: false,
            bloated: false,
        })
    }
}
struct FragEntry {
    ft: u8,
    frags: Vec<Option<Vec<u8>>>,
    addr: Option<TargetAddr>,
    ts: Instant,
    bytes: usize,
}
pub(crate) struct FragAssembler {
    map: HashMap<u16, FragEntry>,
    total: usize,
    inserts: u32,
    expired_count: u64,
    completed: [(u16, Option<Instant>); 64],
    completed_idx: usize,
}
impl Default for FragAssembler {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            total: 0,
            inserts: 0,
            expired_count: 0,
            completed: [(0, None); 64],
            completed_idx: 0,
        }
    }
}
impl FragAssembler {
    fn drop_id(&mut self, k: u16) {
        if let Some(e) = self.map.remove(&k) {
            self.total = self.total.saturating_sub(e.bytes);
            self.expired_count = self.expired_count.saturating_add(1);
        }
    }
    fn sweep_expired(&mut self, now: Instant) {
        let mut expired = 0u64;
        self.map.retain(|_, e| {
            let ok = now.saturating_duration_since(e.ts) <= secs(5);
            if !ok {
                self.total = self.total.saturating_sub(e.bytes);
                expired += 1;
            }
            ok
        });
        self.expired_count = self.expired_count.saturating_add(expired);
    }
    pub(crate) fn drain_expired(&mut self) -> u64 {
        if !self.map.is_empty() {
            self.sweep_expired(Instant::now());
        }
        std::mem::take(&mut self.expired_count)
    }
    fn evict(&mut self, keep: Option<u16>) -> bool {
        let Some(k) = self
            .map
            .iter()
            .filter(|(&k, _)| Some(k) != keep)
            .min_by_key(|(_, e)| e.ts)
            .map(|(&k, _)| k)
        else {
            return false;
        };
        self.drop_id(k);
        true
    }
    pub(crate) fn insert(
        &mut self,
        pid: u16,
        fid: usize,
        ft: u8,
        addr: Option<TargetAddr>,
        pl: &[u8],
    ) -> Option<(Vec<u8>, Option<TargetAddr>)> {
        const MAX_B: usize = 1 << 20;
        if fid >= ft as usize || pl.len() > MAX_B {
            return None;
        }
        let mut now_opt = None;
        let get_now = |slot: &mut Option<Instant>| *slot.get_or_insert_with(Instant::now);
        for &(cpid, ts) in &self.completed {
            if cpid == pid
                && ts.is_some_and(|t| get_now(&mut now_opt).saturating_duration_since(t) <= secs(5))
            {
                return None;
            }
        }
        self.inserts = self.inserts.wrapping_add(1);
        if !self.map.is_empty() && (self.map.len() > 16 || (self.inserts & 31) == 0) {
            let now = get_now(&mut now_opt);
            self.sweep_expired(now);
        }
        if let Some(e) = self.map.get(&pid) {
            let stale =
                e.ft != ft || get_now(&mut now_opt).saturating_duration_since(e.ts) > secs(5);
            if stale {
                self.drop_id(pid);
            }
        }
        if !self.map.contains_key(&pid) {
            if self.map.len() >= 64 {
                let now = get_now(&mut now_opt);
                self.sweep_expired(now);
            }
            while self.map.len() >= 64 && self.evict(None) {}
        }
        let prev = self
            .map
            .get(&pid)
            .and_then(|e| e.frags.get(fid)?.as_ref().map(Vec::len))
            .unwrap_or(0);
        let add = pl.len().saturating_sub(prev);
        if self.total.saturating_add(add) > MAX_B {
            let now = get_now(&mut now_opt);
            self.sweep_expired(now);
            while self.total.saturating_add(add) > MAX_B {
                if !self.evict(Some(pid)) {
                    return None;
                }
            }
        }
        let e = self.map.entry(pid).or_insert_with(|| FragEntry {
            ft,
            frags: vec![None; ft as usize],
            addr: None,
            ts: get_now(&mut now_opt),
            bytes: 0,
        });
        if addr.is_some() {
            e.addr = addr;
        }
        e.frags[fid] = Some(pl.to_vec());
        e.bytes = e.bytes.saturating_sub(prev).saturating_add(pl.len());
        self.total = self.total.saturating_sub(prev).saturating_add(pl.len());
        if !e.frags.iter().all(Option::is_some) {
            return None;
        }
        let e = self.map.remove(&pid)?;
        self.total = self.total.saturating_sub(e.bytes);
        let now = get_now(&mut now_opt);
        self.completed[self.completed_idx] = (pid, Some(now));
        self.completed_idx = (self.completed_idx + 1) & 63;
        let mut out = Vec::with_capacity(e.bytes);
        for f in e.frags.into_iter().flatten() {
            out.extend_from_slice(&f);
        }
        Some((out, e.addr))
    }
}
pub(crate) fn quic_chunks<'a>(data: &'a [u8], max_p: usize, label: &str) -> Result<Vec<&'a [u8]>> {
    let ch: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(max_p).collect()
    };
    if ch.len() > 255 {
        bail!("{label} UDP > 255 fragments");
    }
    Ok(ch)
}
pub(crate) struct QuicConn<S> {
    pub _ep: Endpoint,
    pub conn: quinn::Connection,
    pub extra: S,
}
impl<S> Drop for QuicConn<S> {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"closed");
    }
}
pub(crate) struct QuicEndpointPool<S> {
    conn: ArcSwapOption<(Arc<QuicConn<S>>, u64)>,
    lock: Mutex<()>,
}
impl<S> QuicEndpointPool<S> {
    pub(crate) fn new() -> Self {
        Self {
            conn: ArcSwapOption::empty(),
            lock: Mutex::new(()),
        }
    }
    pub(crate) async fn get_live<F, Fut>(&self, dial: F) -> Result<Arc<QuicConn<S>>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<QuicConn<S>>>,
    {
        let live = || {
            self.conn
                .load_full()
                .filter(|t| {
                    t.1 == crate::dns::current_egress_generation()
                        && t.0.conn.close_reason().is_none()
                })
                .map(|t| t.0.clone())
        };
        if let Some(st) = live() {
            return Ok(st);
        }
        let _g = self.lock.lock().await;
        if let Some(st) = live() {
            return Ok(st);
        }
        let (gen, st) = (
            crate::dns::current_egress_generation(),
            Arc::new(dial().await?),
        );
        if let Some(prev) = self.conn.swap(Some(Arc::new((st.clone(), gen)))) {
            if prev.1 != gen {
                prev.0.conn.close(0u32.into(), b"egress");
            }
        }
        Ok(st)
    }
    fn invalidate(&self, st: &Arc<QuicConn<S>>) {
        let cur = self.conn.load();
        if cur.as_ref().is_some_and(|c| Arc::ptr_eq(&c.0, st)) {
            self.conn
                .compare_and_swap(&cur, None::<Arc<(Arc<QuicConn<S>>, u64)>>);
        }
        st.conn.close(0u32.into(), b"evict");
    }
    pub(crate) async fn retry_conn<T, F1, Fut1, F2, Fut2>(&self, dial: F1, op: F2) -> Result<T>
    where
        F1: Fn() -> Fut1,
        Fut1: Future<Output = Result<QuicConn<S>>>,
        F2: Fn(Arc<QuicConn<S>>) -> Fut2,
        Fut2: Future<Output = Result<T>>,
    {
        let st = self.get_live(&dial).await?;
        match op(st.clone()).await {
            Err(_) if st.conn.close_reason().is_some() => {
                self.invalidate(&st);
                op(self.get_live(dial).await?).await
            }
            res => res,
        }
    }
}
pub(crate) fn parse_salamander_pw_opt(obfs: Option<&str>, pw: Option<&str>) -> Option<Vec<u8>> {
    obfs.is_some_and(|s| s.eq_ignore_ascii_case("salamander"))
        .then(|| pw.filter(|s| !s.is_empty()).map(|s| s.as_bytes().to_vec()))
        .flatten()
}
pub(crate) fn parse_salamander_pw(cfg: &ProxyConfig) -> Option<Vec<u8>> {
    parse_salamander_pw_opt(cfg.obfs.as_deref(), cfg.obfs_password.as_deref())
}
#[allow(clippy::too_many_arguments)]
fn quic_transport(
    max_uni: u32,
    init_win: u64,
    fair: bool,
    dgram_buf: usize,
    sal_obfs: bool,
    stream_rwnd: u32,
    conn_rwnd: u32,
    send_win: u64,
) -> TransportConfig {
    let (mut tr, mut b) = (TransportConfig::default(), BbrConfig::default());
    b.initial_window(init_win);
    tr.max_idle_timeout(Some(secs(30).try_into().unwrap()));
    tr.keep_alive_interval(Some(secs(10)));
    tr.max_concurrent_bidi_streams(512u32.into());
    tr.max_concurrent_uni_streams(max_uni.into());
    tr.stream_receive_window(stream_rwnd.into());
    tr.receive_window(conn_rwnd.into());
    tr.send_window(send_win);
    tr.initial_rtt(Duration::from_millis(65));
    tr.packet_threshold(8);
    tr.time_threshold(1.25);
    tr.enable_segmentation_offload(true);
    let mut ack_cfg = quinn::AckFrequencyConfig::default();
    ack_cfg
        .ack_eliciting_threshold(7u32.into())
        .max_ack_delay(Some(Duration::from_millis(8)))
        .reordering_threshold(6u32.into());
    tr.ack_frequency_config(Some(ack_cfg));
    tr.send_fairness(fair);
    tr.datagram_receive_buffer_size(Some(dgram_buf));
    if fair {
        tr.datagram_send_buffer_size(dgram_buf);
    }
    let mut mtu_cfg = quinn::MtuDiscoveryConfig::default();
    mtu_cfg
        .black_hole_cooldown(Duration::from_secs(60))
        .minimum_change(20);
    if sal_obfs {
        mtu_cfg.upper_bound(1440);
    }
    tr.mtu_discovery_config(Some(mtu_cfg));
    tr.congestion_controller_factory(Arc::new(QuicBbrFactory(Arc::new(b))));
    tr
}
pub(crate) fn base_quic_transport(max_uni: u32) -> TransportConfig {
    quic_transport(
        max_uni,
        256 * 1024,
        false,
        2 << 20,
        false,
        8 << 20,
        32 << 20,
        16 << 20,
    )
}
pub(crate) fn halo_quic_transport(max_uni: u32, sal_obfs: bool) -> TransportConfig {
    quic_transport(
        max_uni,
        384 * 1024,
        true,
        4 << 20,
        sal_obfs,
        24 << 20,
        64 << 20,
        48 << 20,
    )
}
#[cfg_attr(not(feature = "server"), allow(dead_code))]
pub(crate) fn halo_quic_server_transport(max_uni: u32, sal_obfs: bool) -> TransportConfig {
    quic_transport(
        max_uni,
        384 * 1024,
        true,
        4 << 20,
        sal_obfs,
        24 << 20,
        64 << 20,
        64 << 20,
    )
}
pub(crate) fn apply_quic_congestion(tr: &mut TransportConfig, cc: Option<&str>) {
    match cc.unwrap_or("bbr").trim().to_ascii_lowercase().as_str() {
        "cubic" => {
            let mut c = CubicConfig::default();
            c.initial_window(256 * 1024);
            tr.congestion_controller_factory(Arc::new(c));
        }
        "new_reno" | "newreno" => {
            tr.congestion_controller_factory(Arc::new(NewRenoConfig::default()));
        }
        _ => {}
    }
}
pub(crate) fn build_quic_client_config(
    sni: &str,
    alpn: &[String],
    skip: bool,
    tr: TransportConfig,
) -> Result<quinn::ClientConfig> {
    let tls = crate::transport::tls::build_quic_rustls_client_config(&TlsOptions {
        sni: sni.into(),
        alpn: alpn.to_vec(),
        skip_cert_verify: skip,
    });
    let mut cfg = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).map_err(|e| anyhow!("QUIC TLS: {e}"))?,
    ));
    cfg.transport_config(Arc::new(tr));
    Ok(cfg)
}
pub(crate) fn mono_ms() -> u64 {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}
pub(crate) fn new_quic_client_udp(remote: SocketAddr) -> Result<std::net::UdpSocket> {
    let udp = create_std_udp_socket_for_ip(remote.is_ipv6(), remote.ip().is_loopback())?;
    crate::common::stream::tune_quic_udp_socket(&socket2::SockRef::from(&udp));
    Ok(udp)
}
pub(crate) async fn open_h3_ctrl_uni(conn: &quinn::Connection) -> Option<SendStream> {
    match conn.open_uni().await {
        Ok(mut u) => u.write_all(&[0, 4, 0]).await.is_ok().then_some(u),
        _ => None,
    }
}
async fn dial_quic_connecting(
    dns: &DnsResolver,
    core: &OutboundCore,
    sni: &str,
    cfg: quinn::ClientConfig,
    sal_pw: Option<&[u8]>,
    lbl: &str,
) -> Result<(Endpoint, quinn::Connecting)> {
    let remote = core.resolve_first(dns, lbl).await?;
    let udp = new_quic_client_udp(remote)?;
    let rt = quinn::default_runtime().ok_or_else(|| anyhow!("no quinn runtime"))?;
    let ep = if let Some(pw) = sal_pw {
        let obf = Arc::new(hysteria2::SalamanderUdpSocket::new(
            rt.wrap_udp_socket(udp)?,
            pw.to_vec(),
        ));
        Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, obf, rt)?
    } else {
        Endpoint::new(EndpointConfig::default(), None, udp, rt)?
    };
    let connecting = ep.connect_with(cfg, remote, &normalize_tls_sni(sni))?;
    Ok((ep, connecting))
}
pub(crate) async fn dial_quic_connection(
    dns: &DnsResolver,
    core: &OutboundCore,
    sni: &str,
    cfg: quinn::ClientConfig,
    sal_pw: Option<&[u8]>,
    lbl: &str,
) -> Result<(Endpoint, quinn::Connection)> {
    let (ep, connecting) = dial_quic_connecting(dns, core, sni, cfg, sal_pw, lbl).await?;
    let conn = timed(secs(10), connecting, &format!("{lbl} QUIC timeout")).await?;
    Ok((ep, conn))
}
pub(crate) async fn dial_quic_connection_0rtt(
    dns: &DnsResolver,
    core: &OutboundCore,
    sni: &str,
    cfg: quinn::ClientConfig,
    sal_pw: Option<&[u8]>,
    lbl: &str,
) -> Result<(Endpoint, quinn::Connection, Option<quinn::ZeroRttAccepted>)> {
    let (ep, connecting) = dial_quic_connecting(dns, core, sni, cfg, sal_pw, lbl).await?;
    match connecting.into_0rtt() {
        Ok((conn, accepted)) => Ok((ep, conn, Some(accepted))),
        Err(connecting) => {
            let conn = timed(secs(10), connecting, &format!("{lbl} QUIC timeout")).await?;
            Ok((ep, conn, None))
        }
    }
}
