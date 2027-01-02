use super::{copy_out, prelude::ext::*, quic_bbr::QuicBbrFactory, OutboundCore};
use crate::transport::tls::{normalize_tls_sni, TlsOptions};
use arc_swap::ArcSwapOption;
use blake2::{Blake2b, Digest};
use quinn::{
    crypto::rustls::QuicClientConfig,
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, Endpoint, EndpointConfig, RecvStream, SendStream, TransportConfig, UdpPoller,
};
use quinn_proto::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
use std::{
    collections::HashMap,
    future::Future,
    io::{self, IoSliceMut},
    sync::Arc,
    time::Instant,
};
use tokio::sync::Mutex;

type Blake2b256 = Blake2b<blake2::digest::consts::U32>;
#[inline]
fn sal_key(pw: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut h = Blake2b256::new();
    h.update(pw);
    h.update(salt);
    h.finalize().into()
}
#[inline]
fn xor_key32(data: &mut [u8], key: &[u8; 32]) {
    let ks = [0, 8, 16, 24].map(|o| u64::from_ne_bytes(arr(&key[o..])));
    let (chunks, rem) = data.as_chunks_mut::<32>();
    for c in chunks {
        for (i, &k) in ks.iter().enumerate() {
            let o = i * 8;
            let v = u64::from_ne_bytes(arr(&c[o..])) ^ k;
            c[o..o + 8].copy_from_slice(&v.to_ne_bytes());
        }
    }
    for (b, &kb) in rem.iter_mut().zip(key) {
        *b ^= kb;
    }
}
#[inline]
fn obf_into(pw: &[u8], payload: &[u8], dst: &mut [u8]) {
    rand_bytes(&mut dst[..8]);
    let k = sal_key(pw, &dst[..8]);
    dst[8..].copy_from_slice(payload);
    xor_key32(&mut dst[8..], &k);
}
/// Retained per-thread capacity for the Salamander TX scratch buffer (a 10-segment GSO
/// batch at MTU ~1500 needs ~15 KiB; anything far larger is released after use).
const SAL_TX_KEEP_CAP: usize = 256 * 1024;
thread_local! {
    static SAL_TX_BUF: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}
#[derive(Debug)]
pub struct SalamanderUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    password: Vec<u8>,
}
impl SalamanderUdpSocket {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, password: Vec<u8>) -> Self {
        Self { inner, password }
    }
}
impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        let seg_sz = t.segment_size.filter(|&s| s > 0 && t.contents.len() > s);
        let num_segs = seg_sz.map_or(1, |s| t.contents.len().div_ceil(s));
        let tot = t.contents.len() + num_segs * 8;
        // Reused per-thread scratch: no per-datagram heap allocation or zero-fill (every
        // byte of `obf` is overwritten by `obf_into`, so only growth zero-fills).
        SAL_TX_BUF.with_borrow_mut(|buf| {
            if buf.len() < tot {
                buf.resize(tot, 0);
            }
            let obf = &mut buf[..tot];
            match seg_sz {
                Some(s) => {
                    let mut off = 0usize;
                    for seg in t.contents.chunks(s) {
                        let out_len = seg.len() + 8;
                        obf_into(&self.password, seg, &mut obf[off..off + out_len]);
                        off += out_len;
                    }
                }
                None => obf_into(&self.password, t.contents, obf),
            }
            let res = self.inner.try_send(&Transmit {
                destination: t.destination,
                ecn: t.ecn,
                contents: obf,
                segment_size: seg_sz.map(|s| s + 8),
                src_ip: t.src_ip,
            });
            if buf.len() > SAL_TX_KEEP_CAP {
                *buf = Vec::new();
            }
            res
        })
    }
    fn poll_recv(
        &self,
        cx: &mut Ctx<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> P<usize> {
        loop {
            let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
            let mut widx = 0usize;
            for i in 0..count {
                let len = meta[i].len;
                if len <= 8 {
                    continue;
                }
                let stride = if meta[i].stride > 0 && meta[i].stride < len {
                    meta[i].stride
                } else {
                    len
                };
                let (mut off, mut ss, mut ok, segs) = (0usize, 0usize, true, len.div_ceil(stride));
                let sl = &mut bufs[i][..len];
                for seg in 0..segs {
                    let (s, e) = (seg * stride, ((seg + 1) * stride).min(len));
                    if e - s <= 8 {
                        ok = false;
                        break;
                    }
                    let (key, plen) = (sal_key(&self.password, &sl[s..s + 8]), e - s - 8);
                    if seg == 0 {
                        ss = plen;
                    } else if (seg + 1 < segs && plen != ss) || plen > ss {
                        ok = false;
                        break;
                    }
                    sl.copy_within(s + 8..e, off);
                    xor_key32(&mut sl[off..off + plen], &key);
                    off += plen;
                }
                if !ok || off == 0 {
                    continue;
                }
                let fl = if widx != i {
                    let (l, r) = bufs.split_at_mut(i);
                    copy_out(&r[0][..off], &mut l[widx])
                } else {
                    off
                };
                let mut m = meta[i];
                m.len = fl;
                m.stride = ss.min(fl).max(1);
                meta[widx] = m;
                widx += 1;
            }
            if widx > 0 {
                return Ready(Ok(widx));
            }
            if count == 0 {
                return Pending;
            }
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        true
    }
}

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
pub enum QuicChunks<'a> {
    Single(Option<&'a [u8]>),
    Many(std::slice::Chunks<'a, u8>),
}
impl<'a> Iterator for QuicChunks<'a> {
    type Item = &'a [u8];

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Single(slot) => slot.take(),
            Self::Many(chunks) => chunks.next(),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Single(slot) => {
                let n = usize::from(slot.is_some());
                (n, Some(n))
            }
            Self::Many(chunks) => chunks.size_hint(),
        }
    }
}
impl ExactSizeIterator for QuicChunks<'_> {}
pub fn quic_chunks<'a>(data: &'a [u8], max_p: usize, label: &str) -> Result<(u8, QuicChunks<'a>)> {
    if data.len() <= max_p {
        return Ok((1, QuicChunks::Single(Some(data))));
    }
    let chunks = data.chunks(max_p);
    let fc = chunks.len();
    if fc > 255 {
        bail!("{label} UDP > 255 fragments");
    }
    Ok((fc as u8, QuicChunks::Many(chunks)))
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
    egress: Arc<crate::egress::EgressContext>,
}
impl<S> QuicEndpointPool<S> {
    pub(crate) fn new_with_egress(egress: Arc<crate::egress::EgressContext>) -> Self {
        Self {
            conn: ArcSwapOption::empty(),
            lock: Mutex::new(()),
            egress,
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
                .filter(|t| t.1 == self.egress.generation() && t.0.conn.close_reason().is_none())
                .map(|t| t.0.clone())
        };
        if let Some(st) = live() {
            return Ok(st);
        }
        let _g = self.lock.lock().await;
        if let Some(st) = live() {
            return Ok(st);
        }
        let (gen, st) = (self.egress.generation(), Arc::new(dial().await?));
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

pub(crate) fn new_quic_client_udp_with_egress(
    egress: &crate::egress::EgressContext,
    remote: SocketAddr,
) -> Result<std::net::UdpSocket> {
    let udp = egress.create_std_udp_socket_for_ip(remote.is_ipv6(), remote.ip().is_loopback())?;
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
    let udp = new_quic_client_udp_with_egress(dns.egress(), remote)?;
    let rt = quinn::default_runtime().ok_or_else(|| anyhow!("no quinn runtime"))?;
    let ep = if let Some(pw) = sal_pw {
        let obf = Arc::new(SalamanderUdpSocket::new(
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
