use {
    super::packet::{build_udp_ip_packet, build_udp_ip_packets_for_mtu},
    bytes::Bytes,
    parking_lot::Mutex as SyncMutex,
    smoltcp::{
        iface::{Config as SmolConfig, Interface},
        phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken},
        time::Instant as SmolInstant,
        wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address},
    },
    std::{
        collections::VecDeque,
        io::{self, ErrorKind::BrokenPipe},
        net::SocketAddr,
        pin::Pin,
        sync::{
            atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::*},
            Arc,
        },
        task::{Context, Poll, Waker},
    },
    tokio::{
        io::{AsyncRead, AsyncWrite, ReadBuf},
        spawn,
        sync::{
            mpsc::{self, error::TrySendError},
            Notify,
        },
    },
};

pub(in crate::inbound::tun) const MAX_POOLED_CAP: usize = 16_384;
pub(in crate::inbound::tun) const RX_FLUSH: usize = 32;
const TX_REFILL: usize = 32;
pub(super) const CHAN_CAP: usize = 24;
pub(super) const STREAM_CHUNK: usize = 64 * 1024;
pub(super) const MAX_TCP_CONNS: usize = 2048;

pub(super) struct DirtyQueue {
    queued: Box<[AtomicBool; MAX_TCP_CONNS]>,
    count: AtomicUsize,
    ring: SyncMutex<Vec<usize>>,
    notify: Notify,
}
impl DirtyQueue {
    pub(super) fn new() -> Self {
        Self {
            queued: std::array::from_fn(|_| AtomicBool::new(false)).into(),
            count: AtomicUsize::new(0),
            ring: SyncMutex::new(Vec::with_capacity(64)),
            notify: Notify::new(),
        }
    }
    #[inline]
    pub(super) fn push(&self, slot_id: usize) {
        if slot_id < MAX_TCP_CONNS && !self.queued[slot_id].swap(true, SeqCst) {
            self.ring.lock().push(slot_id);
            self.count.fetch_add(1, Release);
            self.notify.notify_one();
        }
    }
    #[inline]
    pub(super) fn push_no_notify(&self, slot_id: usize) {
        if slot_id < MAX_TCP_CONNS && !self.queued[slot_id].swap(true, SeqCst) {
            self.ring.lock().push(slot_id);
            self.count.fetch_add(1, Release);
        }
    }
    pub(super) fn drain_into(&self, out: &mut Vec<usize>) {
        if self.count.load(Acquire) == 0 {
            return;
        }
        let start = out.len();
        {
            let mut q = self.ring.lock();
            if q.is_empty() {
                return;
            }
            let n = q.len();
            out.append(&mut *q);
            self.count.fetch_sub(n, Release);
        }
        for &slot_id in &out[start..] {
            self.queued[slot_id].store(false, SeqCst);
        }
    }
    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.count.load(Acquire) == 0
    }
    #[inline]
    pub(super) fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }
}
pub(super) struct DirtyDropGuard {
    pub(super) dirty: Arc<DirtyQueue>,
    pub(super) slot_id: usize,
}
impl DirtyDropGuard {
    #[inline]
    pub(super) fn mark_dirty(&self) {
        self.dirty.push(self.slot_id);
    }
}
impl Drop for DirtyDropGuard {
    fn drop(&mut self) {
        self.dirty.push(self.slot_id);
    }
}
pub struct PacketPool {
    max_cached: usize,
    bufs: SyncMutex<Vec<Vec<u8>>>,
}
impl PacketPool {
    pub fn new(max_cached: usize) -> Self {
        Self {
            max_cached,
            bufs: SyncMutex::new(Vec::with_capacity(max_cached.min(256))),
        }
    }
    pub fn pop_batch(&self, dst: &mut Vec<Vec<u8>>, count: usize) {
        let mut g = self.bufs.lock();
        let take = count.min(g.len());
        if take > 0 {
            let s = g.len() - take;
            dst.extend(g.drain(s..));
        }
    }
    pub fn push_batch(&self, src: &mut Vec<Vec<u8>>) {
        if src.is_empty() {
            return;
        }
        let mut g = self.bufs.lock();
        for mut b in src.drain(..) {
            if g.len() >= self.max_cached {
                break;
            }
            if b.capacity() <= MAX_POOLED_CAP {
                b.clear();
                g.push(b);
            }
        }
    }
    pub fn recycle_one(&self, mut buf: Vec<u8>) {
        if buf.capacity() > MAX_POOLED_CAP {
            return;
        }
        let mut g = self.bufs.lock();
        if g.len() < self.max_cached {
            buf.clear();
            g.push(buf);
        }
    }
    pub fn len(&self) -> usize {
        self.bufs.lock().len()
    }
    pub fn is_empty(&self) -> bool {
        self.bufs.lock().is_empty()
    }
}
#[cfg(windows)]
use {super::super::wintun_ffi::WintunSession, super::packet::write_udp_ip_packet_into};
#[derive(Clone)]
pub enum TunTxSink {
    Channel(mpsc::Sender<Vec<u8>>),
    #[cfg(windows)]
    Wintun(Arc<WintunSession>),
    #[cfg(windows)]
    WintunWeak(std::sync::Weak<WintunSession>),
}
impl TunTxSink {
    #[cfg(windows)]
    #[inline]
    fn with_wt<R>(&self, f: impl FnOnce(&WintunSession) -> R) -> Option<R> {
        match self {
            Self::Wintun(s) => Some(f(s)),
            Self::WintunWeak(w) => w.upgrade().map(|s| f(&s)),
            _ => None,
        }
    }
    pub fn for_detached_udp(&self) -> Self {
        match self {
            Self::Channel(tx) => Self::Channel(tx.clone()),
            #[cfg(windows)]
            Self::Wintun(s) => Self::WintunWeak(Arc::downgrade(s)),
            #[cfg(windows)]
            Self::WintunWeak(w) => Self::WintunWeak(w.clone()),
        }
    }
    #[inline]
    pub fn is_udp_active(&self) -> bool {
        #[cfg(windows)]
        {
            self.with_wt(|s| s.is_udp_active()).unwrap_or(false)
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
    #[inline]
    pub fn mark_udp_active(&self) {
        #[cfg(windows)]
        {
            self.with_wt(|s| s.mark_udp_active());
        }
    }
    pub fn send_inline_or_spawn(&self, pkt: Vec<u8>) {
        match self {
            Self::Channel(tx) => {
                if let Err(TrySendError::Full(p)) = tx.try_send(pkt) {
                    let tx = tx.clone();
                    spawn(async move {
                        let _ = tx.send(p).await;
                    });
                }
            }
            #[cfg(windows)]
            _ => {
                self.with_wt(|s| {
                    let _ = s.send_udp_packet(&pkt);
                });
            }
        }
    }
    pub fn send_udp_inline(&self, src: SocketAddr, dst: SocketAddr, payload: &[u8]) {
        match self {
            Self::Channel(_) => {
                if let Some(r) = build_udp_ip_packet(src, dst, payload) {
                    self.send_inline_or_spawn(r);
                }
            }
            #[cfg(windows)]
            _ => {
                let need = (if src.is_ipv4() { 20 } else { 40 }) + 8 + payload.len();
                if need <= 600 {
                    let mut stack = [0u8; 600];
                    if let Some(n) = write_udp_ip_packet_into(&mut stack, src, dst, payload) {
                        self.with_wt(|s| {
                            let _ = s.send_udp_packet(&stack[..n]);
                        });
                    }
                } else if let Some(r) = build_udp_ip_packet(src, dst, payload) {
                    self.with_wt(|s| {
                        let _ = s.send_udp_packet(&r);
                    });
                }
            }
        }
    }
    #[cfg_attr(not(windows), allow(clippy::ptr_arg))]
    pub async fn send_udp_one(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        #[cfg_attr(not(windows), allow(unused_variables))] scratch: &mut Vec<u8>,
    ) -> bool {
        match self {
            Self::Channel(tx) => match build_udp_ip_packet(src, dst, payload) {
                Some(r) => tx.send(r).await.is_ok(),
                None => true,
            },
            #[cfg(windows)]
            _ => {
                let need = (if src.is_ipv4() { 20 } else { 40 }) + 8 + payload.len();
                if scratch.len() < need {
                    scratch.resize(need, 0);
                }
                match write_udp_ip_packet_into(scratch, src, dst, payload) {
                    Some(n) => self
                        .with_wt(|s| s.send_udp_packet(&scratch[..n]).is_ok())
                        .unwrap_or(false),
                    None => true,
                }
            }
        }
    }
    #[cfg(windows)]
    fn try_send_wintun_fast(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
    ) -> Option<bool> {
        let need = (if src.is_ipv4() { 20 } else { 40 }) + 8 + payload.len();
        if need > 2048 || matches!(self, Self::Channel(_)) {
            return None;
        }
        let mut stack = [0u8; 2048];
        let n = write_udp_ip_packet_into(&mut stack, src, dst, payload)?;
        Some(
            self.with_wt(|s| s.send_udp_packet(&stack[..n]).is_ok())
                .unwrap_or(false),
        )
    }
    pub async fn send_udp_mtu(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        mtu: u32,
    ) -> bool {
        let hdr = if src.is_ipv4() { 20 } else { 40 };
        let lim = (mtu as usize).clamp(if src.is_ipv4() { 576 } else { 1280 }, 65535);
        if hdr + 8 + payload.len() <= lim {
            #[cfg(windows)]
            if let Some(ok) = self.try_send_wintun_fast(src, dst, payload) {
                return ok;
            }
            return match build_udp_ip_packet(src, dst, payload) {
                Some(r) => self.send_one(r).await,
                None => true,
            };
        }
        let Some(frags) = build_udp_ip_packets_for_mtu(src, dst, payload, lim) else {
            return true;
        };
        for f in frags {
            if !self.send_one(f).await {
                return false;
            }
        }
        true
    }
    pub async fn send_one(&self, pkt: Vec<u8>) -> bool {
        match self {
            Self::Channel(tx) => tx.send(pkt).await.is_ok(),
            #[cfg(windows)]
            _ => self
                .with_wt(|s| s.send_udp_packet(&pkt).is_ok())
                .unwrap_or(false),
        }
    }
}

pub(super) struct VirtualIpDevice {
    pub(super) mtu: Arc<AtomicU32>,
    pub(super) rx_q: VecDeque<(Vec<u8>, Option<usize>)>,
    pub(super) rx_polled_slots: Vec<usize>,
    pub(super) rx_rec: Vec<Vec<u8>>,
    pub(super) tx_sink: TunTxSink,
    pub(super) tx_q: VecDeque<Vec<u8>>,
    tx_pool: Option<Arc<PacketPool>>,
    pub(super) tx_free: Vec<Vec<u8>>,
    scratch: Vec<u8>,
    skip_rx_ck: bool,
}
impl VirtualIpDevice {
    pub(super) fn new(
        mtu: Arc<AtomicU32>,
        tx_sink: TunTxSink,
        pool: Option<Arc<PacketPool>>,
    ) -> Self {
        #[cfg(windows)]
        let skip = matches!(tx_sink, TunTxSink::Wintun(_) | TunTxSink::WintunWeak(_));
        #[cfg(not(windows))]
        let skip = false;
        let tx_free_cap = if !skip && pool.is_some() { 64 } else { 0 };
        Self {
            mtu,
            rx_q: VecDeque::with_capacity(512),
            rx_polled_slots: Vec::with_capacity(128),
            rx_rec: Vec::with_capacity(128),
            tx_sink,
            tx_q: VecDeque::with_capacity(if skip { 0 } else { 512 }),
            tx_pool: pool,
            tx_free: Vec::with_capacity(tx_free_cap),
            scratch: Vec::new(),
            skip_rx_ck: skip,
        }
    }
    #[inline]
    pub(super) fn flush_rec(&mut self, pool: Option<&PacketPool>) {
        if self.rx_rec.is_empty() {
            return;
        }
        match pool {
            Some(p) if self.rx_rec.len() >= RX_FLUSH => p.push_batch(&mut self.rx_rec),
            None => self.rx_rec.clear(),
            _ => {}
        }
    }
}
pub(super) struct VRx<'a>(Vec<u8>, &'a mut Vec<Vec<u8>>);
impl RxToken for VRx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(mut self, f: F) -> R {
        let r = f(&self.0);
        if self.1.len() < 128 && self.0.capacity() <= MAX_POOLED_CAP {
            self.0.clear();
            self.1.push(self.0);
        }
        r
    }
}
pub(super) struct VTx<'a> {
    sink: &'a TunTxSink,
    tx_q: &'a mut VecDeque<Vec<u8>>,
    #[cfg_attr(not(windows), allow(dead_code))]
    scratch: &'a mut Vec<u8>,
    pool: Option<&'a PacketPool>,
    free: &'a mut Vec<Vec<u8>>,
}
impl TxToken for VTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        match self.sink {
            #[cfg(windows)]
            TunTxSink::Wintun(s) => s.transmit_in_place(len, self.scratch, f),
            #[cfg(windows)]
            TunTxSink::WintunWeak(w) => match w.upgrade() {
                Some(s) => s.transmit_in_place(len, self.scratch, f),
                None => {
                    if self.scratch.len() < len {
                        self.scratch.resize(len, 0);
                    }
                    f(&mut self.scratch[..len])
                }
            },
            TunTxSink::Channel(_) => {
                let mut b = if let Some(b) = self.free.pop() {
                    b
                } else if let Some(pool) = self.pool {
                    pool.pop_batch(self.free, TX_REFILL);
                    self.free
                        .pop()
                        .unwrap_or_else(|| Vec::with_capacity(len.max(2048)))
                } else {
                    Vec::with_capacity(len)
                };
                b.clear();
                b.resize(len, 0);
                let r = f(&mut b);
                self.tx_q.push_back(b);
                r
            }
        }
    }
}
impl Device for VirtualIpDevice {
    type RxToken<'a>
        = VRx<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = VTx<'a>
    where
        Self: 'a;
    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let (pkt, slot_id) = self.rx_q.pop_front()?;
        if let Some(id) = slot_id {
            self.rx_polled_slots.push(id);
        }
        let rx = VRx(pkt, &mut self.rx_rec);
        Some((
            rx,
            VTx {
                sink: &self.tx_sink,
                tx_q: &mut self.tx_q,
                scratch: &mut self.scratch,
                pool: self.tx_pool.as_deref(),
                free: &mut self.tx_free,
            },
        ))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VTx {
            sink: &self.tx_sink,
            tx_q: &mut self.tx_q,
            scratch: &mut self.scratch,
            pool: self.tx_pool.as_deref(),
            free: &mut self.tx_free,
        })
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = (self.mtu.load(Relaxed) as usize).clamp(1280, 65535);
        if self.skip_rx_ck {
            let t = Checksum::Tx;
            (c.checksum.ipv4, c.checksum.tcp, c.checksum.udp) = (t, t, t);
        }
        c
    }
}

#[doc(hidden)]
pub struct VirtualIpDeviceProbe(VirtualIpDevice);

impl VirtualIpDeviceProbe {
    pub fn new(mtu: u32, tx_sink: TunTxSink, pool: Option<Arc<PacketPool>>) -> Self {
        Self(VirtualIpDevice::new(
            Arc::new(AtomicU32::new(mtu)),
            tx_sink,
            pool,
        ))
    }
    pub fn transmit_packet(&mut self, len: usize, f: impl FnOnce(&mut [u8])) {
        if let Some(tx) = self.0.transmit(SmolInstant::from_millis(0)) {
            tx.consume(len, f);
        }
    }
    pub fn pop_tx(&mut self) -> Option<Vec<u8>> {
        self.0.tx_q.pop_front()
    }
    pub fn local_free_len(&self) -> usize {
        self.0.tx_free.len()
    }
}
pub(super) struct ChannelStream {
    pub(super) rx: mpsc::Receiver<Bytes>,
    pub(super) rbuf: Bytes,
    pub(super) tx: mpsc::Sender<Bytes>,
    pub(super) tx_waker: Arc<SyncMutex<Option<Waker>>>,
    pub(super) fin_q: bool,
    pub(super) dirty_tx: bool,
    pub(super) last_cap: usize,
    // Declared last so `rx` and `tx` are dropped before `DirtyDropGuard` wakes the shard.
    pub(super) wake: DirtyDropGuard,
}
impl ChannelStream {
    fn poll_permit(&mut self, cx: &Context<'_>) -> Poll<Result<mpsc::Permit<'_, Bytes>, ()>> {
        for i in 0..2 {
            match self.tx.try_reserve() {
                Ok(p) => {
                    if i == 1 {
                        *self.tx_waker.lock() = None;
                    }
                    return Poll::Ready(Ok(p));
                }
                Err(TrySendError::Closed(())) => {
                    if i == 1 {
                        *self.tx_waker.lock() = None;
                    }
                    return Poll::Ready(Err(()));
                }
                Err(TrySendError::Full(())) if i == 0 => {
                    *self.tx_waker.lock() = Some(cx.waker().clone());
                    self.wake.mark_dirty();
                }
                Err(TrySendError::Full(())) => return Poll::Pending,
            }
        }
        Poll::Pending
    }
}
impl AsyncRead for ChannelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if !s.rbuf.is_empty() {
            let n = s.rbuf.len().min(buf.remaining());
            buf.put_slice(&s.rbuf.split_to(n));
            return Poll::Ready(Ok(()));
        }
        match s.rx.poll_recv(cx) {
            Poll::Ready(Some(mut c)) => {
                if !c.is_empty() {
                    let n = c.len().min(buf.remaining());
                    buf.put_slice(&c.split_to(n));
                    if !c.is_empty() {
                        s.rbuf = c;
                    }
                    if s.rx.len() >= CHAN_CAP / 2 {
                        s.wake.mark_dirty();
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}
impl AsyncWrite for ChannelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let (s, n) = (self.get_mut(), data.len().min(STREAM_CHUNK));
        let cap_before = s.tx.capacity();
        match s.poll_permit(cx) {
            Poll::Ready(Ok(p)) => p.send(Bytes::copy_from_slice(&data[..n])),
            Poll::Ready(Err(())) => return Poll::Ready(Err(BrokenPipe.into())),
            Poll::Pending => return Poll::Pending,
        }
        let cap_after = s.tx.capacity();
        if !s.dirty_tx || cap_before > s.last_cap || cap_after >= CHAN_CAP - 1 {
            s.wake.mark_dirty();
        }
        s.dirty_tx = cap_after < CHAN_CAP - 1;
        s.last_cap = cap_after;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if s.dirty_tx {
            s.dirty_tx = false;
            s.last_cap = s.tx.capacity();
            s.wake.mark_dirty();
        }
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if s.fin_q {
            return Poll::Ready(Ok(()));
        }
        match s.poll_permit(cx) {
            Poll::Ready(Ok(p)) => p.send(Bytes::new()),
            Poll::Ready(Err(())) => {}
            Poll::Pending => return Poll::Pending,
        }
        s.fin_q = true;
        s.dirty_tx = false;
        s.wake.mark_dirty();
        Poll::Ready(Ok(()))
    }
}
#[inline]
pub fn choose_tcp_buf_sizes_for_mtu(active: usize, mtu: u32) -> (usize, usize) {
    let (r, t) = match (mtu <= 2000, active) {
        (true, 0..=7) => (256, 128),
        (true, 8..=23) => (128, 64),
        (true, _) => (64, 64),
        (false, 0..=7) => (512, 256),
        (false, 8..=23) => (256, 128),
        (false, _) => (128, 64),
    };
    (r * 1024, t * 1024)
}
#[inline]
pub fn choose_tcp_buf_sizes(active: usize) -> (usize, usize) {
    choose_tcp_buf_sizes_for_mtu(active, 1500)
}

pub(super) fn build_smoltcp_iface(dev: &mut VirtualIpDevice, now: SmolInstant) -> Interface {
    let mut cfg = SmolConfig::new(HardwareAddress::Ip);
    cfg.random_seed = rand::random();
    let mut iface = Interface::new(cfg, dev, now);
    let (gw4, gw6) = (
        Ipv4Address::new(0, 0, 0, 1),
        Ipv6Address::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2),
    );
    iface.set_any_ip(true);
    iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::Ipv4(gw4), 0));
        let _ = a.push(IpCidr::new(IpAddress::Ipv6(gw6), 0));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(gw4);
    let _ = iface.routes_mut().add_default_ipv6_route(gw6);
    iface
}
pub(super) enum InboundItem {
    One(Vec<u8>),
    Many(Vec<Vec<u8>>),
}
pub(super) enum InboundRx {
    Single(mpsc::Receiver<Vec<u8>>),
    Batched(mpsc::Receiver<Vec<Vec<u8>>>),
}
impl InboundRx {
    pub(super) async fn recv(&mut self) -> Option<InboundItem> {
        match self {
            Self::Single(r) => r.recv().await.map(InboundItem::One),
            Self::Batched(r) => r.recv().await.map(InboundItem::Many),
        }
    }
    pub(super) fn try_recv(&mut self) -> Option<InboundItem> {
        match self {
            Self::Single(r) => r.try_recv().ok().map(InboundItem::One),
            Self::Batched(r) => r.try_recv().ok().map(InboundItem::Many),
        }
    }
}
