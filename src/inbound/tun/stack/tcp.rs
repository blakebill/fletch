use {
    super::{
        io::{
            build_smoltcp_iface, choose_tcp_buf_sizes_for_mtu, ChannelStream, DirtyDropGuard,
            DirtyQueue, InboundItem, InboundRx, PacketPool, TunTxSink, VirtualIpDevice, CHAN_CAP,
            MAX_TCP_CONNS, STREAM_CHUNK,
        },
        packet::{
            is_ip_fragment, is_unroutable_dst, is_unroutable_tun_src, ms, parse_ip_packet,
            parse_tcp_l4, put16, secs,
        },
        udp::{TunShared, UdpContext},
    },
    crate::{
        common::{FastBuildHasher, FastMap, Metadata, Network, TargetAddr},
        config::{normalize_tun_mtu, TunConfig},
        dns::serve_dns_stream,
        tunnel::Tunnel,
    },
    bytes::Bytes,
    parking_lot::Mutex as SyncMutex,
    smoltcp::{
        iface::{Interface, PollIngressSingleResult, SocketHandle, SocketSet},
        socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState},
        time::Instant as SmolInstant,
        wire::{IpAddress, IpListenEndpoint},
    },
    std::{
        collections::HashSet,
        io::{
            self,
            ErrorKind::{ConnectionAborted, TimedOut},
        },
        net::{
            IpAddr::{V4, V6},
            SocketAddr,
        },
        sync::{
            atomic::{AtomicU8, Ordering::*},
            Arc,
        },
        task::Waker,
        time::Instant,
    },
    tokio::{
        spawn,
        sync::mpsc::{self, error::TryRecvError},
        time::{interval, sleep_until, Instant as TInstant},
    },
    tokio_util::sync::CancellationToken,
};

type FastSet<T> = HashSet<T, FastBuildHasher>;

struct TcpBridge {
    h: SocketHandle,
    key: (SocketAddr, SocketAddr),
    to_app: Option<mpsc::Sender<Bytes>>,
    from_app: mpsc::Receiver<Bytes>,
    tx_waker: Arc<SyncMutex<Option<Waker>>>,
    pend: Bytes,
    closed: bool,
    sent: bool,
    ab: Arc<AtomicU8>,
    closing: Option<Instant>,
    created: Instant,
    expiring: bool,
}
impl Drop for TcpBridge {
    fn drop(&mut self) {
        self.to_app = None;
        self.from_app.close();
        let w = self.tx_waker.lock().take();
        if let Some(w) = w {
            w.wake();
        }
    }
}
impl TcpBridge {
    fn close_tx(&mut self, sock: &mut TcpSocket<'_>, force: bool, now: Instant) {
        self.closed = true;
        self.closing.get_or_insert(now);
        if !force && !self.sent {
            sock.abort();
        } else {
            sock.close();
        }
    }
    fn touch(&mut self, st: TcpState, now: Instant) {
        if self.closing.is_some() && st != TcpState::TimeWait {
            self.closing = Some(now);
        }
    }
}

pub async fn run_tun_stack(
    c: TunConfig,
    t: Arc<Tunnel>,
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
    sd: CancellationToken,
) {
    run_stack_loop(
        c,
        t,
        InboundRx::Single(rx),
        TunTxSink::Channel(tx),
        None,
        true,
        true,
        sd,
    )
    .await;
}
pub async fn run_tcp_shard(
    c: TunConfig,
    t: Arc<Tunnel>,
    rx: mpsc::Receiver<Vec<u8>>,
    s: TunTxSink,
    p: Arc<PacketPool>,
    sd: CancellationToken,
) {
    run_stack_loop(c, t, InboundRx::Single(rx), s, Some(p), false, false, sd).await;
}
pub async fn run_tcp_shard_batched(
    c: TunConfig,
    t: Arc<Tunnel>,
    rx: mpsc::Receiver<Vec<Vec<u8>>>,
    s: TunTxSink,
    p: Arc<PacketPool>,
    sd: CancellationToken,
) {
    run_stack_loop(c, t, InboundRx::Batched(rx), s, Some(p), false, false, sd).await;
}

struct SmolShard<'a> {
    shared: TunShared,
    udp: Option<UdpContext>,
    sd: CancellationToken,
    pool: Option<Arc<PacketPool>>,
    dev: VirtualIpDevice,
    iface: Interface,
    socks: SocketSet<'a>,
    slots: Vec<Option<TcpBridge>>,
    free_slots: Vec<usize>,
    active_conns: usize,
    keys: FastMap<(SocketAddr, SocketAddr), usize>,
    expiring_slots: FastSet<usize>,
    dirty: Arc<DirtyQueue>,
    dirty_buf: Vec<usize>,
    reap_buf: Vec<usize>,
    bridge_visits: u64,
    start: Instant,
    mtu: u32,
}
impl SmolShard<'_> {
    fn new(
        cfg: &TunConfig,
        tunnel: Arc<Tunnel>,
        sink: TunTxSink,
        pool: Option<Arc<PacketPool>>,
        udp_on: bool,
        sd: CancellationToken,
        init_mtu: u32,
    ) -> (Self, Arc<DirtyQueue>) {
        let mut dev = VirtualIpDevice::new(tunnel.tun_mtu.clone(), sink.clone(), pool.clone());
        let iface = build_smoltcp_iface(&mut dev, SmolInstant::from_millis(0));
        let dirty = Arc::new(DirtyQueue::new());
        let shard = SmolShard {
            shared: TunShared::new(cfg, tunnel, sink.clone()),
            udp: udp_on.then(|| UdpContext::new(&sink, sd.clone())),
            sd,
            pool,
            dev,
            iface,
            socks: SocketSet::new(Vec::new()),
            slots: Vec::new(),
            free_slots: Vec::new(),
            active_conns: 0,
            keys: FastMap::default(),
            expiring_slots: FastSet::default(),
            dirty: dirty.clone(),
            dirty_buf: Vec::with_capacity(64),
            reap_buf: Vec::with_capacity(64),
            bridge_visits: 0,
            start: Instant::now(),
            mtu: init_mtu,
        };
        (shard, dirty)
    }
    #[inline]
    fn smol_at(&self, now: Instant) -> SmolInstant {
        SmolInstant::from_millis(now.saturating_duration_since(self.start).as_millis() as i64)
    }
    #[inline]
    fn recycle(&self, p: Vec<u8>) {
        if let Some(ref pool) = self.pool {
            pool.recycle_one(p);
        }
    }
    #[inline]
    fn refresh_mtu(&mut self) {
        let cur = self.shared.tun.tun_mtu.load(Relaxed);
        if cur != self.mtu {
            self.mtu = cur;
            let now = self.smol_at(Instant::now());
            self.iface = build_smoltcp_iface(&mut self.dev, now);
        }
    }
    fn remove_bridge(&mut self, slot_id: usize) {
        if let Some(br) = self.slots.get_mut(slot_id).and_then(Option::take) {
            self.active_conns -= 1;
            self.keys.remove(&br.key);
            if br.expiring {
                self.expiring_slots.remove(&slot_id);
            }
            self.socks.remove(br.h);
            self.free_slots.push(slot_id);
        }
    }
    fn drain_tx(&mut self) {
        match &self.shared.sink {
            TunTxSink::Channel(tx) => {
                while let Some(p) = self.dev.tx_q.pop_front() {
                    if let Err(err) = tx.try_send(p) {
                        let dropped = match err {
                            mpsc::error::TrySendError::Full(p)
                            | mpsc::error::TrySendError::Closed(p) => p,
                        };
                        self.recycle(dropped);
                    }
                }
            }
            #[cfg(windows)]
            _ => {}
        }
    }
    fn handle_inbound(&mut self, pkt: Vec<u8>) {
        if let Some(drop_p) = self.route_inbound(pkt) {
            self.recycle(drop_p);
        }
    }
    fn route_inbound(&mut self, mut pkt: Vec<u8>) -> Option<Vec<u8>> {
        if is_ip_fragment(&pkt) {
            match self.shared.reasm.feed(&pkt) {
                Some(full) => {
                    self.recycle(pkt);
                    pkt = full;
                }
                None => return Some(pkt),
            }
        }
        let (is_v6, src_ip, dst_ip, l4_off, l4_len, (sp, dp, flags)) = {
            let Some(p) = parse_ip_packet(&pkt) else {
                return Some(pkt);
            };
            if is_unroutable_tun_src(p.src_ip) || is_unroutable_dst(p.dst_ip, self.shared.ips.bc) {
                return Some(pkt);
            }
            if p.proto == 17 {
                if let Some(ref mut udp) = self.udp {
                    udp.handle_parsed(&self.shared, &pkt, p);
                }
                return Some(pkt);
            }
            if p.proto != 6 {
                return Some(pkt);
            }
            let Some(tcp_hdr) = parse_tcp_l4(p.payload) else {
                return Some(pkt);
            };
            let l4_off = p.payload.as_ptr() as usize - pkt.as_ptr() as usize;
            (
                p.is_v6,
                p.src_ip,
                p.dst_ip,
                l4_off,
                p.payload.len(),
                tcp_hdr,
            )
        };
        let (src, dst) = ((src_ip, sp).into(), (dst_ip, dp).into());
        if self.shared.ips.is_blocked_local(dst_ip, &self.shared.tun)
            && !self.shared.hj.matches_tcp(dst)
        {
            return Some(pkt);
        }
        if is_v6 && l4_off > 40 {
            pkt.copy_within(l4_off..l4_off + l4_len, 40);
            pkt.truncate(40 + l4_len);
            put16(&mut pkt, 4, l4_len as u16);
            pkt[6] = 6;
        }
        let (is_syn, key) = ((flags & 0x17) == 0x02, (src, dst));
        if is_syn {
            if let Some(&old_slot) = self.keys.get(&key) {
                if let Some(old_br) = self.slots[old_slot].as_ref() {
                    if matches!(
                        self.socks.get::<TcpSocket>(old_br.h).state(),
                        TcpState::TimeWait | TcpState::Closed
                    ) {
                        self.remove_bridge(old_slot);
                    }
                }
            }
        }
        if let Some(&slot_id) = self.keys.get(&key) {
            self.dirty.push_no_notify(slot_id);
            self.dev.rx_q.push_back((pkt, Some(slot_id)));
            return None;
        }
        if !is_syn {
            self.dev.rx_q.push_back((pkt, None));
            return None;
        }
        if self.active_conns >= MAX_TCP_CONNS {
            return Some(pkt);
        }
        let now = self.smol_at(Instant::now());
        if !self.dev.rx_q.is_empty() {
            while !self.dev.rx_q.is_empty() {
                if matches!(
                    self.iface
                        .poll_ingress_single(now, &mut self.dev, &mut self.socks),
                    PollIngressSingleResult::None
                ) {
                    break;
                }
            }
            self.drain_tx();
            if let Some(&slot_id) = self.keys.get(&key) {
                self.dirty.push_no_notify(slot_id);
                self.dev.rx_q.push_back((pkt, Some(slot_id)));
                return None;
            }
            if self.active_conns >= MAX_TCP_CONNS {
                return Some(pkt);
            }
        }
        let (rxb, txb) =
            choose_tcp_buf_sizes_for_mtu(self.active_conns, self.shared.tun.tun_mtu.load(Relaxed));
        let mut sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; rxb]),
            TcpSocketBuffer::new(vec![0u8; txb]),
        );
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        let lip = match dst.ip() {
            V4(a) => IpAddress::Ipv4(a),
            V6(a) => IpAddress::Ipv6(a),
        };
        if sock
            .listen(IpListenEndpoint {
                addr: Some(lip),
                port: dst.port(),
            })
            .is_err()
        {
            return Some(pkt);
        }
        let h = self.socks.add(sock);
        self.dev.rx_q.push_back((pkt, None));
        let _ = self
            .iface
            .poll_ingress_single(now, &mut self.dev, &mut self.socks);
        self.drain_tx();
        if self.socks.get::<TcpSocket>(h).state() == TcpState::Listen {
            self.socks.remove(h);
            return None;
        }
        let slot_id = self.free_slots.pop().unwrap_or_else(|| {
            let id = self.slots.len();
            self.slots.push(None);
            id
        });
        let ((to_tx, to_rx), (from_tx, from_rx)) =
            (mpsc::channel(CHAN_CAP), mpsc::channel(CHAN_CAP));
        let (tx_waker, ab) = (Arc::new(SyncMutex::new(None)), Arc::new(AtomicU8::new(0)));
        let dirty = self.dirty.clone();
        self.keys.insert(key, slot_id);
        self.slots[slot_id] = Some(TcpBridge {
            h,
            key,
            to_app: Some(to_tx),
            from_app: from_rx,
            tx_waker: tx_waker.clone(),
            pend: Bytes::new(),
            closed: false,
            sent: false,
            ab: ab.clone(),
            closing: None,
            created: Instant::now(),
            expiring: true,
        });
        self.active_conns += 1;
        self.expiring_slots.insert(slot_id);
        self.dirty.push_no_notify(slot_id);
        let app = ChannelStream {
            rx: to_rx,
            rbuf: Bytes::new(),
            tx: from_tx,
            tx_waker,
            fin_q: false,
            dirty_tx: false,
            last_cap: CHAN_CAP,
            wake: DirtyDropGuard {
                dirty: dirty.clone(),
                slot_id,
            },
        };
        let (tun, sd, dns) = (
            self.shared.tun.clone(),
            self.sd.clone(),
            self.shared.hj.matches_tcp(dst),
        );
        spawn(async move {
            if dns {
                tokio::select! {
                    _ = sd.cancelled() => { ab.store(2, Release); dirty.push(slot_id); }
                    _ = serve_dns_stream(app, &tun.dns, 4096) => {}
                }
            } else {
                let meta =
                    Metadata::from_target(Network::Tcp, "tun", Some(src), TargetAddr::Ip(dst));
                tokio::select! {
                    _ = sd.cancelled() => { ab.store(2, Release); dirty.push(slot_id); }
                    res = tun.handle_tcp_stream(Box::new(app), meta) => {
                        if let Err(e) = res {
                            let imm = e
                                .downcast_ref::<io::Error>()
                                .is_some_and(|e| matches!(e.kind(), TimedOut | ConnectionAborted));
                            ab.store(if imm { 2 } else { 1 }, Release);
                            dirty.push(slot_id);
                        }
                    }
                }
            }
        });
        None
    }
    fn pump(&mut self, udp_hot: bool, sweep_expiring: bool) {
        use TcpState::*;
        let max_passes = if udp_hot { 2 } else { 8 };
        let max_in = if self.mtu > 2000 && self.active_conns >= 8 {
            12
        } else if udp_hot {
            16
        } else if self.mtu > 2000 {
            48
        } else if self.active_conns >= 8 {
            32
        } else {
            128
        };
        let max_tx = if matches!(self.shared.sink, TunTxSink::Channel(_)) {
            usize::MAX
        } else if udp_hot {
            64 * 1024
        } else if self.mtu <= 2000 {
            128 * 1024
        } else {
            512 * 1024
        };
        let mut need_sweep = sweep_expiring;
        for _ in 0..max_passes {
            let (now_i, mut prog, mut maybe_reap) = (Instant::now(), false, false);
            let (now, dur) = (self.smol_at(now_i), |t: Instant| {
                now_i.saturating_duration_since(t)
            });
            let mut polled_in = 0usize;
            for _ in 0..max_in {
                if matches!(
                    self.iface
                        .poll_ingress_single(now, &mut self.dev, &mut self.socks),
                    PollIngressSingleResult::None
                ) {
                    break;
                }
                polled_in += 1;
            }
            for slot_id in self.dev.rx_polled_slots.drain(..) {
                self.dirty.push_no_notify(slot_id);
            }
            let did_sweep = need_sweep;
            if need_sweep {
                need_sweep = false;
                for &slot_id in &self.expiring_slots {
                    self.dirty.push_no_notify(slot_id);
                }
                maybe_reap = !self.expiring_slots.is_empty();
            }
            let mut dirty_slots = std::mem::take(&mut self.dirty_buf);
            dirty_slots.clear();
            self.dirty.drain_into(&mut dirty_slots);
            if !did_sweep && polled_in == 0 && dirty_slots.is_empty() {
                self.dirty_buf = dirty_slots;
                break;
            }
            for &slot_id in &dirty_slots {
                let Some(br) = self.slots.get_mut(slot_id).and_then(Option::as_mut) else {
                    continue;
                };
                self.bridge_visits += 1;
                let mut slot_prog = false;
                let sock = self.socks.get_mut::<TcpSocket>(br.h);
                if br.to_app.as_ref().is_some_and(|tx| tx.is_closed()) {
                    br.to_app = None;
                }
                let ab = br.ab.load(Acquire);
                if ab == 2 {
                    br.pend = Bytes::new();
                    br.to_app = None;
                    br.closed = true;
                    if !br.expiring {
                        br.expiring = true;
                        self.expiring_slots.insert(slot_id);
                    }
                    maybe_reap = true;
                    if sock.state() != Closed {
                        sock.abort();
                        prog = true;
                    }
                    continue;
                }
                if ab == 1 {
                    br.to_app = None;
                    br.closed = true;
                    br.closing.get_or_insert(now_i);
                    if !br.expiring {
                        br.expiring = true;
                        self.expiring_slots.insert(slot_id);
                    }
                    maybe_reap = true;
                }
                while sock.can_recv() {
                    let Some(ref tx) = br.to_app else { break };
                    if tx.is_closed() {
                        br.to_app = None;
                        break;
                    }
                    let Ok(p) = tx.try_reserve() else { break };
                    let Ok(c) = sock.recv(|d| {
                        let n = d.len().min(STREAM_CHUNK);
                        (n, Bytes::copy_from_slice(&d[..n]))
                    }) else {
                        break;
                    };
                    if c.is_empty() {
                        break;
                    }
                    p.send(c);
                    br.touch(sock.state(), now_i);
                    slot_prog = true;
                }
                while sock.can_send() {
                    if br.pend.is_empty() {
                        if sock.send_queue() >= max_tx {
                            break;
                        }
                        match br.from_app.try_recv() {
                            Ok(b) => {
                                let w = br.tx_waker.lock().take();
                                if let Some(w) = w {
                                    w.wake();
                                }
                                if b.is_empty() {
                                    if ab == 0 {
                                        br.close_tx(sock, true, now_i);
                                        slot_prog = true;
                                    }
                                    break;
                                }
                                br.pend = b;
                            }
                            Err(TryRecvError::Empty) => break,
                            Err(TryRecvError::Disconnected) => {
                                if ab == 0 {
                                    br.close_tx(sock, false, now_i);
                                    slot_prog = true;
                                }
                                break;
                            }
                        }
                    }
                    let bud = max_tx.saturating_sub(sock.send_queue());
                    if bud == 0 {
                        break;
                    }
                    match sock.send_slice(&br.pend[..br.pend.len().min(bud)]) {
                        Ok(n) if n > 0 => {
                            br.sent = true;
                            let _ = br.pend.split_to(n);
                            br.touch(sock.state(), now_i);
                            slot_prog = true;
                        }
                        _ => break,
                    }
                }
                if ab == 1 && br.pend.is_empty() && br.from_app.is_empty() && sock.send_queue() == 0
                {
                    if sock.state() != Closed {
                        sock.abort();
                        slot_prog = true;
                    }
                    if slot_prog {
                        prog = true;
                    }
                    continue;
                }
                if ab == 0
                    && !br.closed
                    && br.pend.is_empty()
                    && br.from_app.is_closed()
                    && br.from_app.is_empty()
                {
                    br.close_tx(sock, false, now_i);
                    slot_prog = true;
                }
                let st = sock.state();
                if matches!(st, CloseWait | LastAck | Closing | TimeWait | Closed)
                    && !sock.can_recv()
                    && br.to_app.is_some()
                {
                    br.to_app = None;
                    slot_prog = true;
                }
                if ab == 0 && st == CloseWait && br.closed {
                    br.closing.get_or_insert(now_i);
                    sock.close();
                }
                let gone = (br.closed || br.from_app.is_closed()) && br.to_app.is_none();
                if matches!(st, TimeWait | FinWait1 | FinWait2 | Closing | LastAck) || gone {
                    let since = *br.closing.get_or_insert(now_i);
                    let w = if gone && br.pend.is_empty() && sock.send_queue() == 0 {
                        4
                    } else {
                        8
                    };
                    if !matches!(st, TimeWait | Closed) && dur(since) > secs(w) {
                        sock.abort();
                        slot_prog = true;
                    }
                }
                if st == SynReceived && dur(br.created) > secs(15) {
                    sock.abort();
                    slot_prog = true;
                }
                let st = sock.state();
                let should_expire = !matches!(st, Established | SynSent)
                    || br.closed
                    || br.closing.is_some()
                    || ab != 0;
                if should_expire {
                    if !br.expiring {
                        br.expiring = true;
                        self.expiring_slots.insert(slot_id);
                    }
                    maybe_reap = true;
                } else if br.expiring {
                    br.expiring = false;
                    self.expiring_slots.remove(&slot_id);
                }
                if slot_prog {
                    prog = true;
                    let has_pending_io = !br.pend.is_empty()
                        || !br.from_app.is_empty()
                        || (sock.can_recv() && br.to_app.is_some());
                    if has_pending_io {
                        self.dirty.push_no_notify(slot_id);
                    }
                }
            }
            self.dirty_buf = dirty_slots;
            let _ = self.iface.poll_egress(now, &mut self.dev, &mut self.socks);
            self.drain_tx();
            if maybe_reap && !self.expiring_slots.is_empty() {
                let mut reap_slots = std::mem::take(&mut self.reap_buf);
                reap_slots.clear();
                reap_slots.extend(self.expiring_slots.iter().copied());
                for &slot_id in &reap_slots {
                    let Some(br) = self.slots.get(slot_id).and_then(Option::as_ref) else {
                        self.expiring_slots.remove(&slot_id);
                        continue;
                    };
                    let sock = self.socks.get::<TcpSocket>(br.h);
                    let st = sock.state();
                    let tw = st == TimeWait && br.closing.is_some_and(|t| dur(t) > secs(2));
                    if st == Listen || tw || (st == Closed && sock.remote_endpoint().is_none()) {
                        self.remove_bridge(slot_id);
                        prog = true;
                    } else if st == Closed {
                        self.dirty.push_no_notify(slot_id);
                        prog = true;
                    }
                }
                self.reap_buf = reap_slots;
            }
            if self.dev.rx_q.is_empty() && !prog && self.dirty.is_empty() {
                break;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_stack_loop(
    cfg: TunConfig,
    tunnel: Arc<Tunnel>,
    mut rx: InboundRx,
    sink: TunTxSink,
    pool: Option<Arc<PacketPool>>,
    udp_on: bool,
    exclusive: bool,
    sd: CancellationToken,
) {
    let init_mtu = if exclusive {
        let m = normalize_tun_mtu(cfg.mtu);
        tunnel.tun_mtu.store(m, Release);
        tunnel.config.write().tun.mtu = m;
        m
    } else {
        tunnel.tun_mtu.load(Acquire)
    };
    let (mut shard, dirty) = SmolShard::new(
        &cfg,
        tunnel.clone(),
        sink,
        pool,
        udp_on,
        sd.clone(),
        init_mtu,
    );
    let (wtx, mut wrx) = mpsc::unbounded_channel::<()>();
    if exclusive {
        tunnel.set_tun_stack_waker(Some(wtx));
    } else {
        tunnel.add_tun_stack_waker(wtx);
    }
    let (mut tick, mut busy, mut dl) = (interval(secs(10)), 0u32, TInstant::now() + ms(50));
    let poll_sleep = sleep_until(dl);
    tokio::pin!(poll_sleep);
    loop {
        shard.refresh_mtu();
        let mut woke_idle = false;
        let mut sweep_expiring = false;
        if shard.dev.rx_q.is_empty() && shard.dirty.is_empty() {
            let idle_ms = if shard.active_conns == 0 { 1000 } else { 50 };
            let next_ms = shard
                .iface
                .poll_delay(shard.smol_at(Instant::now()), &shard.socks)
                .map(|d| d.total_millis().clamp(1, idle_ms))
                .unwrap_or(idle_ms);
            let now_t = TInstant::now();
            let target = now_t + ms(next_ms);
            if target < dl || dl <= now_t {
                dl = target;
                poll_sleep.as_mut().reset(dl);
            }
            let udp_sweep = shard.udp.as_ref().map(|u| u.sweep.clone());
            tokio::select! { biased;
            _ = sd.cancelled() => break,
            _ = async {
                match udp_sweep {
                    Some(ref s) => s.notified().await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                if let Some(ref mut u) = shard.udp {
                    u.sweep_dead();
                }
                continue;
            }
            batch = rx.recv() => { let Some(first) = batch else { break }; shard.refresh_mtu();
                let mut n = 0usize;
                match first {
                    InboundItem::One(p) => { shard.handle_inbound(p); n += 1; }
                    InboundItem::Many(v) => for p in v { shard.handle_inbound(p); n += 1; }
                }
                let max_d = if shard.shared.sink.is_udp_active() { 12 } else { 128 };
                while n < max_d { let Some(b) = rx.try_recv() else { break };
                    match b {
                        InboundItem::One(p) => { shard.handle_inbound(p); n += 1; }
                        InboundItem::Many(v) => for p in v { shard.handle_inbound(p); n += 1; }
                    } } }
            _ = dirty.notified() => {}
            Some(_) = wrx.recv() => { while wrx.try_recv().is_ok() {} sweep_expiring = true; }
            _ = &mut poll_sleep => { dl = TInstant::now(); woke_idle = true; sweep_expiring = true; }
            _ = tick.tick() => { woke_idle = true; sweep_expiring = true;
                if let Some(ref mut u) = shard.udp {
                    u.gc(&mut shard.shared, 60_000);
                } else {
                    shard.shared.reasm.sweep_expired();
                }
                if let Some(ref p) = shard.pool { p.push_batch(&mut shard.dev.rx_rec); } } }
        } else if sd.is_cancelled() {
            break;
        }
        shard.refresh_mtu();
        let udp_hot = shard.shared.sink.is_udp_active();
        shard.pump(udp_hot, sweep_expiring);
        shard.dev.flush_rec(shard.pool.as_deref());
        if woke_idle {
            busy = 0;
        } else {
            busy += 1;
            let lim = if udp_hot || shard.shared.sink.is_udp_active() {
                1
            } else {
                12
            };
            if busy >= lim {
                busy = 0;
                tokio::task::yield_now().await;
            }
        }
    }
    if let Some(ref p) = shard.pool {
        p.push_batch(&mut shard.dev.rx_rec);
        p.push_batch(&mut shard.dev.tx_free);
    }
    if exclusive {
        tunnel.set_tun_stack_waker(None);
    }
}

#[doc(hidden)]
pub struct SmolShardProbe(SmolShard<'static>);

impl SmolShardProbe {
    pub fn new(
        cfg: &TunConfig,
        tunnel: Arc<Tunnel>,
    ) -> (Self, mpsc::Receiver<Vec<u8>>, CancellationToken) {
        Self::new_with_pool(cfg, tunnel, 4096, None)
    }
    pub fn new_with_pool(
        cfg: &TunConfig,
        tunnel: Arc<Tunnel>,
        tx_chan_cap: usize,
        pool: Option<Arc<PacketPool>>,
    ) -> (Self, mpsc::Receiver<Vec<u8>>, CancellationToken) {
        let mtu = normalize_tun_mtu(cfg.mtu);
        tunnel.tun_mtu.store(mtu, Release);
        let (out_tx, out_rx) = mpsc::channel(tx_chan_cap);
        let sd = CancellationToken::new();
        let (shard, _) = SmolShard::new(
            cfg,
            tunnel,
            TunTxSink::Channel(out_tx),
            pool,
            false,
            sd.clone(),
            mtu,
        );
        (Self(shard), out_rx, sd)
    }
    pub fn push_tx_packet_and_drain(&mut self, pkt: Vec<u8>) {
        self.0.dev.tx_q.push_back(pkt);
        self.0.drain_tx();
    }
    pub fn smol_now(&self) -> SmolInstant {
        self.0.smol_at(Instant::now())
    }
    pub fn feed_inbound(&mut self, pkt: Vec<u8>) {
        self.0.handle_inbound(pkt);
    }
    pub fn pump(&mut self, sweep_expiring: bool) {
        self.0.pump(false, sweep_expiring);
    }
    pub fn rx_queue_is_empty(&self) -> bool {
        self.0.dev.rx_q.is_empty()
    }
    pub fn active_conns(&self) -> usize {
        self.0.active_conns
    }
    pub fn expiring_is_empty(&self) -> bool {
        self.0.expiring_slots.is_empty()
    }
    pub fn is_expiring(&self, key: (SocketAddr, SocketAddr)) -> bool {
        self.0
            .keys
            .get(&key)
            .is_some_and(|s| self.0.expiring_slots.contains(s))
    }
    pub fn contains_key(&self, key: (SocketAddr, SocketAddr)) -> bool {
        self.0.keys.contains_key(&key)
    }
    pub fn tcp_state(&self, key: (SocketAddr, SocketAddr)) -> Option<TcpState> {
        self.0
            .keys
            .get(&key)
            .and_then(|&s| self.0.slots[s].as_ref())
            .map(|b| self.0.socks.get::<TcpSocket>(b.h).state())
    }
    pub fn take_bridge_visits(&mut self) -> u64 {
        std::mem::replace(&mut self.0.bridge_visits, 0)
    }
    pub fn force_abort(&self, key: (SocketAddr, SocketAddr)) {
        if let Some(&slot) = self.0.keys.get(&key) {
            if let Some(br) = self.0.slots[slot].as_ref() {
                br.ab.store(2, Release);
                self.0.dirty.push(slot);
            }
        }
    }
    pub fn backdate_created(&mut self, key: (SocketAddr, SocketAddr), ago: std::time::Duration) {
        if let Some(&slot) = self.0.keys.get(&key) {
            if let Some(br) = self.0.slots[slot].as_mut() {
                br.created = Instant::now() - ago;
            }
        }
    }
    pub fn backdate_closing(&mut self, key: (SocketAddr, SocketAddr), ago: std::time::Duration) {
        if let Some(&slot) = self.0.keys.get(&key) {
            if let Some(br) = self.0.slots[slot].as_mut() {
                br.closing = Some(Instant::now() - ago);
            }
        }
    }
}
