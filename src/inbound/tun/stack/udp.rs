use {
    super::{
        frag::IpFragReassembler,
        io::{PacketPool, TunTxSink, MAX_POOLED_CAP, RX_FLUSH},
        packet::{
            be16, build_icmp_port_unreachable_packet, build_udp_ip_packet, is_ip_fragment,
            is_unroutable_dst, is_unroutable_tun_src, parse_ip_packet, parse_tun_self_ips, secs,
            stack_mono_ms, DnsHijackMatcher, ParsedIpPacket, TunSelfIps,
        },
    },
    crate::{
        common::{FastMap, Metadata, Network, TargetAddr},
        config::TunConfig,
        inbound::{FakeRev, FastDispatchOutcome, PreRoutedUdp, UdpRelayPool, UdpRelayPoolHandle},
        proxy::outbound::direct::UdpRejectedActive,
        tunnel::Tunnel,
    },
    parking_lot::RwLock,
    std::{
        net::{IpAddr, SocketAddr},
        sync::{
            atomic::{AtomicU64, Ordering::*},
            Arc,
        },
    },
    tokio::{
        spawn,
        sync::{mpsc, Notify, Semaphore},
        time::interval,
    },
    tokio_util::sync::CancellationToken,
};

const MAX_UDP_SESS: usize = 2048;
struct UdpNatEntry {
    pool: UdpRelayPool,
    fake: Arc<RwLock<FakeRev>>,
    last_active_ms: Arc<AtomicU64>,
    last_dst: Option<SocketAddr>,
    last_dst_ip: Arc<RwLock<IpAddr>>,
}
pub(super) struct TunShared {
    pub(super) hj: DnsHijackMatcher,
    pub(super) ips: TunSelfIps,
    pub(super) tun: Arc<Tunnel>,
    pub(super) sink: TunTxSink,
    pub(super) reasm: IpFragReassembler,
}
impl TunShared {
    pub(super) fn new(cfg: &TunConfig, tun: Arc<Tunnel>, sink: TunTxSink) -> Self {
        Self {
            hj: DnsHijackMatcher::from_tun_config(cfg, !cfg.inet6_address.is_empty()),
            ips: parse_tun_self_ips(cfg),
            tun,
            sink,
            reasm: IpFragReassembler::default(),
        }
    }
}
pub(super) struct UdpContext {
    sem: Arc<Semaphore>,
    detached_sink: TunTxSink,
    sd: CancellationToken,
    pub(super) sweep: Arc<Notify>,
    nat: FastMap<SocketAddr, UdpNatEntry>,
}
impl UdpContext {
    pub(super) fn new(sink: &TunTxSink, sd: CancellationToken) -> Self {
        Self {
            sem: Arc::new(Semaphore::new(256)),
            detached_sink: sink.for_detached_udp(),
            sd,
            sweep: Arc::new(Notify::new()),
            nat: FastMap::default(),
        }
    }
    pub(super) fn sweep_dead(&mut self) {
        for v in self.nat.values() {
            v.pool.sweep_dead();
        }
    }
    pub(super) fn gc(&mut self, shared: &mut TunShared, age: u64) {
        shared.reasm.sweep_expired();
        self.sweep_dead();
        let now = stack_mono_ms();
        self.nat
            .retain(|_, v| now.saturating_sub(v.last_active_ms.load(Relaxed)) < age);
    }
    fn handle_raw(&mut self, shared: &mut TunShared, pkt: &[u8]) {
        if is_ip_fragment(pkt) {
            if let Some(full) = shared.reasm.feed(pkt) {
                self.handle_raw_unfrag(shared, &full);
            }
            return;
        }
        self.handle_raw_unfrag(shared, pkt);
    }
    fn handle_raw_unfrag(&mut self, shared: &TunShared, pkt: &[u8]) {
        if let Some(p) = parse_ip_packet(pkt) {
            if p.proto == 17
                && !is_unroutable_tun_src(p.src_ip)
                && !is_unroutable_dst(p.dst_ip, shared.ips.bc)
            {
                self.handle_parsed(shared, pkt, p);
            }
        }
    }
    pub(super) fn handle_parsed(&mut self, shared: &TunShared, raw: &[u8], p: ParsedIpPacket<'_>) {
        if p.payload.len() < 8 {
            return;
        }
        let (sp, dp, ulen) = (
            be16(p.payload, 0),
            be16(p.payload, 2),
            be16(p.payload, 4) as usize,
        );
        if sp == 0 || dp == 0 || ulen < 8 || p.payload.len() < ulen {
            return;
        }
        let (payload, src, dst) = (
            &p.payload[8..ulen],
            (p.src_ip, sp).into(),
            (p.dst_ip, dp).into(),
        );
        if shared.hj.matches_udp(dst) {
            let mut out = [0u8; 512];
            if let Some(n) = shared.tun.dns.try_handle_dns_wire_fast(payload, &mut out) {
                shared.sink.send_udp_inline(dst, src, &out[..n]);
                return;
            }
            let Ok(permit) = self.sem.clone().try_acquire_owned() else {
                return;
            };
            let (data, tun, sink, sd) = (
                payload.to_vec(),
                shared.tun.clone(),
                self.detached_sink.clone(),
                self.sd.clone(),
            );
            spawn(async move {
                let _p = permit;
                tokio::select! {
                    _ = sd.cancelled() => {}
                    res = tun.dns.handle_dns_packet(&data) => {
                        if let Ok(resp) = res {
                            let _ = sink
                                .send_udp_mtu(dst, src, &resp, tun.tun_mtu.load(Relaxed))
                                .await;
                        }
                    }
                }
            });
            return;
        }
        if shared.ips.is_blocked_local(p.dst_ip, &shared.tun) {
            return;
        }
        let now = stack_mono_ms();
        if !self.nat.contains_key(&src) {
            if self.nat.len() >= MAX_UDP_SESS {
                self.sweep_dead();
                let gc_now = stack_mono_ms();
                self.nat
                    .retain(|_, v| gc_now.saturating_sub(v.last_active_ms.load(Relaxed)) < 15_000);
                if self.nat.len() >= MAX_UDP_SESS {
                    if let Some(old) = self
                        .nat
                        .iter()
                        .min_by_key(|(_, v)| v.last_active_ms.load(Relaxed))
                        .map(|(k, _)| *k)
                    {
                        self.nat.remove(&old);
                    }
                }
            }
            self.nat.insert(
                src,
                UdpNatEntry {
                    pool: UdpRelayPool::new(shared.tun.clone(), self.sd.child_token()),
                    fake: Arc::new(RwLock::new(FakeRev::default())),
                    last_active_ms: Arc::new(AtomicU64::new(now)),
                    last_dst: None,
                    last_dst_ip: Arc::new(RwLock::new(dst.ip())),
                },
            );
        }
        let entry = self.nat.get_mut(&src).unwrap();
        entry.last_active_ms.store(now, Relaxed);
        let quote = if entry.last_dst != Some(dst) {
            entry.last_dst = Some(dst);
            Some(raw[..raw.len().min(1280)].to_vec())
        } else {
            None
        };
        *entry.last_dst_ip.write() = dst.ip();
        let raw_key = TargetAddr::Ip(dst);
        let sink_act = self.detached_sink.clone();
        let active_ms = entry.last_active_ms.clone();
        let outcome = entry.pool.try_dispatch_fast(
            &raw_key,
            payload,
            Some(&entry.fake),
            false,
            || Metadata::from_target(Network::Udp, "tun", Some(src), TargetAddr::Ip(dst)),
            move || {
                sink_act.mark_udp_active();
                active_ms.store(stack_mono_ms(), Relaxed);
            },
        );
        if let FastDispatchOutcome::NeedDial(pre) = outcome {
            let data = payload.to_vec();
            let pkt_len = data.len();
            entry.pool.run_or_enqueue_slow(
                raw_key,
                pkt_len,
                tun_dial_and_send_udp(
                    entry.pool.handle(),
                    src,
                    dst,
                    data,
                    quote,
                    pre,
                    self.detached_sink.clone(),
                    entry.fake.clone(),
                    entry.last_active_ms.clone(),
                    self.sweep.clone(),
                    entry.last_dst_ip.clone(),
                ),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn tun_dial_and_send_udp(
    ph: UdpRelayPoolHandle,
    src: SocketAddr,
    dst: SocketAddr,
    data: Vec<u8>,
    quote: Option<Vec<u8>>,
    pre_routed: Option<Box<PreRoutedUdp>>,
    sk: TunTxSink,
    fk: Arc<RwLock<FakeRev>>,
    active_ms: Arc<AtomicU64>,
    sw: Arc<Notify>,
    fb_ip: Arc<RwLock<IpAddr>>,
) {
    let raw_target = TargetAddr::Ip(dst);
    let Some(pre) = ph
        .resolve_pre_routed(pre_routed, &raw_target, &data, Some(&fk), false, || {
            Metadata::from_target(Network::Udp, "tun", Some(src), raw_target.clone())
        })
        .await
    else {
        return;
    };
    let (sk_rx, fk_rx, active_rx, mtu_rx, fb_rx, ret_mode) = (
        sk.clone(),
        fk.clone(),
        active_ms.clone(),
        ph.tun().tun_mtu.clone(),
        fb_ip.clone(),
        pre.ret_mode.clone(),
    );
    let dialed = match ph
        .get_or_dial(
            pre.slot_key.clone(),
            pre.ob.clone(),
            pre.rt.clone(),
            pre.rp.clone(),
            pre.route_gen,
            &pre.meta,
            Some(sw),
            move |rsrc, payload| {
                let (sk, fk, active_ms, mtu, fb_ip, ret_mode) = (
                    sk_rx.clone(),
                    fk_rx.clone(),
                    active_rx.clone(),
                    mtu_rx.clone(),
                    fb_rx.clone(),
                    ret_mode.clone(),
                );
                async move {
                    let fb = *fb_ip.read();
                    let Some(from_sa) =
                        FakeRev::resolve_tun_src_with_lock(&fk, rsrc, &ret_mode, src.is_ipv6(), fb)
                    else {
                        return true;
                    };
                    sk.mark_udp_active();
                    active_ms.store(stack_mono_ms(), Relaxed);
                    sk.send_udp_mtu(from_sa, src, &payload, mtu.load(Relaxed))
                        .await
                }
            },
        )
        .await
    {
        Ok(Some(v)) => v,
        Ok(None) => return,
        Err(err) => {
            if err.downcast_ref::<UdpRejectedActive>().is_some() {
                let raw_q = quote.or_else(|| build_udp_ip_packet(src, dst, &data));
                if let Some(ic) = raw_q
                    .as_deref()
                    .and_then(build_icmp_port_unreachable_packet)
                {
                    let _ = sk.send_one(ic).await;
                }
            }
            return;
        }
    };
    let (ob_name, relay, act) = dialed;
    sk.mark_udp_active();
    active_ms.store(stack_mono_ms(), Relaxed);
    if ph
        .send_payload(&ob_name, &relay, &act, &pre.meta.target_addr(), &data)
        .await
        .is_ok()
    {
        ph.record_fake_post_send(&pre, &fk);
    }
}

pub async fn run_udp_worker(
    cfg: TunConfig,
    tunnel: Arc<Tunnel>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    tx_sink: TunTxSink,
    rx_pool: Arc<PacketPool>,
    sd: CancellationToken,
) {
    let (mut shared, mut ctx, mut tick, mut st) = (
        TunShared::new(&cfg, tunnel, tx_sink.clone()),
        UdpContext::new(&tx_sink, sd.clone()),
        interval(secs(10)),
        Vec::with_capacity(64),
    );
    let handle = |p: Vec<u8>, sh: &mut TunShared, c: &mut UdpContext, st: &mut Vec<Vec<u8>>| {
        c.handle_raw(sh, &p);
        if st.len() < 64 && p.capacity() <= MAX_POOLED_CAP {
            st.push(p);
        }
    };
    loop {
        let sweep = ctx.sweep.clone();
        tokio::select! { biased; _ = sd.cancelled() => break,
        _ = sweep.notified() => ctx.sweep_dead(),
        p = rx.recv() => { let Some(pkt) = p else { break }; handle(pkt, &mut shared, &mut ctx, &mut st);
            for _ in 0..256 {
                match rx.try_recv() { Ok(m) => handle(m, &mut shared, &mut ctx, &mut st), Err(_) => break } }
            if st.len() >= RX_FLUSH { rx_pool.push_batch(&mut st); } }
        _ = tick.tick() => { ctx.gc(&mut shared, 60_000); rx_pool.push_batch(&mut st); } }
    }
    rx_pool.push_batch(&mut st);
}
