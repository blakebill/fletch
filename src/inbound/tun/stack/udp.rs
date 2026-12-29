use {
    super::{
        frag::IpFragReassembler,
        io::{PacketPool, TunTxSink, MAX_POOLED_CAP, RX_FLUSH},
        packet::{
            be16, build_icmp_port_unreachable_packet, build_udp_ip_packet, is_ip_fragment,
            is_unroutable_dst, is_unroutable_tun_src, parse_ip_packet, parse_tun_self_ips, secs,
            DnsHijackMatcher, ParsedIpPacket, TunSelfIps,
        },
    },
    crate::{
        common::{Metadata, Network, TargetAddr},
        config::TunConfig,
        inbound::{UdpNatBackend, UdpNatTable},
        proxy::outbound::direct::UdpRejectedActive,
        tunnel::Tunnel,
    },
    std::{
        net::SocketAddr,
        sync::{atomic::Ordering::*, Arc},
    },
    tokio::{
        spawn,
        sync::{mpsc, Notify, Semaphore},
        time::interval,
    },
    tokio_util::sync::CancellationToken,
};

#[derive(Clone)]
struct TunUdpBackend {
    detached_sink: TunTxSink,
}

impl TunUdpBackend {
    fn new(detached_sink: TunTxSink) -> Self {
        Self { detached_sink }
    }
}

impl UdpNatBackend for TunUdpBackend {
    type SessionExtra = Option<SocketAddr>;
    type DialContext = Option<Vec<u8>>;

    fn make_meta(&self, peer: SocketAddr, dst: SocketAddr) -> Metadata {
        Metadata::from_target(Network::Udp, "tun", Some(peer), TargetAddr::Ip(dst))
    }

    fn prepare_session(
        &self,
        last_dst: &mut Self::SessionExtra,
        dst: SocketAddr,
        raw_packet: &[u8],
    ) -> Self::DialContext {
        if *last_dst != Some(dst) {
            *last_dst = Some(dst);
            Some(raw_packet[..raw_packet.len().min(1280)].to_vec())
        } else {
            None
        }
    }

    fn on_activity(&self) {
        self.detached_sink.mark_udp_active();
    }

    async fn send_reply(
        &self,
        tun: &Tunnel,
        from_sa: SocketAddr,
        peer: SocketAddr,
        payload: &[u8],
    ) -> bool {
        self.detached_sink
            .send_udp_mtu(from_sa, peer, payload, tun.tun_mtu.load(Relaxed))
            .await
    }

    async fn on_dial_error(
        &self,
        peer: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        quote: Self::DialContext,
        err: anyhow::Error,
    ) {
        if err.downcast_ref::<UdpRejectedActive>().is_some() {
            let raw_q = quote.or_else(|| build_udp_ip_packet(peer, dst, payload));
            if let Some(ic) = raw_q
                .as_deref()
                .and_then(build_icmp_port_unreachable_packet)
            {
                let _ = self.detached_sink.send_one(ic).await;
            }
        }
    }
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
    nat: UdpNatTable<TunUdpBackend>,
}
impl UdpContext {
    pub(super) fn new(sink: &TunTxSink, sd: CancellationToken) -> Self {
        let detached_sink = sink.for_detached_udp();
        let nat = UdpNatTable::new(TunUdpBackend::new(detached_sink.clone()), sd.clone());
        let sweep = nat.sweep().clone();
        Self {
            sem: Arc::new(Semaphore::new(256)),
            detached_sink,
            sd,
            sweep,
            nat,
        }
    }
    pub(super) fn sweep_dead(&mut self) {
        self.nat.sweep_dead();
    }
    pub(super) fn gc(&mut self, shared: &mut TunShared, age: u64) {
        shared.reasm.sweep_expired();
        self.nat.gc(age);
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
        self.nat.dispatch(&shared.tun, src, dst, payload, raw);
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
