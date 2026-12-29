use {
    crate::{
        common::{mono_ms, FastMap, Metadata, TargetAddr},
        inbound::{FakeRev, FastDispatchOutcome, PreRoutedUdp, UdpRelayPool, UdpRelayPoolHandle},
        tunnel::Tunnel,
    },
    parking_lot::RwLock,
    std::{
        future::Future,
        net::{IpAddr, SocketAddr},
        sync::{
            atomic::{AtomicU64, Ordering::Relaxed},
            Arc,
        },
    },
    tokio::sync::Notify,
    tokio_util::sync::CancellationToken,
};

#[doc(hidden)]
pub const MAX_UDP_NAT_SESSIONS: usize = 2048;
const CAPACITY_EVICT_STALE_MS: u64 = 15_000;

#[doc(hidden)]
pub trait UdpNatBackend: Clone + Send + Sync + 'static {
    type SessionExtra: Default;
    type DialContext: Send + 'static;

    fn make_meta(&self, peer: SocketAddr, dst: SocketAddr) -> Metadata;

    fn prepare_session(
        &self,
        extra: &mut Self::SessionExtra,
        dst: SocketAddr,
        raw_packet: &[u8],
    ) -> Self::DialContext;

    fn on_activity(&self) {}

    fn send_reply(
        &self,
        tun: &Tunnel,
        from_sa: SocketAddr,
        peer: SocketAddr,
        payload: &[u8],
    ) -> impl Future<Output = bool> + Send;

    fn on_dial_error(
        &self,
        _peer: SocketAddr,
        _dst: SocketAddr,
        _payload: &[u8],
        _ctx: Self::DialContext,
        _err: anyhow::Error,
    ) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

struct UdpNatSession<E> {
    pool: UdpRelayPool,
    fake: Arc<RwLock<FakeRev>>,
    last_active_ms: Arc<AtomicU64>,
    last_dst_ip: Arc<RwLock<IpAddr>>,
    extra: E,
}

struct SlowDialRequest<B: UdpNatBackend> {
    ph: UdpRelayPoolHandle,
    backend: B,
    peer: SocketAddr,
    dst: SocketAddr,
    data: Vec<u8>,
    dial_ctx: B::DialContext,
    pre_routed: Option<Box<PreRoutedUdp>>,
    fake: Arc<RwLock<FakeRev>>,
    active_ms: Arc<AtomicU64>,
    sweep: Arc<Notify>,
    last_dst_ip: Arc<RwLock<IpAddr>>,
}

#[doc(hidden)]
pub struct UdpNatTable<B: UdpNatBackend> {
    sessions: FastMap<SocketAddr, UdpNatSession<B::SessionExtra>>,
    sweep: Arc<Notify>,
    cancel: CancellationToken,
    backend: B,
}

impl<B: UdpNatBackend> UdpNatTable<B> {
    pub fn new(backend: B, cancel: CancellationToken) -> Self {
        Self {
            sessions: FastMap::default(),
            sweep: Arc::new(Notify::new()),
            cancel,
            backend,
        }
    }

    pub fn sweep(&self) -> &Arc<Notify> {
        &self.sweep
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    pub fn contains_peer(&self, peer: &SocketAddr) -> bool {
        self.sessions.contains_key(peer)
    }

    pub fn sweep_dead(&mut self) {
        for s in self.sessions.values() {
            s.pool.sweep_dead();
        }
    }

    pub fn gc(&mut self, max_age_ms: u64) {
        self.gc_at(mono_ms(), max_age_ms);
    }

    pub fn gc_at(&mut self, now_ms: u64, max_age_ms: u64) {
        self.sessions.retain(|_, s| {
            s.pool.sweep_dead();
            now_ms.saturating_sub(s.last_active_ms.load(Relaxed)) < max_age_ms
        });
    }

    pub fn teardown(&mut self) {
        for s in self.sessions.values() {
            s.pool.teardown();
        }
        self.sessions.clear();
    }

    pub fn dispatch(
        &mut self,
        tun: &Arc<Tunnel>,
        peer: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        raw_packet: &[u8],
    ) {
        self.dispatch_at(tun, peer, dst, payload, raw_packet, mono_ms());
    }

    pub fn dispatch_at(
        &mut self,
        tun: &Arc<Tunnel>,
        peer: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        raw_packet: &[u8],
        now_ms: u64,
    ) {
        if !self.sessions.contains_key(&peer) {
            if self.sessions.len() >= MAX_UDP_NAT_SESSIONS {
                self.sessions.retain(|_, s| {
                    s.pool.sweep_dead();
                    now_ms.saturating_sub(s.last_active_ms.load(Relaxed)) < CAPACITY_EVICT_STALE_MS
                });
                if self.sessions.len() >= MAX_UDP_NAT_SESSIONS {
                    if let Some(old) = self
                        .sessions
                        .iter()
                        .min_by_key(|(_, s)| s.last_active_ms.load(Relaxed))
                        .map(|(k, _)| *k)
                    {
                        self.sessions.remove(&old);
                    }
                }
            }
            self.sessions.insert(
                peer,
                UdpNatSession {
                    pool: UdpRelayPool::new(tun.clone(), self.cancel.child_token()),
                    fake: Arc::new(RwLock::new(FakeRev::default())),
                    last_active_ms: Arc::new(AtomicU64::new(now_ms)),
                    last_dst_ip: Arc::new(RwLock::new(dst.ip())),
                    extra: B::SessionExtra::default(),
                },
            );
        }
        let sess = self.sessions.get_mut(&peer).unwrap();
        sess.last_active_ms.store(now_ms, Relaxed);
        let dial_ctx = self
            .backend
            .prepare_session(&mut sess.extra, dst, raw_packet);
        *sess.last_dst_ip.write() = dst.ip();
        let raw_key = TargetAddr::Ip(dst);
        let backend_act = self.backend.clone();
        let active_ms = sess.last_active_ms.clone();
        let outcome = sess.pool.try_dispatch_fast(
            &raw_key,
            payload,
            Some(&sess.fake),
            false,
            || self.backend.make_meta(peer, dst),
            move || {
                backend_act.on_activity();
                active_ms.store(mono_ms(), Relaxed);
            },
        );
        if let FastDispatchOutcome::NeedDial(pre) = outcome {
            let data = payload.to_vec();
            let pkt_len = data.len();
            let req = SlowDialRequest {
                ph: sess.pool.handle(),
                backend: self.backend.clone(),
                peer,
                dst,
                data,
                dial_ctx,
                pre_routed: pre,
                fake: sess.fake.clone(),
                active_ms: sess.last_active_ms.clone(),
                sweep: self.sweep.clone(),
                last_dst_ip: sess.last_dst_ip.clone(),
            };
            sess.pool
                .run_or_enqueue_slow(raw_key, pkt_len, dial_and_send_udp(req));
        }
    }
}

async fn dial_and_send_udp<B: UdpNatBackend>(req: SlowDialRequest<B>) {
    let SlowDialRequest {
        ph,
        backend,
        peer,
        dst,
        data,
        dial_ctx,
        pre_routed,
        fake,
        active_ms,
        sweep,
        last_dst_ip,
    } = req;
    let raw_target = TargetAddr::Ip(dst);
    let Some(pre) = ph
        .resolve_pre_routed(pre_routed, &raw_target, &data, Some(&fake), false, || {
            backend.make_meta(peer, dst)
        })
        .await
    else {
        return;
    };
    let (backend_rx, ph_rx, fk_rx, active_rx, fb_rx, ret_mode) = (
        backend.clone(),
        ph.clone(),
        fake.clone(),
        active_ms.clone(),
        last_dst_ip.clone(),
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
            Some(sweep),
            move |rsrc, payload| {
                let (backend, ph, fk, active_ms, fb_ip, ret_mode) = (
                    backend_rx.clone(),
                    ph_rx.clone(),
                    fk_rx.clone(),
                    active_rx.clone(),
                    fb_rx.clone(),
                    ret_mode.clone(),
                );
                async move {
                    let fb = *fb_ip.read();
                    let Some(from_sa) = FakeRev::resolve_tun_src_with_lock(
                        &fk,
                        rsrc,
                        &ret_mode,
                        peer.is_ipv6(),
                        fb,
                    ) else {
                        return true;
                    };
                    backend.on_activity();
                    active_ms.store(mono_ms(), Relaxed);
                    backend.send_reply(ph.tun(), from_sa, peer, &payload).await
                }
            },
        )
        .await
    {
        Ok(Some(v)) => v,
        Ok(None) => return,
        Err(err) => {
            backend.on_dial_error(peer, dst, &data, dial_ctx, err).await;
            return;
        }
    };
    let (ob_name, relay, act) = dialed;
    backend.on_activity();
    active_ms.store(mono_ms(), Relaxed);
    if ph
        .send_payload(&ob_name, &relay, &act, &pre.meta.target_addr(), &data)
        .await
        .is_ok()
    {
        ph.record_fake_post_send(&pre, &fake);
    }
}
