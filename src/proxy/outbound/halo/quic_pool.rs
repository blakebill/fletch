use super::*;

pub(super) struct QuicStatsCursor {
    pub(super) sampled_ms: u64,
    pub(super) loss_base_sent: u64,
    pub(super) loss_base_lost: u64,
    pub(super) black_holes: u64,
    pub(super) tx_base_ms: u64,
    pub(super) tx_base_bytes: u64,
    pub(super) loss_base_rx_dgrams: u64,
}

impl QuicStatsCursor {
    pub(super) fn new(now_ms: u64) -> Self {
        Self {
            sampled_ms: now_ms,
            loss_base_sent: 0,
            loss_base_lost: 0,
            black_holes: 0,
            tx_base_ms: now_ms,
            tx_base_bytes: 0,
            loss_base_rx_dgrams: 0,
        }
    }
}

pub(super) struct RecentPidSet {
    pub(super) ring: [u16; 64],
    pub(super) valid: u64,
    pub(super) idx: usize,
}

impl RecentPidSet {
    pub(super) fn new() -> Self {
        Self {
            ring: [0; 64],
            valid: 0,
            idx: 0,
        }
    }

    pub(super) fn insert(&mut self, pid: u16) -> bool {
        for i in 0..64 {
            if (self.valid & (1u64 << i)) != 0 && self.ring[i] == pid {
                return false;
            }
        }
        self.ring[self.idx] = pid;
        self.valid |= 1u64 << self.idx;
        self.idx = (self.idx + 1) & 63;
        true
    }
}

pub(super) struct DeliveredQuicUdp {
    pub(super) aid: u16,
    pub(super) addr: Option<TargetAddr>,
    pub(super) payload: Bytes,
}

pub(super) struct UdpPidLossTracker {
    pub(super) inited: bool,
    pub(super) max_pid: u16,
    pub(super) bitmap: u64,
    pub(super) span: u32,
    pub(super) since_eval: u32,
    pub(super) bad_windows: u8,
}

impl UdpPidLossTracker {
    pub(super) fn new() -> Self {
        Self {
            inited: false,
            max_pid: 0,
            bitmap: 0,
            span: 0,
            since_eval: 0,
            bad_windows: 0,
        }
    }

    pub(super) fn record(&mut self, pid: u16) -> Option<(u32, u32, u8)> {
        if !self.inited {
            self.inited = true;
            self.max_pid = pid;
            self.bitmap = 1;
            self.span = 1;
            self.since_eval = 0;
            self.bad_windows = 0;
            return None;
        }
        let diff = pid.wrapping_sub(self.max_pid) as i16;
        if diff == 0 {
            return None;
        }
        if diff > 0 {
            let shift = diff as u32;
            if shift >= 64 {
                self.max_pid = pid;
                self.bitmap = 1;
                self.span = 1;
                self.since_eval = 0;
                return None;
            }
            self.bitmap = (self.bitmap << shift) | 1;
            self.max_pid = pid;
            self.span = (self.span + shift).min(64);
            self.since_eval = self.since_eval.saturating_add(shift);
        } else {
            let back = (-diff) as u32;
            if back >= 64 {
                return None;
            }
            let bit = 1u64 << back;
            if (self.bitmap & bit) != 0 {
                return None;
            }
            self.bitmap |= bit;
            self.span = self.span.max(back + 1).min(64);
        }
        if self.span >= 16 + UDP_PID_REORDER_MARGIN && self.since_eval >= UDP_PID_EVAL_STEP {
            self.since_eval = 0;
            let matured_span = (self.span - UDP_PID_REORDER_MARGIN).min(60);
            let mask = (1u64 << matured_span) - 1;
            let seen = ((self.bitmap >> UDP_PID_REORDER_MARGIN) & mask).count_ones();
            let lost = matured_span.saturating_sub(seen);
            let loss_bps = (lost.saturating_mul(10_000)) / matured_span;
            if loss_bps >= 500 {
                self.bad_windows = self.bad_windows.saturating_add(1);
            } else if loss_bps < 300 {
                self.bad_windows = 0;
            }
            return Some((loss_bps, matured_span, self.bad_windows));
        }
        None
    }
}

pub(super) struct UdpProbeLease {
    pub(super) owner_id: u64,
    pub(super) token: u64,
    pub(super) deadline_ms: u64,
    pub(super) owner: Weak<UdpRelayCore>,
    pub(super) alive: Arc<AtomicBool>,
    pub(super) canary_guard: Option<OwnedFlagGuard>,
}

pub(super) struct QuicClientAuthGate {
    /// 0 = Pending, 1 = Verified, 2 = Rejected, 3 = Failed
    pub(super) state: AtomicU8,
    pub(super) notify: Notify,
}

impl QuicClientAuthGate {
    pub(super) fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
            notify: Notify::new(),
        }
    }
}

pub(super) struct HaloQuicExtra {
    pub(super) conn_id: u64,
    pub(super) ekm: [u8; 32],
    pub(super) auth_gate: Arc<QuicClientAuthGate>,
    pub(super) min_rtt_ms: AtomicU64,
    pub(super) last_used_ms: AtomicU64,
    pub(super) next_assoc: AtomicU16,
    pub(super) active_streams: Arc<AtomicUsize>,
    pub(super) bulk_streams: Arc<AtomicUsize>,
    pub(super) draining: AtomicBool,
    pub(super) udp_loss_degraded: Arc<AtomicBool>,
    pub(super) udp_loss_epoch: Arc<AtomicU64>,
    pub(super) next_probe_token: AtomicU64,
    pub(super) udp_probe_lease: SyncMutex<Option<UdpProbeLease>>,
    pub(super) udp_pid_reset_seq: Arc<AtomicU64>,
    pub(super) udp_recovered_seq: Arc<AtomicU64>,
    pub(super) udp_last_reprobe_ms: Arc<AtomicU64>,
    pub(super) udp_demux: Arc<DashMap<u16, mpsc::Sender<DeliveredQuicUdp>>>,
    pub(super) udp_queued_bytes: Arc<AtomicUsize>,
    pub(super) stats_cursor: SyncMutex<QuicStatsCursor>,
    pub(super) _ctrl_uni: Option<quinn::SendStream>,
    pub(super) cancel: CancellationToken,
}

#[inline]
pub(super) fn rtt_dur_ms(d: Duration) -> u64 {
    if d.is_zero() {
        0
    } else {
        (d.as_millis() as u64).max(1)
    }
}

#[inline]
pub(super) fn conn_min_rtt_ro(c: &QuicConn<HaloQuicExtra>) -> u64 {
    let cached = c.extra.min_rtt_ms.load(Relaxed);
    if cached > 0 {
        cached
    } else {
        rtt_dur_ms(c.conn.stats().path.min_rtt)
    }
}

#[inline]
pub(super) fn retire_quic_conn(c: &QuicConn<HaloQuicExtra>, reason: &[u8]) {
    c.extra.draining.store(true, Release);
    if c.extra.active_streams.load(Relaxed) == 0 && c.extra.udp_demux.is_empty() {
        c.conn.close(0u32.into(), reason);
    }
}

#[inline]
pub(super) fn refresh_conn_min_rtt(c: &QuicConn<HaloQuicExtra>) -> u64 {
    let mut s_min = rtt_dur_ms(c.conn.stats().path.min_rtt);
    if s_min == 0 {
        s_min = rtt_dur_ms(c.conn.rtt());
    }
    if s_min > 0 {
        let prev = c.extra.min_rtt_ms.load(Relaxed);
        let next = if prev == 0 || s_min < prev {
            s_min
        } else {
            (prev.saturating_mul(7) + s_min.saturating_mul(3)) / 10
        };
        c.extra.min_rtt_ms.store(next, Relaxed);
    }
    c.extra.min_rtt_ms.load(Relaxed)
}

pub(super) async fn wait_quic_auth_gate(
    st: &QuicConn<HaloQuicExtra>,
    timeout: Duration,
    shutdown: Option<&CancellationToken>,
) -> u8 {
    let cur = st.extra.auth_gate.state.load(Acquire);
    if cur != 0 {
        return cur;
    }
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);
    loop {
        let notif = st.extra.auth_gate.notify.notified();
        tokio::pin!(notif);
        notif.as_mut().enable();
        let s = st.extra.auth_gate.state.load(Acquire);
        if s != 0 {
            return s;
        }
        tokio::select! {
            biased;
            _ = st.extra.cancel.cancelled() => return st.extra.auth_gate.state.load(Acquire),
            _ = async {
                if let Some(sd) = shutdown {
                    sd.cancelled().await;
                }
            }, if shutdown.is_some() => return st.extra.auth_gate.state.load(Acquire),
            _ = &mut notif => {}
            _ = &mut deadline => return st.extra.auth_gate.state.load(Acquire),
        }
    }
}

pub(super) async fn open_1rtt_quic_auth(
    conn: &quinn::Connection,
    mk: &[u8; 32],
    ekm: &[u8; 32],
    sni: &str,
    path: &str,
) -> Result<quinn::RecvStream> {
    let (mut asend, arecv) = conn.open_bi().await?;
    let _ = asend.set_priority(PRIORITY_LOW_LAT);
    let token = encode_auth_token_v2(mk, ekm, false);
    let mut auth_buf = encode_h3_halo_headers(sni, path, &token);
    encode_plain_frame(&mut auth_buf, FLAG_FIN, FRAME_FIN, 0, &[]);
    asend.write_all(&auth_buf).await?;
    let _ = asend.finish();
    Ok(arecv)
}

impl Drop for HaloQuicExtra {
    fn drop(&mut self) {
        self.cancel.cancel();
        HaloTelemetry::global().carriers[CARRIER_QUIC]
            .active_conns
            .fetch_sub(1, Relaxed);
    }
}

impl HaloQuicExtra {
    pub(super) fn alloc_assoc_id(&self) -> Option<u16> {
        for _ in 0..=u16::MAX {
            let aid = self.next_assoc.fetch_add(1, Relaxed);
            if aid != 0 && !self.udp_demux.contains_key(&aid) {
                return Some(aid);
            }
        }
        None
    }

    pub(super) fn release_probe_lease(&self, owner_id: u64, token: u64) {
        if token == 0 {
            return;
        }
        let dropped = {
            let mut g = self.udp_probe_lease.lock();
            if g.as_ref()
                .is_some_and(|cur| cur.owner_id == owner_id && cur.token == token)
            {
                g.take()
            } else {
                None
            }
        };
        drop(dropped);
    }

    pub(super) fn has_active_probe_lease(&self, owner_id: u64, token: u64, now_ms: u64) -> bool {
        if token == 0 {
            return false;
        }
        let g = self.udp_probe_lease.lock();
        g.as_ref().is_some_and(|cur| {
            cur.owner_id == owner_id && cur.token == token && now_ms < cur.deadline_ms
        })
    }

    pub(super) fn other_probe_lease_active(&self, caller_id: u64, now_ms: u64) -> bool {
        let g = self.udp_probe_lease.lock();
        g.as_ref().is_some_and(|cur| {
            cur.owner_id != caller_id && now_ms < cur.deadline_ms && cur.alive.load(Acquire)
        })
    }
}

type QuicPick = (
    Arc<QuicConn<HaloQuicExtra>>,
    ActiveSlotGuard,
    usize,
    usize,
    usize,
);

pub(super) struct HaloQuicPool {
    pub(super) general: SyncMutex<Vec<(Arc<QuicConn<HaloQuicExtra>>, u64)>>,
    pub(super) fast_lane: SyncMutex<Option<(Arc<QuicConn<HaloQuicExtra>>, u64)>>,
    pub(super) idle_timeout_ms: u64,
    pub(super) dialing: Arc<AtomicUsize>,
    pub(super) fast_prewarming: Arc<AtomicBool>,
    pub(super) bg_harvesting: Arc<AtomicBool>,
    pub(super) ecmp_rerolls: AtomicU8,
    pub(super) ecmp_rerolls_gen: AtomicU64,
    pub(super) ecmp_rerolling: Arc<AtomicBool>,
    pub(super) ecmp_swaps: AtomicU64,
    pub(super) init_lock: Mutex<()>,
    pub(super) fast_lock: Mutex<()>,
}

impl HaloQuicPool {
    pub(super) fn new(idle_timeout_ms: u64) -> Self {
        Self {
            general: SyncMutex::new(Vec::with_capacity(QUIC_POOL_WIDTH)),
            fast_lane: SyncMutex::new(None),
            idle_timeout_ms,
            dialing: Arc::new(AtomicUsize::new(0)),
            fast_prewarming: Arc::new(AtomicBool::new(false)),
            bg_harvesting: Arc::new(AtomicBool::new(false)),
            ecmp_rerolls: AtomicU8::new(0),
            ecmp_rerolls_gen: AtomicU64::new(crate::dns::current_egress_generation()),
            ecmp_rerolling: Arc::new(AtomicBool::new(false)),
            ecmp_swaps: AtomicU64::new(0),
            init_lock: Mutex::new(()),
            fast_lock: Mutex::new(()),
        }
    }

    #[inline]
    pub(super) fn is_live_with(
        &self,
        entry: &(Arc<QuicConn<HaloQuicExtra>>, u64),
        gen: u64,
        now_ms: u64,
    ) -> bool {
        let ex = &entry.0.extra;
        let idle_ok = ex.active_streams.load(Relaxed) > 0
            || !ex.udp_demux.is_empty()
            || now_ms.saturating_sub(ex.last_used_ms.load(Relaxed)) <= self.idle_timeout_ms;
        !ex.draining.load(Acquire)
            && entry.1 == gen
            && entry.0.conn.close_reason().is_none()
            && idle_ok
    }

    pub(super) fn has_any(&self) -> bool {
        !self.general.lock().is_empty() || self.fast_lane.lock().is_some()
    }

    pub(super) fn prune_idle(&self) -> usize {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut expired = Vec::new();
        let rem_gen = {
            let mut g = self.general.lock();
            let mut i = 0;
            while i < g.len() {
                if self.is_live_with(&g[i], gen, now_ms) {
                    i += 1;
                } else {
                    expired.push(g.swap_remove(i));
                }
            }
            g.len()
        };
        let rem_fast = {
            let mut f = self.fast_lane.lock();
            if f.as_ref()
                .is_some_and(|e| !self.is_live_with(e, gen, now_ms))
            {
                if let Some(e) = f.take() {
                    expired.push(e);
                }
                0
            } else {
                usize::from(f.is_some())
            }
        };
        for (c, _) in &expired {
            retire_quic_conn(c, b"idle");
        }
        drop(expired);
        rem_gen + rem_fast
    }

    fn drain_dead_locked(
        &self,
        g: &mut Vec<(Arc<QuicConn<HaloQuicExtra>>, u64)>,
        gen: u64,
        now_ms: u64,
        dead: &mut Vec<(Arc<QuicConn<HaloQuicExtra>>, u64)>,
    ) {
        let mut i = 0;
        while i < g.len() {
            if self.is_live_with(&g[i], gen, now_ms) {
                i += 1;
            } else {
                dead.push(g.swap_remove(i));
            }
        }
    }

    pub(super) fn has_live_general(&self) -> bool {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut dead = Vec::new();
        let live = {
            let mut g = self.general.lock();
            self.drain_dead_locked(&mut g, gen, now_ms, &mut dead);
            !g.is_empty()
        };
        drop(dead);
        live
    }

    pub(super) fn all_general_bulk(&self) -> bool {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut dead = Vec::new();
        let res = {
            let mut g = self.general.lock();
            self.drain_dead_locked(&mut g, gen, now_ms, &mut dead);
            !g.is_empty()
                && g.iter()
                    .all(|(c, _)| c.extra.bulk_streams.load(Relaxed) > 0)
        };
        drop(dead);
        res
    }

    pub(super) fn snapshot_live_conns(&self) -> Vec<Arc<QuicConn<HaloQuicExtra>>> {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut out = Vec::with_capacity(QUIC_POOL_WIDTH + 1);
        let mut dead = Vec::new();
        {
            let mut g = self.general.lock();
            self.drain_dead_locked(&mut g, gen, now_ms, &mut dead);
            for (c, _) in g.iter() {
                out.push(c.clone());
            }
        }
        let dead_fast = {
            let mut f = self.fast_lane.lock();
            if let Some(e) = f.as_ref() {
                if self.is_live_with(e, gen, now_ms) {
                    out.push(e.0.clone());
                    None
                } else {
                    f.take()
                }
            } else {
                None
            }
        };
        drop(dead);
        drop(dead_fast);
        out
    }

    pub(super) fn drain_all(&self) {
        let gen_conns: Vec<_> = std::mem::take(&mut *self.general.lock());
        for (c, _) in gen_conns {
            retire_quic_conn(&c, b"demote");
        }
        let fast = self.fast_lane.lock().take();
        if let Some((c, _)) = fast {
            retire_quic_conn(&c, b"demote");
        }
    }

    pub(super) fn maybe_promote_fastest_to_fast_lane(&self) {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut dead = Vec::new();
        let mut dead_fast = None;
        let promoted = {
            let mut g = self.general.lock();
            self.drain_dead_locked(&mut g, gen, now_ms, &mut dead);
            if g.is_empty() {
                false
            } else {
                let mut f = self.fast_lane.lock();
                let fe_ok = match f.as_ref() {
                    Some(fe) if self.is_live_with(fe, gen, now_ms) => true,
                    Some(_) => {
                        dead_fast = f.take();
                        false
                    }
                    None => false,
                };
                if !fe_ok
                    || f.as_ref()
                        .is_none_or(|fe| fe.0.extra.bulk_streams.load(Acquire) != 0)
                {
                    false
                } else {
                    let fast_rtt = refresh_conn_min_rtt(&f.as_ref().unwrap().0);
                    if fast_rtt == 0 {
                        false
                    } else {
                        let mut best_idx: Option<(usize, u64)> = None;
                        for (idx, (c, _)) in g.iter().enumerate() {
                            if c.extra.bulk_streams.load(Acquire) != 0 {
                                continue;
                            }
                            let r = refresh_conn_min_rtt(c);
                            if r > 0
                                && fast_rtt >= r.saturating_add(10)
                                && best_idx.is_none_or(|(_, br)| r < br)
                            {
                                best_idx = Some((idx, r));
                            }
                        }
                        if let Some((idx, _)) = best_idx {
                            if let Some(old_fast) = f.take() {
                                let faster = std::mem::replace(&mut g[idx], old_fast);
                                *f = Some(faster);
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    }
                }
            }
        };
        drop(dead);
        drop(dead_fast);
        if promoted {
            self.ecmp_swaps.fetch_add(1, Relaxed);
        }
    }

    pub(super) fn find_slow_ecmp_candidate(&self) -> Option<(u64, u64, bool)> {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut dead = Vec::new();
        let mut dead_fast = None;
        let res = {
            let mut g = self.general.lock();
            self.drain_dead_locked(&mut g, gen, now_ms, &mut dead);
            let mut f = self.fast_lane.lock();
            if f.as_ref()
                .is_some_and(|e| !self.is_live_with(e, gen, now_ms))
            {
                dead_fast = f.take();
            }
            let mut best_rtt = u64::MAX;
            if let Some((c, _)) = f.as_ref() {
                let r = refresh_conn_min_rtt(c);
                if r > 0 && r < best_rtt {
                    best_rtt = r;
                }
            }
            for (c, _) in g.iter() {
                let r = refresh_conn_min_rtt(c);
                if r > 0 && r < best_rtt {
                    best_rtt = r;
                }
            }
            if best_rtt == u64::MAX {
                None
            } else {
                let min_slow = if best_rtt < 5 {
                    30
                } else {
                    best_rtt
                        .saturating_add(12)
                        .max(best_rtt.saturating_mul(5) / 4)
                };
                let fast_slow = f.as_ref().and_then(|(c, _)| {
                    if c.extra.bulk_streams.load(Acquire) == 0 {
                        let r = c.extra.min_rtt_ms.load(Relaxed);
                        if r >= min_slow {
                            return Some((c.extra.conn_id, r, true));
                        }
                    }
                    None
                });
                if fast_slow.is_some() {
                    fast_slow
                } else {
                    let mut slowest: Option<(u64, u64)> = None;
                    for (c, _) in g.iter() {
                        if c.extra.bulk_streams.load(Acquire) != 0 {
                            continue;
                        }
                        let r = c.extra.min_rtt_ms.load(Relaxed);
                        if r >= min_slow && slowest.is_none_or(|(_, sr)| r > sr) {
                            slowest = Some((c.extra.conn_id, r));
                        }
                    }
                    slowest.map(|(id, r)| (id, r, false))
                }
            }
        };
        drop(dead);
        drop(dead_fast);
        res
    }

    pub(super) fn replace_slow_conn(
        &self,
        old_id: u64,
        is_fast_lane: bool,
        fresh: Arc<QuicConn<HaloQuicExtra>>,
        gen: u64,
    ) -> bool {
        let evicted = {
            let mut g = self.general.lock();
            let mut f = self.fast_lane.lock();
            if is_fast_lane {
                if f.as_ref().is_some_and(|(c, _)| c.extra.conn_id == old_id) {
                    f.replace((fresh, gen))
                } else if let Some(idx) = g.iter().position(|(c, _)| c.extra.conn_id == old_id) {
                    Some(std::mem::replace(&mut g[idx], (fresh, gen)))
                } else {
                    None
                }
            } else if let Some(idx) = g.iter().position(|(c, _)| c.extra.conn_id == old_id) {
                Some(std::mem::replace(&mut g[idx], (fresh, gen)))
            } else if f.as_ref().is_some_and(|(c, _)| c.extra.conn_id == old_id) {
                f.replace((fresh, gen))
            } else {
                None
            }
        };
        if let Some((old, _)) = evicted {
            retire_quic_conn(&old, b"ecmp-reroll");
            self.ecmp_swaps.fetch_add(1, Relaxed);
            true
        } else {
            false
        }
    }

    pub(super) fn pick_general(&self) -> Option<QuicPick> {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut dead = Vec::new();
        let mut dead_fast = None;
        let pick = {
            let mut g = self.general.lock();
            self.drain_dead_locked(&mut g, gen, now_ms, &mut dead);
            let len = g.len();
            if len == 0 {
                None
            } else {
                let mut best_rtt = u64::MAX;
                for (c, _) in g.iter() {
                    let r = refresh_conn_min_rtt(c);
                    if r > 0 && r < best_rtt {
                        best_rtt = r;
                    }
                }
                {
                    let mut f = self.fast_lane.lock();
                    if let Some(e) = f.as_ref() {
                        if self.is_live_with(e, gen, now_ms) {
                            let r = refresh_conn_min_rtt(&e.0);
                            if r > 0 && r < best_rtt {
                                best_rtt = r;
                            }
                        } else {
                            dead_fast = f.take();
                        }
                    }
                }
                let best_rtt = if best_rtt == u64::MAX { 0 } else { best_rtt };
                g.iter()
                    .min_by_key(|(c, _)| {
                        let bulk = c.extra.bulk_streams.load(Relaxed);
                        let active = c.extra.active_streams.load(Relaxed);
                        let rtt = c.extra.min_rtt_ms.load(Relaxed);
                        let rtt_pen = if best_rtt > 0 && rtt > best_rtt.saturating_add(10) {
                            ((rtt - best_rtt) / 10) as usize * 2
                        } else {
                            0
                        };
                        let eff_active = active.saturating_add(rtt_pen);
                        let rtt_bucket = if rtt == 0 { u64::MAX / 2 } else { rtt / 4 };
                        (bulk, eff_active, rtt_bucket)
                    })
                    .map(|(c, _)| {
                        let best = c.clone();
                        best.extra.last_used_ms.store(now_ms, Relaxed);
                        let bulk = best.extra.bulk_streams.load(Relaxed);
                        let active = best.extra.active_streams.load(Relaxed);
                        let slot = ActiveSlotGuard::claim(best.extra.active_streams.clone());
                        (best, slot, len, bulk, active)
                    })
            }
        };
        drop(dead);
        drop(dead_fast);
        pick
    }

    pub(super) fn rotate_poisoned_fast_lane(
        &self,
        e: (Arc<QuicConn<HaloQuicExtra>>, u64),
        gen: u64,
        now_ms: u64,
    ) {
        let mut dead = Vec::new();
        let replaced = {
            let mut g = self.general.lock();
            self.drain_dead_locked(&mut g, gen, now_ms, &mut dead);
            if g.len() < QUIC_POOL_WIDTH {
                g.push(e);
                None
            } else if let Some(idx) = g.iter().position(|(c, _)| {
                c.extra.active_streams.load(Relaxed) == 0
                    && c.extra.bulk_streams.load(Relaxed) == 0
                    && c.extra.udp_demux.is_empty()
            }) {
                Some(std::mem::replace(&mut g[idx], e))
            } else {
                Some(e)
            }
        };
        drop(dead);
        if let Some((c, _)) = replaced {
            retire_quic_conn(&c, b"evict");
        }
    }

    fn with_clean_fast_lane<T>(
        &self,
        on_clean: impl FnOnce(&Arc<QuicConn<HaloQuicExtra>>, u64) -> T,
    ) -> Option<T> {
        self.maybe_promote_fastest_to_fast_lane();
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let mut dead_fast = None;
        let poisoned = {
            let mut f = self.fast_lane.lock();
            if let Some(e) = f.as_ref() {
                if self.is_live_with(e, gen, now_ms) {
                    if e.0.extra.bulk_streams.load(Acquire) == 0 {
                        return Some(on_clean(&e.0, now_ms));
                    }
                    f.take()
                } else {
                    dead_fast = f.take();
                    None
                }
            } else {
                None
            }
        };
        drop(dead_fast);
        if let Some(e) = poisoned {
            self.rotate_poisoned_fast_lane(e, gen, now_ms);
        }
        None
    }

    pub(super) fn has_clean_fast_lane(&self) -> bool {
        self.with_clean_fast_lane(|_, _| ()).is_some()
    }

    pub(super) fn pick_fast_lane(&self) -> Option<(Arc<QuicConn<HaloQuicExtra>>, ActiveSlotGuard)> {
        self.with_clean_fast_lane(|conn, now_ms| {
            conn.extra.last_used_ms.store(now_ms, Relaxed);
            let slot = ActiveSlotGuard::claim(conn.extra.active_streams.clone());
            (conn.clone(), slot)
        })
    }

    pub(super) fn stats(&self) -> (usize, bool, usize, usize, u64, u64) {
        let (gen, now_ms) = (crate::dns::current_egress_generation(), mono_ms());
        let (g_len, mut active, mut bulk, mut best_rtt) = {
            let g = self.general.lock();
            let mut len = 0usize;
            let mut act = 0usize;
            let mut blk = 0usize;
            let mut best = u64::MAX;
            for (c, _) in g.iter().filter(|e| self.is_live_with(e, gen, now_ms)) {
                len += 1;
                act += c.extra.active_streams.load(Relaxed);
                blk += c.extra.bulk_streams.load(Relaxed);
                let r = conn_min_rtt_ro(c);
                if r > 0 && r < best {
                    best = r;
                }
            }
            (len, act, blk, best)
        };
        let (has_fast, fast_rtt) = {
            let f = self.fast_lane.lock();
            if let Some((c, _)) = f.as_ref().filter(|e| self.is_live_with(e, gen, now_ms)) {
                active += c.extra.active_streams.load(Relaxed);
                bulk += c.extra.bulk_streams.load(Relaxed);
                let r = conn_min_rtt_ro(c);
                if r > 0 && r < best_rtt {
                    best_rtt = r;
                }
                (true, r)
            } else {
                (false, 0)
            }
        };
        let best_rtt_ms = if best_rtt == u64::MAX { 0 } else { best_rtt };
        (g_len, has_fast, active, bulk, best_rtt_ms, fast_rtt)
    }

    pub(super) fn try_claim_scale_slot(&self, live_len: usize) -> Option<OwnedDialSlotGuard> {
        try_claim_slot(&self.dialing, live_len, QUIC_POOL_WIDTH)
    }

    pub(super) fn push_general(&self, st: Arc<QuicConn<HaloQuicExtra>>, gen: u64) {
        let now_ms = mono_ms();
        let mut dead = Vec::new();
        let evicted = {
            let mut g = self.general.lock();
            self.drain_dead_locked(&mut g, gen, now_ms, &mut dead);
            let ev = if g.len() >= QUIC_POOL_WIDTH {
                let idx = g
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, (c, _))| {
                        (
                            c.extra.active_streams.load(Relaxed) > 0
                                || !c.extra.udp_demux.is_empty(),
                            c.extra.last_used_ms.load(Relaxed),
                        )
                    })
                    .map(|(idx, _)| idx);
                idx.map(|i| g.remove(i))
            } else {
                None
            };
            g.push((st, gen));
            ev
        };
        drop(dead);
        if let Some((c, _)) = evicted {
            retire_quic_conn(&c, b"evict");
        }
    }

    pub(super) fn set_fast_lane(&self, st: Arc<QuicConn<HaloQuicExtra>>, gen: u64) {
        let prev = self.fast_lane.lock().replace((st, gen));
        if let Some((old, _)) = prev {
            retire_quic_conn(&old, b"evict");
        }
    }

    pub(super) fn invalidate(&self, st: &Arc<QuicConn<HaloQuicExtra>>) {
        let mut dead = Vec::new();
        {
            let mut g = self.general.lock();
            let mut i = 0;
            while i < g.len() {
                if Arc::ptr_eq(&g[i].0, st) {
                    dead.push(g.swap_remove(i));
                } else {
                    i += 1;
                }
            }
        }
        let dead_fast = {
            let mut f = self.fast_lane.lock();
            if f.as_ref().is_some_and(|(c, _)| Arc::ptr_eq(c, st)) {
                f.take()
            } else {
                None
            }
        };
        drop(dead);
        drop(dead_fast);
        st.conn.close(0u32.into(), b"evict");
    }

    pub(super) fn evict_by_stable_id(&self, stable_id: usize) {
        let mut dead = Vec::new();
        {
            let mut g = self.general.lock();
            let mut i = 0;
            while i < g.len() {
                if g[i].0.conn.stable_id() == stable_id {
                    dead.push(g.swap_remove(i));
                } else {
                    i += 1;
                }
            }
        }
        let dead_fast = {
            let mut f = self.fast_lane.lock();
            if f.as_ref()
                .is_some_and(|(c, _)| c.conn.stable_id() == stable_id)
            {
                f.take()
            } else {
                None
            }
        };
        drop(dead);
        drop(dead_fast);
    }
}

pub(super) struct QuicHealthMonitor {
    pub(super) egress_gen: AtomicU64,
    /// 0 = Healthy, 1 = Suspect, 2 = Demoted
    pub(super) state: AtomicU8,
    pub(super) demote_until_ms: AtomicU64,
    pub(super) demote_level: AtomicU32,
    pub(super) cooldown_until_ms: AtomicU64,
    pub(super) consec_fails: AtomicU32,
    pub(super) canary_in_flight: Arc<AtomicBool>,
    pub(super) tx_loss_windows: AtomicU32,
    pub(super) rtt_bloat_windows: AtomicU32,
    pub(super) high_ttfb_streams: AtomicU32,
    pub(super) bulk_stall_windows: AtomicU32,
    pub(super) last_strike_ms: AtomicU64,
    pub(super) min_rtt_ms: AtomicU64,
    pub(super) last_tx_loss_bps: AtomicU32,
    pub(super) last_udp_loss_bps: AtomicU32,
    pub(super) cooldown_override_ms: Option<u64>,
    pub(super) fixed_policy: bool,
    pub(super) pool: Arc<HaloQuicPool>,
    pub(super) demote_reason: SyncMutex<&'static str>,
}

impl QuicHealthMonitor {
    pub(super) fn new(
        pool: Arc<HaloQuicPool>,
        cooldown_override_ms: Option<u64>,
        fixed_policy: bool,
    ) -> Self {
        Self {
            egress_gen: AtomicU64::new(crate::dns::current_egress_generation()),
            state: AtomicU8::new(0),
            demote_until_ms: AtomicU64::new(0),
            demote_level: AtomicU32::new(0),
            cooldown_until_ms: AtomicU64::new(0),
            consec_fails: AtomicU32::new(0),
            canary_in_flight: Arc::new(AtomicBool::new(false)),
            tx_loss_windows: AtomicU32::new(0),
            rtt_bloat_windows: AtomicU32::new(0),
            high_ttfb_streams: AtomicU32::new(0),
            bulk_stall_windows: AtomicU32::new(0),
            last_strike_ms: AtomicU64::new(0),
            min_rtt_ms: AtomicU64::new(0),
            last_tx_loss_bps: AtomicU32::new(0),
            last_udp_loss_bps: AtomicU32::new(0),
            cooldown_override_ms,
            fixed_policy,
            pool,
            demote_reason: SyncMutex::new("none"),
        }
    }

    #[inline]
    pub(super) fn sync_egress(&self) {
        let eg = crate::dns::current_egress_generation();
        if self.egress_gen.load(Acquire) != eg && self.egress_gen.swap(eg, AcqRel) != eg {
            self.state.store(0, Release);
            self.demote_until_ms.store(0, Release);
            self.demote_level.store(0, Release);
            self.cooldown_until_ms.store(0, Release);
            self.consec_fails.store(0, Relaxed);
            self.canary_in_flight.store(false, Release);
            self.tx_loss_windows.store(0, Relaxed);
            self.rtt_bloat_windows.store(0, Relaxed);
            self.high_ttfb_streams.store(0, Relaxed);
            self.bulk_stall_windows.store(0, Relaxed);
            self.last_strike_ms.store(0, Relaxed);
            self.min_rtt_ms.store(0, Relaxed);
            self.last_tx_loss_bps.store(0, Relaxed);
            self.last_udp_loss_bps.store(0, Relaxed);
            *self.demote_reason.lock() = "none";
        }
    }

    #[inline]
    pub(super) fn decay_stale_strikes(&self, now_ms: u64) {
        let prev = self.last_strike_ms.load(Relaxed);
        if prev > 0 && now_ms.saturating_sub(prev) > QUIC_STRIKE_DECAY_MS {
            self.tx_loss_windows.store(0, Relaxed);
            self.rtt_bloat_windows.store(0, Relaxed);
            self.high_ttfb_streams.store(0, Relaxed);
            self.bulk_stall_windows.store(0, Relaxed);
            let _ = self.state.compare_exchange(1, 0, AcqRel, Acquire);
        }
    }

    #[inline]
    pub(super) fn mark_suspect(&self, now_ms: u64, reason: &'static str) {
        self.sync_egress();
        self.last_strike_ms.store(now_ms, Relaxed);
        if self.state.compare_exchange(0, 1, AcqRel, Acquire).is_ok() {
            *self.demote_reason.lock() = reason;
        }
    }

    pub(super) fn demote(&self, reason: &'static str) {
        self.sync_egress();
        let now_ms = mono_ms();
        let prev_state = self.state.swap(2, AcqRel);
        let prev_until = self.demote_until_ms.load(Acquire);
        if prev_state != 2 || now_ms >= prev_until {
            let lvl = self.demote_level.fetch_add(1, AcqRel);
            let cd = if let Some(ov) = self.cooldown_override_ms {
                ov
            } else if self.fixed_policy {
                QUIC_COOLDOWN_MS
            } else {
                match lvl {
                    0 => 30_000,
                    1 => 60_000,
                    2 => 120_000,
                    _ => QUIC_DEMOTE_MAX_MS,
                }
            };
            self.demote_until_ms.store(now_ms + cd, Release);
            HaloTelemetry::global().carriers[CARRIER_QUIC].record_fail(HaloFailKind::Degraded);
        }
        self.last_strike_ms.store(now_ms, Relaxed);
        *self.demote_reason.lock() = reason;
        self.pool.drain_all();
    }

    pub(super) fn promote_healthy(&self) {
        self.sync_egress();
        self.state.store(0, Release);
        self.demote_until_ms.store(0, Release);
        self.demote_level.store(0, Release);
        self.cooldown_until_ms.store(0, Release);
        self.consec_fails.store(0, Relaxed);
        self.tx_loss_windows.store(0, Relaxed);
        self.rtt_bloat_windows.store(0, Relaxed);
        self.high_ttfb_streams.store(0, Relaxed);
        self.bulk_stall_windows.store(0, Relaxed);
        *self.demote_reason.lock() = "none";
    }

    #[inline]
    pub(super) fn note_dial_success(&self) {
        self.sync_egress();
        self.consec_fails.store(0, Relaxed);
        self.cooldown_until_ms.store(0, Release);
    }

    #[inline]
    pub(super) fn note_dial_cooldown(&self, kind: HaloFailKind) {
        self.sync_egress();
        let fails = self.consec_fails.fetch_add(1, AcqRel) + 1;
        HaloTelemetry::global().carriers[CARRIER_QUIC].record_fail(kind);
        let cd = if let Some(ov) = self.cooldown_override_ms {
            ov
        } else if self.fixed_policy {
            QUIC_COOLDOWN_MS
        } else if kind == HaloFailKind::SlowRace {
            10_000
        } else {
            (15_000u64.saturating_mul(1u64 << fails.saturating_sub(1).min(3))).min(120_000)
        };
        self.cooldown_until_ms.store(mono_ms() + cd, Release);
    }

    #[inline]
    pub(super) fn in_dial_cooldown(&self) -> bool {
        self.sync_egress();
        mono_ms() < self.cooldown_until_ms.load(Acquire)
    }

    #[inline]
    pub(super) fn is_demoted(&self) -> bool {
        self.sync_egress();
        self.state.load(Acquire) == 2 && mono_ms() < self.demote_until_ms.load(Acquire)
    }

    #[inline]
    pub(super) fn allows_new_quic(&self) -> bool {
        !self.is_demoted() && !self.in_dial_cooldown()
    }

    #[inline]
    pub(super) fn is_suspect(&self) -> bool {
        self.sync_egress();
        if self.state.load(Acquire) != 1 {
            return false;
        }
        let now_ms = mono_ms();
        if now_ms.saturating_sub(self.last_strike_ms.load(Relaxed)) > QUIC_STRIKE_DECAY_MS {
            self.decay_stale_strikes(now_ms);
            return false;
        }
        true
    }

    #[inline]
    pub(super) fn is_suspect_or_demoted(&self) -> bool {
        self.is_demoted() || self.is_suspect()
    }

    #[inline]
    pub(super) fn needs_canary(&self) -> bool {
        self.sync_egress();
        self.state.load(Acquire) == 2 && mono_ms() >= self.demote_until_ms.load(Acquire)
    }

    #[inline]
    pub(super) fn try_claim_canary(&self) -> Option<OwnedFlagGuard> {
        self.canary_in_flight
            .compare_exchange(false, true, AcqRel, Acquire)
            .ok()
            .map(|_| OwnedFlagGuard(self.canary_in_flight.clone()))
    }

    #[inline]
    pub(super) fn state_str_ro(&self, now_ms: u64, eg: u64) -> &'static str {
        if self.egress_gen.load(Acquire) != eg {
            return "healthy";
        }
        match self.state.load(Acquire) {
            2 if now_ms < self.demote_until_ms.load(Acquire) => "demoted",
            1 if {
                let prev = self.last_strike_ms.load(Relaxed);
                prev == 0 || now_ms.saturating_sub(prev) <= QUIC_STRIKE_DECAY_MS
            } =>
            {
                "suspect"
            }
            _ => "healthy",
        }
    }

    #[inline]
    pub(super) fn reason_str_ro(&self, eg: u64) -> &'static str {
        if self.egress_gen.load(Acquire) != eg {
            "none"
        } else {
            *self.demote_reason.lock()
        }
    }

    #[inline]
    pub(super) fn cooldown_rem_ms_ro(&self, now_ms: u64, eg: u64) -> u64 {
        if self.egress_gen.load(Acquire) != eg {
            return 0;
        }
        let demote_rem = if self.state.load(Acquire) == 2 {
            self.demote_until_ms.load(Acquire).saturating_sub(now_ms)
        } else {
            0
        };
        let dial_rem = self.cooldown_until_ms.load(Acquire).saturating_sub(now_ms);
        demote_rem.max(dial_rem)
    }

    #[inline]
    pub(super) fn consec_fails_ro(&self, eg: u64) -> u32 {
        if self.egress_gen.load(Acquire) != eg {
            0
        } else {
            self.consec_fails.load(Relaxed)
        }
    }

    #[inline]
    pub(super) fn tx_loss_bps_ro(&self, eg: u64) -> u32 {
        if self.egress_gen.load(Acquire) != eg {
            0
        } else {
            self.last_tx_loss_bps.load(Relaxed)
        }
    }

    #[inline]
    pub(super) fn udp_loss_bps_ro(&self, eg: u64) -> u32 {
        if self.egress_gen.load(Acquire) != eg {
            0
        } else {
            self.last_udp_loss_bps.load(Relaxed)
        }
    }

    pub(super) fn sample_conn(&self, st: &QuicConn<HaloQuicExtra>) {
        self.sync_egress();
        let now_ms = mono_ms();
        let s = st.conn.stats();
        let (d_bh, tx_loss_opt) = {
            let mut cur = st.extra.stats_cursor.lock();
            if now_ms.saturating_sub(cur.sampled_ms) < QUIC_STATS_SAMPLE_MS {
                return;
            }
            cur.sampled_ms = now_ms;
            let d_bh = s.path.black_holes_detected.saturating_sub(cur.black_holes);
            cur.black_holes = s.path.black_holes_detected;

            let d_sent = s.path.sent_packets.saturating_sub(cur.loss_base_sent);
            let tx_loss_opt = if d_sent >= 20 {
                let d_lost = s.path.lost_packets.saturating_sub(cur.loss_base_lost);
                let tx_dt_ms = now_ms.saturating_sub(cur.tx_base_ms).max(1);
                let d_tx_bytes = s.udp_tx.bytes.saturating_sub(cur.tx_base_bytes);
                let d_rx_since_loss = s.udp_rx.datagrams.saturating_sub(cur.loss_base_rx_dgrams);
                cur.loss_base_sent = s.path.sent_packets;
                cur.loss_base_lost = s.path.lost_packets;
                cur.tx_base_ms = now_ms;
                cur.tx_base_bytes = s.udp_tx.bytes;
                cur.loss_base_rx_dgrams = s.udp_rx.datagrams;
                let loss_bps = ((d_lost.saturating_mul(10_000)) / d_sent).min(10_000) as u32;
                let tx_kbps = d_tx_bytes.saturating_mul(8) / tx_dt_ms;
                Some((loss_bps, tx_kbps, d_rx_since_loss))
            } else {
                None
            };

            (d_bh, tx_loss_opt)
        };

        let min_ms = s.path.min_rtt.as_millis() as u64;
        let _ = refresh_conn_min_rtt(st);
        if min_ms > 0 {
            let prev = self.min_rtt_ms.load(Relaxed);
            if prev == 0 || min_ms < prev {
                self.min_rtt_ms.store(min_ms, Relaxed);
            } else {
                self.min_rtt_ms.store(
                    (prev.saturating_mul(7) + min_ms.saturating_mul(3)) / 10,
                    Relaxed,
                );
            }
        }
        if d_bh > 0 {
            self.demote("quic-blackhole");
            return;
        }
        if let Some((loss_bps, tx_kbps, d_rx_since_loss)) = tx_loss_opt {
            self.last_tx_loss_bps.store(loss_bps, Relaxed);
            let uplink_policer_saturated = tx_kbps >= 3_000
                && d_rx_since_loss > 0
                && d_bh == 0
                && self.last_udp_loss_bps.load(Relaxed) < 1_000;
            if loss_bps < 200 {
                self.tx_loss_windows.store(0, Relaxed);
            } else if !uplink_policer_saturated {
                if loss_bps >= 1_000 {
                    self.demote("quic-tx-loss-severe");
                    return;
                } else if loss_bps >= 400 {
                    self.decay_stale_strikes(now_ms);
                    self.last_strike_ms.store(now_ms, Relaxed);
                    let w = self.tx_loss_windows.fetch_add(1, AcqRel) + 1;
                    if w >= 2 {
                        self.demote("quic-tx-loss-sustained");
                        return;
                    }
                    self.mark_suspect(now_ms, "quic-tx-loss-suspect");
                }
            }
        }
        let rtt_ms = s.path.rtt.as_millis() as u64;
        if min_ms >= 5
            && rtt_ms >= (min_ms.saturating_mul(5)) / 2
            && rtt_ms.saturating_sub(min_ms) >= 120
        {
            self.decay_stale_strikes(now_ms);
            self.last_strike_ms.store(now_ms, Relaxed);
            let w = self.rtt_bloat_windows.fetch_add(1, AcqRel) + 1;
            if w >= 2 {
                self.demote("quic-rtt-bloat");
            } else {
                self.mark_suspect(now_ms, "quic-rtt-bloat-suspect");
            }
        } else if min_ms >= 5 && rtt_ms < min_ms.saturating_mul(2) {
            self.rtt_bloat_windows.store(0, Relaxed);
        }
    }

    pub(super) fn record_first_rx(&self, ttfb_ms: u64) {
        self.sync_egress();
        let min_rtt = self.min_rtt_ms.load(Relaxed);
        if min_rtt == 0 {
            return;
        }
        let thresh = if min_rtt >= 150 {
            min_rtt.saturating_mul(3) + 180
        } else {
            (min_rtt.saturating_mul(5) / 2 + 80).max(300)
        };
        if ttfb_ms >= thresh {
            let now_ms = mono_ms();
            self.decay_stale_strikes(now_ms);
            self.last_strike_ms.store(now_ms, Relaxed);
            let n = self.high_ttfb_streams.fetch_add(1, AcqRel) + 1;
            let need = if min_rtt >= 150 { 3 } else { 2 };
            if n >= need {
                self.demote("quic-high-ttfb");
            } else {
                self.mark_suspect(now_ms, "quic-high-ttfb-suspect");
            }
        } else if ttfb_ms < min_rtt.saturating_mul(2) + 40 {
            let mut cur = self.high_ttfb_streams.load(Relaxed);
            while cur > 0 {
                match self
                    .high_ttfb_streams
                    .compare_exchange_weak(cur, cur - 1, Relaxed, Relaxed)
                {
                    Ok(_) => break,
                    Err(v) => cur = v,
                }
            }
        }
    }

    pub(super) fn record_bulk_sample(&self, rx_bytes: u64, elapsed_ms: u64, max_rx_gap_ms: u64) {
        self.sync_egress();
        let mbps_x10 = rx_bytes.saturating_mul(8) / (elapsed_ms.max(1).saturating_mul(100));
        if mbps_x10 >= 200 {
            self.bulk_stall_windows.store(0, Relaxed);
            return;
        }
        let min_rtt = self.min_rtt_ms.load(Relaxed);
        let gap_thresh = (min_rtt.saturating_mul(3) / 2).max(100);
        let tx_loss_bps = self.last_tx_loss_bps.load(Relaxed);
        let udp_loss_bps = self.last_udp_loss_bps.load(Relaxed);
        if tx_loss_bps >= 400 && udp_loss_bps >= 800 {
            self.demote("quic-bulk-collapse");
        } else if max_rx_gap_ms >= gap_thresh {
            let clean_loss = tx_loss_bps < 100 && udp_loss_bps < 200;
            if clean_loss && max_rx_gap_ms > 2_000 {
                return;
            }
            let now_ms = mono_ms();
            self.decay_stale_strikes(now_ms);
            self.last_strike_ms.store(now_ms, Relaxed);
            let w = self.bulk_stall_windows.fetch_add(1, AcqRel) + 1;
            let need = if clean_loss { 3 } else { 2 };
            if w >= need {
                self.demote("quic-bulk-stall");
            } else {
                self.mark_suspect(now_ms, "quic-bulk-stall-suspect");
            }
        }
    }

    pub(super) fn record_udp_pid_loss(&self, loss_bps: u32, span: u32, auto_demote: bool) {
        self.last_udp_loss_bps.store(loss_bps, Relaxed);
        if auto_demote && span >= 16 && loss_bps >= 1_200 {
            self.demote("quic-udp-pid-loss");
        }
    }
}

pub(super) struct QuicConnHealthSink {
    pub(super) health: Arc<QuicHealthMonitor>,
    pub(super) conn: Arc<QuicConn<HaloQuicExtra>>,
    pub(super) opened_with_bulk: bool,
}

impl QuicStreamHealthSink for QuicConnHealthSink {
    fn on_first_rx(&self, ttfb_ms: u64) {
        self.health.sample_conn(&self.conn);
        if !self.opened_with_bulk && self.conn.extra.bulk_streams.load(Relaxed) == 0 {
            self.health.record_first_rx(ttfb_ms);
        }
    }

    fn on_bulk_sample(&self, rx_bytes: u64, elapsed_ms: u64, max_rx_gap_ms: u64) {
        self.health.sample_conn(&self.conn);
        self.health
            .record_bulk_sample(rx_bytes, elapsed_ms, max_rx_gap_ms);
    }
}

async fn make_test_loopback_quic_server(
) -> (quinn::Endpoint, SocketAddr, tokio::task::JoinHandle<()>) {
    crate::init_crypto_provider();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let mut srv_tls = crate::ring_server_config_builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                cert.key_pair.serialize_der(),
            )),
        )
        .unwrap();
    srv_tls.alpn_protocols = vec![b"h3".to_vec()];
    let qsrv = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls).unwrap(),
    ));
    let ep = quinn::Endpoint::server(qsrv, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = ep.local_addr().unwrap();
    let ep_srv = ep.clone();
    let task = tokio::spawn(async move {
        let mut conns = Vec::new();
        while let Some(inc) = ep_srv.accept().await {
            if let Ok(c) = inc.await {
                conns.push(c);
            }
        }
    });
    (ep, addr, task)
}

async fn make_test_quic_conn(
    srv_addr: SocketAddr,
    last_used_ms: u64,
) -> Arc<QuicConn<HaloQuicExtra>> {
    let cli_cfg = build_quic_client_config(
        "localhost",
        &["h3".to_string()],
        true,
        halo_quic_transport(4, false),
    )
    .unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(cli_cfg);
    let conn = ep.connect(srv_addr, "localhost").unwrap().await.unwrap();
    HaloTelemetry::global().carriers[CARRIER_QUIC]
        .active_conns
        .fetch_add(1, Relaxed);
    Arc::new(QuicConn {
        _ep: ep,
        conn,
        extra: HaloQuicExtra {
            conn_id: NEXT_HALO_QUIC_CONN_ID.fetch_add(1, Relaxed),
            ekm: [0u8; 32],
            auth_gate: Arc::new(QuicClientAuthGate::new()),
            min_rtt_ms: AtomicU64::new(0),
            last_used_ms: AtomicU64::new(last_used_ms),
            next_assoc: AtomicU16::new(1),
            active_streams: Arc::new(AtomicUsize::new(0)),
            bulk_streams: Arc::new(AtomicUsize::new(0)),
            draining: AtomicBool::new(false),
            udp_loss_degraded: Arc::new(AtomicBool::new(false)),
            udp_loss_epoch: Arc::new(AtomicU64::new(0)),
            next_probe_token: AtomicU64::new(1),
            udp_probe_lease: SyncMutex::new(None),
            udp_pid_reset_seq: Arc::new(AtomicU64::new(0)),
            udp_recovered_seq: Arc::new(AtomicU64::new(0)),
            udp_last_reprobe_ms: Arc::new(AtomicU64::new(0)),
            udp_demux: Arc::new(DashMap::new()),
            udp_queued_bytes: Arc::new(AtomicUsize::new(0)),
            stats_cursor: SyncMutex::new(QuicStatsCursor::new(last_used_ms)),
            _ctrl_uni: None,
            cancel: CancellationToken::new(),
        },
    })
}

#[doc(hidden)]
pub async fn verify_quic_pool_fast_lane_clean_hit_for_test() {
    let (srv_ep, srv_addr, srv_task) = make_test_loopback_quic_server().await;
    let pool = HaloQuicPool::new(60_000);
    let gen = crate::dns::current_egress_generation();
    let initial_ms = mono_ms().saturating_sub(500);
    let conn = make_test_quic_conn(srv_addr, initial_ms).await;
    pool.set_fast_lane(conn.clone(), gen);

    assert!(pool.has_clean_fast_lane());
    assert_eq!(conn.extra.active_streams.load(Relaxed), 0);
    assert_eq!(conn.extra.last_used_ms.load(Relaxed), initial_ms);

    let (picked, slot) = pool
        .pick_fast_lane()
        .expect("clean fast lane should be picked");
    assert!(Arc::ptr_eq(&picked, &conn));
    assert_eq!(conn.extra.active_streams.load(Relaxed), 1);
    assert!(conn.extra.last_used_ms.load(Relaxed) >= initial_ms);

    drop(slot);
    assert_eq!(conn.extra.active_streams.load(Relaxed), 0);

    pool.drain_all();
    drop(picked);
    drop(conn);
    srv_ep.close(0u32.into(), b"done");
    srv_task.abort();
}

#[doc(hidden)]
pub async fn verify_quic_pool_fast_lane_dead_drop_for_test() {
    let (srv_ep, srv_addr, srv_task) = make_test_loopback_quic_server().await;
    let pool = HaloQuicPool::new(60_000);
    let gen = crate::dns::current_egress_generation();
    let now_ms = mono_ms();

    // Dead fast-lane entry (draining) dropped by has_clean_fast_lane
    let dead_a = make_test_quic_conn(srv_addr, now_ms).await;
    let dead_a_weak = Arc::downgrade(&dead_a);
    dead_a.extra.draining.store(true, Release);
    pool.set_fast_lane(dead_a, gen);

    assert!(!pool.has_clean_fast_lane());
    assert!(pool.fast_lane.lock().is_none());
    assert!(dead_a_weak.upgrade().is_none());

    // Dead fast-lane entry (stale egress generation) dropped by pick_fast_lane
    let dead_b = make_test_quic_conn(srv_addr, now_ms).await;
    let dead_b_weak = Arc::downgrade(&dead_b);
    pool.set_fast_lane(dead_b, gen.wrapping_add(1));

    assert!(pool.pick_fast_lane().is_none());
    assert!(pool.fast_lane.lock().is_none());
    assert!(dead_b_weak.upgrade().is_none());

    srv_ep.close(0u32.into(), b"done");
    srv_task.abort();
}

#[doc(hidden)]
pub async fn verify_quic_pool_fast_lane_poisoned_rotation_for_test() {
    let (srv_ep, srv_addr, srv_task) = make_test_loopback_quic_server().await;
    let pool = HaloQuicPool::new(60_000);
    let gen = crate::dns::current_egress_generation();
    let now_ms = mono_ms();

    // Poisoned fast-lane entry rotated into general by has_clean_fast_lane
    let poisoned_a = make_test_quic_conn(srv_addr, now_ms).await;
    poisoned_a.extra.bulk_streams.store(1, Release);
    pool.set_fast_lane(poisoned_a.clone(), gen);

    assert!(!pool.has_clean_fast_lane());
    assert!(pool.fast_lane.lock().is_none());
    {
        let g = pool.general.lock();
        assert_eq!(g.len(), 1);
        assert!(Arc::ptr_eq(&g[0].0, &poisoned_a));
    }

    // Poisoned fast-lane entry rotated into general by pick_fast_lane
    let poisoned_b = make_test_quic_conn(srv_addr, now_ms).await;
    poisoned_b.extra.bulk_streams.store(2, Release);
    pool.set_fast_lane(poisoned_b.clone(), gen);

    assert!(pool.pick_fast_lane().is_none());
    assert!(pool.fast_lane.lock().is_none());
    {
        let g = pool.general.lock();
        assert_eq!(g.len(), 2);
        assert!(g.iter().any(|(c, _)| Arc::ptr_eq(c, &poisoned_b)));
    }

    pool.drain_all();
    drop(poisoned_a);
    drop(poisoned_b);
    srv_ep.close(0u32.into(), b"done");
    srv_task.abort();
}
