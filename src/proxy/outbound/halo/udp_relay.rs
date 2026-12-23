use super::*;

pub(super) const UDP_TARGET_IDLE_RESEND_MS: u64 = 30_000;
pub(super) const UDP_FALLBACK_AID_IDLE_MS: u64 = 60_000;

pub(super) struct HaloQuicUdpRelay {
    pub(super) conn: Arc<QuicConn<HaloQuicExtra>>,
    pub(super) fallback_aid: u16,
    pub(super) addr_refresh_ms: u64,
    pub(super) targets: SyncMutex<HashMap<TargetAddr, (u16, u8, u64, u64)>>,
    pub(super) assoc_targets: Arc<DashMap<u16, (TargetAddr, AtomicU64)>>,
    pub(super) rx_tx: mpsc::Sender<DeliveredQuicUdp>,
    pub(super) rx_chan: Mutex<mpsc::Receiver<DeliveredQuicUdp>>,
    pub(super) next_pid: AtomicU16,
    pub(super) _sess: UdpSessionActiveGuard,
}

impl Drop for HaloQuicUdpRelay {
    fn drop(&mut self) {
        self.conn.extra.udp_demux.remove(&self.fallback_aid);
        self.conn
            .extra
            .udp_demux
            .remove_if(&0, |_, tx| tx.same_channel(&self.rx_tx));
        for entry in self.assoc_targets.iter() {
            self.conn.extra.udp_demux.remove(entry.key());
        }
        let mut drained = 0usize;
        while let Ok(pkt) = self.rx_chan.get_mut().try_recv() {
            drained += pkt.payload.len();
        }
        if drained > 0 {
            self.conn.extra.udp_queued_bytes.fetch_sub(drained, Relaxed);
            HaloTelemetry::global()
                .udp_queued_bytes
                .fetch_sub(drained as u64, Relaxed);
        }
    }
}

impl HaloQuicUdpRelay {
    #[inline]
    pub(super) fn is_dead(&self) -> bool {
        is_quic_conn_dead(&self.conn)
    }

    pub(super) fn drain_queued_on_close(&self) {
        let Ok(mut rx) = self.rx_chan.try_lock() else {
            return;
        };
        let mut drained = 0usize;
        while let Ok(pkt) = rx.try_recv() {
            drained += pkt.payload.len();
        }
        if drained > 0 {
            self.conn.extra.udp_queued_bytes.fetch_sub(drained, Relaxed);
            HaloTelemetry::global()
                .udp_queued_bytes
                .fetch_sub(drained as u64, Relaxed);
        }
    }

    pub(super) async fn recv_raw(&self) -> Option<DeliveredQuicUdp> {
        let mut rx = self.rx_chan.lock().await;
        if let Ok(pkt) = rx.try_recv() {
            return Some(pkt);
        }
        tokio::select! {
            biased;
            r = rx.recv() => r,
            _ = self.conn.extra.cancel.cancelled() => rx.try_recv().ok(),
            _ = self.conn.conn.closed() => rx.try_recv().ok(),
        }
    }

    pub(super) fn decode_raw(
        &self,
        d: DeliveredQuicUdp,
        buf: &mut [u8],
    ) -> Option<(usize, TargetAddr)> {
        let plen = d.payload.len();
        self.conn.extra.udp_queued_bytes.fetch_sub(plen, Relaxed);
        HaloTelemetry::global()
            .udp_queued_bytes
            .fetch_sub(plen as u64, Relaxed);
        let rx_ms = mono_ms().max(1);
        let addr = if d.aid == 0 {
            d.addr.unwrap_or(TargetAddr::Ip(HALO_ECHO_TARGET))
        } else if let Some(a) = d.addr {
            if d.aid != self.fallback_aid {
                if let Some(v) = self.assoc_targets.get(&d.aid) {
                    v.1.store(rx_ms, Relaxed);
                }
            }
            a
        } else {
            let v = self.assoc_targets.get(&d.aid)?;
            if d.aid != self.fallback_aid {
                v.1.store(rx_ms, Relaxed);
            }
            v.0.clone()
        };
        Some((copy_out(&d.payload, buf), addr))
    }

    pub(super) fn try_recv_from(&self, buf: &mut [u8]) -> Option<(usize, TargetAddr)> {
        let Ok(mut rx) = self.rx_chan.try_lock() else {
            return None;
        };
        while let Ok(raw) = rx.try_recv() {
            if let Some(pkt) = self.decode_raw(raw, buf) {
                return Some(pkt);
            }
        }
        None
    }
}

#[async_trait]
impl PacketRelay for HaloQuicUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let now_ms = mono_ms();
        let refresh_ms = self.addr_refresh_ms;
        let idle_resend_ms = UDP_TARGET_IDLE_RESEND_MS.min(refresh_ms.saturating_mul(2));
        let (assoc_id, with_addr) = if target.port() == 0 {
            self.conn.extra.udp_demux.insert(0, self.rx_tx.clone());
            (0u16, false)
        } else {
            let mut map = self.targets.lock();
            if let Some((aid, cnt, last_sent_ms, last_addr_ms)) = map.get_mut(target) {
                let idle_resumed = now_ms.saturating_sub(*last_sent_ms) >= idle_resend_ms;
                *last_sent_ms = now_ms;
                let wa = if idle_resumed {
                    *cnt = 1;
                    if let Some(v) = self.assoc_targets.get(aid) {
                        v.1.store(0, Relaxed);
                    }
                    true
                } else {
                    let last_rx_ms = self
                        .assoc_targets
                        .get(aid)
                        .map(|v| v.1.load(Relaxed))
                        .unwrap_or(0);
                    let addr_stale = now_ms.saturating_sub(*last_addr_ms) >= refresh_ms;
                    let rx_stale =
                        last_rx_ms == 0 || now_ms.saturating_sub(last_rx_ms) >= refresh_ms;
                    let need = addr_stale || rx_stale || *cnt < 4;
                    if *cnt < 4 {
                        *cnt += 1;
                    }
                    need
                };
                if wa {
                    *last_addr_ms = now_ms;
                }
                (*aid, wa)
            } else if let Some(aid) = (map.len() < 128)
                .then(|| self.conn.extra.alloc_assoc_id())
                .flatten()
            {
                self.conn.extra.udp_demux.insert(aid, self.rx_tx.clone());
                self.assoc_targets
                    .insert(aid, (target.clone(), AtomicU64::new(0)));
                map.insert(target.clone(), (aid, 1, now_ms, now_ms));
                (aid, true)
            } else {
                match self.assoc_targets.get_mut(&self.fallback_aid) {
                    Some(mut entry) => {
                        let prev_ms = entry.1.swap(now_ms, Relaxed);
                        if now_ms.saturating_sub(prev_ms) >= UDP_FALLBACK_AID_IDLE_MS {
                            entry.0 = target.clone();
                        }
                    }
                    None => {
                        self.assoc_targets
                            .insert(self.fallback_aid, (target.clone(), AtomicU64::new(now_ms)));
                    }
                }
                (self.fallback_aid, true)
            }
        };
        let pid = self.next_pid.fetch_add(1, Relaxed);
        let max_d = self.conn.conn.max_datagram_size().unwrap_or(1200);
        for_each_halo_quic_dgram(
            data,
            assoc_id,
            pid,
            with_addr.then_some(target),
            max_d,
            |pkt| {
                self.conn
                    .conn
                    .send_datagram(pkt)
                    .map_err(|e| anyhow!("HALO QUIC datagram: {e}"))
            },
        )?;
        self.conn.extra.last_used_ms.store(now_ms, Relaxed);
        HaloTelemetry::global().udp_dgrams_tx.fetch_add(1, Relaxed);
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        loop {
            let raw = self
                .recv_raw()
                .await
                .ok_or_else(|| anyhow!("HALO QUIC connection closed"))?;
            if let Some(pkt) = self.decode_raw(raw, buf) {
                return Ok(pkt);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum UdpFallbackKind {
    H2Stream,
    QuicStream,
}

impl UdpFallbackKind {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::H2Stream => "h2_stream",
            Self::QuicStream => "quic_stream",
        }
    }
}

pub(super) const UDP_STATE_PRIMARY: u8 = 0;
pub(super) const UDP_STATE_FALLBACK: u8 = 1;
pub(super) const UDP_STATE_PROBING: u8 = 2;

#[inline]
pub(super) fn udp_state_name(st: u8) -> &'static str {
    match st {
        UDP_STATE_PRIMARY => "primary",
        UDP_STATE_FALLBACK => "fallback",
        UDP_STATE_PROBING => "probing_primary",
        _ => "unknown",
    }
}

#[inline]
pub(super) fn is_quic_conn_dead(c: &QuicConn<HaloQuicExtra>) -> bool {
    c.conn.close_reason().is_some() || c.extra.cancel.is_cancelled()
}

pub(super) struct FallbackSlot {
    pub(super) id: u64,
    pub(super) relay: Arc<dyn PacketRelay>,
    pub(super) shared_quic_conn: Option<usize>,
    pub(super) dead: AtomicBool,
    pub(super) retired_ms: AtomicU64,
}

pub(super) struct UdpRelayPhase {
    pub(super) state: u8,
    pub(super) switched_at_ms: u64,
    pub(super) probe_token: u64,
    pub(super) probe_rem_pkts: u8,
    pub(super) probe_start_epoch: u64,
    pub(super) probe_reset_seq: u64,
    pub(super) reprobe_backoff_ms: u64,
    pub(super) probe_attempts: u64,
}

pub(super) enum ProbeBudget {
    SendPrimary,
    Exhausted,
    StateChanged,
}

pub(super) struct UdpRelayCore {
    pub(super) relay_id: u64,
    pub(super) alive: Arc<AtomicBool>,
    pub(super) dial: Arc<HaloDial>,
    pub(super) primary: SyncMutex<Arc<HaloQuicUdpRelay>>,
    pub(super) kind: UdpFallbackKind,
    pub(super) active_fb: SyncMutex<Option<Arc<FallbackSlot>>>,
    pub(super) retired_fb: SyncMutex<Option<Arc<FallbackSlot>>>,
    pub(super) next_fb_id: AtomicU64,
    pub(super) fallback_init: Mutex<()>,
    pub(super) rebuild_lock: Mutex<()>,
    pub(super) switch_notify: Notify,
    pub(super) phase: SyncMutex<UdpRelayPhase>,
    pub(super) transitions: SyncMutex<VecDeque<(u64, &'static str, &'static str, &'static str)>>,
}

pub(super) struct AdaptiveHaloUdpRelay {
    pub(super) core: Arc<UdpRelayCore>,
}

impl Drop for AdaptiveHaloUdpRelay {
    fn drop(&mut self) {
        self.core.release_on_drop();
    }
}

impl AdaptiveHaloUdpRelay {
    pub(super) fn new(
        dial: Arc<HaloDial>,
        primary: Arc<HaloQuicUdpRelay>,
        kind: UdpFallbackKind,
    ) -> Arc<Self> {
        let base_reprobe = dial.udp_reprobe_ms;
        let core = Arc::new(UdpRelayCore {
            relay_id: NEXT_HALO_UDP_RELAY_ID.fetch_add(1, Relaxed),
            alive: Arc::new(AtomicBool::new(true)),
            dial,
            primary: SyncMutex::new(primary),
            kind,
            active_fb: SyncMutex::new(None),
            retired_fb: SyncMutex::new(None),
            next_fb_id: AtomicU64::new(0),
            fallback_init: Mutex::new(()),
            rebuild_lock: Mutex::new(()),
            switch_notify: Notify::new(),
            phase: SyncMutex::new(UdpRelayPhase {
                state: UDP_STATE_PRIMARY,
                switched_at_ms: 0,
                probe_token: 0,
                probe_rem_pkts: 0,
                probe_start_epoch: 0,
                probe_reset_seq: 0,
                reprobe_backoff_ms: base_reprobe,
                probe_attempts: 0,
            }),
            transitions: SyncMutex::new(VecDeque::with_capacity(UDP_TRANSITION_LOG_CAP)),
        });
        Arc::new(Self { core })
    }
}

impl UdpRelayCore {
    pub(super) fn release_on_drop(&self) {
        self.alive.store(false, Release);
        let tok = {
            let mut ph = self.phase.lock();
            let t = ph.probe_token;
            ph.probe_token = 0;
            ph.probe_rem_pkts = 0;
            t
        };
        if tok != 0 {
            let primary = self.primary.lock().clone();
            primary.conn.extra.release_probe_lease(self.relay_id, tok);
        }
    }

    pub(super) fn record_transition(
        &self,
        from: &'static str,
        to: &'static str,
        reason: &'static str,
    ) {
        let mut g = self.transitions.lock();
        if g.len() >= UDP_TRANSITION_LOG_CAP {
            g.pop_front();
        }
        g.push_back((mono_ms(), from, to, reason));
    }

    pub(super) fn prune_expired_retired(&self) {
        let drain_ms = self.dial.udp_handoff_drain_ms;
        let expired_id = {
            let g = self.retired_fb.lock();
            g.as_ref().and_then(|slot| {
                let dead = slot.dead.load(Acquire)
                    || mono_ms().saturating_sub(slot.retired_ms.load(Acquire)) >= drain_ms;
                dead.then_some(slot.id)
            })
        };
        if let Some(id) = expired_id {
            let removed = {
                let mut g = self.retired_fb.lock();
                if g.as_ref().is_some_and(|s| s.id == id) {
                    g.take()
                } else {
                    None
                }
            };
            if let Some(slot) = removed {
                slot.dead.store(true, Release);
            }
        }
    }

    pub(super) fn snapshot_json(&self, now_ms: u64, phase_snap: (u8, u64, u64)) -> JsonValue {
        let (state, probe_attempts, reprobe_backoff_ms) = phase_snap;
        let p = self.primary.lock().clone();
        let active_fb = self.active_fb.lock().clone();
        let retired_fb = self.retired_fb.lock().clone();
        let drain_ms = self.dial.udp_handoff_drain_ms;
        let transitions: Vec<JsonValue> = self
            .transitions
            .lock()
            .iter()
            .map(|&(ts, from, to, reason)| {
                json!({
                    "tsMs": ts,
                    "from": from,
                    "to": to,
                    "reason": reason,
                })
            })
            .collect();
        json!({
            "state": udp_state_name(state),
            "kind": self.kind.as_str(),
            "quicConnId": p.conn.extra.conn_id,
            "primaryDead": p.is_dead(),
            "hasActiveFallback": active_fb.as_ref().is_some_and(|s| !s.dead.load(Acquire)),
            "activeFallbackId": active_fb.as_ref().map_or(0, |s| s.id),
            "hasRetiredFallback": retired_fb.as_ref().is_some_and(|s| {
                !s.dead.load(Acquire)
                    && now_ms.saturating_sub(s.retired_ms.load(Acquire)) < drain_ms
            }),
            "probeAttempts": probe_attempts,
            "reprobeBackoffMs": reprobe_backoff_ms,
            "transitions": transitions,
        })
    }

    #[inline]
    pub(super) fn clear_active_if_matches(&self, id: u64) {
        let removed = {
            let mut g = self.active_fb.lock();
            if g.as_ref().is_some_and(|s| s.id == id) {
                g.take()
            } else {
                None
            }
        };
        drop(removed);
    }

    #[inline]
    pub(super) fn clear_retired_if_matches(&self, id: u64) {
        let removed = {
            let mut g = self.retired_fb.lock();
            if g.as_ref().is_some_and(|s| s.id == id) {
                g.take()
            } else {
                None
            }
        };
        drop(removed);
    }

    pub(super) fn on_primary_eof_with_fb(
        &self,
        primary: &Arc<HaloQuicUdpRelay>,
        slot: &FallbackSlot,
        is_active: bool,
    ) -> Result<()> {
        primary.conn.extra.cancel.cancel();
        primary.drain_queued_on_close();
        if self.kind == UdpFallbackKind::QuicStream
            && slot.shared_quic_conn == Some(primary.conn.extra.conn_id as usize)
        {
            slot.dead.store(true, Release);
            if is_active {
                self.clear_active_if_matches(slot.id);
            } else {
                self.clear_retired_if_matches(slot.id);
            }
            if !self.primary_replaced(primary) {
                bail!("HALO QUIC connection closed (shared-fate)");
            }
        }
        Ok(())
    }

    #[inline]
    pub(super) fn should_switch(&self, primary: &HaloQuicUdpRelay) -> bool {
        match self.kind {
            UdpFallbackKind::H2Stream => {
                self.dial.quic_health.is_demoted()
                    || primary.conn.extra.udp_loss_degraded.load(Acquire)
            }
            UdpFallbackKind::QuicStream => primary.conn.extra.udp_loss_degraded.load(Acquire),
        }
    }

    pub(super) fn try_enter_probing(
        self: &Arc<Self>,
        primary: &Arc<HaloQuicUdpRelay>,
        now_ms: u64,
        needs_canary: bool,
    ) -> bool {
        if self.phase.lock().state != UDP_STATE_FALLBACK
            || primary
                .conn
                .extra
                .other_probe_lease_active(self.relay_id, now_ms)
        {
            return false;
        }
        let mut evicted_owner: Option<Arc<UdpRelayCore>> = None;
        let mut evicted_weak: Option<Weak<UdpRelayCore>> = None;
        let mut evicted_alive: Option<Arc<AtomicBool>> = None;
        let mut dropped_canary: Option<OwnedFlagGuard> = None;
        let mut evicted_expired = false;
        let (claimed_tok, entered) = {
            let _hand = self.dial.udp_phase_lock.write();
            let (claimed_tok, rseq, start_epoch, evicted) = {
                let mut lease = primary.conn.extra.udp_probe_lease.lock();
                let active_other = lease.as_ref().is_some_and(|cur| {
                    cur.owner_id != self.relay_id
                        && now_ms < cur.deadline_ms
                        && cur.alive.load(Acquire)
                });
                if active_other {
                    (0, 0, 0, None)
                } else {
                    let (evicted, mut stolen_canary) = match lease.take() {
                        Some(old) => {
                            evicted_alive = Some(old.alive);
                            (Some((old.owner_id, old.token, old.owner)), old.canary_guard)
                        }
                        None => (None, None),
                    };
                    let canary_res = if needs_canary {
                        stolen_canary
                            .take()
                            .or_else(|| self.dial.quic_health.try_claim_canary())
                            .map(Some)
                    } else {
                        Some(None)
                    };
                    dropped_canary = stolen_canary;
                    if let Some(canary_guard) = canary_res {
                        let new_tok = primary
                            .conn
                            .extra
                            .next_probe_token
                            .fetch_add(1, Relaxed)
                            .saturating_add(1);
                        primary.conn.extra.udp_loss_degraded.store(true, Release);
                        let rseq = primary
                            .conn
                            .extra
                            .udp_pid_reset_seq
                            .fetch_add(1, AcqRel)
                            .saturating_add(1);
                        let start_epoch = primary.conn.extra.udp_loss_epoch.load(Acquire);
                        *lease = Some(UdpProbeLease {
                            owner_id: self.relay_id,
                            token: new_tok,
                            deadline_ms: now_ms.saturating_add(UDP_REPROBE_WINDOW_MS),
                            owner: Arc::downgrade(self),
                            alive: self.alive.clone(),
                            canary_guard,
                        });
                        (new_tok, rseq, start_epoch, evicted)
                    } else {
                        (0, 0, 0, evicted)
                    }
                }
            };
            if let Some((old_id, old_tok, old_weak)) = evicted {
                if old_id != self.relay_id {
                    if let Some(old_arc) = old_weak.upgrade() {
                        evicted_expired = old_arc.expire_probing_phase_only(
                            old_tok,
                            now_ms,
                            false,
                            "probe-lease-expired",
                        );
                        evicted_owner = Some(old_arc);
                    }
                }
                evicted_weak = Some(old_weak);
            }
            if claimed_tok == 0 {
                (0, false)
            } else {
                let ok = {
                    let mut ph = self.phase.lock();
                    if !self.alive.load(Acquire) || ph.state != UDP_STATE_FALLBACK {
                        false
                    } else {
                        ph.state = UDP_STATE_PROBING;
                        ph.probe_token = claimed_tok;
                        ph.probe_rem_pkts = UDP_REPROBE_MAX_PKTS.saturating_sub(1);
                        ph.probe_start_epoch = start_epoch;
                        ph.probe_reset_seq = rseq;
                        ph.probe_attempts = ph.probe_attempts.saturating_add(1);
                        true
                    }
                };
                if ok {
                    self.record_transition("fallback", "probing_primary", "reprobe-timer");
                }
                (claimed_tok, ok)
            }
        };
        if claimed_tok != 0 && !entered {
            primary
                .conn
                .extra
                .release_probe_lease(self.relay_id, claimed_tok);
        }
        if evicted_expired {
            if let Some(ref old_arc) = evicted_owner {
                old_arc.switch_notify.notify_waiters();
            }
        }
        if entered {
            self.switch_notify.notify_waiters();
        }
        drop(evicted_owner);
        drop(evicted_weak);
        drop(evicted_alive);
        drop(dropped_canary);
        entered
    }

    pub(super) fn move_active_fb_to_retired(&self) {
        let old = self.active_fb.lock().take();
        if let Some(slot) = old {
            if !slot.dead.load(Acquire) {
                slot.retired_ms.store(mono_ms(), Release);
                let prev = self.retired_fb.lock().replace(slot);
                drop(prev);
            }
        }
    }

    pub(super) fn promote_probing_to_primary(&self, expected_tok: u64) {
        if expected_tok == 0 {
            return;
        }
        {
            let mut ph = self.phase.lock();
            if ph.state != UDP_STATE_PROBING || ph.probe_token != expected_tok {
                return;
            }
            ph.state = UDP_STATE_PRIMARY;
            ph.probe_token = 0;
            ph.probe_rem_pkts = 0;
            ph.reprobe_backoff_ms = self.dial.udp_reprobe_ms;
        }
        self.move_active_fb_to_retired();
        if self.kind == UdpFallbackKind::H2Stream && self.dial.quic_health.needs_canary() {
            self.dial.quic_health.promote_healthy();
        }
        let primary = self.primary.lock().clone();
        primary
            .conn
            .extra
            .release_probe_lease(self.relay_id, expected_tok);
        self.record_transition("probing_primary", "primary", "probe-recovered");
        self.switch_notify.notify_waiters();
    }

    pub(super) fn promote_fallback_to_primary_on_conn_recovery(&self) {
        {
            let mut ph = self.phase.lock();
            if ph.state != UDP_STATE_FALLBACK {
                return;
            }
            ph.state = UDP_STATE_PRIMARY;
            ph.reprobe_backoff_ms = self.dial.udp_reprobe_ms;
        }
        self.move_active_fb_to_retired();
        self.record_transition("fallback", "primary", "conn-recovered");
        self.switch_notify.notify_waiters();
    }

    pub(super) fn expire_probing_phase_only(
        &self,
        expected_tok: u64,
        now_ms: u64,
        stamp_conn_fail: bool,
        reason: &'static str,
    ) -> bool {
        if expected_tok == 0 {
            return false;
        }
        {
            let mut ph = self.phase.lock();
            if ph.state != UDP_STATE_PROBING || ph.probe_token != expected_tok {
                return false;
            }
            ph.state = UDP_STATE_FALLBACK;
            ph.probe_token = 0;
            ph.probe_rem_pkts = 0;
            if stamp_conn_fail {
                let base = self.dial.udp_reprobe_ms;
                let cur_bo = ph.reprobe_backoff_ms.max(base);
                ph.reprobe_backoff_ms = cur_bo
                    .saturating_mul(2)
                    .min(UDP_REPROBE_MAX_BACKOFF_MS.max(base));
            }
            ph.switched_at_ms = now_ms;
        }
        self.record_transition("probing_primary", "fallback", reason);
        true
    }

    pub(super) fn expire_probing_for_token(
        &self,
        expected_tok: u64,
        now_ms: u64,
        stamp_conn_fail: bool,
        reason: &'static str,
    ) {
        if !self.expire_probing_phase_only(expected_tok, now_ms, stamp_conn_fail, reason) {
            return;
        }
        let primary = self.primary.lock().clone();
        primary
            .conn
            .extra
            .release_probe_lease(self.relay_id, expected_tok);
        if stamp_conn_fail {
            primary
                .conn
                .extra
                .udp_last_reprobe_ms
                .store(now_ms, Release);
        }
        self.switch_notify.notify_waiters();
    }

    pub(super) fn revert_probing_to_fallback(
        &self,
        expected_tok: u64,
        now_ms: u64,
        reason: &'static str,
    ) {
        self.expire_probing_for_token(expected_tok, now_ms, true, reason);
    }

    #[inline]
    pub(super) fn primary_replaced(&self, cur: &Arc<HaloQuicUdpRelay>) -> bool {
        let p = self.primary.lock().clone();
        !Arc::ptr_eq(&p, cur)
    }

    #[inline]
    pub(super) fn live_active_fb_id(&self) -> Option<u64> {
        let g = self.active_fb.lock();
        g.as_ref().filter(|s| !s.dead.load(Acquire)).map(|s| s.id)
    }

    pub(super) fn try_reuse_live_fallback(
        &self,
        reason: &'static str,
    ) -> Option<Arc<FallbackSlot>> {
        let existing = self.active_fb.lock().clone();
        if let Some(fb) = existing {
            if !fb.dead.load(Acquire) {
                let (prev, stale_tok) = {
                    let mut ph = self.phase.lock();
                    let prev = ph.state;
                    let stale = if prev == UDP_STATE_PROBING {
                        let t = ph.probe_token;
                        ph.probe_token = 0;
                        ph.probe_rem_pkts = 0;
                        t
                    } else {
                        0
                    };
                    ph.state = UDP_STATE_FALLBACK;
                    if prev != UDP_STATE_FALLBACK {
                        ph.switched_at_ms = mono_ms();
                    }
                    (prev, stale)
                };
                if stale_tok != 0 {
                    let primary = self.primary.lock().clone();
                    primary
                        .conn
                        .extra
                        .release_probe_lease(self.relay_id, stale_tok);
                }
                if prev != UDP_STATE_FALLBACK {
                    self.record_transition(udp_state_name(prev), "fallback", reason);
                    self.switch_notify.notify_waiters();
                }
                return Some(fb);
            }
            self.clear_active_if_matches(fb.id);
        }
        None
    }

    pub(super) async fn ensure_fallback(
        &self,
        primary: &Arc<HaloQuicUdpRelay>,
        reason: &'static str,
    ) -> Option<Arc<FallbackSlot>> {
        if let Some(fb) = self.try_reuse_live_fallback(reason) {
            return Some(fb);
        }
        let _g = self.fallback_init.lock().await;
        if let Some(fb) = self.try_reuse_live_fallback(reason) {
            return Some(fb);
        }
        let (relay, shared_quic_conn) = match self.kind {
            UdpFallbackKind::H2Stream => (self.dial.dial_h2_udp().await.ok()?, None),
            UdpFallbackKind::QuicStream => (
                self.dial
                    .dial_quic_stream_udp(primary.conn.clone())
                    .await
                    .ok()?,
                Some(primary.conn.extra.conn_id as usize),
            ),
        };
        let slot = Arc::new(FallbackSlot {
            id: self.next_fb_id.fetch_add(1, Relaxed) + 1,
            relay,
            shared_quic_conn,
            dead: AtomicBool::new(false),
            retired_ms: AtomicU64::new(0),
        });
        let prev_slot = self.active_fb.lock().replace(slot.clone());
        drop(prev_slot);
        let (prev, stale_tok) = {
            let mut ph = self.phase.lock();
            let prev = ph.state;
            let stale = if prev == UDP_STATE_PROBING {
                let t = ph.probe_token;
                ph.probe_token = 0;
                ph.probe_rem_pkts = 0;
                t
            } else {
                0
            };
            ph.state = UDP_STATE_FALLBACK;
            ph.switched_at_ms = mono_ms();
            (prev, stale)
        };
        if stale_tok != 0 {
            primary
                .conn
                .extra
                .release_probe_lease(self.relay_id, stale_tok);
        }
        if prev != UDP_STATE_FALLBACK {
            self.record_transition(udp_state_name(prev), "fallback", reason);
        }
        self.switch_notify.notify_waiters();
        Some(slot)
    }

    pub(super) async fn rebuild_shared_fate_quic(
        &self,
        dead_primary: &Arc<HaloQuicUdpRelay>,
    ) -> Result<Arc<HaloQuicUdpRelay>> {
        let _g = self.rebuild_lock.lock().await;
        let cur = self.primary.lock().clone();
        if !Arc::ptr_eq(&cur, dead_primary) && !cur.is_dead() {
            return Ok(cur);
        }
        let dead_cid = cur.conn.extra.conn_id as usize;
        self.dial.quic_pool.invalidate(&cur.conn);
        let dead_active = {
            let mut g = self.active_fb.lock();
            if g.as_ref()
                .is_some_and(|s| s.shared_quic_conn == Some(dead_cid))
            {
                g.take()
            } else {
                None
            }
        };
        if let Some(slot) = dead_active {
            slot.dead.store(true, Release);
        }
        let dead_retired = {
            let mut g = self.retired_fb.lock();
            if g.as_ref()
                .is_some_and(|s| s.shared_quic_conn == Some(dead_cid))
            {
                g.take()
            } else {
                None
            }
        };
        if let Some(slot) = dead_retired {
            slot.dead.store(true, Release);
        }
        let stale_tok = {
            let mut ph = self.phase.lock();
            let t = ph.probe_token;
            ph.probe_token = 0;
            ph.probe_rem_pkts = 0;
            t
        };
        if stale_tok != 0 {
            cur.conn.extra.release_probe_lease(self.relay_id, stale_tok);
        }
        cur.drain_queued_on_close();
        let fresh = self
            .dial
            .dial_quic_udp()
            .await
            .map_err(|e| anyhow!("HALO QUIC shared-fate rebuild failed: {e}"))?;
        let old_primary = std::mem::replace(&mut *self.primary.lock(), fresh.clone());
        drop(old_primary);
        let prev = {
            let mut ph = self.phase.lock();
            let prev = ph.state;
            ph.state = UDP_STATE_PRIMARY;
            ph.probe_token = 0;
            ph.probe_rem_pkts = 0;
            ph.reprobe_backoff_ms = self.dial.udp_reprobe_ms;
            prev
        };
        self.record_transition(udp_state_name(prev), "primary", "quic-shared-fate-rebuild");
        self.switch_notify.notify_waiters();
        Ok(fresh)
    }

    pub(super) async fn send_via_fb(
        &self,
        fb: &Arc<FallbackSlot>,
        data: &[u8],
        target: &TargetAddr,
    ) -> Result<usize> {
        match fb.relay.send_to(data, target).await {
            Ok(n) => Ok(n),
            Err(e) => {
                fb.dead.store(true, Release);
                self.clear_active_if_matches(fb.id);
                self.switch_notify.notify_waiters();
                Err(e)
            }
        }
    }

    pub(super) async fn send_to(
        self: &Arc<Self>,
        data: &[u8],
        target: &TargetAddr,
    ) -> Result<usize> {
        self.prune_expired_retired();
        loop {
            let mut primary = self.primary.lock().clone();
            if primary.is_dead() {
                if self.kind == UdpFallbackKind::QuicStream {
                    primary = self.rebuild_shared_fate_quic(&primary).await?;
                } else {
                    primary.drain_queued_on_close();
                }
            }
            let (st, switched_at, reprobe_backoff, my_tok, rseq, start_epoch) = {
                let ph = self.phase.lock();
                (
                    ph.state,
                    ph.switched_at_ms,
                    ph.reprobe_backoff_ms,
                    ph.probe_token,
                    ph.probe_reset_seq,
                    ph.probe_start_epoch,
                )
            };

            match st {
                UDP_STATE_PRIMARY => {
                    let p_dead = primary.is_dead();
                    if self.kind == UdpFallbackKind::H2Stream && !p_dead {
                        self.dial.quic_health.sample_conn(&primary.conn);
                    }
                    if p_dead || self.should_switch(&primary) {
                        let reason = if p_dead {
                            "primary-dead"
                        } else if self.kind == UdpFallbackKind::H2Stream
                            && self.dial.quic_health.is_demoted()
                        {
                            "quic-demoted"
                        } else {
                            "udp-loss-degraded"
                        };
                        if let Some(fb) = self.ensure_fallback(&primary, reason).await {
                            return self.send_via_fb(&fb, data, target).await;
                        }
                    }
                    return match primary.send_to(data, target).await {
                        Ok(n) => Ok(n),
                        Err(_) if self.kind == UdpFallbackKind::QuicStream && primary.is_dead() => {
                            let fresh = self.rebuild_shared_fate_quic(&primary).await?;
                            fresh.send_to(data, target).await
                        }
                        Err(e) => Err(e),
                    };
                }
                UDP_STATE_FALLBACK => {
                    let now_ms = mono_ms();
                    let primary_alive = !primary.is_dead();
                    let node_ok = self.kind != UdpFallbackKind::H2Stream
                        || self.dial.quic_health.allows_new_quic();
                    let needs_canary = self.kind == UdpFallbackKind::H2Stream
                        && self.dial.quic_health.needs_canary();
                    if primary_alive && node_ok {
                        if !primary.conn.extra.udp_loss_degraded.load(Acquire) && !needs_canary {
                            self.promote_fallback_to_primary_on_conn_recovery();
                            return primary.send_to(data, target).await;
                        }
                        let conn_last = primary.conn.extra.udp_last_reprobe_ms.load(Acquire);
                        let ready = now_ms.saturating_sub(switched_at) >= reprobe_backoff
                            && (conn_last == 0
                                || now_ms.saturating_sub(conn_last) >= self.dial.udp_reprobe_ms);
                        if ready && self.try_enter_probing(&primary, now_ms, needs_canary) {
                            return primary.send_to(data, target).await;
                        }
                    }
                    let had_fb = self.live_active_fb_id().is_some();
                    if let Some(fb) = self.ensure_fallback(&primary, "fb-redial").await {
                        match self.send_via_fb(&fb, data, target).await {
                            Ok(n) => return Ok(n),
                            Err(e) => {
                                if had_fb && !primary.is_dead() {
                                    if let Some(rebuilt) =
                                        self.ensure_fallback(&primary, "fb-shard-rebuild").await
                                    {
                                        return self.send_via_fb(&rebuilt, data, target).await;
                                    }
                                }
                                return Err(e);
                            }
                        }
                    }
                    if primary_alive {
                        return primary.send_to(data, target).await;
                    }
                    bail!("HALO UDP primary and fallback unavailable")
                }
                UDP_STATE_PROBING => {
                    let now_ms = mono_ms();
                    if primary.is_dead() {
                        self.revert_probing_to_fallback(my_tok, now_ms, "probe-primary-dead");
                        primary.drain_queued_on_close();
                        if let Some(fb) = self.ensure_fallback(&primary, "probe-primary-dead").await
                        {
                            return self.send_via_fb(&fb, data, target).await;
                        }
                        bail!("HALO UDP primary closed during probe");
                    }
                    if !primary.conn.extra.udp_loss_degraded.load(Acquire)
                        && rseq > 0
                        && primary.conn.extra.udp_recovered_seq.load(Acquire) >= rseq
                    {
                        self.promote_probing_to_primary(my_tok);
                        return primary.send_to(data, target).await;
                    }
                    if !primary
                        .conn
                        .extra
                        .has_active_probe_lease(self.relay_id, my_tok, now_ms)
                    {
                        self.expire_probing_for_token(my_tok, now_ms, false, "probe-lease-expired");
                        if let Some(fb) =
                            self.ensure_fallback(&primary, "probe-lease-expired").await
                        {
                            return self.send_via_fb(&fb, data, target).await;
                        }
                        return primary.send_to(data, target).await;
                    }
                    let epoch_moved =
                        primary.conn.extra.udp_loss_epoch.load(Acquire) != start_epoch;
                    let budget = if epoch_moved {
                        ProbeBudget::Exhausted
                    } else {
                        let mut ph = self.phase.lock();
                        if ph.state != UDP_STATE_PROBING || ph.probe_token != my_tok {
                            ProbeBudget::StateChanged
                        } else if ph.probe_rem_pkts > 0 {
                            ph.probe_rem_pkts -= 1;
                            ProbeBudget::SendPrimary
                        } else {
                            ProbeBudget::Exhausted
                        }
                    };
                    match budget {
                        ProbeBudget::SendPrimary => return primary.send_to(data, target).await,
                        ProbeBudget::StateChanged => continue,
                        ProbeBudget::Exhausted => {
                            let reason = if epoch_moved {
                                "probe-loss-epoch"
                            } else {
                                "probe-budget-exhausted"
                            };
                            self.revert_probing_to_fallback(my_tok, now_ms, reason);
                            if let Some(fb) = self.ensure_fallback(&primary, reason).await {
                                return self.send_via_fb(&fb, data, target).await;
                            }
                            return primary.send_to(data, target).await;
                        }
                    }
                }
                _ => return primary.send_to(data, target).await,
            }
        }
    }

    pub(super) async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let drain_ms = self.dial.udp_handoff_drain_ms;
        loop {
            let primary = self.primary.lock().clone();
            let primary_dead = primary.is_dead();
            let (st, switched_at) = {
                let ph = self.phase.lock();
                (ph.state, ph.switched_at_ms)
            };
            let active_fb = self
                .active_fb
                .lock()
                .clone()
                .filter(|s| !s.dead.load(Acquire));
            let active_fb_id = active_fb.as_ref().map(|s| s.id);

            let (retired_fb, retired_sleep) = {
                let r = self.retired_fb.lock().clone();
                if let Some(slot) = r {
                    if slot.dead.load(Acquire) {
                        self.clear_retired_if_matches(slot.id);
                        (None, None)
                    } else {
                        let elapsed = mono_ms().saturating_sub(slot.retired_ms.load(Acquire));
                        if elapsed >= drain_ms {
                            slot.dead.store(true, Release);
                            self.clear_retired_if_matches(slot.id);
                            (None, None)
                        } else {
                            (Some(slot), Some(Duration::from_millis(drain_ms - elapsed)))
                        }
                    }
                } else {
                    (None, None)
                }
            };

            let poll_primary = match st {
                UDP_STATE_PRIMARY | UDP_STATE_PROBING => !primary_dead,
                UDP_STATE_FALLBACK => {
                    if primary_dead {
                        false
                    } else if active_fb.is_none() {
                        true
                    } else {
                        mono_ms().saturating_sub(switched_at) < drain_ms
                    }
                }
                _ => !primary_dead,
            };
            if poll_primary {
                if let Some(pkt) = primary.try_recv_from(buf) {
                    return Ok(pkt);
                }
            } else if primary_dead {
                primary.drain_queued_on_close();
            }

            let notif = self.switch_notify.notified();
            tokio::pin!(notif);
            notif.as_mut().enable();
            let primary_changed = self.primary_replaced(&primary);
            let cur_fb_id = self.live_active_fb_id();
            let cur_state = self.phase.lock().state;
            if primary_changed
                || cur_state != st
                || primary.is_dead() != primary_dead
                || cur_fb_id != active_fb_id
            {
                continue;
            }

            if let Some(fb) = active_fb {
                let drain_rem = if st == UDP_STATE_FALLBACK && poll_primary {
                    let elapsed = mono_ms().saturating_sub(switched_at);
                    (elapsed < drain_ms).then(|| Duration::from_millis(drain_ms - elapsed))
                } else {
                    None
                };
                tokio::select! {
                    biased;
                    r = fb.relay.recv_from(buf) => match r {
                        Ok(pkt) => return Ok(pkt),
                        Err(e) => {
                            fb.dead.store(true, Release);
                            self.clear_active_if_matches(fb.id);
                            if primary.is_dead() {
                                primary.drain_queued_on_close();
                                if self.primary_replaced(&primary) {
                                    continue;
                                }
                                return Err(e);
                            }
                            continue;
                        }
                    },
                    raw = primary.recv_raw(), if poll_primary => match raw {
                        Some(b) => {
                            if let Some(pkt) = primary.decode_raw(b, buf) {
                                return Ok(pkt);
                            }
                        }
                        None => self.on_primary_eof_with_fb(&primary, &fb, true)?,
                    },
                    _ = async {
                        if let Some(d) = drain_rem {
                            tokio::time::sleep(d).await;
                        }
                    }, if drain_rem.is_some() => {}
                    _ = &mut notif => {}
                }
                continue;
            }

            if let Some(ret) = retired_fb {
                let rem = retired_sleep.unwrap_or(Duration::from_millis(1));
                tokio::select! {
                    biased;
                    raw = primary.recv_raw(), if !primary_dead => match raw {
                        Some(b) => {
                            if let Some(pkt) = primary.decode_raw(b, buf) {
                                return Ok(pkt);
                            }
                        }
                        None => self.on_primary_eof_with_fb(&primary, &ret, false)?,
                    },
                    r = ret.relay.recv_from(buf) => match r {
                        Ok(pkt) => return Ok(pkt),
                        Err(_) => {
                            ret.dead.store(true, Release);
                            self.clear_retired_if_matches(ret.id);
                        }
                    },
                    _ = tokio::time::sleep(rem) => {
                        ret.dead.store(true, Release);
                        self.clear_retired_if_matches(ret.id);
                    }
                    _ = &mut notif => {}
                }
                continue;
            }

            if primary_dead {
                primary.drain_queued_on_close();
                if self.primary_replaced(&primary) {
                    continue;
                }
                bail!("HALO UDP primary and fallback closed");
            }
            tokio::select! {
                biased;
                raw = primary.recv_raw() => match raw {
                    Some(b) => {
                        if let Some(pkt) = primary.decode_raw(b, buf) {
                            return Ok(pkt);
                        }
                    }
                    None => {
                        primary.conn.extra.cancel.cancel();
                        primary.drain_queued_on_close();
                        let primary_changed = self.primary_replaced(&primary);
                        let has_live_fb = self.live_active_fb_id().is_some();
                        if primary_changed || has_live_fb {
                            continue;
                        }
                        bail!("HALO QUIC connection closed");
                    }
                },
                _ = &mut notif => {}
            }
        }
    }
}

#[async_trait]
impl PacketRelay for AdaptiveHaloUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        self.core.send_to(data, target).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        self.core.recv_from(buf).await
    }
}

pub(super) async fn drain_udp_tx(
    w: &mut tokio::io::WriteHalf<BoxS>,
    buf: &mut BytesMut,
) -> Result<()> {
    while !buf.is_empty() {
        let n = w.write(buf).await?;
        if n == 0 {
            bail!("HALO stream UDP write zero");
        }
        buf.advance(n);
    }
    buf.clear();
    Ok(())
}

pub(super) struct StreamUdpTx {
    pub(super) w: tokio::io::WriteHalf<BoxS>,
    pub(super) buf: BytesMut,
    pub(super) pre_hdr: BytesMut,
    pub(super) opened: bool,
    pub(super) addr_refresh_ms: u64,
    pub(super) targets: HashMap<TargetAddr, (u16, u64, u64)>,
    pub(super) next_assoc: u16,
}

pub(super) struct StreamUdpRx {
    pub(super) r: tokio::io::ReadHalf<BoxS>,
    pub(super) buf: BytesMut,
    pub(super) strip_http1: bool,
    pub(super) peer_cap: Option<Arc<AtomicU8>>,
    pub(super) assocs: HashMap<u16, TargetAddr>,
}

pub(super) struct StreamUdpPipe {
    pub(super) tx: Mutex<StreamUdpTx>,
    pub(super) rx: Mutex<StreamUdpRx>,
    pub(super) shared_assocs: SyncMutex<HashMap<u16, TargetAddr>>,
}

impl StreamUdpPipe {
    pub(super) fn new(
        raw: BoxS,
        pre_hdr: BytesMut,
        opened: bool,
        strip_http1: bool,
        addr_refresh_ms: u64,
        peer_cap: Option<Arc<AtomicU8>>,
    ) -> Self {
        let (r, w) = tokio::io::split(raw);
        Self {
            tx: Mutex::new(StreamUdpTx {
                w,
                buf: BytesMut::with_capacity(2048 + pre_hdr.len()),
                pre_hdr,
                opened,
                addr_refresh_ms,
                targets: HashMap::new(),
                next_assoc: UDP_FALLBACK_STREAM_AID + 1,
            }),
            rx: Mutex::new(StreamUdpRx {
                r,
                buf: BytesMut::with_capacity(16 * 1024),
                strip_http1,
                peer_cap,
                assocs: HashMap::new(),
            }),
            shared_assocs: SyncMutex::new(HashMap::new()),
        }
    }

    pub(super) fn fast(raw: BoxS, addr_refresh_ms: u64) -> Self {
        let mut pre = BytesMut::with_capacity(2);
        pre.put_u8(FAST_STREAM_MAGIC);
        pre.put_u8(FRAME_OPEN_UDP);
        Self::new(raw, pre, true, false, addr_refresh_ms, None)
    }

    pub(super) async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let StreamUdpTx {
            w,
            buf,
            pre_hdr,
            opened,
            addr_refresh_ms,
            targets,
            next_assoc,
        } = &mut *self.tx.lock().await;
        drain_udp_tx(w, buf).await?;
        if !pre_hdr.is_empty() {
            buf.extend_from_slice(&pre_hdr.split());
        }
        if !*opened {
            encode_plain_frame(buf, 0, FRAME_OPEN_UDP, 0, &[]);
            *opened = true;
        }
        let now_ms = mono_ms();
        let refresh_ms = *addr_refresh_ms;
        let idle_resend_ms = UDP_TARGET_IDLE_RESEND_MS.min(refresh_ms.saturating_mul(2));
        let (assoc_id, with_addr) = if target.port() == 0 {
            (0u16, false)
        } else if let Some((aid, last_sent_ms, last_addr_ms)) = targets.get_mut(target) {
            let idle_resumed = now_ms.saturating_sub(*last_sent_ms) >= idle_resend_ms;
            *last_sent_ms = now_ms;
            let addr_stale = now_ms.saturating_sub(*last_addr_ms) >= refresh_ms;
            let wa = idle_resumed || addr_stale;
            if wa {
                *last_addr_ms = now_ms;
            }
            (*aid, wa)
        } else if targets.len() < 255 {
            let aid = (*next_assoc).max(UDP_FALLBACK_STREAM_AID + 1);
            *next_assoc = aid.wrapping_add(1).max(UDP_FALLBACK_STREAM_AID + 1);
            targets.insert(target.clone(), (aid, now_ms, now_ms));
            self.shared_assocs.lock().insert(aid, target.clone());
            (aid, true)
        } else {
            self.shared_assocs
                .lock()
                .entry(UDP_FALLBACK_STREAM_AID)
                .or_insert_with(|| target.clone());
            (UDP_FALLBACK_STREAM_AID, true)
        };
        let prev_len = buf.len();
        if let Err(e) = encode_halo_stream_udp(buf, assoc_id, with_addr.then_some(target), data) {
            buf.truncate(prev_len);
            return Err(e);
        }
        drain_udp_tx(w, buf).await?;
        w.flush().await?;
        Ok(data.len())
    }

    pub(super) async fn recv_frame<T>(&self, f: impl FnOnce(&[u8], TargetAddr) -> T) -> Result<T> {
        let StreamUdpRx {
            r,
            buf,
            strip_http1,
            peer_cap,
            assocs,
        } = &mut *self.rx.lock().await;
        loop {
            while *strip_http1 {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let end = pos + 4;
                    let (code, line) = http_status(&buf[..end]);
                    if code != Some(101) {
                        bail!("HALO UDP upgrade rejected: {line}");
                    }
                    if let Some(slot) = peer_cap.take() {
                        slot.store(peer_cap_from_http1_hdrs(&buf[..end]), Release);
                    }
                    buf.advance(end);
                    *strip_http1 = false;
                    break;
                }
                if buf.len() >= 8192 {
                    bail!("HALO UDP response header > 8192B");
                }
                buf.reserve(4096);
                if r.read_buf(buf).await? == 0 {
                    bail!("EOF HALO UDP 101");
                }
            }
            if let Some(frame) = parse_halo_stream_udp_frame(buf)? {
                match frame {
                    StreamUdpFrame::Fin { total } => {
                        buf.advance(total);
                        bail!("HALO stream UDP closed");
                    }
                    StreamUdpFrame::Other { total } => {
                        buf.advance(total);
                        continue;
                    }
                    StreamUdpFrame::Dgram {
                        aid,
                        addr: opt_addr,
                        payload_range: (po, pe),
                        total,
                    } => {
                        let resolved = if aid == 0 {
                            Some(opt_addr.unwrap_or(TargetAddr::Ip(HALO_ECHO_TARGET)))
                        } else if let Some(a) = opt_addr {
                            if aid != UDP_FALLBACK_STREAM_AID {
                                assocs.insert(aid, a.clone());
                            }
                            Some(a)
                        } else {
                            assocs
                                .get(&aid)
                                .cloned()
                                .or_else(|| self.shared_assocs.lock().get(&aid).cloned())
                        };
                        if let Some(a) = resolved {
                            let res = f(&buf[po..pe], a);
                            buf.advance(total);
                            return Ok(res);
                        }
                        buf.advance(total);
                        continue;
                    }
                }
            }
            if buf.is_empty() {
                buf.clear();
            }
            buf.reserve(16 * 1024);
            if r.read_buf(buf).await? == 0 {
                bail!("HALO stream UDP closed");
            }
        }
    }
}

pub(super) struct HaloStreamUdpRelay {
    pub(super) pipe: StreamUdpPipe,
    pub(super) _sess: UdpSessionActiveGuard,
}

impl HaloStreamUdpRelay {
    pub(super) fn into_relay(raw: BoxS, addr_refresh_ms: u64) -> Arc<dyn PacketRelay> {
        Self::into_relay_with_opts(raw, BytesMut::new(), false, false, addr_refresh_ms, None)
    }

    pub(super) fn into_fast_relay(raw: BoxS, addr_refresh_ms: u64) -> Arc<dyn PacketRelay> {
        Arc::new(Self {
            pipe: StreamUdpPipe::fast(raw, addr_refresh_ms),
            _sess: UdpSessionActiveGuard::open(),
        })
    }

    pub(super) fn into_relay_with_opts(
        raw: BoxS,
        pre_hdr: BytesMut,
        opened: bool,
        strip_http1: bool,
        addr_refresh_ms: u64,
        peer_cap: Option<Arc<AtomicU8>>,
    ) -> Arc<dyn PacketRelay> {
        Arc::new(Self {
            pipe: StreamUdpPipe::new(raw, pre_hdr, opened, strip_http1, addr_refresh_ms, peer_cap),
            _sess: UdpSessionActiveGuard::open(),
        })
    }
}

#[async_trait]
impl PacketRelay for HaloStreamUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        self.pipe.send_to(data, target).await
    }

    async fn recv_from(&self, out: &mut [u8]) -> Result<(usize, TargetAddr)> {
        self.pipe.recv_frame(|s, a| (copy_out(s, out), a)).await
    }
}

type ShardPipes = Arc<[Arc<StreamUdpPipe>]>;

pub(super) fn fail_sharded_udp(
    shards: &SyncMutex<Option<ShardPipes>>,
    failed: &AtomicBool,
    fail_reason: &SyncMutex<Option<String>>,
    cancel: &CancellationToken,
    reason: String,
) {
    {
        let mut r = fail_reason.lock();
        if r.is_none() {
            *r = Some(reason);
        }
    }
    failed.store(true, Release);
    let dropped = shards.lock().take();
    drop(dropped);
    cancel.cancel();
}

pub(super) fn sharded_udp_err(fail_reason: &SyncMutex<Option<String>>) -> anyhow::Error {
    match fail_reason.lock().clone() {
        Some(msg) => anyhow!("HALO sharded QUIC stream UDP closed: {msg}"),
        None => anyhow!("HALO sharded QUIC stream UDP closed"),
    }
}

pub(super) struct ShardedQuicStreamUdpRelay {
    pub(super) shards: Arc<SyncMutex<Option<ShardPipes>>>,
    pub(super) rr: AtomicUsize,
    pub(super) rx: Option<Mutex<mpsc::Receiver<(Bytes, TargetAddr)>>>,
    pub(super) failed: Arc<AtomicBool>,
    pub(super) fail_reason: Arc<SyncMutex<Option<String>>>,
    pub(super) cancel: CancellationToken,
    pub(super) _sess: UdpSessionActiveGuard,
}

impl Drop for ShardedQuicStreamUdpRelay {
    fn drop(&mut self) {
        let dropped = self.shards.lock().take();
        drop(dropped);
        self.cancel.cancel();
    }
}

impl ShardedQuicStreamUdpRelay {
    pub(super) async fn new(dial: &HaloDial, st: &Arc<QuicConn<HaloQuicExtra>>) -> Result<Self> {
        let first = dial
            .open_quic_udp_pipe(st, true)
            .await?
            .ok_or_else(|| anyhow!("HALO QUIC stream UDP shard 0 unavailable"))?;
        let mut opened = Vec::with_capacity(QUIC_UDP_STREAM_SHARDS);
        opened.push(first);
        for _ in 1..QUIC_UDP_STREAM_SHARDS {
            if dial.shutdown.is_cancelled() {
                bail!("HALO outbound shutdown");
            }
            if is_quic_conn_dead(st) {
                bail!("HALO QUIC connection closed");
            }
            match dial.open_quic_udp_pipe(st, false).await {
                Ok(Some(pipe)) => opened.push(pipe),
                Ok(None) | Err(_) => break,
            }
        }
        let pipes: Arc<[Arc<StreamUdpPipe>]> = Arc::from(opened);
        let shards = Arc::new(SyncMutex::new(Some(pipes.clone())));
        let failed = Arc::new(AtomicBool::new(false));
        let fail_reason = Arc::new(SyncMutex::new(None));
        let cancel = st.extra.cancel.child_token();
        let rx = if pipes.len() == 1 {
            None
        } else {
            let (tx, rx) = mpsc::channel(512);
            for pipe in pipes.iter() {
                let pipe = pipe.clone();
                let tx = tx.clone();
                let c = cancel.clone();
                let sh = shards.clone();
                let fl = failed.clone();
                let fr = fail_reason.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            _ = c.cancelled() => break,
                            r = pipe.recv_frame(|s, a| (Bytes::copy_from_slice(s), a)) => match r {
                                Ok((pkt, addr)) => {
                                    tokio::select! {
                                        biased;
                                        _ = c.cancelled() => break,
                                        sr = tx.send((pkt, addr)) => {
                                            if sr.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    if !c.is_cancelled() {
                                        fail_sharded_udp(&sh, &fl, &fr, &c, e.to_string());
                                    }
                                    break;
                                }
                            }
                        }
                    }
                });
            }
            Some(Mutex::new(rx))
        };
        Ok(Self {
            shards,
            rr: AtomicUsize::new(0),
            rx,
            failed,
            fail_reason,
            cancel,
            _sess: UdpSessionActiveGuard::open(),
        })
    }
}

#[async_trait]
impl PacketRelay for ShardedQuicStreamUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        if self.failed.load(Acquire) || self.cancel.is_cancelled() {
            return Err(sharded_udp_err(&self.fail_reason));
        }
        let pipes = self.shards.lock().clone();
        let Some(pipes) = pipes else {
            return Err(sharded_udp_err(&self.fail_reason));
        };
        let idx = if target.port() == 0 {
            self.rr.fetch_add(1, Relaxed) % pipes.len()
        } else {
            let mut h = DefaultHasher::new();
            target.hash(&mut h);
            (h.finish() as usize) % pipes.len()
        };
        match pipes[idx].send_to(data, target).await {
            Ok(n) => Ok(n),
            Err(e) => {
                fail_sharded_udp(
                    &self.shards,
                    &self.failed,
                    &self.fail_reason,
                    &self.cancel,
                    e.to_string(),
                );
                Err(e)
            }
        }
    }

    async fn recv_from(&self, out: &mut [u8]) -> Result<(usize, TargetAddr)> {
        if let Some(ref rx) = self.rx {
            let Some((pkt, addr)) = rx.lock().await.recv().await else {
                return Err(sharded_udp_err(&self.fail_reason));
            };
            return Ok((copy_out(&pkt, out), addr));
        }
        if self.failed.load(Acquire) || self.cancel.is_cancelled() {
            return Err(sharded_udp_err(&self.fail_reason));
        }
        let pipe = self.shards.lock().as_ref().map(|p| p[0].clone());
        let Some(pipe) = pipe else {
            return Err(sharded_udp_err(&self.fail_reason));
        };
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(sharded_udp_err(&self.fail_reason)),
            r = pipe.recv_frame(|s, a| (copy_out(s, out), a)) => match r {
                Ok(pkt) => Ok(pkt),
                Err(e) => {
                    fail_sharded_udp(
                        &self.shards,
                        &self.failed,
                        &self.fail_reason,
                        &self.cancel,
                        e.to_string(),
                    );
                    Err(e)
                }
            }
        }
    }
}

pub(super) struct HybridStreamUdpRelay {
    pub(super) dial: Arc<HaloDial>,
    pub(super) qconn: Arc<QuicConn<HaloQuicExtra>>,
    pub(super) quic_relay: Arc<dyn PacketRelay>,
    pub(super) quic_dead: AtomicBool,
    pub(super) h2_fb: SyncMutex<Option<Arc<dyn PacketRelay>>>,
    pub(super) h2_init: Mutex<()>,
    pub(super) switched_ms: AtomicU64,
    pub(super) switch_notify: Notify,
}

impl HybridStreamUdpRelay {
    pub(super) fn new(
        dial: Arc<HaloDial>,
        qconn: Arc<QuicConn<HaloQuicExtra>>,
        quic_relay: Arc<dyn PacketRelay>,
    ) -> Self {
        Self {
            dial,
            qconn,
            quic_relay,
            quic_dead: AtomicBool::new(false),
            h2_fb: SyncMutex::new(None),
            h2_init: Mutex::new(()),
            switched_ms: AtomicU64::new(0),
            switch_notify: Notify::new(),
        }
    }

    #[inline]
    pub(super) fn quic_usable(&self) -> bool {
        !self.quic_dead.load(Acquire)
            && !self.dial.quic_health.is_demoted()
            && !is_quic_conn_dead(&self.qconn)
    }

    pub(super) async fn ensure_h2_fb(&self) -> Result<Arc<dyn PacketRelay>> {
        let existing = self.h2_fb.lock().clone();
        if let Some(fb) = existing {
            return Ok(fb);
        }
        let _g = self.h2_init.lock().await;
        let existing = self.h2_fb.lock().clone();
        if let Some(fb) = existing {
            return Ok(fb);
        }
        if self.dial.shutdown.is_cancelled() {
            bail!("HALO outbound shutdown");
        }
        if self.dial.is_auth_rejected() {
            bail!("HALO QUIC auth rejected");
        }
        let fb = self.dial.dial_h2_udp().await?;
        self.dial.spawn_prewarm_h2_pool();
        let now_ms = mono_ms().max(1);
        let _ = self
            .switched_ms
            .compare_exchange(0, now_ms, AcqRel, Acquire);
        *self.h2_fb.lock() = Some(fb.clone());
        self.switch_notify.notify_waiters();
        Ok(fb)
    }
}

#[async_trait]
impl PacketRelay for HybridStreamUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let existing = self.h2_fb.lock().clone();
        if let Some(fb) = existing {
            return fb.send_to(data, target).await;
        }
        if !is_quic_conn_dead(&self.qconn) {
            self.dial.quic_health.sample_conn(&self.qconn);
        }
        if self.quic_usable() {
            match self.quic_relay.send_to(data, target).await {
                Ok(n) => return Ok(n),
                Err(_) => {
                    self.quic_dead.store(true, Release);
                }
            }
        } else if is_quic_conn_dead(&self.qconn) {
            self.quic_dead.store(true, Release);
        }
        let fb = self.ensure_h2_fb().await?;
        fb.send_to(data, target).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let drain_ms = self.dial.udp_handoff_drain_ms;
        let mut drain_buf: Option<Vec<u8>> = None;
        loop {
            let fb_opt = self.h2_fb.lock().clone();
            if let Some(fb) = fb_opt {
                let sw = self.switched_ms.load(Acquire);
                let elapsed = if sw > 0 {
                    mono_ms().saturating_sub(sw)
                } else {
                    drain_ms
                };
                let can_drain = !self.quic_dead.load(Acquire)
                    && !is_quic_conn_dead(&self.qconn)
                    && elapsed < drain_ms;
                if can_drain {
                    let rem = Duration::from_millis(drain_ms - elapsed);
                    let qbuf = drain_buf.get_or_insert_with(|| vec![0u8; buf.len()]);
                    tokio::select! {
                        biased;
                        r = fb.recv_from(buf) => return r,
                        r = self.quic_relay.recv_from(qbuf) => match r {
                            Ok((n, addr)) => return Ok((copy_out(&qbuf[..n], buf), addr)),
                            Err(_) => {
                                self.quic_dead.store(true, Release);
                                continue;
                            }
                        },
                        _ = tokio::time::sleep(rem) => continue,
                    }
                }
                return fb.recv_from(buf).await;
            }

            if !self.quic_usable() {
                if is_quic_conn_dead(&self.qconn) {
                    self.quic_dead.store(true, Release);
                }
                let _ = self.ensure_h2_fb().await?;
                continue;
            }

            let notif = self.switch_notify.notified();
            tokio::pin!(notif);
            notif.as_mut().enable();
            let has_fb = self.h2_fb.lock().is_some();
            if has_fb {
                continue;
            }
            tokio::select! {
                biased;
                r = self.quic_relay.recv_from(buf) => match r {
                    Ok(pkt) => return Ok(pkt),
                    Err(e) => {
                        self.quic_dead.store(true, Release);
                        let has_fb = self.h2_fb.lock().is_some();
                        if has_fb {
                            continue;
                        }
                        if self.ensure_h2_fb().await.is_ok() {
                            continue;
                        }
                        return Err(e);
                    }
                },
                _ = &mut notif => continue,
            }
        }
    }
}
