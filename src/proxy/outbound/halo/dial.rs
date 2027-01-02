use super::*;

pub(super) type HaloTcpStandbyPool = Arc<StandbyPool<(RustlsRecordStream<BoxS>, [u8; 32])>>;

pub(super) struct HaloDial {
    pub(super) core: OutboundCore,
    pub(super) master_key: [u8; 32],
    pub(super) sni_bind: [u8; 32],
    pub(super) profile: HaloProfile,
    pub(super) plan: EffectiveHaloPlan,
    pub(super) traffic_class: TrafficClass,
    pub(super) auto_policy: AutoPolicy,
    pub(super) cc_name: String,
    pub(super) headstart_override_ms: Option<u64>,
    pub(super) udp_addr_refresh_ms: u64,
    pub(super) udp_handoff_drain_ms: u64,
    pub(super) udp_reprobe_ms: u64,
    pub(super) sni: String,
    pub(super) path: String,
    pub(super) h2_uri: Option<Uri>,
    pub(super) quic_client_cfg: quinn::ClientConfig,
    pub(super) skip_cert_verify: bool,
    pub(super) sal_pw: Option<Vec<u8>>,
    pub(super) port_hop_secs: u64,
    pub(super) tcp_concurrent: bool,
    pub(super) dns: Arc<DnsResolver>,
    pub(super) quic_pool: Arc<HaloQuicPool>,
    pub(super) quic_health: Arc<QuicHealthMonitor>,
    pub(super) h2_pool: Option<HaloH2Pool>,
    pub(super) tcp_standby: Option<HaloTcpStandbyPool>,
    pub(super) pool_reap_tick_ms: u64,
    pub(super) idle_reaper_running: Arc<AtomicBool>,
    pub(super) shutdown: CancellationToken,
    pub(super) opened_reqs: AtomicU64,
    pub(super) next_stream_id: AtomicU32,
    pub(super) quic_ewma_ms: AtomicU64,
    pub(super) h2_ewma_ms: AtomicU64,
    pub(super) zero_rtt_conns: Arc<AtomicU64>,
    pub(super) peer_v20: Arc<AtomicU8>,
    pub(super) auth_rejected_gen: Arc<AtomicU64>,
    pub(super) last_reason: Arc<SyncMutex<&'static str>>,
    pub(super) udp_relays: SyncMutex<Vec<Weak<UdpRelayCore>>>,
    pub(super) udp_phase_lock: SyncRwLock<()>,
}

impl HaloPoolInspect for HaloDial {
    fn pool_snapshot(&self) -> JsonValue {
        let (now_ms, eg) = (mono_ms(), self.dns.egress().generation());
        let (qg, qfast, qact, qbulk, q_min_rtt, q_fast_rtt) = self.quic_pool.stats();
        let (h2c, h2fast, h2act, h2bulk) = self
            .h2_pool
            .as_ref()
            .map_or((0, false, 0, 0), |p| p.stats(&self.profile));
        let cd_rem = self.quic_health.cooldown_rem_ms_ro(now_ms, eg);
        let live_relays: Vec<Arc<UdpRelayCore>> = {
            let g = self.udp_relays.lock();
            g.iter()
                .filter_map(|w| w.upgrade())
                .filter(|r| r.alive.load(Acquire))
                .collect()
        };
        let mut phase_snaps = Vec::with_capacity(live_relays.len());
        {
            let _g = self.udp_phase_lock.read();
            for r in &live_relays {
                let ph = r.phase.lock();
                phase_snaps.push((ph.state, ph.probe_attempts, ph.reprobe_backoff_ms));
            }
        }
        let udp_sessions: Vec<JsonValue> = live_relays
            .into_iter()
            .zip(phase_snaps)
            .map(|(r, snap)| r.snapshot_json(now_ms, snap))
            .collect();
        json!({
            "name": self.core.name,
            "carrier": self.plan.carrier.as_str(),
            "flow": self.plan.flow.as_str(),
            "udpRelayMode": self.plan.udp_mode.as_str(),
            "trafficClass": self.traffic_class.as_str(),
            "autoPolicy": self.auto_policy.as_str(),
            "congestionController": self.cc_name,
            "quicGeneralConns": qg,
            "quicFastLane": qfast,
            "quicActiveStreams": qact,
            "quicBulkStreams": qbulk,
            "quicMinRttMs": q_min_rtt,
            "quicFastLaneRttMs": q_fast_rtt,
            "quicEcmpSwaps": self.quic_pool.ecmp_swaps.load(Relaxed),
            "quicZeroRttConns": self.zero_rtt_conns.load(Relaxed),
            "quicHealthState": self.quic_health.state_str_ro(now_ms, eg),
            "quicDemoteReason": self.quic_health.reason_str_ro(eg),
            "quicTxLossPct": (self.quic_health.tx_loss_bps_ro(eg) as f64) / 100.0,
            "quicUdpLossPct": (self.quic_health.udp_loss_bps_ro(eg) as f64) / 100.0,
            "h2Conns": h2c,
            "h2FastLane": h2fast,
            "h2ActiveStreams": h2act,
            "h2BulkStreams": h2bulk,
            "tcpStandbyConns": self.tcp_standby.as_ref().map_or(0, |p| p.len_live()),
            "quicEwmaMs": self.quic_ewma_ms.load(Relaxed),
            "h2EwmaMs": self.h2_ewma_ms.load(Relaxed),
            "headstartMs": self.effective_headstart_ms(),
            "cooldownRemMs": cd_rem,
            "consecQuicFails": self.quic_health.consec_fails_ro(eg),
            "peerV20": self.peer_v20.load(Relaxed) >= 2,
            "peerV21": self.peer_v20.load(Relaxed) >= 3,
            "lastReason": *self.last_reason.lock(),
            "udpSessions": udp_sessions,
        })
    }
    fn active_streams(&self) -> (usize, usize) {
        let (_, _, qact, _, _, _) = self.quic_pool.stats();
        let (_, _, h2act, _) = self
            .h2_pool
            .as_ref()
            .map_or((0, false, 0, 0), |p| p.stats(&self.profile));
        (qact, h2act)
    }
}

impl HaloDial {
    pub(super) fn register_udp_relay(&self, relay: &Arc<AdaptiveHaloUdpRelay>) {
        let mut g = self.udp_relays.lock();
        g.retain(|w| w.strong_count() > 0);
        if g.len() < 64 {
            g.push(Arc::downgrade(&relay.core));
        }
    }

    pub(super) fn reclaim_expired_udp_probe_leases(&self, now_ms: u64) {
        let relays: Vec<Arc<UdpRelayCore>> = {
            let g = self.udp_relays.lock();
            g.iter().filter_map(|w| w.upgrade()).collect()
        };
        for r in relays {
            let primary = r.primary.lock().clone();
            let evicted = {
                let _hand = self.udp_phase_lock.write();
                let expired = {
                    let mut lease = primary.conn.extra.udp_probe_lease.lock();
                    let stale = lease
                        .as_ref()
                        .is_some_and(|cur| now_ms >= cur.deadline_ms || !cur.alive.load(Acquire));
                    if stale {
                        lease.take()
                    } else {
                        None
                    }
                };
                expired.map(|old| EvictedProbeLease::from_taken_locked(old, now_ms, None))
            };
            if let Some(ev) = evicted {
                ev.finish_outside_locks();
            }
        }
    }

    pub(super) fn is_cdn(&self) -> bool {
        self.plan.flow == HaloFlow::Cdn
    }

    pub(super) fn effective_class(&self, meta: &Metadata) -> TrafficClass {
        match self.traffic_class {
            TrafficClass::Auto => {
                if meta.dst_port == 53
                    || meta.dst_port == 853
                    || meta.dst_port == 22
                    || meta.dst_port == 123
                    || matches!(meta.network, crate::common::Network::Udp)
                {
                    TrafficClass::Interactive
                } else {
                    TrafficClass::Standard
                }
            }
            explicit => explicit,
        }
    }

    pub(super) fn tls_opts(&self, alpn: &str) -> TlsOptions {
        TlsOptions {
            sni: self.sni.clone(),
            alpn: vec![alpn.into()],
            skip_cert_verify: self.skip_cert_verify,
        }
    }

    pub(super) fn wrap_client_halo(
        &self,
        outer: HaloOuter,
        hdr: BytesMut,
        strip: RespStripMode,
        meta: &Metadata,
        splice: bool,
    ) -> BoxS {
        Box::new(
            HaloStream::new_client(
                outer,
                self.next_sid(),
                self.profile.clone(),
                hdr,
                strip,
                self.hints_for_meta(meta),
                meta.target_addr(),
                splice,
            )
            .with_peer_cap_probe(self.peer_v20.clone()),
        )
    }

    #[inline]
    pub(super) fn is_auth_rejected(&self) -> bool {
        let g = self.auth_rejected_gen.load(Acquire);
        g != u64::MAX && g == self.dns.egress().generation()
    }

    #[inline]
    pub(super) fn mark_auth_rejected(&self) {
        let eg = self.dns.egress().generation();
        if self.auth_rejected_gen.swap(eg, AcqRel) != eg {
            HaloTelemetry::global().carriers[CARRIER_QUIC].record_fail(HaloFailKind::Auth);
        }
        *self.last_reason.lock() = "quic-auth-rejected";
    }

    pub(super) fn hints_for_meta(&self, meta: &Metadata) -> u8 {
        let mut h = 0u8;
        if meta.dst_port == 443 || meta.dst_port == 853 || meta.sniffed_host.is_some() {
            h |= HINT_ENCRYPTED;
        }
        if self.effective_class(meta) == TrafficClass::Interactive {
            h |= HINT_LOW_LATENCY;
        }
        h
    }

    pub(super) fn next_sid(&self) -> u32 {
        let s = self.next_stream_id.fetch_add(1, Relaxed);
        if s == 0 {
            self.next_stream_id.fetch_add(1, Relaxed).max(1)
        } else {
            s
        }
    }

    #[inline]
    pub(super) fn effective_headstart_ms(&self) -> u64 {
        if let Some(ov) = self.headstart_override_ms {
            return ov.clamp(20, 5000);
        }
        if self.auto_policy == AutoPolicy::Fixed {
            return AUTO_QUIC_HEADSTART_MS;
        }
        let eg = self.dns.egress().generation();
        if self.quic_health.consec_fails_ro(eg) > 0 {
            return 60;
        }
        let q = self.quic_ewma_ms.load(Relaxed);
        let h = self.h2_ewma_ms.load(Relaxed);
        if q > 0 && h > 0 && q > h.saturating_mul(3) / 2 {
            return 50;
        }
        let min_rtt = self.quic_health.min_rtt_ms.load(Relaxed);
        let base = if q > 0 { q } else { min_rtt };
        if base > 0 {
            (base.saturating_mul(9) / 5).clamp(75, 800)
        } else {
            220
        }
    }

    pub(super) fn sample_quic_pool_health(&self) {
        if self.plan.carrier != HaloCarrier::Auto {
            return;
        }
        for c in self.quic_pool.snapshot_live_conns() {
            self.quic_health.sample_conn(&c);
        }
    }

    #[inline]
    fn has_live_h2(&self) -> bool {
        self.h2_pool
            .as_ref()
            .is_some_and(|p| p.has_live(&self.profile))
    }

    pub(super) fn should_bypass_quic_for_interactive_probe(&self, meta: &Metadata) -> bool {
        self.effective_class(meta) != TrafficClass::Bulk
            && self.has_live_h2()
            && self.quic_pool.all_general_bulk()
            && (!self.quic_pool.has_clean_fast_lane() || self.quic_health.is_suspect_or_demoted())
    }

    #[inline]
    pub(super) fn note_quic_success(&self, reason: &'static str) {
        self.quic_health.note_dial_success();
        *self.last_reason.lock() = reason;
    }

    #[inline]
    pub(super) fn note_quic_cooldown_kind(&self, kind: HaloFailKind, reason: &'static str) {
        self.quic_health.note_dial_cooldown(kind);
        *self.last_reason.lock() = reason;
    }

    #[inline]
    pub(super) fn in_quic_cooldown(&self) -> bool {
        self.quic_health.in_dial_cooldown()
    }

    pub(super) async fn dial_tcp_raw(&self) -> Result<tokio::net::TcpStream> {
        self.core
            .dial_tcp(&self.dns, self.tcp_concurrent, secs(10))
            .await
    }

    pub(super) async fn handle_quic_attempt<T, F: Future<Output = Result<T>>>(
        &self,
        res: Result<T>,
        ok_reason: &'static str,
        err_reason: &'static str,
        fb_fut: F,
    ) -> Result<T> {
        match res {
            Ok(v) => {
                self.note_quic_success(ok_reason);
                Ok(v)
            }
            Err(e) => {
                let kind = classify_halo_err(&e);
                if kind == HaloFailKind::Auth {
                    self.mark_auth_rejected();
                    return Err(e);
                }
                self.note_quic_cooldown_kind(kind, err_reason);
                fb_fut.await
            }
        }
    }

    pub(super) async fn try_quic_or<T, Q, F>(self: &Arc<Self>, quic_fut: Q, fb_fut: F) -> Result<T>
    where
        Q: Future<Output = Result<T>>,
        F: Future<Output = Result<T>>,
    {
        if self.is_auth_rejected() {
            *self.last_reason.lock() = "quic-auth-rejected";
            bail!("HALO QUIC auth rejected");
        }
        self.sample_quic_pool_health();

        // Gate demotion & cooldown BEFORE checking live QUIC pool!
        if self.quic_health.is_demoted() {
            *self.last_reason.lock() = "quic-degraded-fallback";
            return fb_fut.await;
        }
        if self.in_quic_cooldown() {
            *self.last_reason.lock() = "quic-cooldown-fallback";
            return fb_fut.await;
        }
        if self.quic_health.is_suspect() && self.has_live_h2() {
            let q_ms = self.quic_ewma_ms.load(Relaxed);
            let h_ms = self.h2_ewma_ms.load(Relaxed);
            if q_ms == 0 || h_ms == 0 || h_ms <= q_ms.saturating_mul(5) / 4 {
                *self.last_reason.lock() = "quic-suspect-warm-h2";
                return fb_fut.await;
            }
        }

        // Single non-disruptive canary probe when demotion cooldown expires
        if self.quic_health.needs_canary() {
            let _canary_guard = match self.quic_health.try_claim_canary() {
                Some(g) => g,
                None => {
                    self.reclaim_expired_udp_probe_leases(mono_ms());
                    let Some(g) = self.quic_health.try_claim_canary() else {
                        *self.last_reason.lock() = "quic-canary-other-on-h2";
                        return fb_fut.await;
                    };
                    g
                }
            };
            let t0 = Instant::now();
            match timed(secs(2), quic_fut, "HALO QUIC canary timeout").await {
                Ok(v) => {
                    let dial_ms = t0.elapsed().as_millis() as u64;
                    let h2_ms = self.h2_ewma_ms.load(Relaxed);
                    self.sample_quic_pool_health();
                    let tx_loss = self.quic_health.last_tx_loss_bps.load(Relaxed);
                    let too_slow = h2_ms > 0 && dial_ms > (h2_ms.saturating_mul(13) / 10).max(250);
                    if tx_loss >= 200 || too_slow || self.quic_health.is_suspect_or_demoted() {
                        self.quic_health.demote("quic-canary-failed-gate");
                        *self.last_reason.lock() = "quic-canary-failed-gate";
                    } else {
                        self.quic_health.promote_healthy();
                        self.note_quic_success("quic-canary-recovered");
                    }
                    return Ok(v);
                }
                Err(e) => {
                    self.quic_health.demote("quic-canary-err");
                    let kind = classify_halo_err(&e);
                    if kind == HaloFailKind::Auth {
                        self.mark_auth_rejected();
                        return Err(e);
                    }
                    *self.last_reason.lock() = "quic-canary-err-fallback";
                    return fb_fut.await;
                }
            }
        }

        if self.quic_pool.has_live_general() {
            return self
                .handle_quic_attempt(
                    quic_fut.await,
                    "quic-live-pool",
                    "quic-live-failed-fallback",
                    fb_fut,
                )
                .await;
        }

        let hs = self.effective_headstart_ms();
        let race_start = Instant::now();
        tokio::pin!(quic_fut);
        if hs > 0 {
            tokio::select! {
                biased;
                res = &mut quic_fut => {
                    return self
                        .handle_quic_attempt(
                            res,
                            "quic-headstart-win",
                            "quic-headstart-err-fallback",
                            fb_fut,
                        )
                        .await;
                }
                _ = tokio::time::sleep(Duration::from_millis(hs)) => {}
            }
        }
        tokio::pin!(fb_fut);
        tokio::select! {
            res = &mut quic_fut => {
                self.handle_quic_attempt(res, "quic-race-win", "quic-race-err-fallback", fb_fut).await
            }
            res = &mut fb_fut => match res {
                Ok(v) => {
                    *self.last_reason.lock() = "fallback-race-win";
                    let fb_ms = race_start.elapsed().as_millis() as u64;
                    if !self.shutdown.is_cancelled()
                        && !self.quic_health.is_demoted()
                        && self
                            .quic_pool
                            .bg_harvesting
                            .compare_exchange(false, true, AcqRel, Acquire)
                            .is_ok()
                    {
                        let guard = OwnedFlagGuard(self.quic_pool.bg_harvesting.clone());
                        let weak = Arc::downgrade(self);
                        let sd = self.shutdown.clone();
                        let eg = self.dns.egress().generation();
                        tokio::spawn(async move {
                            let _flag = guard;
                            let Some(dial) = weak.upgrade() else {
                                return;
                            };
                            if sd.is_cancelled() || dial.quic_health.is_demoted() {
                                return;
                            }
                            let ht0 = Instant::now();
                            let res = tokio::select! {
                                biased;
                                _ = sd.cancelled() => return,
                                r = timed(
                                    Duration::from_millis(2500),
                                    dial.dial_quic(),
                                    "HALO QUIC harvest timeout",
                                ) => r,
                            };
                            match res {
                                Ok(c) => {
                                    if sd.is_cancelled() || dial.quic_health.is_demoted() {
                                        c.conn.close(0u32.into(), b"demote");
                                    } else {
                                        let dial_ms = ht0.elapsed().as_millis() as u64;
                                        let arc = Arc::new(c);
                                        dial.quic_pool.push_general(arc, eg);
                                        if dial.quic_ewma_ms.load(Relaxed) == 0 {
                                            update_ewma_ms(&dial.quic_ewma_ms, dial_ms);
                                        }
                                        if race_start.elapsed().as_millis() as u64
                                            <= fb_ms.saturating_mul(2).max(1200)
                                        {
                                            dial.quic_health.note_dial_success();
                                        } else {
                                            dial.note_quic_cooldown_kind(
                                                HaloFailKind::SlowRace,
                                                "fallback-race-win",
                                            );
                                        }
                                    }
                                }
                                Err(e) => {
                                    if classify_halo_err(&e) == HaloFailKind::Auth {
                                        dial.mark_auth_rejected();
                                    } else {
                                        dial.note_quic_cooldown_kind(
                                            HaloFailKind::SlowRace,
                                            "fallback-race-win",
                                        );
                                    }
                                }
                            }
                        });
                    }
                    Ok(v)
                }
                Err(e) => match quic_fut.await {
                    Ok(v) => {
                        self.note_quic_success("quic-after-fallback-err");
                        Ok(v)
                    }
                    Err(_) => Err(e),
                },
            }
        }
    }

    pub(super) fn ensure_idle_reaper(self: &Arc<Self>) {
        // TCP-splice-only plans use StandbyPool's own exact-TTL lazy reaper; skip periodic ticks.
        if (!self.plan.uses_quic && self.h2_pool.is_none())
            || self.shutdown.is_cancelled()
            || self
                .idle_reaper_running
                .compare_exchange(false, true, AcqRel, Acquire)
                .is_err()
        {
            return;
        }
        let weak = Arc::downgrade(self);
        let sd = self.shutdown.clone();
        let running = self.idle_reaper_running.clone();
        let tick_ms = self.pool_reap_tick_ms;
        tokio::spawn(async move {
            let mut guard = Some(OwnedFlagGuard(running.clone()));
            loop {
                tokio::select! {
                    biased;
                    _ = sd.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_millis(tick_ms)) => {}
                }
                let Some(dial) = weak.upgrade() else {
                    return;
                };
                let rem = (if dial.plan.uses_quic {
                    dial.quic_pool.prune_idle()
                } else {
                    0
                }) + dial
                    .h2_pool
                    .as_ref()
                    .map_or(0, |p| p.prune_idle(&dial.profile));
                let busy = (dial.plan.uses_quic
                    && (dial.quic_pool.dialing().load(Acquire) > 0
                        || dial.quic_pool.fast_prewarming.load(Acquire)))
                    || dial.h2_pool.as_ref().is_some_and(|p| {
                        p.dialing().load(Acquire) > 0 || p.prewarming.load(Acquire)
                    });
                if rem == 0 && !busy {
                    // Release flag then double-check so a concurrent push cannot miss reaping.
                    drop(guard.take());
                    let has_more = !sd.is_cancelled()
                        && ((dial.plan.uses_quic && dial.quic_pool.has_any())
                            || dial.h2_pool.as_ref().is_some_and(HaloH2Pool::has_any));
                    if has_more
                        && running
                            .compare_exchange(false, true, AcqRel, Acquire)
                            .is_ok()
                    {
                        guard = Some(OwnedFlagGuard(running.clone()));
                        continue;
                    }
                    return;
                }
            }
        });
    }
}
