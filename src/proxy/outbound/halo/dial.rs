use super::*;

pub(super) struct HaloDial {
    pub(super) core: OutboundCore,
    pub(super) master_key: [u8; 32],
    pub(super) sni_bind: [u8; 32],
    pub(super) profile: HaloProfile,
    pub(super) carrier: HaloCarrier,
    pub(super) flow: HaloFlow,
    pub(super) udp_mode: UdpRelayMode,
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
    pub(super) h2_pool: HaloH2Pool,
    pub(super) tcp_standby: HaloTcpStandbyPool,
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
        let (now_ms, eg) = (mono_ms(), crate::dns::current_egress_generation());
        let (qg, qfast, qact, qbulk, q_min_rtt, q_fast_rtt) = self.quic_pool.stats();
        let (h2c, h2fast, h2act, h2bulk) = self.h2_pool.stats(&self.profile);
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
            "carrier": self.carrier.as_str(),
            "flow": self.flow.as_str(),
            "udpRelayMode": self.udp_mode.as_str(),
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
            "tcpStandbyConns": self.tcp_standby.len_live(),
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
        let (_, _, h2act, _) = self.h2_pool.stats(&self.profile);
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
            let mut expired_owner: Option<Arc<UdpRelayCore>> = None;
            let mut expired_weak: Option<Weak<UdpRelayCore>> = None;
            let mut expired_alive: Option<Arc<AtomicBool>> = None;
            let mut dropped_canary: Option<OwnedFlagGuard> = None;
            let mut did_expire = false;
            {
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
                if let Some(old) = expired {
                    let tok = old.token;
                    expired_alive = Some(old.alive);
                    dropped_canary = old.canary_guard;
                    if let Some(o) = old.owner.upgrade() {
                        did_expire =
                            o.expire_probing_phase_only(tok, now_ms, false, "probe-lease-expired");
                        expired_owner = Some(o);
                    }
                    expired_weak = Some(old.owner);
                }
            }
            if did_expire {
                if let Some(ref o) = expired_owner {
                    o.switch_notify.notify_waiters();
                }
            }
            drop(expired_owner);
            drop(expired_weak);
            drop(expired_alive);
            drop(dropped_canary);
        }
    }

    pub(super) fn is_cdn(&self) -> bool {
        self.flow == HaloFlow::Cdn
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
        g != u64::MAX && g == crate::dns::current_egress_generation()
    }

    #[inline]
    pub(super) fn mark_auth_rejected(&self) {
        let eg = crate::dns::current_egress_generation();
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
        let eg = crate::dns::current_egress_generation();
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
        if self.carrier != HaloCarrier::Auto {
            return;
        }
        for c in self.quic_pool.snapshot_live_conns() {
            self.quic_health.sample_conn(&c);
        }
    }

    pub(super) fn should_bypass_quic_for_interactive_probe(&self, meta: &Metadata) -> bool {
        self.effective_class(meta) != TrafficClass::Bulk
            && self.h2_pool.has_live(&self.profile)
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
        dial_proxy_tcp(
            &self.dns,
            &self.core.server,
            self.core.port,
            self.tcp_concurrent,
            secs(10),
        )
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
        if self.quic_health.is_suspect() && self.h2_pool.has_live(&self.profile) {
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
                        let eg = crate::dns::current_egress_generation();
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

    pub(super) async fn dial_quic(&self) -> Result<QuicConn<HaloQuicExtra>> {
        if self.is_auth_rejected() {
            bail!("HALO QUIC auth rejected");
        }
        let dial_to = if self.carrier == HaloCarrier::Auto {
            secs(3)
        } else {
            secs(10)
        };
        let (ep, conn, zr_opt) = timed(
            dial_to,
            dial_quic_connection_0rtt(
                &self.dns,
                &self.core,
                &self.sni,
                self.quic_client_cfg.clone(),
                self.sal_pw.as_deref(),
                "HALO",
            ),
            "HALO QUIC dial timeout",
        )
        .await?;

        let (ctrl_uni, ekm, mut arecv) = if let Some(zr_accepted) = zr_opt {
            let zr_ctrl = open_h3_ctrl_uni(&conn).await;
            let zr_auth_recv =
                match timed(dial_to, conn.open_bi(), "HALO 0-RTT open_bi timeout").await {
                    Ok((mut asend, arecv)) => {
                        let _ = asend.set_priority(PRIORITY_LOW_LAT);
                        let token = encode_0rtt_auth_token(&self.master_key, &self.sni_bind);
                        let mut auth_buf = encode_h3_halo_headers(&self.sni, &self.path, &token);
                        encode_plain_frame(&mut auth_buf, FLAG_FIN, FRAME_FIN, 0, &[]);
                        if asend.write_all(&auth_buf).await.is_ok() {
                            let _ = asend.finish();
                            Some(arecv)
                        } else {
                            None
                        }
                    }
                    Err(_) if conn.close_reason().is_none() => None,
                    Err(e) => return Err(e),
                };
            let accepted = tokio::time::timeout(dial_to, zr_accepted)
                .await
                .map_err(|_| anyhow!("HALO QUIC 0-RTT timeout"))?;
            if let Some(reason) = conn.close_reason() {
                return Err(anyhow!("HALO QUIC handshake closed: {reason}"));
            }
            let mut raw_ekm = [0u8; 32];
            conn.export_keying_material(&mut raw_ekm, EKM_LABEL, EKM_CTX)
                .map_err(|_| anyhow!("HALO QUIC export_keying_material failed"))?;
            if accepted {
                self.zero_rtt_conns.fetch_add(1, Relaxed);
                let arecv = match zr_auth_recv {
                    Some(r) => r,
                    None => {
                        open_1rtt_quic_auth(
                            &conn,
                            &self.master_key,
                            &raw_ekm,
                            &self.sni,
                            &self.path,
                        )
                        .await?
                    }
                };
                (zr_ctrl, raw_ekm, arecv)
            } else {
                let ctrl = open_h3_ctrl_uni(&conn).await;
                let arecv =
                    open_1rtt_quic_auth(&conn, &self.master_key, &raw_ekm, &self.sni, &self.path)
                        .await?;
                (ctrl, raw_ekm, arecv)
            }
        } else {
            let ctrl = open_h3_ctrl_uni(&conn).await;
            let mut raw_ekm = [0u8; 32];
            conn.export_keying_material(&mut raw_ekm, EKM_LABEL, EKM_CTX)
                .map_err(|_| anyhow!("HALO QUIC export_keying_material failed"))?;
            let arecv =
                open_1rtt_quic_auth(&conn, &self.master_key, &raw_ekm, &self.sni, &self.path)
                    .await?;
            (ctrl, raw_ekm, arecv)
        };

        let health_mr = conn.stats().path.min_rtt.as_millis() as u64;
        if health_mr > 0 && self.quic_health.min_rtt_ms.load(Relaxed) == 0 {
            self.quic_health.min_rtt_ms.store(health_mr, Relaxed);
        }
        let init_min_rtt = {
            let r = rtt_dur_ms(conn.stats().path.min_rtt);
            if r > 0 {
                r
            } else {
                rtt_dur_ms(conn.rtt())
            }
        };

        let cancel = CancellationToken::new();
        let auth_gate = Arc::new(QuicClientAuthGate::new());
        {
            let (ac, ag, pv, rej_gen, last_r, pool_w, health_w, cc, eg) = (
                conn.clone(),
                auth_gate.clone(),
                self.peer_v20.clone(),
                self.auth_rejected_gen.clone(),
                self.last_reason.clone(),
                Arc::downgrade(&self.quic_pool),
                Arc::downgrade(&self.quic_health),
                cancel.clone(),
                crate::dns::current_egress_generation(),
            );
            tokio::spawn(async move {
                let res = tokio::select! {
                    biased;
                    _ = cc.cancelled() => return,
                    r = timed(
                        secs(5),
                        read_h3_headers_map(&mut arecv, "HALO auth"),
                        "HALO QUIC auth timeout",
                    ) => r,
                };
                match res {
                    Ok(hdrs) => {
                        let st = hdrs.get(":status").map(String::as_str).unwrap_or("");
                        if st == "200" {
                            let v = if hdrs.contains_key("accept-ranges") {
                                if hdrs.contains_key("x-content-type-options") {
                                    3
                                } else {
                                    2
                                }
                            } else {
                                1
                            };
                            pv.store(v, Release);
                            if let Some(h) = health_w.upgrade() {
                                let mut mr = ac.stats().path.min_rtt.as_millis() as u64;
                                if mr == 0 {
                                    mr = ac.rtt().as_millis() as u64;
                                }
                                if mr > 0 && h.min_rtt_ms.load(Relaxed) == 0 {
                                    h.min_rtt_ms.store(mr, Relaxed);
                                }
                            }
                            ag.state.store(1, Release);
                            ag.notify.notify_waiters();
                        } else {
                            ag.state.store(2, Release);
                            if rej_gen.swap(eg, AcqRel) != eg {
                                HaloTelemetry::global().carriers[CARRIER_QUIC]
                                    .record_fail(HaloFailKind::Auth);
                            }
                            *last_r.lock() = "quic-auth-rejected";
                            ac.close(0x100u32.into(), b"auth rejected");
                            cc.cancel();
                            if let Some(p) = pool_w.upgrade() {
                                p.evict_by_stable_id(ac.stable_id());
                            }
                            ag.notify.notify_waiters();
                        }
                    }
                    Err(_) => {
                        ag.state.store(3, Release);
                        ac.close(0x100u32.into(), b"auth error");
                        cc.cancel();
                        if let Some(p) = pool_w.upgrade() {
                            p.evict_by_stable_id(ac.stable_id());
                        }
                        ag.notify.notify_waiters();
                    }
                }
            });
        }
        let udp_demux: Arc<DashMap<u16, mpsc::Sender<DeliveredQuicUdp>>> = Arc::new(DashMap::new());
        let udp_queued_bytes = Arc::new(AtomicUsize::new(0));
        let udp_loss_degraded = Arc::new(AtomicBool::new(false));
        let udp_loss_epoch = Arc::new(AtomicU64::new(0));
        let udp_pid_reset_seq = Arc::new(AtomicU64::new(0));
        let udp_recovered_seq = Arc::new(AtomicU64::new(0));
        let udp_last_reprobe_ms = Arc::new(AtomicU64::new(0));
        {
            let (
                rc,
                dm,
                qb,
                cc,
                health,
                deg_flag,
                loss_epoch,
                reset_seq,
                recovered_seq,
                auto_demote,
            ) = (
                conn.clone(),
                udp_demux.clone(),
                udp_queued_bytes.clone(),
                cancel.clone(),
                Arc::downgrade(&self.quic_health),
                udp_loss_degraded.clone(),
                udp_loss_epoch.clone(),
                udp_pid_reset_seq.clone(),
                udp_recovered_seq.clone(),
                self.carrier == HaloCarrier::Auto,
            );
            tokio::spawn(async move {
                let mut pid_tracker = UdpPidLossTracker::new();
                let mut recent_pids = RecentPidSet::new();
                let mut reasm = FragAssembler::default();
                let mut last_dgram_ms = 0u64;
                let mut seen_reset_seq = 0u64;
                let mut frag_tick = tokio::time::interval(secs(1));
                frag_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    let pkt = tokio::select! {
                        biased;
                        _ = cc.cancelled() => break,
                        r = rc.read_datagram() => match r {
                            Ok(d) => d,
                            Err(_) => break,
                        },
                        _ = frag_tick.tick() => {
                            let exp = reasm.drain_expired();
                            if exp > 0 {
                                HaloTelemetry::global()
                                    .udp_frag_timeouts
                                    .fetch_add(exp, Relaxed);
                            }
                            continue;
                        }
                    };
                    let Some((aid, pid, fid, fc, opt_addr, payload)) = decode_halo_quic_dgram(&pkt)
                    else {
                        continue;
                    };
                    let tel = HaloTelemetry::global();
                    tel.udp_dgrams_rx.fetch_add(1, Relaxed);
                    if recent_pids.insert(pid) {
                        tel.udp_pids_seen.fetch_add(1, Relaxed);
                    }
                    let delivered = if fc <= 1 {
                        let off = payload.as_ptr() as usize - pkt.as_ptr() as usize;
                        let body = pkt.slice(off..off + payload.len());
                        Some((opt_addr, body))
                    } else {
                        let res =
                            reasm
                                .insert(pid, fid, fc, opt_addr, payload)
                                .map(|(full, ca)| {
                                    tel.udp_frags_reassembled.fetch_add(1, Relaxed);
                                    (ca, Bytes::from(full))
                                });
                        let exp = reasm.drain_expired();
                        if exp > 0 {
                            tel.udp_frag_timeouts.fetch_add(exp, Relaxed);
                        }
                        res
                    };
                    let Some((deliv_addr, deliv_body)) = delivered else {
                        continue;
                    };
                    let now_ms = mono_ms();
                    let cur_reset = reset_seq.load(Acquire);
                    if cur_reset != seen_reset_seq {
                        seen_reset_seq = cur_reset;
                        pid_tracker = UdpPidLossTracker::new();
                    } else if last_dgram_ms > 0 && now_ms.saturating_sub(last_dgram_ms) >= 5_000 {
                        pid_tracker = UdpPidLossTracker::new();
                    }
                    last_dgram_ms = now_ms;
                    if let Some((loss_bps, span, bad_wins)) = pid_tracker.record(pid) {
                        if bad_wins >= 2 || (span >= 24 && loss_bps >= 2500) {
                            deg_flag.store(true, Release);
                            loss_epoch.fetch_add(1, AcqRel);
                            if let Some(h) = health.upgrade() {
                                h.record_udp_pid_loss(loss_bps, span, auto_demote);
                            }
                        } else if deg_flag.load(Acquire) && loss_bps >= 500 {
                            loss_epoch.fetch_add(1, AcqRel);
                            if let Some(h) = health.upgrade() {
                                h.record_udp_pid_loss(loss_bps, span, auto_demote);
                            }
                        } else if bad_wins == 0 && loss_bps < 300 {
                            recovered_seq.store(seen_reset_seq, Release);
                            deg_flag.store(false, Release);
                            if let Some(h) = health.upgrade() {
                                h.last_udp_loss_bps.store(loss_bps, Relaxed);
                            }
                        }
                    }
                    if let Some(tx) = dm.get(&aid) {
                        let plen = deliv_body.len();
                        let prev = qb.fetch_add(plen, Relaxed);
                        if prev.saturating_add(plen) <= MAX_CLIENT_UDP_QUEUED_BYTES {
                            tel.udp_queued_bytes.fetch_add(plen as u64, Relaxed);
                            if tx
                                .try_send(DeliveredQuicUdp {
                                    aid,
                                    addr: deliv_addr,
                                    payload: deliv_body,
                                })
                                .is_ok()
                            {
                                tel.udp_dgrams_delivered.fetch_add(1, Relaxed);
                            } else {
                                qb.fetch_sub(plen, Relaxed);
                                tel.udp_queued_bytes.fetch_sub(plen as u64, Relaxed);
                                tel.udp_queue_drops.fetch_add(1, Relaxed);
                            }
                        } else {
                            qb.fetch_sub(plen, Relaxed);
                            tel.udp_queue_drops.fetch_add(1, Relaxed);
                        }
                    }
                }
                let exp = reasm.drain_expired();
                if exp > 0 {
                    HaloTelemetry::global()
                        .udp_frag_timeouts
                        .fetch_add(exp, Relaxed);
                }
                cc.cancel();
                dm.clear();
            });
        }

        if self.port_hop_secs > 0 {
            let (hop_ep, hop_conn, hop_cancel, hop_sd, remote, sal_pw, base_secs) = (
                ep.clone(),
                conn.clone(),
                cancel.clone(),
                self.shutdown.clone(),
                conn.remote_address(),
                self.sal_pw.clone(),
                self.port_hop_secs,
            );
            tokio::spawn(async move {
                loop {
                    let wait_ms = if base_secs == 1 {
                        rand::thread_rng().gen_range(850u64..=1050)
                    } else {
                        let lo = (base_secs * 800).max(1000);
                        rand::thread_rng().gen_range(lo..=(base_secs * 1200).max(lo + 1))
                    };
                    tokio::select! {
                        biased;
                        _ = hop_cancel.cancelled() => break,
                        _ = hop_sd.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                    }
                    if hop_sd.is_cancelled() || hop_conn.close_reason().is_some() {
                        break;
                    }
                    let Ok(udp) = new_quic_client_udp(remote) else {
                        continue;
                    };
                    if let Some(ref pw) = sal_pw {
                        if let Some(rt) = quinn::default_runtime() {
                            if let Ok(wrapped) = rt.wrap_udp_socket(udp) {
                                let obf = Arc::new(SalamanderUdpSocket::new(wrapped, pw.clone()));
                                let _ = hop_ep.rebind_abstract(obf);
                            }
                        }
                    } else {
                        let _ = hop_ep.rebind(udp);
                    }
                }
            });
        }

        HaloTelemetry::global().carriers[CARRIER_QUIC]
            .active_conns
            .fetch_add(1, Relaxed);
        let now_ms = mono_ms();
        Ok(QuicConn {
            _ep: ep,
            conn,
            extra: HaloQuicExtra {
                conn_id: NEXT_HALO_QUIC_CONN_ID.fetch_add(1, Relaxed),
                ekm,
                auth_gate,
                min_rtt_ms: AtomicU64::new(init_min_rtt),
                last_used_ms: AtomicU64::new(now_ms),
                next_assoc: AtomicU16::new(1),
                active_streams: Arc::new(AtomicUsize::new(0)),
                bulk_streams: Arc::new(AtomicUsize::new(0)),
                draining: AtomicBool::new(false),
                udp_loss_degraded,
                udp_loss_epoch,
                next_probe_token: AtomicU64::new(1),
                udp_probe_lease: SyncMutex::new(None),
                udp_pid_reset_seq,
                udp_recovered_seq,
                udp_last_reprobe_ms,
                udp_demux,
                udp_queued_bytes,
                stats_cursor: SyncMutex::new(QuicStatsCursor::new(now_ms)),
                _ctrl_uni: ctrl_uni,
                cancel,
            },
        })
    }

    pub(super) fn spawn_prewarm_quic_fast_lane(self: &Arc<Self>) {
        if self.opened_reqs.load(Relaxed) < 2
            || self.shutdown.is_cancelled()
            || (self.carrier == HaloCarrier::Auto && self.quic_health.is_demoted())
            || self.quic_pool.has_clean_fast_lane()
        {
            return;
        }
        if self
            .quic_pool
            .fast_prewarming
            .compare_exchange(false, true, AcqRel, Acquire)
            .is_err()
        {
            return;
        }
        let guard = OwnedFlagGuard(self.quic_pool.fast_prewarming.clone());
        let weak = Arc::downgrade(self);
        let sd = self.shutdown.clone();
        tokio::spawn(async move {
            let _flag = guard;
            let Some(dial) = weak.upgrade() else {
                return;
            };
            let _fg = dial.quic_pool.fast_lock.lock().await;
            if sd.is_cancelled() || dial.quic_pool.has_clean_fast_lane() {
                return;
            }
            if dial.carrier == HaloCarrier::Auto && dial.quic_health.is_demoted() {
                return;
            }
            let gen = crate::dns::current_egress_generation();
            let res = tokio::select! {
                biased;
                _ = sd.cancelled() => return,
                r = dial.dial_quic() => r,
            };
            match res {
                Ok(c) => {
                    if sd.is_cancelled() {
                        c.conn.close(0u32.into(), b"shutdown");
                    } else if dial.carrier == HaloCarrier::Auto && dial.quic_health.is_demoted() {
                        c.conn.close(0u32.into(), b"demote");
                    } else {
                        dial.quic_pool.set_fast_lane(Arc::new(c), gen);
                    }
                }
                Err(e) => {
                    let kind = classify_halo_err(&e);
                    HaloTelemetry::global().carriers[CARRIER_QUIC].record_fail(kind);
                    if dial.carrier == HaloCarrier::Auto && kind != HaloFailKind::Auth {
                        dial.quic_health
                            .mark_suspect(mono_ms(), "quic-fastlane-dial-err");
                    }
                }
            }
        });
    }

    pub(super) async fn try_scale_general(
        &self,
        live_len: usize,
    ) -> Option<(Arc<QuicConn<HaloQuicExtra>>, ActiveSlotGuard)> {
        let _scale = self.quic_pool.try_claim_scale_slot(live_len)?;
        let gen = crate::dns::current_egress_generation();
        match self.dial_quic().await {
            Ok(c) => {
                let arc = Arc::new(c);
                let slot = ActiveSlotGuard::claim(arc.extra.active_streams.clone());
                self.quic_pool.push_general(arc.clone(), gen);
                Some((arc, slot))
            }
            Err(e) => {
                let kind = classify_halo_err(&e);
                HaloTelemetry::global().carriers[CARRIER_QUIC].record_fail(kind);
                if self.carrier == HaloCarrier::Auto && kind != HaloFailKind::Auth {
                    self.quic_health
                        .mark_suspect(mono_ms(), "quic-scale-dial-err");
                }
                None
            }
        }
    }

    pub(super) fn maybe_reroll_slow_ecmp(self: &Arc<Self>) {
        if self.shutdown.is_cancelled() || self.quic_health.is_suspect_or_demoted() {
            return;
        }
        let eg = crate::dns::current_egress_generation();
        if self.quic_pool.ecmp_rerolls_gen.load(Acquire) != eg
            && self.quic_pool.ecmp_rerolls_gen.swap(eg, AcqRel) != eg
        {
            self.quic_pool.ecmp_rerolls.store(0, Release);
        }
        if self.quic_pool.ecmp_rerolls.load(Acquire) >= 6
            || self.quic_pool.ecmp_rerolling.load(Relaxed)
        {
            return;
        }
        if self
            .quic_pool
            .ecmp_rerolling
            .compare_exchange(false, true, AcqRel, Acquire)
            .is_err()
        {
            return;
        }
        let guard = OwnedFlagGuard(self.quic_pool.ecmp_rerolling.clone());
        let Some((old_id, slow_rtt, is_fast)) = self.quic_pool.find_slow_ecmp_candidate() else {
            drop(guard);
            return;
        };
        self.quic_pool.ecmp_rerolls.fetch_add(1, AcqRel);
        let weak = Arc::downgrade(self);
        let sd = self.shutdown.clone();
        tokio::spawn(async move {
            let _flag = guard;
            let Some(dial) = weak.upgrade() else {
                return;
            };
            if sd.is_cancelled()
                || dial.quic_health.is_suspect_or_demoted()
                || crate::dns::current_egress_generation() != eg
            {
                return;
            }
            let res = tokio::select! {
                biased;
                _ = sd.cancelled() => return,
                r = timed(
                    Duration::from_millis(2500),
                    dial.dial_quic(),
                    "HALO ECMP reroll dial timeout",
                ) => r,
            };
            let Ok(c) = res else {
                return;
            };
            let fresh = Arc::new(c);
            let auth_st = wait_quic_auth_gate(&fresh, Duration::from_millis(1500), Some(&sd)).await;
            if sd.is_cancelled()
                || dial.quic_health.is_suspect_or_demoted()
                || crate::dns::current_egress_generation() != eg
                || auth_st != 1
                || fresh.conn.close_reason().is_some()
            {
                fresh.conn.close(0u32.into(), b"ecmp-discard");
                return;
            }
            let fresh_rtt = refresh_conn_min_rtt(&fresh);
            if fresh_rtt > 0 && fresh_rtt.saturating_add(6) < slow_rtt {
                if dial
                    .quic_pool
                    .replace_slow_conn(old_id, is_fast, fresh.clone(), eg)
                {
                    dial.quic_pool.maybe_promote_fastest_to_fast_lane();
                } else {
                    fresh.conn.close(0u32.into(), b"ecmp-stale");
                }
            } else {
                fresh.conn.close(0u32.into(), b"ecmp-not-faster");
            }
        });
    }

    pub(super) fn ensure_idle_reaper(self: &Arc<Self>) {
        if self.shutdown.is_cancelled()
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
                let rem = dial.quic_pool.prune_idle()
                    + dial.h2_pool.prune_idle(&dial.profile)
                    + dial.tcp_standby.prune_idle();
                let busy = dial.quic_pool.dialing.load(Acquire) > 0
                    || dial.quic_pool.fast_prewarming.load(Acquire)
                    || dial.h2_pool.dialing.load(Acquire) > 0
                    || dial.h2_pool.prewarming.load(Acquire)
                    || dial.tcp_standby.replenishing.load(Acquire);
                if rem == 0 && !busy {
                    // Release flag then double-check so a concurrent push cannot miss reaping.
                    drop(guard.take());
                    let has_more = !sd.is_cancelled()
                        && (dial.quic_pool.has_any()
                            || dial.h2_pool.has_any()
                            || dial.tcp_standby.has_any());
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

    pub(super) async fn get_quic_conn(
        self: &Arc<Self>,
        prefer_fast_lane: bool,
        never_fast_lane: bool,
        allow_prewarm: bool,
    ) -> Result<(Arc<QuicConn<HaloQuicExtra>>, ActiveSlotGuard, bool)> {
        for _ in 0..2 {
            if prefer_fast_lane && !never_fast_lane {
                if let Some((fast, slot)) = self.quic_pool.pick_fast_lane() {
                    if allow_prewarm {
                        self.maybe_reroll_slow_ecmp();
                    }
                    return Ok((fast, slot, true));
                }
                if let Some((best, slot, len, bulk, active)) = self.quic_pool.pick_general() {
                    if allow_prewarm && (bulk > 0 || active >= 1) && len < QUIC_POOL_WIDTH {
                        if let Some((arc, fresh_slot)) = self.try_scale_general(len).await {
                            drop(slot);
                            self.spawn_prewarm_quic_fast_lane();
                            return Ok((arc, fresh_slot, false));
                        }
                    }
                    if allow_prewarm {
                        self.spawn_prewarm_quic_fast_lane();
                        self.maybe_reroll_slow_ecmp();
                    }
                    return Ok((best, slot, true));
                }
            } else if let Some((best, slot, len, bulk, active)) = self.quic_pool.pick_general() {
                if bulk == 0 && active == 0 {
                    if allow_prewarm {
                        self.spawn_prewarm_quic_fast_lane();
                        self.maybe_reroll_slow_ecmp();
                    }
                    return Ok((best, slot, true));
                }
                if allow_prewarm
                    && (bulk > 0 || (!prefer_fast_lane && active >= 1))
                    && len < QUIC_POOL_WIDTH
                {
                    if let Some((arc, fresh_slot)) = self.try_scale_general(len).await {
                        drop(slot);
                        self.spawn_prewarm_quic_fast_lane();
                        return Ok((arc, fresh_slot, false));
                    }
                }
                if !never_fast_lane && (bulk > 0 || (len >= QUIC_POOL_WIDTH && active > 0)) {
                    if let Some((fast, fast_slot)) = self.quic_pool.pick_fast_lane() {
                        drop(slot);
                        if allow_prewarm {
                            self.spawn_prewarm_quic_fast_lane();
                            self.maybe_reroll_slow_ecmp();
                        }
                        return Ok((fast, fast_slot, true));
                    }
                }
                if allow_prewarm {
                    self.spawn_prewarm_quic_fast_lane();
                    self.maybe_reroll_slow_ecmp();
                }
                return Ok((best, slot, true));
            }

            let _ig = self.quic_pool.init_lock.lock().await;
            if self.quic_pool.has_live_general() {
                drop(_ig);
                continue;
            }
            let gen = crate::dns::current_egress_generation();
            let arc = Arc::new(self.dial_quic().await?);
            let slot = ActiveSlotGuard::claim(arc.extra.active_streams.clone());
            self.quic_pool.push_general(arc.clone(), gen);
            self.ensure_idle_reaper();
            if allow_prewarm {
                self.spawn_prewarm_quic_fast_lane();
            }
            return Ok((arc, slot, false));
        }

        let gen = crate::dns::current_egress_generation();
        let arc = Arc::new(self.dial_quic().await?);
        let slot = ActiveSlotGuard::claim(arc.extra.active_streams.clone());
        self.quic_pool.push_general(arc.clone(), gen);
        self.ensure_idle_reaper();
        if allow_prewarm {
            self.spawn_prewarm_quic_fast_lane();
        }
        Ok((arc, slot, false))
    }

    pub(super) fn check_quic_auth_gate(&self, st: &QuicConn<HaloQuicExtra>) -> Result<u8> {
        let auth_st = st.extra.auth_gate.state.load(Acquire);
        if self.is_auth_rejected() || auth_st == 2 {
            self.mark_auth_rejected();
            bail!("HALO QUIC auth rejected");
        }
        if auth_st == 3 {
            bail!("HALO QUIC auth stream closed");
        }
        Ok(auth_st)
    }

    pub(super) async fn open_quic_bi_bounded(
        &self,
        st: &QuicConn<HaloQuicExtra>,
        to: Duration,
    ) -> Result<(quinn::SendStream, quinn::RecvStream)> {
        tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => bail!("HALO outbound shutdown"),
            _ = st.extra.cancel.cancelled() => bail!("HALO QUIC connection closed"),
            r = tokio::time::timeout(to, st.conn.open_bi()) => match r {
                Ok(Ok(pair)) => Ok(pair),
                Ok(Err(e)) => Err(e.into()),
                Err(_) => bail!("HALO QUIC stream credit exhausted"),
            }
        }
    }

    pub(super) async fn open_quic_tcp_stream(
        &self,
        st: Arc<QuicConn<HaloQuicExtra>>,
        slot: ActiveSlotGuard,
        target: TargetAddr,
        hints: u8,
        immediate_bulk: bool,
    ) -> Result<BoxS> {
        if self.shutdown.is_cancelled() {
            bail!("HALO outbound shutdown");
        }
        let _ = self.check_quic_auth_gate(&st)?;
        st.extra.last_used_ms.store(mono_ms(), Relaxed);
        let (send, recv) = self
            .open_quic_bi_bounded(&st, Duration::from_millis(1200))
            .await?;
        if self.shutdown.is_cancelled() {
            bail!("HALO outbound shutdown");
        }
        let auth_st = self.check_quic_auth_gate(&st)?;
        let opened_with_bulk = st.extra.bulk_streams.load(Relaxed) > 0;
        let low_lat = (hints & HINT_LOW_LATENCY) != 0;
        let mut prio = PriorityQuicBiStream::new(
            send,
            recv,
            low_lat,
            Some((
                st.extra.active_streams.clone(),
                st.extra.bulk_streams.clone(),
            )),
        )
        .with_owner(st.clone());
        drop(slot);
        if immediate_bulk {
            prio = prio.with_immediate_bulk();
        }
        if self.carrier == HaloCarrier::Auto {
            prio = prio.with_health_sink(Arc::new(QuicConnHealthSink {
                health: self.quic_health.clone(),
                conn: st.clone(),
                opened_with_bulk,
            }));
        }
        if auth_st == 1 {
            prio = prio.with_halo_fast_bytes();
            wrap_fast_tcp_stream(Box::new(prio), hints, &target)
        } else {
            let tok = encode_auth_token(&self.master_key, &st.extra.ekm, false);
            let pre_hdr = encode_h3_halo_headers(&self.sni, &self.path, &tok);
            let eg = crate::dns::current_egress_generation();
            Ok(Box::new(
                HaloStream::new_client(
                    HaloOuter::Boxed(Box::new(prio)),
                    self.next_sid(),
                    self.profile.clone(),
                    pre_hdr,
                    RespStripMode::H3Headers(0),
                    hints,
                    target,
                    false,
                )
                .with_peer_cap_probe(self.peer_v20.clone())
                .with_h3_auth_reject(self.auth_rejected_gen.clone(), eg),
            ))
        }
    }

    pub(super) async fn dial_quic_tcp(self: &Arc<Self>, meta: &Metadata) -> Result<BoxS> {
        let t0 = Instant::now();
        let cm = &HaloTelemetry::global().carriers[CARRIER_QUIC];
        cm.dials.fetch_add(1, Relaxed);
        let cls = self.effective_class(meta);
        let (target, hints) = (meta.target_addr(), self.hints_for_meta(meta));
        let (low_lat, imm_bulk) = (cls == TrafficClass::Interactive, cls == TrafficClass::Bulk);
        let allow_prewarm = !is_delay_probe(meta);
        let (st, slot, mut pool_hit) = self.get_quic_conn(low_lat, imm_bulk, allow_prewarm).await?;
        if pool_hit {
            cm.pool_hits.fetch_add(1, Relaxed);
        }
        let res = match self
            .open_quic_tcp_stream(st.clone(), slot, target.clone(), hints, imm_bulk)
            .await
        {
            Ok(s) => Ok(s),
            Err(e)
                if !self.is_auth_rejected()
                    && !self.shutdown.is_cancelled()
                    && (st.conn.close_reason().is_some()
                        || e.to_string().contains("stream credit exhausted")) =>
            {
                if st.conn.close_reason().is_some() {
                    self.quic_pool.invalidate(&st);
                }
                let fresh = Arc::new(self.dial_quic().await?);
                if self.shutdown.is_cancelled() {
                    fresh.conn.close(0u32.into(), b"shutdown");
                    bail!("HALO outbound shutdown");
                }
                let fresh_slot = ActiveSlotGuard::claim(fresh.extra.active_streams.clone());
                self.quic_pool
                    .push_general(fresh.clone(), crate::dns::current_egress_generation());
                pool_hit = false;
                self.open_quic_tcp_stream(fresh, fresh_slot, target, hints, imm_bulk)
                    .await
            }
            Err(e) => Err(e),
        };
        if res.is_ok() {
            record_carrier_ok(cm, Some(&self.quic_ewma_ms), pool_hit, t0);
        }
        res
    }

    pub(super) async fn dial_quic_udp(self: &Arc<Self>) -> Result<Arc<HaloQuicUdpRelay>> {
        let t0 = Instant::now();
        let cm = &HaloTelemetry::global().carriers[CARRIER_QUIC];
        cm.dials.fetch_add(1, Relaxed);
        let (st, slot, pool_hit) = self.get_quic_conn(true, false, true).await?;
        if pool_hit {
            cm.pool_hits.fetch_add(1, Relaxed);
        }
        let (rx_tx, rx_rx) = mpsc::channel(1024);
        let fallback_aid = st
            .extra
            .alloc_assoc_id()
            .ok_or_else(|| anyhow!("HALO QUIC UDP assoc IDs exhausted"))?;
        st.extra.udp_demux.insert(fallback_aid, rx_tx.clone());
        drop(slot);
        record_carrier_ok(cm, Some(&self.quic_ewma_ms), pool_hit, t0);
        Ok(Arc::new(HaloQuicUdpRelay {
            conn: st,
            fallback_aid,
            addr_refresh_ms: self.udp_addr_refresh_ms,
            targets: SyncMutex::new(HashMap::new()),
            assoc_targets: Arc::new(DashMap::new()),
            rx_tx,
            rx_chan: Mutex::new(rx_rx),
            next_pid: AtomicU16::new(1),
            _sess: UdpSessionActiveGuard::open(),
        }))
    }

    pub(super) async fn open_quic_udp_pipe(
        &self,
        st: &Arc<QuicConn<HaloQuicExtra>>,
        first_shard: bool,
    ) -> Result<Option<Arc<StreamUdpPipe>>> {
        if self.shutdown.is_cancelled() {
            bail!("HALO outbound shutdown");
        }
        if is_quic_conn_dead(st) {
            bail!("HALO QUIC connection closed");
        }
        let auth_st = self.check_quic_auth_gate(st)?;
        st.extra.last_used_ms.store(mono_ms(), Relaxed);
        let (send, recv) = if first_shard {
            let to = if auth_st == 1 && self.carrier == HaloCarrier::Auto {
                Duration::from_millis(150)
            } else {
                Duration::from_millis(800)
            };
            self.open_quic_bi_bounded(st, to).await?
        } else {
            match st.conn.open_bi().now_or_never() {
                Some(Ok(pair)) => pair,
                None | Some(Err(_)) => return Ok(None),
            }
        };
        if self.shutdown.is_cancelled() {
            bail!("HALO outbound shutdown");
        }
        if is_quic_conn_dead(st) {
            bail!("HALO QUIC connection closed");
        }
        let _ = self.check_quic_auth_gate(st)?;
        let prio = PriorityQuicBiStream::new(
            send,
            recv,
            true,
            Some((
                st.extra.active_streams.clone(),
                st.extra.bulk_streams.clone(),
            )),
        )
        .with_owner(st.clone());
        Ok(Some(Arc::new(StreamUdpPipe::fast(
            Box::new(prio),
            self.udp_addr_refresh_ms,
        ))))
    }

    pub(super) async fn dial_quic_stream_udp(
        &self,
        st: Arc<QuicConn<HaloQuicExtra>>,
    ) -> Result<Arc<dyn PacketRelay>> {
        Ok(Arc::new(ShardedQuicStreamUdpRelay::new(self, &st).await?))
    }

    pub(super) async fn connect_h2_transport(
        &self,
        base: BoxS,
    ) -> Result<(h2::client::SendRequest<Bytes>, [u8; 32], Arc<AtomicBool>)> {
        let tls = connect_tls(base, &self.tls_opts("h2"), secs(10)).await?;
        let mut ekm = [0u8; 32];
        tls.get_ref()
            .1
            .export_keying_material(&mut ekm, EKM_LABEL, Some(EKM_CTX))
            .map_err(|e| anyhow!("HALO H2 export_keying_material: {e}"))?;
        let (sender, conn) =
            h2_client_handshake(tls, secs(10), "HALO H2 handshake timeout").await?;
        let dead = Arc::new(AtomicBool::new(false));
        let dead_bg = dead.clone();
        tokio::spawn(async move {
            let _ = conn.await;
            dead_bg.store(true, Release);
        });
        Ok((sender, ekm, dead))
    }

    pub(super) fn send_h2_halo_request(
        &self,
        cli: &mut h2::client::SendRequest<Bytes>,
        ekm: &[u8; 32],
        bytes: Arc<AtomicU64>,
        slot: ActiveSlotGuard,
        bulk: Option<(Arc<AtomicUsize>, bool)>,
        fast_bytes: bool,
    ) -> Result<BoxS> {
        let bearer = encode_bearer_token_stack(&self.master_key, ekm, self.is_cdn());
        let auth_val = HeaderValue::from_bytes(&bearer)?;
        let mut rb = Request::builder().method(Method::POST);
        rb = if let Some(ref uri) = self.h2_uri {
            rb.uri(uri.clone())
        } else {
            rb.uri(format!(
                "https://{}{}",
                format_uri_host(&self.sni),
                clean_path(&self.path)
            ))
        };
        let req = rb
            .header("content-type", "application/octet-stream")
            .header("user-agent", "Mozilla/5.0")
            .header("authorization", auth_val)
            .body(())?;
        let (resp, send) = cli.send_request(req, false)?;
        let active = slot.disarm();
        let mut stream = H2Stream::from_client_parts(send, resp, bytes, active)
            .with_peer_cap_probe(self.peer_v20.clone());
        if fast_bytes {
            stream = stream.with_fast_stream_bytes();
        }
        if let Some((bc, imm)) = bulk {
            stream = stream.with_bulk_counter(bc, imm);
        }
        Ok(Box::new(stream))
    }

    pub(super) async fn dial_new_h2_entry(&self) -> Result<Arc<H2ConnEntry>> {
        let egress_gen = crate::dns::current_egress_generation();
        let tcp = self.dial_tcp_raw().await?;
        let (sender, ekm, dead) = self.connect_h2_transport(Box::new(tcp)).await?;
        HaloTelemetry::global().carriers[CARRIER_H2]
            .active_conns
            .fetch_add(1, Relaxed);
        Ok(Arc::new(H2ConnEntry {
            sender,
            ekm,
            created: Instant::now(),
            last_used_ms: AtomicU64::new(mono_ms()),
            bytes: Arc::new(AtomicU64::new(0)),
            active: Arc::new(AtomicUsize::new(0)),
            bulk_streams: Arc::new(AtomicUsize::new(0)),
            egress_gen,
            dead,
        }))
    }

    pub(super) fn spawn_prewarm_h2_pool(self: &Arc<Self>) {
        if self.opened_reqs.load(Relaxed) < 2 || self.shutdown.is_cancelled() {
            return;
        }
        let need_fast = !self.h2_pool.has_clean_fast_lane(&self.profile);
        let cur_len = self.h2_pool.general_len(&self.profile);
        if !need_fast && cur_len >= H2_POOL_WIDTH {
            return;
        }
        if self
            .h2_pool
            .prewarming
            .compare_exchange(false, true, AcqRel, Acquire)
            .is_err()
        {
            return;
        }
        let guard = OwnedFlagGuard(self.h2_pool.prewarming.clone());
        let weak = Arc::downgrade(self);
        let sd = self.shutdown.clone();
        tokio::spawn(async move {
            let _flag = guard;
            let Some(dial) = weak.upgrade() else {
                return;
            };
            if !sd.is_cancelled() && !dial.h2_pool.has_clean_fast_lane(&dial.profile) {
                let _fg = dial.h2_pool.fast_lock.lock().await;
                if !sd.is_cancelled() && !dial.h2_pool.has_clean_fast_lane(&dial.profile) {
                    let res = tokio::select! {
                        biased;
                        _ = sd.cancelled() => return,
                        r = dial.dial_new_h2_entry() => r,
                    };
                    if let Ok(entry) = res {
                        if !sd.is_cancelled() {
                            dial.h2_pool.set_fast_lane(entry);
                        }
                    }
                }
            }
            if sd.is_cancelled() {
                return;
            }
            let live = dial.h2_pool.general_len(&dial.profile);
            let mut slots = Vec::new();
            while slots.len() + live < H2_POOL_WIDTH {
                let Some(s) = dial.h2_pool.try_claim_scale_slot(live) else {
                    break;
                };
                slots.push(s);
            }
            if slots.is_empty() {
                return;
            }
            let futs = slots.into_iter().map(|slot| {
                let d = dial.clone();
                let sdc = sd.clone();
                async move {
                    let _slot = slot;
                    let res = tokio::select! {
                        biased;
                        _ = sdc.cancelled() => return,
                        r = d.dial_new_h2_entry() => r,
                    };
                    if let Ok(entry) = res {
                        if !sdc.is_cancelled() {
                            d.h2_pool.push_entry(entry, &d.profile);
                        }
                    }
                }
            });
            let _ = join_all(futs).await;
        });
    }

    pub(super) async fn get_h2_entry(
        self: &Arc<Self>,
        prefer_fast_lane: bool,
        never_fast_lane: bool,
        allow_prewarm: bool,
    ) -> Result<(Arc<H2ConnEntry>, ActiveSlotGuard, bool)> {
        if prefer_fast_lane && !never_fast_lane {
            if let Some((fast, slot)) = self.h2_pool.pick_fast_lane(&self.profile) {
                if allow_prewarm {
                    self.spawn_prewarm_h2_pool();
                }
                return Ok((fast, slot, true));
            }
            if let Some((entry, slot, _, min_bulk, min_active)) =
                self.h2_pool.pick_best(&self.profile)
            {
                if min_bulk == 0 && min_active == 0 {
                    if allow_prewarm {
                        self.spawn_prewarm_h2_pool();
                    }
                    return Ok((entry, slot, true));
                }
                drop(slot);
            }
            let _fg = self.h2_pool.fast_lock.lock().await;
            if let Some((fast, slot)) = self.h2_pool.pick_fast_lane(&self.profile) {
                if allow_prewarm {
                    self.spawn_prewarm_h2_pool();
                }
                return Ok((fast, slot, true));
            }
            let fresh = self.dial_new_h2_entry().await?;
            let slot = ActiveSlotGuard::claim(fresh.active.clone());
            self.h2_pool.set_fast_lane(fresh.clone());
            self.ensure_idle_reaper();
            if allow_prewarm {
                self.spawn_prewarm_h2_pool();
            }
            return Ok((fresh, slot, false));
        }

        if let Some((entry, slot, len, min_bulk, min_active)) =
            self.h2_pool.pick_best(&self.profile)
        {
            if min_bulk == 0 && min_active == 0 {
                if allow_prewarm {
                    self.spawn_prewarm_h2_pool();
                }
                return Ok((entry, slot, true));
            }
            if allow_prewarm && len < H2_POOL_WIDTH {
                if let Some(_scale) = self.h2_pool.try_claim_scale_slot(len) {
                    if let Ok(fresh) = self.dial_new_h2_entry().await {
                        drop(slot);
                        let fresh_slot = ActiveSlotGuard::claim(fresh.active.clone());
                        self.h2_pool.push_entry(fresh.clone(), &self.profile);
                        self.ensure_idle_reaper();
                        self.spawn_prewarm_h2_pool();
                        return Ok((fresh, fresh_slot, false));
                    }
                }
            }
            if !never_fast_lane && (min_bulk > 0 || (len >= H2_POOL_WIDTH && min_active > 0)) {
                if let Some((fast, fast_slot)) = self.h2_pool.pick_fast_lane(&self.profile) {
                    drop(slot);
                    if allow_prewarm {
                        self.spawn_prewarm_h2_pool();
                    }
                    return Ok((fast, fast_slot, true));
                }
            }
            if allow_prewarm {
                self.spawn_prewarm_h2_pool();
            }
            return Ok((entry, slot, true));
        }

        let _g = self.h2_pool.init_lock.lock().await;
        if let Some((entry, slot, _, _, _)) = self.h2_pool.pick_best(&self.profile) {
            return Ok((entry, slot, true));
        }
        let entry = self.dial_new_h2_entry().await?;
        let slot = ActiveSlotGuard::claim(entry.active.clone());
        self.h2_pool.push_entry(entry.clone(), &self.profile);
        self.ensure_idle_reaper();
        if allow_prewarm {
            self.spawn_prewarm_h2_pool();
        }
        Ok((entry, slot, false))
    }

    pub(super) async fn open_h2_raw_stream(
        self: &Arc<Self>,
        prefer_fast_lane: bool,
        never_fast_lane: bool,
        track_bulk: bool,
        immediate_bulk: bool,
        fast_bytes: bool,
        allow_prewarm: bool,
    ) -> Result<BoxS> {
        if self.shutdown.is_cancelled() {
            bail!("HALO outbound shutdown");
        }
        let t0 = Instant::now();
        let cm = &HaloTelemetry::global().carriers[CARRIER_H2];
        cm.dials.fetch_add(1, Relaxed);
        let mut last_err = anyhow!("HALO H2 pool open failed");
        for _ in 0..2 {
            let (entry, slot, pool_hit) = self
                .get_h2_entry(prefer_fast_lane, never_fast_lane, allow_prewarm)
                .await?;
            if pool_hit {
                cm.pool_hits.fetch_add(1, Relaxed);
            }
            let mut cli = match timed(
                secs(8),
                entry.sender.clone().ready(),
                "HALO H2 ready timeout",
            )
            .await
            {
                Ok(c) => c,
                Err(e) => {
                    drop(slot);
                    self.h2_pool.evict(&entry);
                    last_err = e;
                    continue;
                }
            };
            let bulk = track_bulk.then(|| (entry.bulk_streams.clone(), immediate_bulk));
            match self.send_h2_halo_request(
                &mut cli,
                &entry.ekm,
                entry.bytes.clone(),
                slot,
                bulk,
                fast_bytes,
            ) {
                Ok(stream) => {
                    entry.last_used_ms.store(mono_ms(), Relaxed);
                    record_carrier_ok(cm, Some(&self.h2_ewma_ms), pool_hit, t0);
                    return Ok(stream);
                }
                Err(e) => {
                    self.h2_pool.evict(&entry);
                    last_err = e;
                }
            }
        }
        cm.record_fail(classify_halo_err(&last_err));
        Err(last_err)
    }

    pub(super) async fn dial_h2_tcp(self: &Arc<Self>, meta: &Metadata) -> Result<BoxS> {
        let cls = self.effective_class(meta);
        let (prefer_fast, never_fast) =
            (cls == TrafficClass::Interactive, cls == TrafficClass::Bulk);
        let use_fast = self.peer_v20.load(Acquire) >= 2;
        let allow_prewarm = !is_delay_probe(meta);
        let raw = self
            .open_h2_raw_stream(
                prefer_fast,
                never_fast,
                cls != TrafficClass::Interactive,
                cls == TrafficClass::Bulk,
                use_fast,
                allow_prewarm,
            )
            .await?;
        if use_fast {
            return wrap_fast_tcp_stream(raw, self.hints_for_meta(meta), &meta.target_addr());
        }
        Ok(self.wrap_client_halo(
            HaloOuter::Boxed(raw),
            BytesMut::new(),
            RespStripMode::None,
            meta,
            false,
        ))
    }

    pub(super) async fn dial_h2_udp(self: &Arc<Self>) -> Result<Arc<dyn PacketRelay>> {
        let use_fast = self.peer_v20.load(Acquire) >= 2;
        let raw = self
            .open_h2_raw_stream(true, false, false, false, false, true)
            .await?;
        if use_fast {
            return Ok(HaloStreamUdpRelay::into_fast_relay(
                raw,
                self.udp_addr_refresh_ms,
            ));
        }
        Ok(HaloStreamUdpRelay::into_relay(
            raw,
            self.udp_addr_refresh_ms,
        ))
    }

    pub(super) async fn wrap_h2_over(&self, base: BoxS, meta: &Metadata) -> Result<BoxS> {
        let (sender, ekm, _) = self.connect_h2_transport(base).await?;
        let mut cli = timed(secs(8), sender.ready(), "HALO H2 relay ready timeout").await?;
        let slot = ActiveSlotGuard::claim(Arc::new(AtomicUsize::new(0)));
        let use_fast = self.peer_v20.load(Acquire) >= 2;
        let raw = self.send_h2_halo_request(
            &mut cli,
            &ekm,
            Arc::new(AtomicU64::new(0)),
            slot,
            None,
            use_fast,
        )?;
        if use_fast {
            return wrap_fast_tcp_stream(raw, self.hints_for_meta(meta), &meta.target_addr());
        }
        Ok(self.wrap_client_halo(
            HaloOuter::Boxed(raw),
            BytesMut::new(),
            RespStripMode::None,
            meta,
            false,
        ))
    }

    pub(super) async fn dial_raw_tls_http1(&self) -> Result<(RustlsRecordStream<BoxS>, [u8; 32])> {
        let tcp = self.dial_tcp_raw().await?;
        let tls = RustlsRecordStream::connect(
            Box::new(tcp) as BoxS,
            &self.tls_opts("http/1.1"),
            secs(10),
        )
        .await?;
        let mut ekm = [0u8; 32];
        tls.engine()
            .export_keying_material(&mut ekm, EKM_LABEL, EKM_CTX)?;
        Ok((tls, ekm))
    }

    pub(super) fn spawn_replenish_tcp_standby(self: &Arc<Self>) {
        if self.shutdown.is_cancelled() {
            return;
        }
        let cur = self.tcp_standby.len_live();
        if cur > TCP_STANDBY_LOW_WATERMARK || cur >= TCP_STANDBY_MAX {
            return;
        }
        if self
            .tcp_standby
            .replenishing
            .compare_exchange(false, true, AcqRel, Acquire)
            .is_err()
        {
            return;
        }
        let guard = OwnedFlagGuard(self.tcp_standby.replenishing.clone());
        let weak = Arc::downgrade(self);
        let sd = self.shutdown.clone();
        tokio::spawn(async move {
            let _flag = guard;
            let Some(dial) = weak.upgrade() else {
                return;
            };
            for _ in 0..2 {
                if sd.is_cancelled() {
                    break;
                }
                let need = TCP_STANDBY_MAX.saturating_sub(dial.tcp_standby.len_live());
                if need == 0 {
                    break;
                }
                let mut handles = Vec::with_capacity(need);
                for _ in 0..need {
                    let d = dial.clone();
                    let sdc = sd.clone();
                    handles.push(tokio::spawn(async move {
                        let eg = crate::dns::current_egress_generation();
                        let res = tokio::select! {
                            biased;
                            _ = sdc.cancelled() => return,
                            r = d.dial_raw_tls_http1() => r,
                        };
                        if let Ok((tls, ekm)) = res {
                            if !sdc.is_cancelled() {
                                d.tcp_standby.push(TcpStandbyEntry {
                                    tls,
                                    ekm,
                                    created_ms: mono_ms(),
                                    egress_gen: eg,
                                });
                            }
                        }
                    }));
                }
                for h in handles {
                    let _ = h.await;
                }
                if dial.tcp_standby.len_live() > TCP_STANDBY_LOW_WATERMARK {
                    break;
                }
            }
        });
    }

    pub(super) async fn wrap_tcp_splice(&self, base: BoxS, meta: &Metadata) -> Result<BoxS> {
        let tls = RustlsRecordStream::connect(base, &self.tls_opts("http/1.1"), secs(10)).await?;
        let mut ekm = [0u8; 32];
        tls.engine()
            .export_keying_material(&mut ekm, EKM_LABEL, EKM_CTX)?;
        let token = encode_auth_token(&self.master_key, &ekm, self.is_cdn());
        let hdr = build_http1_upgrade_request(&self.sni, &self.path, &token);
        Ok(self.wrap_client_halo(
            HaloOuter::Splice(tls),
            hdr,
            RespStripMode::Http1Upgrade,
            meta,
            !self.is_cdn(),
        ))
    }

    pub(super) async fn acquire_tcp_standby_or_dial(
        self: &Arc<Self>,
        allow_replenish: bool,
    ) -> Result<(RustlsRecordStream<BoxS>, BytesMut)> {
        let t0 = Instant::now();
        let cm = &HaloTelemetry::global().carriers[CARRIER_TCP];
        cm.dials.fetch_add(1, Relaxed);
        let (pool_hit, tls_res) = if let Some(pair) = self.tcp_standby.take() {
            (true, Ok(pair))
        } else {
            (false, self.dial_raw_tls_http1().await)
        };
        if pool_hit {
            cm.pool_hits.fetch_add(1, Relaxed);
        }
        let (tls, ekm) = match tls_res {
            Ok(v) => v,
            Err(e) => {
                cm.record_fail(classify_halo_err(&e));
                return Err(e);
            }
        };
        if allow_replenish {
            self.spawn_replenish_tcp_standby();
            self.ensure_idle_reaper();
        }
        let token = encode_auth_token(&self.master_key, &ekm, self.is_cdn());
        let req = build_http1_upgrade_request(&self.sni, &self.path, &token);
        record_carrier_ok(cm, None, pool_hit, t0);
        Ok((tls, req))
    }

    pub(super) async fn dial_tcp_splice(self: &Arc<Self>, meta: &Metadata) -> Result<BoxS> {
        let (tls, hdr) = self
            .acquire_tcp_standby_or_dial(!is_delay_probe(meta))
            .await?;
        Ok(self.wrap_client_halo(
            HaloOuter::Splice(tls),
            hdr,
            RespStripMode::Http1Upgrade,
            meta,
            !self.is_cdn(),
        ))
    }

    pub(super) async fn dial_tcp_splice_udp(self: &Arc<Self>) -> Result<Arc<dyn PacketRelay>> {
        let (mut tls, req) = self.acquire_tcp_standby_or_dial(true).await?;
        tls.set_batch_records(true);
        Ok(HaloStreamUdpRelay::into_relay_with_opts(
            Box::new(tls),
            req,
            false,
            true,
            self.udp_addr_refresh_ms,
            Some(self.peer_v20.clone()),
        ))
    }

    pub(super) async fn dial_tcp_fallback(self: &Arc<Self>, meta: &Metadata) -> Result<BoxS> {
        if self.flow == HaloFlow::Splice {
            self.dial_tcp_splice(meta).await
        } else {
            self.dial_h2_tcp(meta).await
        }
    }
}
