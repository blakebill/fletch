use super::*;

impl HaloDial {
    pub(super) async fn dial_quic(&self) -> Result<QuicConn<HaloQuicExtra>> {
        if self.is_auth_rejected() {
            bail!("HALO QUIC auth rejected");
        }
        let dial_to = if self.plan.carrier == HaloCarrier::Auto {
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
                        let token = encode_0rtt_auth_token_v2(&self.master_key, &self.sni_bind);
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
                self.dns.egress().generation(),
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
                self.plan.carrier == HaloCarrier::Auto,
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
                            if let Ok(permit) = tx.try_reserve() {
                                tel.udp_queued_bytes.fetch_add(plen as u64, Relaxed);
                                tel.udp_dgrams_delivered.fetch_add(1, Relaxed);
                                permit.send(DeliveredQuicUdp {
                                    aid,
                                    addr: deliv_addr,
                                    payload: deliv_body,
                                });
                            } else {
                                qb.fetch_sub(plen, Relaxed);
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
            let (hop_ep, hop_conn, hop_cancel, hop_sd, remote, sal_pw, base_secs, hop_egress) = (
                ep.clone(),
                conn.clone(),
                cancel.clone(),
                self.shutdown.clone(),
                conn.remote_address(),
                self.sal_pw.clone(),
                self.port_hop_secs,
                self.dns.egress().clone(),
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
                    let Ok(udp) = new_quic_client_udp_with_egress(&hop_egress, remote) else {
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
                udp_pid_reset_seq,
                udp_recovered_seq,
                udp_last_reprobe_ms,
                next_probe_token: AtomicU64::new(0),
                udp_probe_lease: SyncMutex::new(None),
                stats_cursor: SyncMutex::new(QuicStatsCursor::new(now_ms)),
                _ctrl_uni: ctrl_uni,
                udp_demux,
                udp_queued_bytes,
                cancel,
            },
        })
    }

    pub(super) fn spawn_prewarm_quic_fast_lane(self: &Arc<Self>) {
        if !self.plan.uses_quic
            || self.opened_reqs.load(Relaxed) < 2
            || self.shutdown.is_cancelled()
            || (self.plan.carrier == HaloCarrier::Auto && self.quic_health.is_demoted())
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
            let _fg = dial.quic_pool.fast_lock().lock().await;
            if sd.is_cancelled() || dial.quic_pool.has_clean_fast_lane() {
                return;
            }
            if dial.plan.carrier == HaloCarrier::Auto && dial.quic_health.is_demoted() {
                return;
            }
            let gen = dial.dns.egress().generation();
            let res = tokio::select! {
                biased;
                _ = sd.cancelled() => return,
                r = dial.dial_quic() => r,
            };
            match res {
                Ok(c) => {
                    if sd.is_cancelled() {
                        c.conn.close(0u32.into(), b"shutdown");
                    } else if dial.plan.carrier == HaloCarrier::Auto
                        && dial.quic_health.is_demoted()
                    {
                        c.conn.close(0u32.into(), b"demote");
                    } else {
                        dial.quic_pool.set_fast_lane(Arc::new(c), gen);
                    }
                }
                Err(e) => {
                    let kind = classify_halo_err(&e);
                    HaloTelemetry::global().carriers[CARRIER_QUIC].record_fail(kind);
                    if dial.plan.carrier == HaloCarrier::Auto && kind != HaloFailKind::Auth {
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
        let gen = self.dns.egress().generation();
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
                if self.plan.carrier == HaloCarrier::Auto && kind != HaloFailKind::Auth {
                    self.quic_health
                        .mark_suspect(mono_ms(), "quic-scale-dial-err");
                }
                None
            }
        }
    }

    pub(super) fn maybe_reroll_slow_ecmp(self: &Arc<Self>) {
        if !self.plan.uses_quic
            || self.shutdown.is_cancelled()
            || self.quic_health.is_suspect_or_demoted()
        {
            return;
        }
        let eg = self.dns.egress().generation();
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
                || dial.dns.egress().generation() != eg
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
                || dial.dns.egress().generation() != eg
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

            let _ig = self.quic_pool.init_lock().lock().await;
            if self.quic_pool.has_live_general() {
                drop(_ig);
                continue;
            }
            let gen = self.dns.egress().generation();
            let arc = Arc::new(self.dial_quic().await?);
            let slot = ActiveSlotGuard::claim(arc.extra.active_streams.clone());
            self.quic_pool.push_general(arc.clone(), gen);
            self.ensure_idle_reaper();
            if allow_prewarm {
                self.spawn_prewarm_quic_fast_lane();
            }
            return Ok((arc, slot, false));
        }

        let gen = self.dns.egress().generation();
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
        if self.plan.carrier == HaloCarrier::Auto {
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
            let tok = encode_auth_token_v2(&self.master_key, &st.extra.ekm, false);
            let pre_hdr = encode_h3_halo_headers(&self.sni, &self.path, &tok);
            let eg = self.dns.egress().generation();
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
                let fresh_gen = self.dns.egress().generation();
                let fresh = Arc::new(self.dial_quic().await?);
                if self.shutdown.is_cancelled() {
                    fresh.conn.close(0u32.into(), b"shutdown");
                    bail!("HALO outbound shutdown");
                }
                let fresh_slot = ActiveSlotGuard::claim(fresh.extra.active_streams.clone());
                self.quic_pool.push_general(fresh.clone(), fresh_gen);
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
            let to = if auth_st == 1 && self.plan.carrier == HaloCarrier::Auto {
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
}
