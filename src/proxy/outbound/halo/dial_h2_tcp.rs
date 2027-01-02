use super::*;

impl HaloDial {
    #[inline]
    pub(super) fn h2_pool_ref(&self) -> Result<&HaloH2Pool> {
        self.h2_pool
            .as_ref()
            .ok_or_else(|| anyhow!("HALO H2 pool disabled for carrier plan"))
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
        let bearer = encode_bearer_token_v2_stack(&self.master_key, ekm, self.is_cdn());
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
        let egress_gen = self.dns.egress().generation();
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
        let Some(h2_pool) = self.h2_pool.as_ref() else {
            return;
        };
        if self.opened_reqs.load(Relaxed) < 2 || self.shutdown.is_cancelled() {
            return;
        }
        let need_fast = !h2_pool.has_clean_fast_lane(&self.profile);
        let cur_len = h2_pool.general_len(&self.profile);
        if !need_fast && cur_len >= H2_POOL_WIDTH {
            return;
        }
        if h2_pool
            .prewarming
            .compare_exchange(false, true, AcqRel, Acquire)
            .is_err()
        {
            return;
        }
        let guard = OwnedFlagGuard(h2_pool.prewarming.clone());
        let weak = Arc::downgrade(self);
        let sd = self.shutdown.clone();
        tokio::spawn(async move {
            let _flag = guard;
            let Some(dial) = weak.upgrade() else {
                return;
            };
            let Some(h2_pool) = dial.h2_pool.as_ref() else {
                return;
            };
            if !sd.is_cancelled() && !h2_pool.has_clean_fast_lane(&dial.profile) {
                let _fg = h2_pool.fast_lock().lock().await;
                if !sd.is_cancelled() && !h2_pool.has_clean_fast_lane(&dial.profile) {
                    let res = tokio::select! {
                        biased;
                        _ = sd.cancelled() => return,
                        r = dial.dial_new_h2_entry() => r,
                    };
                    if let Ok(entry) = res {
                        if !sd.is_cancelled() {
                            h2_pool.set_fast_lane(entry);
                        }
                    }
                }
            }
            if sd.is_cancelled() {
                return;
            }
            let live = h2_pool.general_len(&dial.profile);
            let mut slots = Vec::new();
            while slots.len() + live < H2_POOL_WIDTH {
                let Some(s) = h2_pool.try_claim_scale_slot(live) else {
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
                            if let Some(pool) = d.h2_pool.as_ref() {
                                pool.push_entry(entry, &d.profile);
                            }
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
        let h2_pool = self.h2_pool_ref()?;
        if prefer_fast_lane && !never_fast_lane {
            if let Some((fast, slot)) = h2_pool.pick_fast_lane(&self.profile) {
                if allow_prewarm {
                    self.spawn_prewarm_h2_pool();
                }
                return Ok((fast, slot, true));
            }
            if let Some((entry, slot, _, min_bulk, min_active)) = h2_pool.pick_best(&self.profile) {
                if min_bulk == 0 && min_active == 0 {
                    if allow_prewarm {
                        self.spawn_prewarm_h2_pool();
                    }
                    return Ok((entry, slot, true));
                }
                drop(slot);
            }
            let _fg = h2_pool.fast_lock().lock().await;
            if let Some((fast, slot)) = h2_pool.pick_fast_lane(&self.profile) {
                if allow_prewarm {
                    self.spawn_prewarm_h2_pool();
                }
                return Ok((fast, slot, true));
            }
            let fresh = self.dial_new_h2_entry().await?;
            let slot = ActiveSlotGuard::claim(fresh.active.clone());
            h2_pool.set_fast_lane(fresh.clone());
            self.ensure_idle_reaper();
            if allow_prewarm {
                self.spawn_prewarm_h2_pool();
            }
            return Ok((fresh, slot, false));
        }

        if let Some((entry, slot, len, min_bulk, min_active)) = h2_pool.pick_best(&self.profile) {
            if min_bulk == 0 && min_active == 0 {
                if allow_prewarm {
                    self.spawn_prewarm_h2_pool();
                }
                return Ok((entry, slot, true));
            }
            if allow_prewarm && len < H2_POOL_WIDTH {
                if let Some(_scale) = h2_pool.try_claim_scale_slot(len) {
                    if let Ok(fresh) = self.dial_new_h2_entry().await {
                        drop(slot);
                        let fresh_slot = ActiveSlotGuard::claim(fresh.active.clone());
                        h2_pool.push_entry(fresh.clone(), &self.profile);
                        self.ensure_idle_reaper();
                        self.spawn_prewarm_h2_pool();
                        return Ok((fresh, fresh_slot, false));
                    }
                }
            }
            if !never_fast_lane && (min_bulk > 0 || (len >= H2_POOL_WIDTH && min_active > 0)) {
                if let Some((fast, fast_slot)) = h2_pool.pick_fast_lane(&self.profile) {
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

        let _g = h2_pool.init_lock().lock().await;
        if let Some((entry, slot, _, _, _)) = h2_pool.pick_best(&self.profile) {
            return Ok((entry, slot, true));
        }
        let entry = self.dial_new_h2_entry().await?;
        let slot = ActiveSlotGuard::claim(entry.active.clone());
        h2_pool.push_entry(entry.clone(), &self.profile);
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
        let h2_pool = self.h2_pool_ref()?;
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
                    h2_pool.evict(&entry);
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
                    h2_pool.evict(&entry);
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
        let Some(ref pool) = self.tcp_standby else {
            return;
        };
        if self.shutdown.is_cancelled() {
            return;
        }
        let weak = Arc::downgrade(self);
        pool.spawn_replenish(move || {
            let d = weak.upgrade();
            async move {
                d.ok_or_else(|| anyhow!("Halo outbound dropped"))?
                    .dial_raw_tls_http1()
                    .await
            }
        });
    }

    pub(super) async fn wrap_tcp_splice(&self, base: BoxS, meta: &Metadata) -> Result<BoxS> {
        let tls = RustlsRecordStream::connect(base, &self.tls_opts("http/1.1"), secs(10)).await?;
        let mut ekm = [0u8; 32];
        tls.engine()
            .export_keying_material(&mut ekm, EKM_LABEL, EKM_CTX)?;
        let token = encode_auth_token_v2(&self.master_key, &ekm, self.is_cdn());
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
        let (pool_hit, tls_res) =
            if let Some(pair) = self.tcp_standby.as_ref().and_then(|p| p.take()) {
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
            // StandbyPool owns its own exact-TTL lazy reaper; no need to wake HaloDial's reaper.
            self.spawn_replenish_tcp_standby();
        }
        let token = encode_auth_token_v2(&self.master_key, &ekm, self.is_cdn());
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
        if self.plan.flow == HaloFlow::Splice {
            self.dial_tcp_splice(meta).await
        } else {
            self.dial_h2_tcp(meta).await
        }
    }
}
