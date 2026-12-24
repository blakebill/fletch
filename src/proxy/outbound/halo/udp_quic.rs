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
