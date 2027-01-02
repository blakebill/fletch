use super::*;

pub(super) struct H2ConnEntry {
    pub(super) sender: h2::client::SendRequest<Bytes>,
    pub(super) ekm: [u8; 32],
    pub(super) created: Instant,
    pub(super) last_used_ms: AtomicU64,
    pub(super) bytes: Arc<AtomicU64>,
    pub(super) active: Arc<AtomicUsize>,
    pub(super) bulk_streams: Arc<AtomicUsize>,
    pub(super) egress_gen: u64,
    pub(super) dead: Arc<AtomicBool>,
}

impl Drop for H2ConnEntry {
    fn drop(&mut self) {
        HaloTelemetry::global().carriers[CARRIER_H2]
            .active_conns
            .fetch_sub(1, Relaxed);
    }
}

impl H2ConnEntry {
    #[inline]
    pub(super) fn is_eligible_at(
        &self,
        profile: &HaloProfile,
        now_ms: u64,
        now: Instant,
        eg: u64,
        idle_timeout_ms: u64,
    ) -> bool {
        let act = self.active.load(Relaxed);
        let idle_ok =
            act > 0 || now_ms.saturating_sub(self.last_used_ms.load(Relaxed)) <= idle_timeout_ms;
        !self.dead.load(Acquire)
            && idle_ok
            && self.egress_gen == eg
            && now.saturating_duration_since(self.created) < profile.rot_max_age
            && self.bytes.load(Relaxed) < profile.rot_max_bytes
            && act < 64
    }
}

pub(super) struct HaloH2Pool {
    pool: DualTierPool<Arc<H2ConnEntry>>,
    pub(super) prewarming: Arc<AtomicBool>,
}

impl HaloH2Pool {
    pub(super) fn new(idle_timeout_ms: u64) -> Self {
        Self {
            pool: DualTierPool::new(H2_POOL_WIDTH, idle_timeout_ms),
            prewarming: Arc::new(AtomicBool::new(false)),
        }
    }

    #[inline]
    pub(super) fn dialing(&self) -> &Arc<AtomicUsize> {
        self.pool.dialing()
    }

    #[inline]
    pub(super) fn init_lock(&self) -> &Mutex<()> {
        self.pool.init_lock()
    }

    #[inline]
    pub(super) fn fast_lock(&self) -> &Mutex<()> {
        self.pool.fast_lock()
    }

    pub(super) fn has_any(&self) -> bool {
        self.pool.has_any()
    }

    pub(super) fn prune_idle(&self, profile: &HaloProfile) -> usize {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let idle_timeout_ms = self.pool.idle_timeout_ms();
        self.pool.prune_idle(
            |e| e.is_eligible_at(profile, now_ms, now, eg, idle_timeout_ms),
            |e| e.dead.store(true, Release),
        )
    }

    pub(super) fn has_live(&self, profile: &HaloProfile) -> bool {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let idle_timeout_ms = self.pool.idle_timeout_ms();
        let is_live =
            |e: &Arc<H2ConnEntry>| e.is_eligible_at(profile, now_ms, now, eg, idle_timeout_ms);
        self.pool
            .with_general_live_locked(is_live, |g| !g.is_empty())
            || self
                .pool
                .with_fast_lane_live_locked(is_live, |f| f.is_some())
    }

    fn with_clean_fast_lane<T>(
        &self,
        profile: &HaloProfile,
        on_clean: impl FnOnce(&Arc<H2ConnEntry>, u64) -> T,
    ) -> Option<T> {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let idle_timeout_ms = self.pool.idle_timeout_ms();
        let is_live =
            |e: &Arc<H2ConnEntry>| e.is_eligible_at(profile, now_ms, now, eg, idle_timeout_ms);
        self.pool.with_clean_fast_lane(
            is_live,
            |e| e.bulk_streams.load(Acquire) == 0,
            |e| on_clean(e, now_ms),
            |e| {
                let overflow = self.pool.rotate_poisoned_fast_lane(e, is_live, |_| false);
                drop(overflow);
            },
        )
    }

    pub(super) fn pick_fast_lane(
        &self,
        profile: &HaloProfile,
    ) -> Option<(Arc<H2ConnEntry>, ActiveSlotGuard)> {
        self.with_clean_fast_lane(profile, |e, now_ms| {
            e.last_used_ms.store(now_ms, Relaxed);
            let slot = ActiveSlotGuard::claim(e.active.clone());
            (e.clone(), slot)
        })
    }

    pub(super) fn has_clean_fast_lane(&self, profile: &HaloProfile) -> bool {
        self.with_clean_fast_lane(profile, |_, _| ()).is_some()
    }

    pub(super) fn pick_best(
        &self,
        profile: &HaloProfile,
    ) -> Option<(Arc<H2ConnEntry>, ActiveSlotGuard, usize, usize, usize)> {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let idle_timeout_ms = self.pool.idle_timeout_ms();
        self.pool.with_general_live_locked(
            |e| e.is_eligible_at(profile, now_ms, now, eg, idle_timeout_ms),
            |guard| {
                let len = guard.len();
                if len == 0 {
                    return None;
                }
                let best = guard
                    .iter()
                    .min_by_key(|e| {
                        (
                            e.bulk_streams.load(Relaxed),
                            e.active.load(Relaxed),
                            Reverse(e.last_used_ms.load(Relaxed)),
                        )
                    })
                    .cloned()?;
                let min_bulk = best.bulk_streams.load(Relaxed);
                let min_active = best.active.load(Relaxed);
                best.last_used_ms.store(now_ms, Relaxed);
                let slot = ActiveSlotGuard::claim(best.active.clone());
                Some((best, slot, len, min_bulk, min_active))
            },
        )
    }

    pub(super) fn general_len(&self, profile: &HaloProfile) -> usize {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let idle_timeout_ms = self.pool.idle_timeout_ms();
        self.pool.with_general_live_locked(
            |e| e.is_eligible_at(profile, now_ms, now, eg, idle_timeout_ms),
            |guard| guard.len(),
        )
    }

    pub(super) fn stats(&self, profile: &HaloProfile) -> (usize, bool, usize, usize) {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let idle_timeout_ms = self.pool.idle_timeout_ms();
        let s = self.pool.fold_live_stats(
            |e| e.is_eligible_at(profile, now_ms, now, eg, idle_timeout_ms),
            |e| (e.active.load(Relaxed), e.bulk_streams.load(Relaxed)),
            (),
            |_, _, _| {},
        );
        (
            s.general_len + usize::from(s.has_fast_lane),
            s.has_fast_lane,
            s.active,
            s.bulk,
        )
    }

    pub(super) fn try_claim_scale_slot(&self, live_len: usize) -> Option<OwnedDialSlotGuard> {
        self.pool.try_claim_scale_slot(live_len)
    }

    pub(super) fn push_entry(&self, entry: Arc<H2ConnEntry>, profile: &HaloProfile) {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let idle_timeout_ms = self.pool.idle_timeout_ms();
        let (dead, evicted) = self.pool.push_general(
            entry,
            |e| e.is_eligible_at(profile, now_ms, now, eg, idle_timeout_ms),
            |e| {
                (
                    e.active.load(Relaxed) > 0,
                    e.last_used_ms.load(Relaxed),
                    u64::MAX - e.bytes.load(Relaxed),
                )
            },
        );
        drop(dead);
        drop(evicted);
    }

    pub(super) fn set_fast_lane(&self, entry: Arc<H2ConnEntry>) {
        let prev = self.pool.set_fast_lane(entry);
        drop(prev);
    }

    pub(super) fn drain_all(&self) {
        self.pool.drain_all(|e| e.dead.store(true, Release));
    }

    pub(super) fn evict(&self, entry: &Arc<H2ConnEntry>) {
        entry.dead.store(true, Release);
        let (removed, removed_fast) = self.pool.evict_where(|e| Arc::ptr_eq(e, entry));
        drop(removed);
        drop(removed_fast);
    }
}

#[doc(hidden)]
pub async fn verify_h2_pool_fast_lane_for_test() {
    async fn make_test_entry(
        last_used_ms: u64,
        egress_gen: u64,
    ) -> (Arc<H2ConnEntry>, tokio::task::JoinHandle<()>) {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let srv_task = tokio::spawn(async move {
            if let Ok(mut conn) = h2::server::handshake(server_io).await {
                while let Some(Ok(_)) = conn.accept().await {}
            }
        });
        let (sender, h2_conn) = h2::client::handshake(client_io).await.unwrap();
        let cli_task = tokio::spawn(async move {
            let _ = h2_conn.await;
            srv_task.abort();
        });
        HaloTelemetry::global().carriers[CARRIER_H2]
            .active_conns
            .fetch_add(1, Relaxed);
        let entry = Arc::new(H2ConnEntry {
            sender,
            ekm: [0u8; 32],
            created: Instant::now(),
            last_used_ms: AtomicU64::new(last_used_ms),
            bytes: Arc::new(AtomicU64::new(0)),
            active: Arc::new(AtomicUsize::new(0)),
            bulk_streams: Arc::new(AtomicUsize::new(0)),
            egress_gen,
            dead: Arc::new(AtomicBool::new(false)),
        });
        (entry, cli_task)
    }

    let profile = HaloProfile::from_master_key(&[0x42u8; 32]);
    let gen = crate::dns::current_egress_generation();
    let mut tasks = Vec::new();

    // 1. Clean hit: has_clean_fast_lane is read-only; pick_fast_lane claims slot & refreshes timestamp.
    let pool = HaloH2Pool::new(60_000);
    let initial_ms = mono_ms().saturating_sub(500);
    let (clean, t) = make_test_entry(initial_ms, gen).await;
    tasks.push(t);
    pool.set_fast_lane(clean.clone());
    assert!(pool.has_clean_fast_lane(&profile));
    assert_eq!(clean.active.load(Relaxed), 0);
    assert_eq!(clean.last_used_ms.load(Relaxed), initial_ms);
    let (picked, slot) = pool
        .pick_fast_lane(&profile)
        .expect("clean fast lane should be picked");
    assert!(Arc::ptr_eq(&picked, &clean));
    assert_eq!(clean.active.load(Relaxed), 1);
    assert!(clean.last_used_ms.load(Relaxed) >= initial_ms);
    drop(slot);
    assert_eq!(clean.active.load(Relaxed), 0);
    pool.drain_all();
    drop(picked);
    drop(clean);

    // 2. Dead drop: dead flag (via has_clean_fast_lane) and stale gen (via pick_fast_lane) drop outside lock.
    let pool = HaloH2Pool::new(60_000);
    let now_ms = mono_ms();
    let (dead_a, t) = make_test_entry(now_ms, gen).await;
    tasks.push(t);
    let dead_a_weak = Arc::downgrade(&dead_a);
    dead_a.dead.store(true, Release);
    pool.set_fast_lane(dead_a);
    assert!(!pool.has_clean_fast_lane(&profile));
    assert!(pool.pool.inspect_fast_lane(|f| f.is_none()));
    assert!(dead_a_weak.upgrade().is_none());

    let (dead_b, t) = make_test_entry(now_ms, gen.wrapping_add(1)).await;
    tasks.push(t);
    let dead_b_weak = Arc::downgrade(&dead_b);
    pool.set_fast_lane(dead_b);
    assert!(pool.pick_fast_lane(&profile).is_none());
    assert!(pool.pool.inspect_fast_lane(|f| f.is_none()));
    assert!(dead_b_weak.upgrade().is_none());

    // 3. Poisoned rotation: bulk_streams > 0 rotates entry into general for both lookup methods.
    let pool = HaloH2Pool::new(60_000);
    let (poisoned_a, t) = make_test_entry(now_ms, gen).await;
    tasks.push(t);
    poisoned_a.bulk_streams.store(1, Release);
    pool.set_fast_lane(poisoned_a.clone());
    assert!(!pool.has_clean_fast_lane(&profile));
    assert!(pool.pool.inspect_fast_lane(|f| f.is_none()));
    pool.pool.inspect_general(|g| {
        assert_eq!(g.len(), 1);
        assert!(Arc::ptr_eq(&g[0], &poisoned_a));
    });

    let (poisoned_b, t) = make_test_entry(now_ms, gen).await;
    tasks.push(t);
    poisoned_b.bulk_streams.store(2, Release);
    pool.set_fast_lane(poisoned_b.clone());
    assert!(pool.pick_fast_lane(&profile).is_none());
    assert!(pool.pool.inspect_fast_lane(|f| f.is_none()));
    pool.pool.inspect_general(|g| {
        assert_eq!(g.len(), 2);
        assert!(g.iter().any(|e| Arc::ptr_eq(e, &poisoned_b)));
    });

    // 4. Poisoned rotation when general is already at H2_POOL_WIDTH drops overflow outside lock.
    for _ in 0..(H2_POOL_WIDTH - 2) {
        let (filler, t) = make_test_entry(now_ms, gen).await;
        tasks.push(t);
        pool.push_entry(filler, &profile);
    }
    let (overflow, t) = make_test_entry(now_ms, gen).await;
    tasks.push(t);
    let overflow_weak = Arc::downgrade(&overflow);
    overflow.bulk_streams.store(1, Release);
    pool.set_fast_lane(overflow);
    assert!(!pool.has_clean_fast_lane(&profile));
    assert!(pool.pool.inspect_fast_lane(|f| f.is_none()));
    pool.pool.inspect_general(|g| {
        assert_eq!(g.len(), H2_POOL_WIDTH);
    });
    assert!(overflow_weak.upgrade().is_none());

    pool.drain_all();
    drop(poisoned_a);
    drop(poisoned_b);
    for t in tasks {
        t.abort();
    }
}
