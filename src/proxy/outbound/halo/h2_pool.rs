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
    pub(super) entries: SyncMutex<Vec<Arc<H2ConnEntry>>>,
    pub(super) fast_lane: SyncMutex<Option<Arc<H2ConnEntry>>>,
    pub(super) idle_timeout_ms: u64,
    pub(super) dialing: Arc<AtomicUsize>,
    pub(super) prewarming: Arc<AtomicBool>,
    pub(super) init_lock: Mutex<()>,
    pub(super) fast_lock: Mutex<()>,
}

impl HaloH2Pool {
    pub(super) fn new(idle_timeout_ms: u64) -> Self {
        Self {
            entries: SyncMutex::new(Vec::with_capacity(H2_POOL_WIDTH)),
            fast_lane: SyncMutex::new(None),
            idle_timeout_ms,
            dialing: Arc::new(AtomicUsize::new(0)),
            prewarming: Arc::new(AtomicBool::new(false)),
            init_lock: Mutex::new(()),
            fast_lock: Mutex::new(()),
        }
    }

    pub(super) fn has_any(&self) -> bool {
        !self.entries.lock().is_empty() || self.fast_lane.lock().is_some()
    }

    pub(super) fn prune_idle(&self, profile: &HaloProfile) -> usize {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let mut expired = Vec::new();
        let rem_entries = {
            let mut guard = self.entries.lock();
            let mut i = 0;
            while i < guard.len() {
                if guard[i].is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms) {
                    i += 1;
                } else {
                    expired.push(guard.swap_remove(i));
                }
            }
            guard.len()
        };
        let rem_fast = {
            let mut f = self.fast_lane.lock();
            if f.as_ref()
                .is_some_and(|e| !e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms))
            {
                if let Some(e) = f.take() {
                    expired.push(e);
                }
                0
            } else {
                usize::from(f.is_some())
            }
        };
        for e in &expired {
            e.dead.store(true, Release);
        }
        drop(expired);
        rem_entries + rem_fast
    }

    pub(super) fn has_live(&self, profile: &HaloProfile) -> bool {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let mut guard = self.entries.lock();
        guard.retain(|e| e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms));
        if !guard.is_empty() {
            return true;
        }
        drop(guard);
        let mut f = self.fast_lane.lock();
        if f.as_ref()
            .is_some_and(|e| !e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms))
        {
            *f = None;
        }
        f.is_some()
    }

    pub(super) fn pick_fast_lane(
        &self,
        profile: &HaloProfile,
    ) -> Option<(Arc<H2ConnEntry>, ActiveSlotGuard)> {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let poisoned = {
            let mut f = self.fast_lane.lock();
            if let Some(e) = f.as_ref() {
                if e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms) {
                    if e.bulk_streams.load(Acquire) == 0 {
                        e.last_used_ms.store(now_ms, Relaxed);
                        let slot = ActiveSlotGuard::claim(e.active.clone());
                        return Some((e.clone(), slot));
                    }
                    f.take()
                } else {
                    *f = None;
                    None
                }
            } else {
                None
            }
        };
        if let Some(e) = poisoned {
            let mut guard = self.entries.lock();
            guard.retain(|x| x.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms));
            if guard.len() < H2_POOL_WIDTH {
                guard.push(e);
            }
        }
        None
    }

    pub(super) fn has_clean_fast_lane(&self, profile: &HaloProfile) -> bool {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let mut f = self.fast_lane.lock();
        if let Some(e) = f.as_ref() {
            if e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms) {
                return e.bulk_streams.load(Acquire) == 0;
            }
            *f = None;
        }
        false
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
        let mut guard = self.entries.lock();
        guard.retain(|e| e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms));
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
    }

    pub(super) fn general_len(&self, profile: &HaloProfile) -> usize {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let mut guard = self.entries.lock();
        guard.retain(|e| e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms));
        guard.len()
    }

    pub(super) fn stats(&self, profile: &HaloProfile) -> (usize, bool, usize, usize) {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let (g_len, mut active, mut bulk) = {
            let guard = self.entries.lock();
            let mut len = 0usize;
            let mut act = 0usize;
            let mut blk = 0usize;
            for e in guard
                .iter()
                .filter(|e| e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms))
            {
                len += 1;
                act += e.active.load(Relaxed);
                blk += e.bulk_streams.load(Relaxed);
            }
            (len, act, blk)
        };
        let has_fast = {
            let f = self.fast_lane.lock();
            if let Some(e) = f
                .as_ref()
                .filter(|e| e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms))
            {
                active += e.active.load(Relaxed);
                bulk += e.bulk_streams.load(Relaxed);
                true
            } else {
                false
            }
        };
        (g_len + usize::from(has_fast), has_fast, active, bulk)
    }

    pub(super) fn try_claim_scale_slot(&self, live_len: usize) -> Option<OwnedDialSlotGuard> {
        try_claim_slot(&self.dialing, live_len, H2_POOL_WIDTH)
    }

    pub(super) fn push_entry(&self, entry: Arc<H2ConnEntry>, profile: &HaloProfile) {
        let (now_ms, now, eg) = (
            mono_ms(),
            Instant::now(),
            crate::dns::current_egress_generation(),
        );
        let mut guard = self.entries.lock();
        guard.retain(|e| e.is_eligible_at(profile, now_ms, now, eg, self.idle_timeout_ms));
        if guard.len() >= H2_POOL_WIDTH {
            if let Some((idx, _)) = guard.iter().enumerate().min_by_key(|(_, e)| {
                (
                    e.active.load(Relaxed) > 0,
                    e.last_used_ms.load(Relaxed),
                    u64::MAX - e.bytes.load(Relaxed),
                )
            }) {
                guard.remove(idx);
            }
        }
        guard.push(entry);
    }

    pub(super) fn set_fast_lane(&self, entry: Arc<H2ConnEntry>) {
        let prev = self.fast_lane.lock().replace(entry);
        drop(prev);
    }

    pub(super) fn drain_all(&self) {
        let entries = std::mem::take(&mut *self.entries.lock());
        for e in &entries {
            e.dead.store(true, Release);
        }
        drop(entries);
        let fast = self.fast_lane.lock().take();
        if let Some(e) = fast {
            e.dead.store(true, Release);
        }
    }

    pub(super) fn evict(&self, entry: &Arc<H2ConnEntry>) {
        entry.dead.store(true, Release);
        self.entries.lock().retain(|e| !Arc::ptr_eq(e, entry));
        let mut f = self.fast_lane.lock();
        if f.as_ref().is_some_and(|e| Arc::ptr_eq(e, entry)) {
            *f = None;
        }
    }
}
