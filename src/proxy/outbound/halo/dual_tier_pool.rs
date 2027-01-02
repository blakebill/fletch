use super::*;

pub(super) struct DualTierLiveStats<M> {
    pub(super) general_len: usize,
    pub(super) has_fast_lane: bool,
    pub(super) active: usize,
    pub(super) bulk: usize,
    pub(super) extra: M,
}

/// Shared dual-tier (`general` + `fast_lane`) connection pool container.
///
/// Lock ordering invariants enforced by construction:
/// - Whenever both mutexes are held simultaneously, `general` is always locked before `fast_lane`.
/// - `fast_lane` is always released before `general` is acquired (e.g. poisoned fast-lane rotation).
/// - Dead, expired, evicted, replaced, and drained entries are always dropped and retired outside
///   mutex guards.
pub(super) struct DualTierPool<E> {
    general: SyncMutex<Vec<E>>,
    fast_lane: SyncMutex<Option<E>>,
    width: usize,
    idle_timeout_ms: u64,
    dialing: Arc<AtomicUsize>,
    init_lock: Mutex<()>,
    fast_lock: Mutex<()>,
}

impl<E> DualTierPool<E> {
    pub(super) fn new(width: usize, idle_timeout_ms: u64) -> Self {
        Self {
            general: SyncMutex::new(Vec::with_capacity(width)),
            fast_lane: SyncMutex::new(None),
            width,
            idle_timeout_ms,
            dialing: Arc::new(AtomicUsize::new(0)),
            init_lock: Mutex::new(()),
            fast_lock: Mutex::new(()),
        }
    }

    #[inline]
    pub(super) fn idle_timeout_ms(&self) -> u64 {
        self.idle_timeout_ms
    }

    #[inline]
    pub(super) fn dialing(&self) -> &Arc<AtomicUsize> {
        &self.dialing
    }

    #[inline]
    pub(super) fn init_lock(&self) -> &Mutex<()> {
        &self.init_lock
    }

    #[inline]
    pub(super) fn fast_lock(&self) -> &Mutex<()> {
        &self.fast_lock
    }

    fn drain_dead_locked(g: &mut Vec<E>, is_live: &mut impl FnMut(&E) -> bool, dead: &mut Vec<E>) {
        let mut i = 0;
        while i < g.len() {
            if is_live(&g[i]) {
                i += 1;
            } else {
                dead.push(g.swap_remove(i));
            }
        }
    }

    pub(super) fn has_any(&self) -> bool {
        !self.general.lock().is_empty() || self.fast_lane.lock().is_some()
    }

    pub(super) fn prune_idle(
        &self,
        mut is_live: impl FnMut(&E) -> bool,
        mut on_expire: impl FnMut(&E),
    ) -> usize {
        let mut expired = Vec::new();
        let rem_gen = {
            let mut g = self.general.lock();
            Self::drain_dead_locked(&mut g, &mut is_live, &mut expired);
            g.len()
        };
        let rem_fast = {
            let mut f = self.fast_lane.lock();
            if f.as_ref().is_some_and(|e| !is_live(e)) {
                if let Some(e) = f.take() {
                    expired.push(e);
                }
                0
            } else {
                usize::from(f.is_some())
            }
        };
        for e in &expired {
            on_expire(e);
        }
        drop(expired);
        rem_gen + rem_fast
    }

    pub(super) fn rotate_poisoned_fast_lane(
        &self,
        entry: E,
        mut is_live: impl FnMut(&E) -> bool,
        can_replace: impl FnMut(&E) -> bool,
    ) -> Option<E> {
        let mut dead = Vec::new();
        let replaced = {
            let mut g = self.general.lock();
            Self::drain_dead_locked(&mut g, &mut is_live, &mut dead);
            if g.len() < self.width {
                g.push(entry);
                None
            } else if let Some(idx) = g.iter().position(can_replace) {
                Some(std::mem::replace(&mut g[idx], entry))
            } else {
                Some(entry)
            }
        };
        drop(dead);
        replaced
    }

    pub(super) fn with_clean_fast_lane<T>(
        &self,
        mut is_live: impl FnMut(&E) -> bool,
        mut is_clean: impl FnMut(&E) -> bool,
        on_clean: impl FnOnce(&E) -> T,
        on_poisoned: impl FnOnce(E),
    ) -> Option<T> {
        let mut dead_fast = None;
        let poisoned = {
            let mut f = self.fast_lane.lock();
            if let Some(e) = f.as_ref() {
                if is_live(e) {
                    if is_clean(e) {
                        return Some(on_clean(e));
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
            on_poisoned(e);
        }
        None
    }

    pub(super) fn fold_live_stats<M>(
        &self,
        mut is_live: impl FnMut(&E) -> bool,
        mut active_and_bulk: impl FnMut(&E) -> (usize, usize),
        mut extra: M,
        mut on_entry: impl FnMut(&mut M, &E, bool),
    ) -> DualTierLiveStats<M> {
        let (general_len, mut active, mut bulk) = {
            let g = self.general.lock();
            let mut len = 0usize;
            let mut act = 0usize;
            let mut blk = 0usize;
            for e in g.iter().filter(|e| is_live(e)) {
                len += 1;
                let (a, b) = active_and_bulk(e);
                act += a;
                blk += b;
                on_entry(&mut extra, e, false);
            }
            (len, act, blk)
        };
        let has_fast_lane = {
            let f = self.fast_lane.lock();
            if let Some(e) = f.as_ref().filter(|e| is_live(e)) {
                let (a, b) = active_and_bulk(e);
                active += a;
                bulk += b;
                on_entry(&mut extra, e, true);
                true
            } else {
                false
            }
        };
        DualTierLiveStats {
            general_len,
            has_fast_lane,
            active,
            bulk,
            extra,
        }
    }

    pub(super) fn try_claim_scale_slot(&self, live_len: usize) -> Option<OwnedDialSlotGuard> {
        try_claim_slot(&self.dialing, live_len, self.width)
    }

    pub(super) fn push_general<K: Ord>(
        &self,
        entry: E,
        mut is_live: impl FnMut(&E) -> bool,
        mut evict_key: impl FnMut(&E) -> K,
    ) -> (Vec<E>, Option<E>) {
        let mut dead = Vec::new();
        let evicted = {
            let mut g = self.general.lock();
            Self::drain_dead_locked(&mut g, &mut is_live, &mut dead);
            let ev = if g.len() >= self.width {
                g.iter()
                    .enumerate()
                    .min_by_key(|(_, e)| evict_key(e))
                    .map(|(idx, _)| idx)
                    .map(|i| g.remove(i))
            } else {
                None
            };
            g.push(entry);
            ev
        };
        (dead, evicted)
    }

    pub(super) fn set_fast_lane(&self, entry: E) -> Option<E> {
        self.fast_lane.lock().replace(entry)
    }

    pub(super) fn drain_all(&self, mut on_drain: impl FnMut(&E)) {
        let general = std::mem::take(&mut *self.general.lock());
        for e in &general {
            on_drain(e);
        }
        drop(general);
        let fast = self.fast_lane.lock().take();
        if let Some(e) = fast {
            on_drain(&e);
        }
    }

    pub(super) fn evict_where(&self, mut pred: impl FnMut(&E) -> bool) -> (Vec<E>, Option<E>) {
        let mut removed = Vec::new();
        {
            let mut g = self.general.lock();
            let mut i = 0;
            while i < g.len() {
                if pred(&g[i]) {
                    removed.push(g.swap_remove(i));
                } else {
                    i += 1;
                }
            }
        }
        let removed_fast = {
            let mut f = self.fast_lane.lock();
            if f.as_ref().is_some_and(&mut pred) {
                f.take()
            } else {
                None
            }
        };
        (removed, removed_fast)
    }

    pub(super) fn with_general_live_locked<R>(
        &self,
        mut is_live: impl FnMut(&E) -> bool,
        f: impl FnOnce(&mut Vec<E>) -> R,
    ) -> R {
        let mut dead = Vec::new();
        let res = {
            let mut g = self.general.lock();
            Self::drain_dead_locked(&mut g, &mut is_live, &mut dead);
            f(&mut g)
        };
        drop(dead);
        res
    }

    pub(super) fn with_fast_lane_live_locked<R>(
        &self,
        mut is_live: impl FnMut(&E) -> bool,
        f: impl FnOnce(&mut Option<E>) -> R,
    ) -> R {
        let mut dead = None;
        let res = {
            let mut fl = self.fast_lane.lock();
            if fl.as_ref().is_some_and(|e| !is_live(e)) {
                dead = fl.take();
            }
            f(&mut fl)
        };
        drop(dead);
        res
    }

    pub(super) fn with_both_locked<R>(
        &self,
        f: impl FnOnce(&mut Vec<E>, &mut Option<E>, &mut Vec<E>) -> R,
    ) -> R {
        let mut dead = Vec::new();
        let res = {
            let mut g = self.general.lock();
            let mut fl = self.fast_lane.lock();
            f(&mut g, &mut fl, &mut dead)
        };
        drop(dead);
        res
    }

    pub(super) fn with_both_live_locked<R>(
        &self,
        mut is_live: impl FnMut(&E) -> bool,
        f: impl FnOnce(&mut Vec<E>, &mut Option<E>) -> R,
    ) -> R {
        self.with_both_locked(|g, fl, dead| {
            Self::drain_dead_locked(g, &mut is_live, dead);
            if fl.as_ref().is_some_and(|e| !is_live(e)) {
                if let Some(e) = fl.take() {
                    dead.push(e);
                }
            }
            f(g, fl)
        })
    }

    pub(super) fn inspect_general<R>(&self, f: impl FnOnce(&[E]) -> R) -> R {
        let g = self.general.lock();
        f(&g)
    }

    pub(super) fn inspect_fast_lane<R>(&self, f: impl FnOnce(Option<&E>) -> R) -> R {
        let fl = self.fast_lane.lock();
        f(fl.as_ref())
    }
}
