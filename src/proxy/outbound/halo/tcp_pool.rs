use super::*;

pub(super) struct TcpStandbyEntry {
    pub(super) tls: RustlsRecordStream<BoxS>,
    pub(super) ekm: [u8; 32],
    pub(super) created_ms: u64,
    pub(super) egress_gen: u64,
}

pub(super) struct HaloTcpStandbyPool {
    pub(super) entries: SyncMutex<VecDeque<TcpStandbyEntry>>,
    pub(super) replenishing: Arc<AtomicBool>,
}

impl HaloTcpStandbyPool {
    pub(super) fn new() -> Self {
        Self {
            entries: SyncMutex::new(VecDeque::with_capacity(TCP_STANDBY_MAX)),
            replenishing: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(super) fn take(&self) -> Option<(RustlsRecordStream<BoxS>, [u8; 32])> {
        let (now_ms, eg) = (mono_ms(), crate::dns::current_egress_generation());
        let mut g = self.entries.lock();
        while let Some(e) = g.pop_front() {
            if e.egress_gen == eg && now_ms.saturating_sub(e.created_ms) <= TCP_STANDBY_TTL_MS {
                return Some((e.tls, e.ekm));
            }
        }
        None
    }

    pub(super) fn push(&self, entry: TcpStandbyEntry) {
        let (now_ms, eg) = (mono_ms(), crate::dns::current_egress_generation());
        let mut g = self.entries.lock();
        g.retain(|e| {
            e.egress_gen == eg && now_ms.saturating_sub(e.created_ms) <= TCP_STANDBY_TTL_MS
        });
        if g.len() < TCP_STANDBY_MAX {
            g.push_back(entry);
        }
    }

    pub(super) fn len_live(&self) -> usize {
        let (now_ms, eg) = (mono_ms(), crate::dns::current_egress_generation());
        self.entries
            .lock()
            .iter()
            .filter(|e| {
                e.egress_gen == eg && now_ms.saturating_sub(e.created_ms) <= TCP_STANDBY_TTL_MS
            })
            .count()
    }

    pub(super) fn has_any(&self) -> bool {
        !self.entries.lock().is_empty()
    }

    pub(super) fn prune_idle(&self) -> usize {
        let (now_ms, eg) = (mono_ms(), crate::dns::current_egress_generation());
        let mut expired = Vec::new();
        let rem = {
            let mut g = self.entries.lock();
            let mut i = 0;
            while i < g.len() {
                if g[i].egress_gen == eg
                    && now_ms.saturating_sub(g[i].created_ms) <= TCP_STANDBY_TTL_MS
                {
                    i += 1;
                } else if let Some(e) = g.remove(i) {
                    expired.push(e);
                }
            }
            g.len()
        };
        drop(expired);
        rem
    }

    pub(super) fn clear(&self) {
        let entries = std::mem::take(&mut *self.entries.lock());
        drop(entries);
    }
}
