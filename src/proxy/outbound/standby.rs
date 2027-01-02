//! Shared pre-handshaked connection standby pool.
//!
//! Keeps a few freshly handshaked (TCP + TLS/REALITY) carrier connections ready so a new
//! proxied connection skips 2+ RTTs of setup. Used by Halo TCP splice and by the
//! `pre-connect` option of TLS stream outbounds (VLESS / Trojan / VMess).
//!
//! Refills are demand-driven: only real (non delay-probe) dials trigger a refill, entries
//! expire after `ttl_ms` (kept below typical server first-packet timeouts, e.g. Xray's 4 s
//! handshake policy) and on egress (network) changes, and a lazy reaper closes expired
//! entries promptly, so an idle outbound holds no extra connections.
use super::{mono_ms, prelude::ext::*};
use crate::common::stream::BoxedStream;
use crate::config::{ProxyConfig, ProxyIpVersion};
use crate::transport::{dial_stream_transport_with_ip_version, StreamTransportOptions};
use parking_lot::Mutex;
use std::{
    collections::VecDeque,
    future::Future,
    sync::{
        atomic::{AtomicBool, Ordering::*},
        Weak,
    },
};
use tokio_util::sync::CancellationToken;

/// Default standby connections for TLS stream outbounds (`pre-connect` unset).
pub(crate) const PRE_CONNECT_DEFAULT: usize = 4;
pub(crate) const PRE_CONNECT_MAX: usize = 8;
/// Standby TTL for third-party servers: below Xray's default 4 s handshake timeout.
pub(crate) const PRE_CONNECT_TTL_MS: u64 = 3_000;

#[inline]
pub(crate) fn is_delay_probe(meta: &Metadata) -> bool {
    meta.inbound_type == "DelayProbe"
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct StandbyLimits {
    pub max: usize,
    pub low_watermark: usize,
    pub ttl_ms: u64,
}

struct Entry<T> {
    item: T,
    created_ms: u64,
    egress_gen: u64,
}

pub(crate) struct StandbyPool<T> {
    limits: StandbyLimits,
    egress: Arc<crate::egress::EgressContext>,
    entries: Mutex<VecDeque<Entry<T>>>,
    replenishing: AtomicBool,
    reaping: AtomicBool,
    shutdown: CancellationToken,
}

/// Clears an `AtomicBool` "task running" flag when the owning task ends or is dropped.
struct FlagReset<'a>(&'a AtomicBool);
impl Drop for FlagReset<'_> {
    fn drop(&mut self) {
        self.0.store(false, Release);
    }
}

impl<T: Send + 'static> StandbyPool<T> {
    pub(crate) fn new_with_egress(
        limits: StandbyLimits,
        egress: Arc<crate::egress::EgressContext>,
    ) -> Arc<Self> {
        Arc::new(Self {
            limits,
            egress,
            entries: Mutex::new(VecDeque::with_capacity(limits.max)),
            replenishing: AtomicBool::new(false),
            reaping: AtomicBool::new(false),
            shutdown: CancellationToken::new(),
        })
    }

    #[inline]
    fn live(&self, created_ms: u64, egress_gen: u64, now_ms: u64, eg: u64) -> bool {
        egress_gen == eg && now_ms.saturating_sub(created_ms) <= self.limits.ttl_ms
    }

    /// Pops the oldest still-valid standby connection (expired ones are dropped).
    pub(crate) fn take(&self) -> Option<T> {
        let (now_ms, eg) = (mono_ms(), self.egress.generation());
        let mut expired = Vec::new();
        let hit = {
            let mut g = self.entries.lock();
            let mut hit = None;
            while let Some(e) = g.pop_front() {
                if self.live(e.created_ms, e.egress_gen, now_ms, eg) {
                    hit = Some(e.item);
                    break;
                }
                expired.push(e);
            }
            hit
        };
        drop(expired);
        hit
    }

    pub(crate) fn push(self: &Arc<Self>, item: T, egress_gen: u64) {
        if self.shutdown.is_cancelled() {
            return;
        }
        let (now_ms, eg) = (mono_ms(), self.egress.generation());
        let mut evicted = Vec::new();
        {
            let mut g = self.entries.lock();
            let mut i = 0;
            while i < g.len() {
                if self.live(g[i].created_ms, g[i].egress_gen, now_ms, eg) {
                    i += 1;
                } else if let Some(e) = g.remove(i) {
                    evicted.push(e);
                }
            }
            if g.len() < self.limits.max && egress_gen == eg {
                g.push_back(Entry {
                    item,
                    created_ms: now_ms,
                    egress_gen,
                });
            }
        }
        drop(evicted);
        self.ensure_reaper();
    }

    pub(crate) fn len_live(&self) -> usize {
        let (now_ms, eg) = (mono_ms(), self.egress.generation());
        self.entries
            .lock()
            .iter()
            .filter(|e| self.live(e.created_ms, e.egress_gen, now_ms, eg))
            .count()
    }

    pub(crate) fn has_any(&self) -> bool {
        !self.entries.lock().is_empty()
    }

    /// Drops expired entries and returns how many remain.
    pub(crate) fn prune_idle(&self) -> usize {
        let (now_ms, eg) = (mono_ms(), self.egress.generation());
        let mut expired = Vec::new();
        let rem = {
            let mut g = self.entries.lock();
            let mut i = 0;
            while i < g.len() {
                if self.live(g[i].created_ms, g[i].egress_gen, now_ms, eg) {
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

    pub(crate) fn clear(&self) {
        let entries = std::mem::take(&mut *self.entries.lock());
        drop(entries);
    }

    /// Permanently stops refills / reaping and closes every standby connection.
    pub(crate) fn close(&self) {
        self.shutdown.cancel();
        self.clear();
    }

    /// Takes a standby connection or dials a fresh one, then (when `replenish`) refills
    /// the pool in the background.
    pub(crate) async fn acquire<F, Fut>(self: &Arc<Self>, replenish: bool, dial: F) -> Result<T>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<T>> + Send + 'static,
    {
        let item = match self.take() {
            Some(v) => v,
            None => dial().await?,
        };
        if replenish {
            self.spawn_replenish(dial);
        }
        Ok(item)
    }

    /// Spawns one bounded background refill (two concurrent rounds up to `max`) unless
    /// one is already running or the pool is above its low watermark.
    pub(crate) fn spawn_replenish<F, Fut>(self: &Arc<Self>, dial: F)
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<T>> + Send + 'static,
    {
        if self.shutdown.is_cancelled() {
            return;
        }
        let cur = self.len_live();
        if cur > self.limits.low_watermark || cur >= self.limits.max {
            return;
        }
        if self
            .replenishing
            .compare_exchange(false, true, AcqRel, Acquire)
            .is_err()
        {
            return;
        }
        let (weak, sd, dial) = (Arc::downgrade(self), self.shutdown.clone(), Arc::new(dial));
        tokio::spawn(async move {
            let Some(pool) = weak.upgrade() else {
                return;
            };
            let _flag = FlagReset(&pool.replenishing);
            for _ in 0..2 {
                let need = pool.limits.max.saturating_sub(pool.len_live());
                if need == 0 || sd.is_cancelled() {
                    break;
                }
                let mut handles = Vec::with_capacity(need);
                for _ in 0..need {
                    let (w, sdc, d, egress) =
                        (weak.clone(), sd.clone(), dial.clone(), pool.egress.clone());
                    handles.push(tokio::spawn(async move {
                        let eg = egress.generation();
                        let res = tokio::select! {
                            biased;
                            _ = sdc.cancelled() => return,
                            r = d() => r,
                        };
                        if let (Ok(item), Some(p)) = (res, w.upgrade()) {
                            p.push(item, eg);
                        }
                    }));
                }
                for h in handles {
                    let _ = h.await;
                }
                if pool.len_live() > pool.limits.low_watermark {
                    break;
                }
            }
        });
    }

    /// Lazily closes expired entries so idle outbounds release sockets before the server
    /// times them out; exits once the pool is empty.
    fn ensure_reaper(self: &Arc<Self>) {
        if self
            .reaping
            .compare_exchange(false, true, AcqRel, Acquire)
            .is_err()
        {
            return;
        }
        let (weak, sd) = (Arc::downgrade(self), self.shutdown.clone());
        tokio::spawn(async move {
            loop {
                let wait_ms = {
                    let Some(pool) = weak.upgrade() else {
                        return;
                    };
                    let oldest = pool.entries.lock().iter().map(|e| e.created_ms).min();
                    match oldest {
                        Some(c) => (c + pool.limits.ttl_ms + 1).saturating_sub(mono_ms()),
                        None => {
                            // Release the flag, then re-check so a racing push is never orphaned.
                            pool.reaping.store(false, Release);
                            if pool.has_any()
                                && pool
                                    .reaping
                                    .compare_exchange(false, true, AcqRel, Acquire)
                                    .is_ok()
                            {
                                continue;
                            }
                            return;
                        }
                    }
                };
                tokio::select! {
                    biased;
                    _ = sd.cancelled() => {
                        if let Some(p) = weak.upgrade() {
                            p.reaping.store(false, Release);
                        }
                        return;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(wait_ms.max(1))) => {}
                }
                match weak.upgrade() {
                    Some(p) => {
                        p.prune_idle();
                    }
                    None => return,
                }
            }
        });
    }
}

impl<T> Drop for StandbyPool<T> {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

/// Resolves the effective `pre-connect` limits for a TLS stream outbound, or `None` when
/// pre-connecting does not apply (no TLS/REALITY, non-`tcp` network, or disabled).
/// REALITY is opt-in only (an explicit `pre-connect: N`) because pools of idle handshakes
/// are a traffic-analysis signal.
pub(crate) fn pre_connect_limits(
    cfg: &ProxyConfig,
    tr: &StreamTransportOptions,
    reality: bool,
) -> Option<StandbyLimits> {
    if !matches!(tr.network.as_str(), "" | "tcp") || !(tr.tls || reality) {
        return None;
    }
    let n = match cfg.pre_connect {
        Some(n) => n.min(PRE_CONNECT_MAX),
        None if reality => 0,
        None => PRE_CONNECT_DEFAULT,
    };
    (n > 0).then_some(StandbyLimits {
        max: n,
        low_watermark: n / 2,
        ttl_ms: PRE_CONNECT_TTL_MS,
    })
}

/// Everything needed to (re)dial a TLS stream carrier without borrowing the outbound.
struct StreamRecipe {
    dns: Arc<DnsResolver>,
    server: String,
    port: u16,
    tr: StreamTransportOptions,
    ip_version: ProxyIpVersion,
}

/// `pre-connect` standby pool for outbounds whose carrier is a plain
/// `dial_stream_transport` TLS stream (Trojan, VMess over TLS).
pub(crate) struct StreamStandby {
    pool: Arc<StandbyPool<BoxedStream>>,
    recipe: Arc<StreamRecipe>,
}

impl StreamStandby {
    pub(crate) fn for_proxy(
        cfg: &ProxyConfig,
        core: &super::OutboundCore,
        tr: &StreamTransportOptions,
        dns: &Arc<DnsResolver>,
    ) -> Option<Self> {
        let limits = pre_connect_limits(cfg, tr, false)?;
        Some(Self {
            pool: StandbyPool::new_with_egress(limits, dns.egress().clone()),
            recipe: Arc::new(StreamRecipe {
                dns: dns.clone(),
                server: core.server.clone(),
                port: core.port,
                tr: tr.clone(),
                ip_version: core.ip_version,
            }),
        })
    }

    pub(crate) async fn dial(&self, replenish: bool) -> Result<BoxedStream> {
        let recipe: Weak<StreamRecipe> = Arc::downgrade(&self.recipe);
        self.pool
            .acquire(replenish, move || {
                let r = recipe.upgrade();
                async move {
                    let r = r.ok_or_else(|| anyhow!("outbound dropped"))?;
                    dial_stream_transport_with_ip_version(
                        &r.dns,
                        &r.server,
                        r.port,
                        &r.tr,
                        secs(10),
                        r.ip_version,
                    )
                    .await
                }
            })
            .await
    }
}

impl Drop for StreamStandby {
    fn drop(&mut self) {
        self.pool.close();
    }
}
