mod types_and_bucket;

use types_and_bucket::*;
pub use types_and_bucket::{
    derive_smart_bucket, Candidate, MemberStats, Outcome, SmartDialPlan, SmartNetwork, SmartOptions,
};

use crate::common::{FastBuildHasher, FastMap};
use {
    lru::LruCache,
    parking_lot::{Mutex, RwLock},
    std::{
        sync::{
            atomic::{AtomicU64, Ordering},
            Arc,
        },
        time::{Duration, Instant},
    },
};
struct EngineInner {
    opts: SmartOptions,
    tags: Vec<String>,
    tag_idx: FastMap<String, usize>,
    stats: [Vec<MemberStats>; 2],
    prior_epochs: Vec<PriorEpoch>,
    hosts: FastLru<String, HostBinding>,
    targets: FastLru<String, Vec<(u16, MemberStats)>>,
    preferred: Option<usize>,
    recent_hard_fails: Vec<(Instant, usize)>,
    outage_until: Option<Instant>,
}
impl EngineInner {
    fn new(opts: SmartOptions) -> Self {
        let hosts = LruCache::with_hasher(lru_cap(opts.max_hosts), FastBuildHasher);
        let targets = LruCache::with_hasher(lru_cap(opts.max_targets), FastBuildHasher);
        Self {
            opts,
            tags: Vec::new(),
            tag_idx: FastMap::default(),
            stats: [Vec::new(), Vec::new()],
            prior_epochs: Vec::new(),
            hosts,
            targets,
            preferred: None,
            recent_hard_fails: Vec::new(),
            outage_until: None,
        }
    }
}
pub struct SmartEngine {
    inner: RwLock<EngineInner>,
    decisions: Mutex<DecisionLog>,
    egress: Arc<crate::egress::EgressContext>,
    last_egress_gen: AtomicU64,
}
impl SmartEngine {
    pub fn new(tags: &[String], opts: SmartOptions) -> Self {
        Self::new_with_egress(tags, opts, crate::egress::EgressContext::global().clone())
    }
    pub fn new_with_egress(
        tags: &[String],
        opts: SmartOptions,
        egress: Arc<crate::egress::EgressContext>,
    ) -> Self {
        let decisions = DecisionLog::new(&opts);
        let gen = egress.generation();
        let e = Self {
            inner: RwLock::new(EngineInner::new(opts)),
            decisions: Mutex::new(decisions),
            egress,
            last_egress_gen: AtomicU64::new(gen),
        };
        e.sync_members(tags);
        e
    }
    pub fn set_mode(&self, mode: &str) {
        let last_selected_cap = {
            let s = &mut *self.inner.write();
            let opts = SmartOptions::for_mode(mode);
            let cap = lru_cap(opts.max_hosts.max(64));
            s.hosts.resize(lru_cap(opts.max_hosts));
            s.targets.resize(lru_cap(opts.max_targets));
            s.opts = opts;
            cap
        };
        self.decisions
            .lock()
            .last_selected
            .resize(last_selected_cap);
    }
    pub fn sync_members(&self, tags: &[String]) {
        self.inner.write().sync_members(tags);
    }
    pub fn preferred(&self) -> String {
        let s = self.inner.read();
        s.preferred.map(|i| s.tags[i].clone()).unwrap_or_default()
    }
    pub fn set_preferred(&self, tag: &str) {
        let changed = {
            let s = &mut *self.inner.write();
            let next = if tag.is_empty() {
                None
            } else {
                s.tag_idx.get(tag).copied().or(s.preferred)
            };
            let changed = s.preferred != next;
            s.preferred = next;
            changed
        };
        if changed {
            crate::proxy::bump_proxy_state_version();
        }
    }
    pub fn is_member_healthy(&self, tag: &str) -> bool {
        let s = self.inner.read();
        let Some(&i) = s.tag_idx.get(tag) else {
            return false;
        };
        if s.preferred == Some(i) {
            return true;
        }
        let m = &s.stats[SmartNetwork::Tcp as usize][i];
        m.alive && m.consecutive_fails == 0
    }
    pub fn has_active_selection(&self, tag: &str) -> bool {
        let s = self.inner.read();
        let Some(&i) = s.tag_idx.get(tag) else {
            return false;
        };
        if s.preferred == Some(i) {
            return true;
        }
        let m = &s.stats[SmartNetwork::Tcp as usize][i];
        m.samples > 0 && m.alive && m.consecutive_fails == 0
    }
    pub fn set_url_test_prior(&self, tag: &str, ms: u16) {
        self.set_url_test_prior_seq(tag, ms, 0);
    }
    pub fn set_url_test_prior_seq(&self, tag: &str, ms: u16, seq: u64) {
        let updated = self
            .inner
            .write()
            .apply_url_test_prior_seq(tag, ms, seq, Instant::now());
        if updated {
            crate::proxy::bump_proxy_state_version();
        }
    }
    pub fn sync_url_test_priors(&self, updates: &[(&str, u16, u64)]) {
        if updates.is_empty() {
            return;
        }
        let mut updated = false;
        {
            let s = &mut *self.inner.write();
            let now = Instant::now();
            for &(tag, ms, seq) in updates {
                updated |= s.apply_url_test_prior_seq(tag, ms, seq, now);
            }
        }
        if updated {
            crate::proxy::bump_proxy_state_version();
        }
    }
    pub fn soft_fail_threshold_ms(&self, tag: &str) -> f64 {
        let s = self.inner.read();
        s.tag_idx
            .get(tag)
            .map_or(5000.0, |&i| s.soft_fail_threshold_for_idx(i))
    }
    #[inline]
    fn evict_last_selected(&self, evicted: Option<String>) {
        if let Some(old) = evicted {
            self.decisions.lock().last_selected.pop(&old);
        }
    }
    pub fn record_for(&self, tgt: &str, net: SmartNetwork, tag: &str, out: Outcome, rtt: f64) {
        let (evicted, should_bump) =
            self.inner
                .write()
                .record_inner(tgt, net, tag, out, rtt, Instant::now());
        if should_bump {
            crate::proxy::bump_proxy_state_version();
        }
        self.evict_last_selected(evicted);
    }
    pub(crate) fn record_with_host(
        &self,
        tgt: &str,
        net: SmartNetwork,
        tag: &str,
        out: Outcome,
        rtt: f64,
    ) {
        let (evicted, should_bump) = {
            let s = &mut *self.inner.write();
            let now = Instant::now();
            let res = s.record_inner(tgt, net, tag, out, rtt, now);
            s.host_op_inner(tgt, net, tag, out == Outcome::Success, now);
            res
        };
        if should_bump {
            crate::proxy::bump_proxy_state_version();
        }
        self.evict_last_selected(evicted);
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_success_decision(
        &self,
        group: &str,
        bucket: &str,
        raw_host: &str,
        net: SmartNetwork,
        tag: &str,
        rtt: f64,
        reason_hint: Option<&str>,
    ) {
        let now = Instant::now();
        let (evicted, should_bump) = {
            let s = &mut *self.inner.write();
            let res = s.record_inner(bucket, net, tag, Outcome::Success, rtt, now);
            s.host_op_inner(bucket, net, tag, true, now);
            res
        };
        if should_bump {
            crate::proxy::bump_proxy_state_version();
        }
        self.note_selection_decision_at(
            group,
            bucket,
            raw_host,
            net,
            tag,
            reason_hint,
            Some(rtt),
            now,
            evicted,
        );
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_tcp_first_byte(
        &self,
        group: &str,
        bucket: &str,
        raw_host: &str,
        tag: &str,
        ok: bool,
        first_byte_ms: f64,
        commit: bool,
        commit_rtt_ms: f64,
        fail_decision: Option<(&str, f64)>,
    ) {
        let now = Instant::now();
        let (evicted_fb, evicted_rec, should_bump) = {
            let s = &mut *self.inner.write();
            let ev1 =
                s.record_first_byte_inner(bucket, SmartNetwork::Tcp, tag, ok, first_byte_ms, now);
            if !commit {
                (ev1, None, false)
            } else {
                let out = if ok {
                    Outcome::Success
                } else {
                    Outcome::Failure
                };
                let (ev2, bump) =
                    s.record_inner(bucket, SmartNetwork::Tcp, tag, out, commit_rtt_ms, now);
                s.host_op_inner(bucket, SmartNetwork::Tcp, tag, ok, now);
                (ev1, ev2, bump)
            }
        };
        if should_bump {
            crate::proxy::bump_proxy_state_version();
        }
        let decision = if commit && !ok {
            fail_decision.map(|(reason, dec_rtt)| (Some(reason), Some(dec_rtt)))
        } else {
            None
        };
        if let Some((reason, dec_rtt)) = decision {
            if evicted_fb.is_some() && evicted_rec.is_some() {
                self.evict_last_selected(evicted_fb);
                self.note_selection_decision_at(
                    group,
                    bucket,
                    raw_host,
                    SmartNetwork::Tcp,
                    tag,
                    reason,
                    dec_rtt,
                    now,
                    evicted_rec,
                );
            } else {
                self.note_selection_decision_at(
                    group,
                    bucket,
                    raw_host,
                    SmartNetwork::Tcp,
                    tag,
                    reason,
                    dec_rtt,
                    now,
                    evicted_fb.or(evicted_rec),
                );
            }
        } else if evicted_fb.is_some() || evicted_rec.is_some() {
            let mut d = self.decisions.lock();
            if let Some(old) = evicted_fb {
                d.last_selected.pop(&old);
            }
            if let Some(old) = evicted_rec {
                d.last_selected.pop(&old);
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_tcp_observe_failure(
        &self,
        group: &str,
        bucket: &str,
        raw_host: &str,
        tag: &str,
        fail_rtt_ms: f64,
        fail_reason: &str,
        decision_rtt_ms: f64,
    ) {
        let now = Instant::now();
        let (evicted, should_bump) = {
            let s = &mut *self.inner.write();
            let res = s.record_inner(
                bucket,
                SmartNetwork::Tcp,
                tag,
                Outcome::Failure,
                fail_rtt_ms,
                now,
            );
            s.host_op_inner(bucket, SmartNetwork::Tcp, tag, false, now);
            res
        };
        if should_bump {
            crate::proxy::bump_proxy_state_version();
        }
        self.note_selection_decision_at(
            group,
            bucket,
            raw_host,
            SmartNetwork::Tcp,
            tag,
            Some(fail_reason),
            Some(decision_rtt_ms),
            now,
            evicted,
        );
    }
    pub fn remember_host_for(&self, h: &str, n: SmartNetwork, t: &str) {
        let s = &mut *self.inner.write();
        s.host_op_inner(h, n, t, true, Instant::now());
    }
    #[inline]
    fn ensure_egress_generation(&self, net: SmartNetwork) {
        let cur_gen = self.egress.generation();
        let prev_gen = self.last_egress_gen.load(Ordering::Acquire);
        if prev_gen != 0 && cur_gen != prev_gen {
            self.handle_egress_change(cur_gen, net);
        }
    }
    #[cold]
    fn handle_egress_change(&self, cur_gen: u64, net: SmartNetwork) {
        let should_log = {
            let s = &mut *self.inner.write();
            let prev_gen = self.last_egress_gen.load(Ordering::Acquire);
            if prev_gen == 0 || cur_gen == prev_gen {
                false
            } else {
                self.last_egress_gen.store(cur_gen, Ordering::Release);
                s.outage_until = None;
                s.recent_hard_fails.clear();
                for v in &mut s.stats {
                    for m in v.iter_mut() {
                        reset_member_on_egress_change(m);
                    }
                }
                let opts = s.opts.clone();
                let prior_epochs = &s.prior_epochs;
                for (_, ts) in s.targets.iter_mut() {
                    for (m_idx, m) in ts.iter_mut() {
                        if let Some(ep) = prior_epochs.get(*m_idx as usize) {
                            reconcile_local(m, ep, &opts);
                        }
                        reset_member_on_egress_change(m);
                    }
                }
                true
            }
        };
        if should_log {
            let mut d = self.decisions.lock();
            let group = d.group_name.clone();
            d.push_decision(SmartDecisionEvent {
                sequence: 0,
                timestamp: 0,
                group,
                bucket: String::new(),
                raw_host: String::new(),
                network: net,
                selected: String::new(),
                previous: None,
                reason: "egress_reset".to_string(),
                selected_cost: None,
                previous_cost: None,
                rtt_ms: None,
                throughput_kbps: None,
            });
        }
    }
    pub fn select_for(&self, h: &str, n: SmartNetwork) -> Vec<Candidate> {
        self.ensure_egress_generation(n);
        let s = self.inner.read();
        let mut rows = Vec::with_capacity(s.stats[n as usize].len());
        s.score_rows(h, n, &mut rows, None);
        rows.iter()
            .map(|r| Candidate {
                tag: s.tags[r.idx].clone(),
                score: r.score,
            })
            .collect()
    }
    #[doc(hidden)]
    pub fn prepare_dial_plan(&self, h: &str, n: SmartNetwork) -> SmartDialPlan {
        self.ensure_egress_generation(n);
        let s = self.inner.read();
        let mut rows = Vec::with_capacity(s.stats[n as usize].len());
        s.score_rows(h, n, &mut rows, Some(DIAL_PLAN_TOP_K));
        let mut order = Vec::with_capacity(rows.len());
        let mut soft_fail_thresholds = if n == SmartNetwork::Tcp {
            Vec::with_capacity(rows.len())
        } else {
            Vec::new()
        };
        for r in &rows {
            order.push(r.idx);
            if n == SmartNetwork::Tcp {
                soft_fail_thresholds.push(s.soft_fail_threshold_for_idx(r.idx));
            }
        }
        let hedge_delay = order
            .first()
            .map_or(Duration::from_millis(260), |&i| s.hedge_delay_for_idx(i));
        SmartDialPlan {
            order,
            hedge_delay,
            soft_fail_thresholds,
        }
    }
    #[doc(hidden)]
    pub fn select_top_idx(&self, h: &str, n: SmartNetwork) -> Option<usize> {
        self.ensure_egress_generation(n);
        self.inner.read().select_top_idx_inner(h, n)
    }
    pub fn record_throughput_for(
        &self,
        tgt: &str,
        net: SmartNetwork,
        tag: &str,
        bytes: u64,
        active: Duration,
    ) {
        if bytes == 0 {
            return;
        }
        let kbps = nonneg((bytes as f64 * 8.0) / active.as_secs_f64().max(0.001) / 1000.0);
        if kbps <= 0.0 {
            return;
        }
        let evicted = self
            .inner
            .write()
            .update(tgt, net, tag, Instant::now(), |m, _, _| {
                if m.throughput_samples == 0 {
                    m.ewma_kbps = kbps;
                } else {
                    let a = if kbps > m.ewma_kbps { 0.45 } else { 0.15 };
                    m.ewma_kbps = m.ewma_kbps * (1.0 - a) + kbps * a;
                }
                m.peak_kbps = m.peak_kbps.max(kbps);
                m.throughput_samples = (m.throughput_samples + 1).min(1000);
            });
        self.evict_last_selected(evicted);
    }
    pub fn hedge_delay_ms(&self, tag: &str) -> Duration {
        let s = self.inner.read();
        s.tag_idx
            .get(tag)
            .map_or(Duration::from_millis(260), |&i| s.hedge_delay_for_idx(i))
    }
    #[allow(clippy::too_many_arguments)]
    pub fn note_selection_decision(
        &self,
        group: &str,
        bucket: &str,
        raw_host: &str,
        net: SmartNetwork,
        selected: &str,
        reason_hint: Option<&str>,
        rtt_ms: Option<f64>,
    ) {
        self.note_selection_decision_at(
            group,
            bucket,
            raw_host,
            net,
            selected,
            reason_hint,
            rtt_ms,
            Instant::now(),
            None,
        );
    }
    #[allow(clippy::too_many_arguments)]
    fn note_selection_decision_at(
        &self,
        group: &str,
        bucket: &str,
        raw_host: &str,
        net: SmartNetwork,
        selected: &str,
        reason_hint: Option<&str>,
        rtt_ms: Option<f64>,
        now: Instant,
        evicted: Option<String>,
    ) {
        let is_notable = matches!(
            reason_hint,
            Some(
                "hedged_win"
                    | "hard_fail"
                    | "soft_fail_latency"
                    | "first_byte_fail"
                    | "relay_retry"
                    | "manual_pin"
                    | "manual_unpin"
                    | "egress_reset"
            )
        );
        let is_fail_or_meta = matches!(
            reason_hint,
            Some(
                "hard_fail"
                    | "soft_fail_latency"
                    | "first_byte_fail"
                    | "manual_unpin"
                    | "egress_reset"
            )
        );
        let key_src = if !bucket.is_empty() { bucket } else { raw_host };
        let key_str = with_key(key_src, net, |k| k.map(str::to_owned));
        let prev_initial = {
            let mut d = self.decisions.lock();
            if let Some(old) = evicted {
                d.last_selected.pop(&old);
            }
            if !group.is_empty() && d.group_name != group {
                d.group_name = group.to_string();
            }
            let prev = key_str
                .as_deref()
                .and_then(|k| d.last_selected.peek(k))
                .cloned();
            let switched = prev.as_deref().is_some_and(|p| p != selected);
            let first_bind = prev.is_none() && !selected.is_empty() && !is_fail_or_meta;
            if !first_bind && !switched && !is_notable {
                return;
            }
            prev
        };
        let event_prev_initial = prev_initial.filter(|p| p != selected);
        let (selected_cost, throughput_kbps, previous_cost) = {
            let s = self.inner.read();
            let (sc, kbps) = s.member_cost_and_kbps(key_str.as_deref(), net, selected, now);
            let pc = event_prev_initial
                .as_deref()
                .and_then(|p| s.member_cost_and_kbps(key_str.as_deref(), net, p, now).0);
            (sc, kbps, pc)
        };
        let mut d = self.decisions.lock();
        let prev = key_str
            .as_deref()
            .and_then(|k| d.last_selected.peek(k))
            .cloned();
        let switched = prev.as_deref().is_some_and(|p| p != selected);
        let first_bind = prev.is_none() && !selected.is_empty() && !is_fail_or_meta;
        if !first_bind && !switched && !is_notable {
            return;
        }
        let reason = match reason_hint {
            Some(r) if !r.is_empty() => r.to_string(),
            _ if prev.is_none() => "initial_bind".to_string(),
            _ => "better_score".to_string(),
        };
        let event_prev = prev.filter(|p| p != selected);
        let previous_cost = if event_prev == event_prev_initial {
            previous_cost
        } else {
            None
        };
        if !selected.is_empty() && !is_fail_or_meta {
            if let Some(k) = key_str {
                if let Some(v) = d.last_selected.get_mut(&k) {
                    v.clear();
                    v.push_str(selected);
                } else {
                    d.last_selected.put(k, selected.to_string());
                }
            }
        }
        d.push_decision(SmartDecisionEvent {
            sequence: 0,
            timestamp: 0,
            group: group.to_string(),
            bucket: bucket.to_string(),
            raw_host: raw_host.to_string(),
            network: net,
            selected: selected.to_string(),
            previous: event_prev,
            reason,
            selected_cost,
            previous_cost,
            rtt_ms: rtt_ms.filter(|v| v.is_finite()).map(|v| v.max(0.0)),
            throughput_kbps,
        });
    }
    pub fn decisions_json(&self, group: &str, limit: usize) -> Vec<serde_json::Value> {
        self.decisions.lock().decisions_json_inner(group, limit)
    }
    pub fn inspect_json(&self, group: &str, mode: &str, limit: usize) -> serde_json::Value {
        let now = Instant::now();
        let (preferred, members, buckets) = {
            let s = self.inner.read();
            let mut members = Vec::with_capacity(s.tags.len());
            for i in 0..s.tags.len() {
                let t = &s.stats[SmartNetwork::Tcp as usize][i];
                let u = &s.stats[SmartNetwork::Udp as usize][i];
                let t_pen = t.decayed_penalty(now, &s.opts);
                let cost = t.cost_with_overrides(now, &s.opts, t.alive, t.consecutive_fails, t_pen);
                members.push(serde_json::json!({
                    "tag": t.tag,
                    "alive": t.alive,
                    "ewmaRttMs": nonneg(t.ewma_ms),
                    "firstByteMs": nonneg(t.first_byte_ewma_ms),
                    "throughputKbps": nonneg(t.ewma_kbps),
                    "peakKbps": nonneg(t.peak_kbps),
                    "jitterMs": nonneg(t.jitter_ms),
                    "failureRate": nonneg(t.failure_rate),
                    "consecutiveFails": t.consecutive_fails,
                    "penalty": nonneg(t_pen),
                    "cost": cost,
                    "samples": t.samples,
                    "throughputSamples": t.throughput_samples,
                    "urlTestLatencyMs": t.url_test_latency_ms,
                    "udpEwmaRttMs": nonneg(u.ewma_ms),
                    "udpAlive": u.alive,
                }));
            }
            let mut raw_buckets: Vec<(&'static str, &str, &str, u64)> = s
                .hosts
                .iter()
                .filter_map(|(k, b)| {
                    let elapsed = now.saturating_duration_since(b.ts);
                    if elapsed > s.opts.host_sticky_ttl || k.len() < 2 {
                        return None;
                    }
                    if s.prior_epochs
                        .get(b.idx as usize)
                        .is_none_or(|ep| b.offline_gen != ep.offline_gen)
                    {
                        return None;
                    }
                    let net_str = if k.as_bytes()[0] == b'u' {
                        "udp"
                    } else {
                        "tcp"
                    };
                    let selected = s.tags.get(b.idx as usize)?.as_str();
                    let ttl_rem_ms =
                        s.opts.host_sticky_ttl.saturating_sub(elapsed).as_millis() as u64;
                    Some((net_str, &k[1..], selected, ttl_rem_ms))
                })
                .collect();
            raw_buckets.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));
            let buckets: Vec<serde_json::Value> = raw_buckets
                .into_iter()
                .map(|(network, bucket, selected, ttl_rem_ms)| {
                    serde_json::json!({
                        "network": network,
                        "bucket": bucket,
                        "selected": selected,
                        "ttlRemainingMs": ttl_rem_ms,
                    })
                })
                .collect();
            let preferred = s.preferred.map(|i| s.tags[i].clone()).unwrap_or_default();
            (preferred, members, buckets)
        };
        let decisions = {
            let mut d = self.decisions.lock();
            if !group.is_empty() && d.group_name != group {
                d.group_name = group.to_string();
            }
            d.decisions_json_inner(group, limit)
        };
        serde_json::json!({
            "group": group,
            "mode": mode,
            "preferred": preferred,
            "egressGeneration": self.egress.generation(),
            "members": members,
            "buckets": buckets,
            "decisions": decisions,
        })
    }
    pub fn snapshot(&self, net: SmartNetwork) -> Vec<MemberStats> {
        let (s, now) = (self.inner.read(), Instant::now());
        s.stats[net as usize]
            .iter()
            .map(|m| {
                let mut copy = m.clone();
                copy.decay(now, &s.opts);
                copy
            })
            .collect()
    }
}
impl EngineInner {
    fn soft_fail_threshold_for_idx(&self, i: usize) -> f64 {
        let m = &self.stats[0][i];
        if m.samples >= 2 && m.ewma_ms > 0.0 && m.ewma_ms.is_finite() {
            (m.ewma_ms * self.opts.soft_fail_ratio).max(m.ewma_ms + self.opts.soft_fail_floor_ms)
        } else {
            5000.0
        }
    }
    fn hedge_delay_for_idx(&self, i: usize) -> Duration {
        let m = &self.stats[SmartNetwork::Tcp as usize][i];
        if !m.alive || m.consecutive_fails > 0 {
            Duration::from_millis(120)
        } else if m.samples > 0 && m.ewma_ms.is_finite() && m.ewma_ms > 0.0 {
            Duration::from_millis((m.ewma_ms * 1.8).clamp(180.0, 600.0) as u64)
        } else {
            Duration::from_millis(260)
        }
    }
    fn apply_url_test_prior_seq(&mut self, tag: &str, ms: u16, seq: u64, now: Instant) -> bool {
        let Some(&i) = self.tag_idx.get(tag) else {
            return false;
        };
        if seq != 0
            && self.stats[0][i].last_url_test_seq == seq
            && self.stats[1][i].last_url_test_seq == seq
        {
            return false;
        }
        let fail_pen = self.opts.penalty_base * 4.0;
        for v in &mut self.stats {
            let m = &mut v[i];
            m.last_url_test_seq = seq;
            (m.url_test_latency_ms, m.has_url_test_prior) = (ms, ms > 0);
            if ms == 0 {
                apply_prior_offline(m, now, fail_pen);
            } else {
                apply_prior_recover(m, now);
            }
        }
        let ep = &mut self.prior_epochs[i];
        ep.prior_gen = ep.prior_gen.saturating_add(1);
        if ms == 0 {
            ep.offline_gen = ep.prior_gen;
            ep.last_offline = Some(now);
        } else {
            ep.recover_gen = ep.prior_gen;
            ep.last_recover = Some(now);
        }
        true
    }
    fn record_inner(
        &mut self,
        tgt: &str,
        net: SmartNetwork,
        tag: &str,
        out: Outcome,
        rtt: f64,
        now: Instant,
    ) -> (Option<String>, bool) {
        if out == Outcome::Success {
            self.outage_until = None;
            self.recent_hard_fails.clear();
        } else if out == Outcome::Failure {
            if let Some(&idx) = self.tag_idx.get(tag) {
                let was_healthy = self.stats[net as usize]
                    .get(idx)
                    .is_some_and(|m| m.alive && m.consecutive_fails == 0);
                self.recent_hard_fails
                    .retain(|(t, _)| now.saturating_duration_since(*t) <= Duration::from_secs(5));
                if was_healthy && !self.recent_hard_fails.iter().any(|(_, i)| *i == idx) {
                    self.recent_hard_fails.push((now, idx));
                }
                if self.recent_hard_fails.len() >= 3 {
                    self.outage_until = Some(now + Duration::from_secs(10));
                }
                if self.outage_until.is_some_and(|u| now < u) {
                    return (None, false);
                }
            }
        }
        let prev_healthy = self
            .tag_idx
            .get(tag)
            .and_then(|&idx| self.stats[net as usize].get(idx))
            .map(|m| m.alive && m.consecutive_fails == 0);
        let evicted = self.update(tgt, net, tag, now, |m, now, o| {
            m.record(out, nonneg(rtt), now, o)
        });
        let now_healthy = self
            .tag_idx
            .get(tag)
            .and_then(|&idx| self.stats[net as usize].get(idx))
            .map(|m| m.alive && m.consecutive_fails == 0);
        let should_bump = out != Outcome::Success || prev_healthy != now_healthy;
        (evicted, should_bump)
    }
    fn record_first_byte_inner(
        &mut self,
        tgt: &str,
        net: SmartNetwork,
        tag: &str,
        ok: bool,
        ms: f64,
        now: Instant,
    ) -> Option<String> {
        let lat = nonneg(ms);
        self.update(tgt, net, tag, now, |m, _, _| {
            m.first_byte_attempts = (m.first_byte_attempts + 1).min(1_000_000);
            if !ok {
                m.first_byte_fail_rate += (1.0 - m.first_byte_fail_rate) * 0.25;
                return;
            }
            m.first_byte_ewma_ms = if m.first_byte_samples == 0 {
                lat
            } else {
                m.first_byte_ewma_ms * 0.7 + lat * 0.3
            };
            m.first_byte_samples = (m.first_byte_samples + 1).min(1000);
            m.first_byte_fail_rate *= 0.75;
        })
    }
    fn host_op_inner(&mut self, host: &str, net: SmartNetwork, tag: &str, set: bool, now: Instant) {
        let Some(&i) = self.tag_idx.get(tag).filter(|&&i| i <= u16::MAX as usize) else {
            return;
        };
        let offline_gen = self.prior_epochs[i].offline_gen;
        with_key(host, net, |k| {
            if let Some(k) = k {
                if !set {
                    if self.hosts.peek(k).is_some_and(|b| b.idx as usize == i) {
                        self.hosts.pop(k);
                    }
                    return;
                }
                let binding = HostBinding {
                    ts: now,
                    idx: i as u16,
                    offline_gen,
                };
                if let Some(v) = self.hosts.get_mut(k) {
                    *v = binding;
                    return;
                }
                self.hosts.put(k.into(), binding);
            }
        });
    }
    fn sync_members(&mut self, tags: &[String]) {
        let (mut map, mut nt, mut ni, mut ns, mut np) = (
            vec![None; self.tags.len()],
            Vec::new(),
            FastMap::default(),
            [Vec::new(), Vec::new()],
            Vec::new(),
        );
        for t in tags.iter().filter(|t| !t.is_empty()) {
            if ni.contains_key(t) {
                continue;
            }
            let (i, oi) = (nt.len(), self.tag_idx.get(t).copied());
            if let Some(o) = oi {
                if i <= u16::MAX as usize {
                    map[o] = Some(i as u16);
                }
            }
            for n in 0..2 {
                ns[n].push(oi.map_or_else(
                    || MemberStats::new(t.clone(), 1.0),
                    |o| std::mem::take(&mut self.stats[n][o]),
                ));
            }
            np.push(oi.map_or_else(PriorEpoch::default, |o| self.prior_epochs[o]));
            ni.insert(t.clone(), i);
            nt.push(t.clone());
        }
        (self.tags, self.tag_idx, self.stats, self.prior_epochs) = (nt, ni, ns, np);
        let rm = |i: &mut u16| {
            map.get(*i as usize)
                .copied()
                .flatten()
                .map(|n| *i = n)
                .is_some()
        };
        let mut stale_hosts = Vec::new();
        for (k, b) in self.hosts.iter_mut() {
            if !rm(&mut b.idx) {
                stale_hosts.push(k.clone());
            }
        }
        for k in stale_hosts {
            self.hosts.pop(&k);
        }
        self.preferred = self
            .preferred
            .and_then(|o| map.get(o).copied().flatten().map(usize::from));
        self.recent_hard_fails.clear();
        let mut empty_targets = Vec::new();
        for (k, l) in self.targets.iter_mut() {
            l.retain_mut(|(i, _)| rm(i));
            l.sort_unstable_by_key(|x| x.0);
            if l.is_empty() {
                empty_targets.push(k.clone());
            }
        }
        for k in empty_targets {
            self.targets.pop(&k);
        }
    }
    fn update(
        &mut self,
        tgt: &str,
        net: SmartNetwork,
        tag: &str,
        now: Instant,
        f: impl Fn(&mut MemberStats, Instant, &SmartOptions),
    ) -> Option<String> {
        let &idx = self.tag_idx.get(tag)?;
        let ms = &mut self.stats[net as usize];
        let w = ms[idx].weight;
        f(&mut ms[idx], now, &self.opts);
        if idx > u16::MAX as usize {
            return None;
        }
        let ep = self.prior_epochs[idx];
        with_key(tgt, net, |k| {
            let k = k?;
            if let Some(ts) = self.targets.get_mut(k) {
                match ts.binary_search_by_key(&(idx as u16), |x| x.0) {
                    Ok(p) => {
                        let l = &mut ts[p].1;
                        reconcile_local(l, &ep, &self.opts);
                        f(l, now, &self.opts);
                    }
                    Err(p) => {
                        let mut m = MemberStats::new(tag.into(), w);
                        m.prior_gen = ep.prior_gen;
                        f(&mut m, now, &self.opts);
                        ts.insert(p, (idx as u16, m));
                    }
                }
                return None;
            }
            let mut m = MemberStats::new(tag.into(), w);
            m.prior_gen = ep.prior_gen;
            f(&mut m, now, &self.opts);
            if let Some((old, _)) = self.targets.push(k.into(), vec![(idx as u16, m)]) {
                self.hosts.pop(&old);
                return Some(old);
            }
            None
        })
    }
    fn member_cost_and_kbps(
        &self,
        key: Option<&str>,
        net: SmartNetwork,
        tag: &str,
        now: Instant,
    ) -> (Option<f64>, Option<f64>) {
        let Some(&idx) = self.tag_idx.get(tag) else {
            return (None, None);
        };
        let m = &self.stats[net as usize][idx];
        let m_pen = m.decayed_penalty(now, &self.opts);
        let mut sc = m.cost_with_overrides(now, &self.opts, m.alive, m.consecutive_fails, m_pen);
        let mut kbps = (m.throughput_samples > 0 && m.ewma_kbps.is_finite() && m.ewma_kbps > 0.0)
            .then_some(m.ewma_kbps);
        if let Some(k) = key {
            if let Some(ts) = self.targets.peek(k) {
                if let Ok(p) = ts.binary_search_by_key(&(idx as u16), |x| x.0) {
                    let l = &ts[p].1;
                    let n = l.attempts + l.first_byte_attempts;
                    if n > 0 {
                        let eff = effective_local(l, &self.prior_epochs[idx], now, &self.opts);
                        let c = (n as f64 * 0.09375).min(0.75);
                        sc = sc * (1.0 - c)
                            + l.cost_with_overrides(
                                now,
                                &self.opts,
                                eff.alive,
                                eff.consecutive_fails,
                                eff.penalty,
                            ) * c;
                    }
                    if l.throughput_samples > 0 && l.ewma_kbps.is_finite() && l.ewma_kbps > 0.0 {
                        kbps = Some(l.ewma_kbps);
                    }
                }
            }
        }
        (sc.is_finite().then_some(sc), kbps)
    }
    fn collect_base_rows(
        &self,
        key: Option<&str>,
        net: SmartNetwork,
        now: Instant,
        rows: &mut Vec<ScoreRow>,
    ) -> BaseRowStats {
        let members = &self.stats[net as usize];
        let opts = &self.opts;
        let prior_epochs = &self.prior_epochs;
        let sticky = key
            .and_then(|k| self.hosts.peek(k))
            .filter(|b| {
                now.saturating_duration_since(b.ts) <= opts.host_sticky_ttl
                    && prior_epochs
                        .get(b.idx as usize)
                        .is_some_and(|ep| b.offline_gen == ep.offline_gen)
            })
            .map(|b| b.idx as usize);
        let tlist = key.and_then(|k| self.targets.peek(k)).map(|t| t.as_slice());
        let (mut total, mut ti, mut min_b, mut has_healthy_sampled) =
            (0i32, 0usize, f64::INFINITY, false);
        let mut sticky_local_healthy = true;
        for (idx, m) in members.iter().enumerate() {
            let m_pen = m.decayed_penalty(now, opts);
            let m_healthy = m.alive && m.consecutive_fails == 0 && m_pen < 0.5;
            if m_healthy && m.samples > 0 {
                has_healthy_sampled = true;
            }
            let mut sc = m.cost_with_overrides(now, opts, m.alive, m.consecutive_fails, m_pen);
            let mut att = m.attempts + m.first_byte_attempts;
            if let Some(ts) = tlist {
                while ti < ts.len() && (ts[ti].0 as usize) < idx {
                    ti += 1;
                }
                att = ts
                    .get(ti)
                    .filter(|x| x.0 as usize == idx)
                    .map_or(0, |(_, l)| {
                        let eff = effective_local(l, &prior_epochs[idx], now, opts);
                        if sticky == Some(idx) {
                            sticky_local_healthy = eff.consecutive_fails == 0 && eff.penalty < 0.5;
                        }
                        let n = l.attempts + l.first_byte_attempts;
                        if n > 0 {
                            let c = (n as f64 * 0.09375).min(0.75);
                            sc = sc * (1.0 - c)
                                + l.cost_with_overrides(
                                    now,
                                    opts,
                                    eff.alive,
                                    eff.consecutive_fails,
                                    eff.penalty,
                                ) * c;
                        }
                        n
                    });
            }
            att = att.max(0);
            total = total.saturating_add(att);
            min_b = min_b.min(sc);
            rows.push(ScoreRow {
                idx,
                score: sc,
                base: sc,
                att,
                healthy: m_healthy,
            });
        }
        BaseRowStats {
            sticky,
            sticky_local_healthy,
            total,
            min_b,
            has_healthy_sampled,
        }
    }
    fn resolve_promotions(
        &self,
        rows: &[ScoreRow],
        st: &BaseRowStats,
    ) -> (Option<usize>, Option<usize>) {
        let opts = &self.opts;
        let lim = st.min_b * 2.0 + 50.0;
        let pref_promote = self
            .preferred
            .filter(|&want| want < rows.len() && rows[want].base <= lim);
        let sticky_promote = st.sticky.filter(|&want| {
            if want >= rows.len() {
                return false;
            }
            let r = &rows[want];
            if !(r.healthy && st.sticky_local_healthy && r.base <= lim) {
                return false;
            }
            let challenger_wins = st.min_b <= r.base * (1.0 - opts.hysteresis_ratio)
                && (r.base - st.min_b) >= opts.hysteresis_abs_ms;
            !challenger_wins
        });
        (pref_promote, sticky_promote)
    }
    fn apply_exploration_bonuses(&self, rows: &mut [ScoreRow], st: &BaseRowStats) {
        let opts = &self.opts;
        let max_bonus = if st.has_healthy_sampled {
            opts.exploration_ms * 0.5
        } else {
            opts.exploration_ms
        };
        let lt = (st.total as f64 + 2.0).ln();
        let b0 = (opts.exploration_ms * 0.5 * lt.sqrt()).min(max_bonus);
        for r in rows.iter_mut() {
            if !r.healthy {
                continue;
            }
            r.score -= if r.att == 0 {
                b0
            } else {
                (opts.exploration_ms * 0.5 * (lt / (r.att as f64 + 1.0)).sqrt()).min(max_bonus)
            };
        }
    }
    fn score_rows(
        &self,
        host: &str,
        net: SmartNetwork,
        rows: &mut Vec<ScoreRow>,
        top_k: Option<usize>,
    ) {
        with_key(host, net, |key| {
            rows.clear();
            if self.stats[net as usize].is_empty() {
                return;
            }
            let st = self.collect_base_rows(key, net, Instant::now(), rows);
            let (pref_promote, sticky_promote) = self.resolve_promotions(rows, &st);
            self.apply_exploration_bonuses(rows, &st);
            let mut prefix_len = 0usize;
            if let Some(p_idx) = pref_promote {
                rows.swap(0, p_idx);
                prefix_len = 1;
            }
            if let Some(s_idx) = sticky_promote {
                if prefix_len == 0 {
                    rows.swap(0, s_idx);
                    prefix_len = 1;
                } else if rows[0].idx != s_idx {
                    let cur_pos = if s_idx == 0 {
                        pref_promote.unwrap()
                    } else {
                        s_idx
                    };
                    rows.swap(1, cur_pos);
                    prefix_len = 2;
                }
            }
            let rest = &mut rows[prefix_len..];
            if let Some(k) = top_k {
                if rest.len() > k {
                    rest.select_nth_unstable_by(k, cmp_score_row);
                    rest[..k].sort_unstable_by(cmp_score_row);
                } else {
                    rest.sort_unstable_by(cmp_score_row);
                }
            } else {
                rest.sort_unstable_by(cmp_score_row);
            }
        });
    }
    fn select_top_idx_inner(&self, host: &str, net: SmartNetwork) -> Option<usize> {
        with_key(host, net, |key| {
            let members = &self.stats[net as usize];
            if members.is_empty() {
                return None;
            }
            let mut rows = Vec::with_capacity(members.len());
            let st = self.collect_base_rows(key, net, Instant::now(), &mut rows);
            let (pref_promote, sticky_promote) = self.resolve_promotions(&rows, &st);
            if let Some(idx) = pref_promote.or(sticky_promote) {
                return Some(idx);
            }
            self.apply_exploration_bonuses(&mut rows, &st);
            rows.iter()
                .min_by(|a, b| cmp_score_row(a, b))
                .map(|r| r.idx)
        })
    }
}
#[doc(hidden)]
pub fn verify_smart_engine_unit_invariants_for_test() {
    fn effective_local_matches_reconcile_local_across_all_prior_epochs() {
        let opts = SmartOptions::for_mode("balanced");
        let base = Instant::now();
        let (t1, t2, now) = (
            base + Duration::from_secs(10),
            base + Duration::from_secs(20),
            base + Duration::from_secs(35),
        );
        let mk = |alive, cf, pen, gen| {
            let mut m = MemberStats::new("m0".into(), 1.0);
            (m.alive, m.consecutive_fails, m.penalty, m.prior_gen) = (alive, cf, pen, gen);
            (m.last_failure, m.last_penalty_decay, m.success_since_fail) =
                (Some(base), Some(base), 5);
            m
        };
        let ep = |pg, og, rg, lo, lr| PriorEpoch {
            prior_gen: pg,
            offline_gen: og,
            recover_gen: rg,
            last_offline: lo,
            last_recover: lr,
        };
        let cases = [
            // Already-current prior_gen (equal and greater), and (false, false)
            (
                mk(true, 0, 0.0, 2),
                ep(2, 2, 1, Some(t1), Some(t2)),
                true,
                0,
            ),
            (mk(true, 0, 0.0, 3), ep(2, 2, 0, Some(t1), None), true, 0),
            (
                mk(true, 0, 0.2, 1),
                ep(2, 1, 1, Some(t1), Some(t2)),
                true,
                0,
            ),
            // Offline-only (true, false)
            (mk(true, 0, 0.2, 1), ep(2, 2, 1, Some(t1), None), false, 3),
            // Recover-only (false, true): above clamp, below 0.05 clamp, and already healthy
            (mk(false, 4, 2.0, 1), ep(2, 1, 2, None, Some(t1)), true, 0),
            (mk(false, 3, 0.1, 1), ep(2, 1, 2, None, Some(t1)), true, 0),
            (mk(true, 0, 1.0, 1), ep(2, 1, 2, None, Some(t1)), true, 0),
            // Both (true, true): offline-then-recover and recover-then-offline
            (
                mk(true, 0, 0.0, 1),
                ep(3, 2, 3, Some(t1), Some(t2)),
                true,
                0,
            ),
            (
                mk(false, 4, 2.0, 1),
                ep(3, 3, 2, Some(t2), Some(t1)),
                false,
                3,
            ),
        ];
        for (i, (m, ep, exp_alive, exp_cf)) in cases.into_iter().enumerate() {
            let eff = effective_local(&m, &ep, now, &opts);
            let mut rec = m.clone();
            reconcile_local(&mut rec, &ep, &opts);
            assert_eq!(
                (eff.alive, eff.consecutive_fails),
                (rec.alive, rec.consecutive_fails),
                "case {i}"
            );
            assert_eq!(
                (eff.alive, eff.consecutive_fails),
                (exp_alive, exp_cf),
                "case {i}"
            );
            assert_eq!(
                eff.penalty.to_bits(),
                rec.decayed_penalty(now, &opts).to_bits(),
                "case {i}"
            );
            assert_eq!(rec.prior_gen, m.prior_gen.max(ep.prior_gen), "case {i}");
        }
        let mut m = mk(true, 0, 0.0, 0);
        apply_prior_offline(&mut m, t1, opts.penalty_base * 4.0);
        assert!(!m.alive && m.consecutive_fails == 3 && m.success_since_fail == 0);
        m.penalty = 0.12;
        apply_prior_recover(&mut m, t2);
        assert!(
            m.alive
                && m.consecutive_fails == 0
                && m.penalty == 0.0
                && m.last_penalty_decay.is_none()
        );
    }

    fn score_rows_and_select_top_idx_inner_equivalence() {
        let tags = |n: usize| -> Vec<String> { (0..n).map(|i| format!("m{i}")).collect() };
        let assert_top_eq =
            |eng: &SmartEngine, host: &str, expected: Option<usize>, label: &str| {
                let inner = eng.inner.read();
                let mut full = Vec::new();
                inner.score_rows(host, SmartNetwork::Tcp, &mut full, None);
                let mut topk = Vec::new();
                inner.score_rows(host, SmartNetwork::Tcp, &mut topk, Some(2));
                let top_idx = inner.select_top_idx_inner(host, SmartNetwork::Tcp);
                assert_eq!(top_idx, expected, "{label}: select_top_idx_inner");
                assert_eq!(
                    full.first().map(|r| r.idx),
                    expected,
                    "{label}: score_rows(None)"
                );
                assert_eq!(
                    topk.first().map(|r| r.idx),
                    expected,
                    "{label}: score_rows(Some(2))"
                );
            };

        // 1. Empty member list
        let empty = SmartEngine::new(&[], SmartOptions::for_mode("balanced"));
        assert_top_eq(&empty, "empty.example", None, "empty");

        // 2. Exploration bonuses and ties
        let tied = SmartEngine::new(&tags(3), SmartOptions::for_mode("balanced"));
        // Equal sampled scores and attempt counts break ties by lowest idx
        for tag in ["m0", "m1", "m2"] {
            tied.record_for(
                "tie.example",
                SmartNetwork::Tcp,
                tag,
                Outcome::Success,
                40.0,
            );
        }
        assert_top_eq(
            &tied,
            "tie.example",
            Some(0),
            "equal sampled scores break ties by idx",
        );
        {
            let inner = tied.inner.read();
            let mut rows = Vec::new();
            inner.score_rows("tie.example", SmartNetwork::Tcp, &mut rows, None);
            let order: Vec<usize> = rows.iter().map(|r| r.idx).collect();
            assert_eq!(order, vec![0, 1, 2], "equal score tie order");
        }
        // Sample m0 and m1 more times at the same latency; less-sampled m2 wins via exploration bonus
        for _ in 0..8 {
            tied.record_for(
                "tie.example",
                SmartNetwork::Tcp,
                "m0",
                Outcome::Success,
                40.0,
            );
            tied.record_for(
                "tie.example",
                SmartNetwork::Tcp,
                "m1",
                Outcome::Success,
                40.0,
            );
        }
        assert_top_eq(
            &tied,
            "tie.example",
            Some(2),
            "less-sampled member wins via exploration bonus",
        );

        // 3. Preferred promotion + sticky == 0 remapping
        let mut opts = SmartOptions::for_mode("balanced");
        opts.hysteresis_ratio = 0.25;
        opts.hysteresis_abs_ms = 25.0;
        let eng = SmartEngine::new(&tags(4), opts);
        for (tag, ms) in [("m0", 20.0), ("m1", 30.0), ("m2", 45.0), ("m3", 60.0)] {
            eng.record_for("pref.example", SmartNetwork::Tcp, tag, Outcome::Success, ms);
        }
        eng.set_preferred("m2");
        eng.remember_host_for("pref.example", SmartNetwork::Tcp, "m0");
        assert_top_eq(
            &eng,
            "pref.example",
            Some(2),
            "preferred promotion with sticky at idx 0",
        );
        {
            let inner = eng.inner.read();
            let mut rows = Vec::new();
            inner.score_rows("pref.example", SmartNetwork::Tcp, &mut rows, None);
            assert_eq!(rows[0].idx, 2, "preferred placed at pos 0");
            assert_eq!(rows[1].idx, 0, "sticky idx 0 remapped to pos 1");
        }

        // 4. Sticky hysteresis: hold when challenger margin is below threshold, yield when exceeded
        eng.set_preferred("");
        eng.remember_host_for("pref.example", SmartNetwork::Tcp, "m1");
        // m0=20ms vs m1=30ms: diff 10ms < 25ms hysteresis_abs_ms -> sticky m1 holds
        assert_top_eq(&eng, "pref.example", Some(1), "sticky hysteresis holds");

        // m0=20ms vs m3=60ms: 60 <= 20*2+50 (within cap), 20 <= 60*0.75 (45) and 60-20 >= 25 -> challenger wins
        eng.remember_host_for("pref.example", SmartNetwork::Tcp, "m3");
        assert_top_eq(
            &eng,
            "pref.example",
            Some(0),
            "sticky hysteresis yields to faster challenger",
        );

        // 5. Promotion-cap rejection (base > min_b * 2.0 + 50.0) for both preferred and sticky
        let cap_eng = SmartEngine::new(&tags(3), SmartOptions::for_mode("balanced"));
        for _ in 0..5 {
            cap_eng.record_for(
                "cap.example",
                SmartNetwork::Tcp,
                "m0",
                Outcome::Success,
                10.0,
            );
            cap_eng.record_for(
                "cap.example",
                SmartNetwork::Tcp,
                "m1",
                Outcome::Success,
                250.0,
            );
            cap_eng.record_for(
                "cap.example",
                SmartNetwork::Tcp,
                "m2",
                Outcome::Success,
                300.0,
            );
        }
        cap_eng.set_preferred("m2");
        cap_eng.remember_host_for("cap.example", SmartNetwork::Tcp, "m1");
        assert_top_eq(
            &cap_eng,
            "cap.example",
            Some(0),
            "promotion cap rejects slow preferred and sticky",
        );
    }

    effective_local_matches_reconcile_local_across_all_prior_epochs();
    score_rows_and_select_top_idx_inner_equivalence();
}
