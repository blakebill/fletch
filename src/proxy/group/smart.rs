use crate::common::{
    stream::{BoxedStream, FirstByteObserveStream, StreamCb, StreamObserveHooks, ThroughputCb},
    Metadata,
};
use crate::feedback::{classify_error, classify_io_error, DialFeedbackStore};
use crate::geodata::GeoDatabase;
use crate::proxy::group::{
    enter_sync_group_depth, run_with_group_depth,
    smart_engine::{
        derive_smart_bucket,
        Outcome::{self, Failure, SoftFail, Success},
        SmartDialPlan, SmartEngine,
        SmartNetwork::{self, Tcp, Udp},
        SmartOptions,
    },
    GroupBase, Handler, MemberSource, ResolvedMembers,
};
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, ProxyInfoJson};
use std::{
    any::Any,
    sync::{
        atomic::{
            AtomicBool, AtomicU64,
            Ordering::{AcqRel, Acquire, Relaxed, Release},
        },
        Arc,
    },
    time::{Duration, Instant},
};
use {
    anyhow::{anyhow, bail, Result},
    arc_swap::ArcSwap,
    async_trait::async_trait,
    parking_lot::RwLock,
};
#[inline]
fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}
struct TcpObserveCtx {
    engine: Arc<SmartEngine>,
    group: String,
    bucket: String,
    raw_host: String,
    tag: String,
    committed: AtomicBool,
}
pub struct SmartGroup {
    base: GroupBase,
    mode: String,
    test_url: String,
    geo: Option<Arc<GeoDatabase>>,
    engine: ArcSwap<SmartEngine>,
    sel: RwLock<String>,
    ep: AtomicU64,
    pg: AtomicU64,
    prior_ms: AtomicU64,
}
impl SmartGroup {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        mode: String,
        test_url: String,
        disable_udp: bool,
        hidden: bool,
        icon: Option<String>,
        source: Arc<MemberSource>,
        fallback: Handler,
    ) -> Arc<Self> {
        Self::new_with_geo(
            name,
            mode,
            test_url,
            disable_udp,
            hidden,
            icon,
            source,
            fallback,
            None,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_geo(
        name: String,
        mode: String,
        test_url: String,
        disable_udp: bool,
        hidden: bool,
        icon: Option<String>,
        source: Arc<MemberSource>,
        fallback: Handler,
        geo: Option<Arc<GeoDatabase>>,
    ) -> Arc<Self> {
        let res = source.resolve_cached();
        let engine = Arc::new(SmartEngine::new(&res.tags, SmartOptions::for_mode(&mode)));
        Arc::new(Self {
            base: GroupBase::new(name, disable_udp, hidden, icon, source, fallback),
            mode,
            test_url,
            geo,
            engine: ArcSwap::from(engine),
            sel: RwLock::new(String::new()),
            ep: AtomicU64::new(res.epoch),
            pg: AtomicU64::new(res.provider_gen),
            prior_ms: AtomicU64::new(0),
        })
    }
    pub fn mode(&self) -> &str {
        &self.mode
    }
    pub fn engine(&self) -> Arc<SmartEngine> {
        self.engine.load_full()
    }
    #[inline]
    fn bucket_and_host(&self, m: &Metadata) -> (String, String) {
        (derive_smart_bucket(m, self.geo.as_deref()), m.host_key())
    }
    fn ensure_synced(&self, force: bool) -> Arc<ResolvedMembers> {
        let res = self.base.source.resolve_cached();
        let eng = self.engine.load();
        let chg = self.ep.load(Acquire) != res.epoch || self.pg.load(Acquire) != res.provider_gen;
        if chg {
            eng.sync_members(&res.tags);
            self.ep.store(res.epoch, Release);
            self.pg.store(res.provider_gen, Release);
        }
        if !self.test_url.is_empty() {
            let now = crate::common::mono_ms();
            let last = self.prior_ms.load(Relaxed);
            if (force || chg || last == 0 || now.saturating_sub(last) >= 500)
                && (force
                    || chg
                    || self
                        .prior_ms
                        .compare_exchange(last, now, AcqRel, Relaxed)
                        .is_ok())
            {
                if force || chg {
                    self.prior_ms.store(now, Relaxed);
                }
                let mut updates = Vec::with_capacity(res.members.len());
                for p in res.members.iter() {
                    if let Some((d, seq)) = p.last_delay_with_seq(&self.test_url) {
                        updates.push((p.name(), d, seq));
                    }
                }
                if !updates.is_empty() {
                    eng.sync_url_test_priors(&updates);
                }
            }
        }
        res
    }
    fn current_member(&self) -> Option<Handler> {
        let res = self.ensure_synced(false);
        let eng = self.engine.load();
        let pref = eng.preferred();
        if !pref.is_empty() {
            if let Some(&i) = res.tag_index.get(pref.as_str()) {
                return Some(res.members[i].clone());
            }
        }
        let cur = self.sel.read().clone();
        if !cur.is_empty() && eng.is_member_healthy(&cur) {
            if let Some(&i) = res.tag_index.get(cur.as_str()) {
                return Some(res.members[i].clone());
            }
        }
        eng.select_top_idx("", Tcp)
            .and_then(|i| res.members.get(i))
            .or_else(|| res.members.first())
            .cloned()
    }
    fn pick_top(&self, m: &Metadata) -> Handler {
        let res = self.ensure_synced(false);
        let bucket = derive_smart_bucket(m, self.geo.as_deref());
        self.engine
            .load()
            .select_top_idx(&bucket, Tcp)
            .and_then(|i| res.members.get(i))
            .or_else(|| res.members.first())
            .unwrap_or(&self.base.fallback)
            .clone()
    }
    fn prepare(
        &self,
        m: &Metadata,
        net: SmartNetwork,
    ) -> Option<(Arc<ResolvedMembers>, String, String, SmartDialPlan)> {
        let res = self.ensure_synced(false);
        if res.members.is_empty() {
            return None;
        }
        let (bucket, raw_host) = self.bucket_and_host(m);
        let plan = self.engine.load().prepare_dial_plan(&bucket, net);
        Some((res, bucket, raw_host, plan))
    }
    #[allow(clippy::too_many_arguments)]
    fn record_with(
        &self,
        eng: &SmartEngine,
        net: SmartNetwork,
        bucket: &str,
        tag: &str,
        o: Outcome,
        el: Duration,
        c: &str,
    ) {
        let ns = net.as_str();
        eng.record_with_host(bucket, net, tag, o, ms(el));
        DialFeedbackStore::global().add_legacy_signal(
            &self.base.name,
            tag,
            ns,
            ns,
            o == Success,
            el,
            c,
        );
    }
    #[allow(clippy::too_many_arguments)]
    fn record_success_decision(
        &self,
        eng: &SmartEngine,
        net: SmartNetwork,
        bucket: &str,
        raw_host: &str,
        tag: &str,
        el: Duration,
        reason_hint: Option<&str>,
    ) {
        let (ns, rtt) = (net.as_str(), ms(el));
        eng.record_success_decision(
            &self.base.name,
            bucket,
            raw_host,
            net,
            tag,
            rtt,
            reason_hint,
        );
        DialFeedbackStore::global().add_legacy_signal(&self.base.name, tag, ns, ns, true, el, "");
    }
    fn on_fail_elapsed(
        &self,
        eng: &SmartEngine,
        net: SmartNetwork,
        bucket: &str,
        tag: &str,
        el: Duration,
        e: &anyhow::Error,
    ) {
        let (n, cls) = (net.as_str(), classify_error(e));
        if cls == "canceled" {
            crate::klog_debug!(
                "[Smart] '{}' {n} '{tag}' canceled {bucket} ({:.0}ms): {e:#}",
                self.base.name,
                ms(el)
            );
            DialFeedbackStore::global().add_supplemental_signal(
                &self.base.name,
                tag,
                n,
                n,
                false,
                el,
                cls,
            );
            return;
        }
        crate::klog_warn!(
            "[Smart] '{}' {n} '{tag}' failed {bucket} ({:.0}ms): {e:#}",
            self.base.name,
            ms(el)
        );
        let outcome = if cls == "target" { SoftFail } else { Failure };
        self.record_with(eng, net, bucket, tag, outcome, el, cls);
    }
    fn update_sel(&self, tag: &str, bucket: &str, rtt: f64) {
        let mut s = self.sel.write();
        if !s.is_empty() && *s != tag {
            crate::klog_info!(
                "[Smart] '{}' '{}'->'{tag}' {bucket} ({rtt:.0}ms)",
                self.base.name,
                *s
            );
        }
        *s = tag.into();
    }
    #[allow(clippy::too_many_arguments)]
    fn eval_tcp_attempt(
        &self,
        eng: &SmartEngine,
        bucket: &str,
        tag: &str,
        th: f64,
        t0: Instant,
        res: Result<DialedTcp>,
        err: &mut Option<anyhow::Error>,
        soft: &mut Option<(DialedTcp, String, Duration, f64)>,
        fail_reason: &mut Option<&'static str>,
    ) -> Option<(DialedTcp, Duration, f64)> {
        match res {
            Err(e) => {
                self.on_fail_elapsed(eng, Tcp, bucket, tag, t0.elapsed(), &e);
                *err = Some(e);
                *fail_reason = Some("hard_fail");
                None
            }
            Ok(d) => {
                let el = t0.elapsed();
                let rtt = ms(el);
                if th > 0.0 && rtt > th {
                    crate::klog_warn!(
                        "[Smart] '{}' TCP '{tag}' soft-fail {bucket} ({rtt:.0}>{th:.0}ms)",
                        self.base.name
                    );
                    self.record_with(eng, Tcp, bucket, tag, SoftFail, el, "soft-fail");
                    if soft.as_ref().is_none_or(|(_, _, _, b)| rtt < *b) {
                        *soft = Some((d, tag.into(), el, rtt));
                    }
                    *err = Some(anyhow!("smart soft-fail: {tag}"));
                    if fail_reason.is_none() {
                        *fail_reason = Some("soft_fail_latency");
                    }
                    None
                } else {
                    Some((d, el, rtt))
                }
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn finish_tcp(
        &self,
        eng: Arc<SmartEngine>,
        mut d: DialedTcp,
        bucket: String,
        raw_host: String,
        tag: String,
        el: Duration,
        soft: bool,
        reason_hint: Option<&str>,
    ) -> DialedTcp {
        d.chain.push(self.base.name.clone());
        let (fb, defer) = (
            DialFeedbackStore::global(),
            d.needs_handshake_on_first_write,
        );
        let ctx = Arc::new(TcpObserveCtx {
            engine: eng,
            group: self.base.name.clone(),
            bucket,
            raw_host,
            tag,
            committed: AtomicBool::new(false),
        });
        if !soft {
            fb.add_supplemental_signal(&ctx.group, &ctx.tag, "tcp", "tcp", true, el, "");
            ctx.engine.note_selection_decision(
                &ctx.group,
                &ctx.bucket,
                &ctx.raw_host,
                Tcp,
                &ctx.tag,
                reason_hint,
                Some(ms(el)),
            );
        } else {
            ctx.engine.note_selection_decision(
                &ctx.group,
                &ctx.bucket,
                &ctx.raw_host,
                Tcp,
                &ctx.tag,
                reason_hint.or(Some("soft_fail_latency")),
                Some(ms(el)),
            );
        }
        let cw = ctx.clone();
        let on_write = defer.then(|| {
            Box::new(move |err: Option<&std::io::Error>, wel: Duration| {
                if let Some(e) = err {
                    if !cw.committed.swap(true, AcqRel) {
                        let tot = el + wel;
                        let tot_ms = ms(tot);
                        cw.engine.commit_tcp_observe_failure(
                            &cw.group,
                            &cw.bucket,
                            &cw.raw_host,
                            &cw.tag,
                            tot_ms,
                            "hard_fail",
                            tot_ms,
                        );
                        DialFeedbackStore::global().add_legacy_signal_durations(
                            &cw.group,
                            &cw.tag,
                            "tcp",
                            "handshake",
                            false,
                            wel,
                            tot,
                            classify_io_error(e),
                        );
                    }
                }
            }) as StreamCb
        });
        let ct = ctx.clone();
        let on_tp: ThroughputCb = Box::new(move |bytes, active| {
            ct.engine
                .record_throughput_for(&ct.bucket, Tcp, &ct.tag, bytes, active);
        });
        let on_byte: StreamCb = Box::new(move |err, fbel| {
            let cls = err.map(classify_io_error).unwrap_or("");
            let should_commit = (err.is_some() || !soft) && !ctx.committed.swap(true, AcqRel);
            let tot = el + fbel;
            let (ok, dur, tot_dur) = match err {
                Some(_) => {
                    ctx.engine.commit_tcp_first_byte(
                        &ctx.group,
                        &ctx.bucket,
                        &ctx.raw_host,
                        &ctx.tag,
                        false,
                        ms(fbel),
                        should_commit,
                        ms(tot),
                        Some(("first_byte_fail", ms(if defer { tot } else { fbel }))),
                    );
                    (false, fbel, tot)
                }
                None => {
                    let (ok_step, ok_tot) = if defer { (fbel, tot) } else { (el, el) };
                    ctx.engine.commit_tcp_first_byte(
                        &ctx.group,
                        &ctx.bucket,
                        &ctx.raw_host,
                        &ctx.tag,
                        true,
                        ms(fbel),
                        should_commit,
                        ms(ok_tot),
                        None,
                    );
                    (true, ok_step, ok_tot)
                }
            };
            fb.add_supplemental_signal(
                &ctx.group,
                &ctx.tag,
                "tcp",
                "first-byte",
                err.is_none(),
                fbel,
                cls,
            );
            if should_commit {
                let phase = if defer { "handshake" } else { "tcp" };
                fb.add_legacy_signal_durations(
                    &ctx.group, &ctx.tag, "tcp", phase, ok, dur, tot_dur, cls,
                );
            }
        });
        d.stream = Box::new(FirstByteObserveStream::from_hooks(
            d.stream,
            StreamObserveHooks {
                on_first_write: on_write,
                on_first_byte: Some(on_byte),
                on_close_throughput: Some(on_tp),
            },
        ));
        d.needs_handshake_on_first_write = false;
        d
    }
}

#[async_trait]
impl OutboundHandler for SmartGroup {
    fn name(&self) -> &str {
        &self.base.name
    }
    fn proto_type(&self) -> &str {
        "Smart"
    }
    fn is_registry_group(&self) -> bool {
        true
    }
    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.base.history)
    }
    fn delay_history_arc(&self) -> Option<Arc<DelayHistory>> {
        Some(self.base.history.clone())
    }
    fn members(&self) -> Option<Vec<String>> {
        self.base.members()
    }
    fn sync_dynamic_members(&self) {
        self.base.source.invalidate();
        let _ = self.ensure_synced(true);
    }
    fn fork_for_snapshot(
        &self,
        dns_view: &Arc<crate::dns::DnsConfigView>,
        local_ports: &Arc<RwLock<std::collections::HashSet<u16>>>,
        rule_sets: &Option<Arc<dyn crate::rules::RuleSetLookup>>,
        registry: &Arc<RwLock<std::collections::HashMap<String, Handler>>>,
        dyn_slot: &Arc<RwLock<Option<Arc<dyn crate::proxy::group::DynamicProviderLookup>>>>,
    ) -> Option<Handler> {
        let base = self
            .base
            .fork(dns_view, local_ports, rule_sets, registry, dyn_slot);
        let engine = self.engine.load_full();
        engine.set_mode(&self.mode);
        let sel = self.sel.read().clone();
        Some(Arc::new(Self {
            base,
            mode: self.mode.clone(),
            test_url: self.test_url.clone(),
            geo: self.geo.clone(),
            engine: ArcSwap::from(engine),
            sel: RwLock::new(sel),
            ep: AtomicU64::new(0),
            pg: AtomicU64::new(0),
            prior_ms: AtomicU64::new(0),
        }))
    }
    fn export_smart_engine_any(&self) -> Option<Arc<dyn Any + Send + Sync>> {
        Some(self.engine.load_full())
    }
    fn inherit_runtime_state(&self, prev: &dyn OutboundHandler) {
        let Some(any) = prev.export_smart_engine_any() else {
            return;
        };
        let Ok(eng) = any.downcast::<SmartEngine>() else {
            return;
        };
        let res = self.base.source.resolve_cached();
        eng.set_mode(&self.mode);
        eng.sync_members(&res.tags);
        if let Some(prev_sel) = prev.current_selected() {
            if !prev_sel.is_empty()
                && res.tag_index.contains_key(&prev_sel)
                && eng.has_active_selection(&prev_sel)
            {
                *self.sel.write() = prev_sel;
            }
        }
        self.engine.store(eng);
        self.ep.store(res.epoch, Release);
        self.pg.store(res.provider_gen, Release);
        self.prior_ms.store(0, Relaxed);
    }
    fn support_udp(&self) -> bool {
        !self.base.disable_udp && self.base.support_udp_in(&self.ensure_synced(false).members)
    }
    fn info_json(&self) -> ProxyInfoJson {
        self.base
            .info_json("Smart", self.support_udp(), self.current_selected())
    }
    fn last_delay(&self, u: &str) -> Option<u16> {
        self.base.last_delay_of(u, "", || self.current_member())
    }
    fn select_relay_member(&self, m: &Metadata) -> Option<Handler> {
        self.base.note_traffic(m);
        Some(self.pick_top(m))
    }
    fn relay_candidates(&self, m: &Metadata) -> Option<Vec<Handler>> {
        self.base.note_traffic(m);
        let (res, _, _, plan) = self.prepare(m, Tcp)?;
        let cands: Vec<Handler> = plan
            .order
            .into_iter()
            .filter_map(|i| res.members.get(i).cloned())
            .take(3)
            .collect();
        (!cands.is_empty()).then_some(cands)
    }
    fn record_relay_feedback(
        &self,
        m: &Metadata,
        tag: &str,
        ok: bool,
        el: Duration,
        err: Option<&anyhow::Error>,
    ) {
        let eng = self.engine.load_full();
        let (bucket, raw_host) = self.bucket_and_host(m);
        if ok {
            *self.sel.write() = tag.into();
            self.record_success_decision(
                &eng,
                Tcp,
                &bucket,
                &raw_host,
                tag,
                el,
                Some("relay_retry"),
            );
        } else if let Some(e) = err {
            self.on_fail_elapsed(&eng, Tcp, &bucket, tag, el, e);
        } else {
            self.record_with(&eng, Tcp, &bucket, tag, Failure, el, "relay");
        }
    }
    fn smart_inspect_json(&self, limit: usize) -> Option<serde_json::Value> {
        let _ = self.ensure_synced(false);
        Some(
            self.engine
                .load()
                .inspect_json(&self.base.name, &self.mode, limit),
        )
    }
    fn smart_decisions_json(&self, limit: usize) -> Option<Vec<serde_json::Value>> {
        Some(self.engine.load().decisions_json(&self.base.name, limit))
    }
    fn mark_group_touched(&self) {
        self.base.touched.store(true, Release);
    }
    fn take_group_touched(&self) -> bool {
        self.base.touched.swap(false, AcqRel)
    }
    fn relay_endpoint(&self, m: &Metadata) -> Option<(String, u16)> {
        let _g = enter_sync_group_depth()?;
        self.pick_top(m).relay_endpoint(m)
    }
    fn select_member(&self, name: &str) -> Result<()> {
        let trimmed = name.trim();
        let eng = self.engine.load();
        if trimmed.is_empty() {
            self.sel.write().clear();
            eng.set_preferred("");
            eng.note_selection_decision(
                &self.base.name,
                "*",
                "*",
                Tcp,
                "",
                Some("manual_unpin"),
                None,
            );
            return Ok(());
        }
        if !self.ensure_synced(false).tag_index.contains_key(trimmed) {
            bail!("proxy '{}' not exist in '{}'", trimmed, self.base.name);
        }
        *self.sel.write() = trimmed.into();
        eng.set_preferred(trimmed);
        eng.note_selection_decision(
            &self.base.name,
            "*",
            "*",
            Tcp,
            trimmed,
            Some("manual_pin"),
            None,
        );
        Ok(())
    }
    fn current_selected(&self) -> Option<String> {
        Some(
            self.current_member()
                .unwrap_or_else(|| self.base.fallback.clone())
                .name()
                .into(),
        )
    }
    async fn dial_tcp_over(&self, s: BoxedStream, m: &Metadata) -> Result<DialedTcp> {
        self.base.note_traffic(m);
        run_with_group_depth(&self.base.name, async {
            let eng = self.engine.load_full();
            let (bucket, raw_host) = self.bucket_and_host(m);
            let p = self.pick_top(m);
            let (tag, t0) = (p.name().to_string(), Instant::now());
            match p.dial_tcp_over(s, m).await {
                Ok(d) => {
                    let el = t0.elapsed();
                    self.update_sel(&tag, &bucket, ms(el));
                    Ok(self.finish_tcp(eng, d, bucket, raw_host, tag, el, false, None))
                }
                Err(e) => {
                    self.on_fail_elapsed(&eng, Tcp, &bucket, &tag, t0.elapsed(), &e);
                    Err(e)
                }
            }
        })
        .await
    }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        self.base.note_traffic(meta);
        run_with_group_depth(&self.base.name, async {
            let Some((res, bucket, raw_host, plan)) = self.prepare(meta, Tcp) else {
                return self.base.fallback.dial_tcp(meta).await;
            };
            let eng = self.engine.load_full();
            let mut err: Option<anyhow::Error> = None;
            let mut soft: Option<(DialedTcp, String, Duration, f64)> = None;
            let mut fail_reason: Option<&'static str> = None;
            let mut next_idx = 0usize;
            if plan.order.len() >= 2 {
                if let (Some(p0), Some(p1)) = (
                    res.members.get(plan.order[0]),
                    res.members.get(plan.order[1]),
                ) {
                    let (tag0, tag1) = (p0.name(), p1.name());
                    let (th0, th1) = (
                        plan.soft_fail_thresholds[0],
                        plan.soft_fail_thresholds[1],
                    );
                    let hedge = plan.hedge_delay;
                    let t0 = Instant::now();
                    let mut fut0 = p0.dial_tcp(meta);
                    let hedged = tokio::select! {
                        biased;
                        r0 = &mut fut0 => {
                            if let Some((d, el, rtt)) = self.eval_tcp_attempt(
                                &eng, &bucket, tag0, th0, t0, r0, &mut err, &mut soft, &mut fail_reason,
                            ) {
                                self.update_sel(tag0, &bucket, rtt);
                                return Ok(self.finish_tcp(
                                    eng, d, bucket, raw_host, tag0.into(), el, false, None,
                                ));
                            }
                            next_idx = 1;
                            false
                        }
                        _ = tokio::time::sleep(hedge) => true,
                    };
                    if hedged {
                        let t1 = Instant::now();
                        let mut fut1 = p1.dial_tcp(meta);
                        let (mut done0, mut done1) = (false, false);
                        while !(done0 && done1) {
                            tokio::select! {
                                r0 = &mut fut0, if !done0 => {
                                    done0 = true;
                                    if let Some((d, el, rtt)) = self.eval_tcp_attempt(
                                        &eng, &bucket, tag0, th0, t0, r0, &mut err, &mut soft, &mut fail_reason,
                                    ) {
                                        self.update_sel(tag0, &bucket, rtt);
                                        return Ok(self.finish_tcp(
                                            eng, d, bucket, raw_host, tag0.into(), el, false, fail_reason,
                                        ));
                                    }
                                }
                                r1 = &mut fut1, if !done1 => {
                                    done1 = true;
                                    if let Some((d, el, rtt)) = self.eval_tcp_attempt(
                                        &eng, &bucket, tag1, th1, t1, r1, &mut err, &mut soft, &mut fail_reason,
                                    ) {
                                        let hint = if !done0 {
                                            self.record_with(
                                                &eng,
                                                Tcp,
                                                &bucket,
                                                tag0,
                                                SoftFail,
                                                t0.elapsed(),
                                                "hedged-timeout",
                                            );
                                            Some("hedged_win")
                                        } else {
                                            fail_reason.or(Some("hedged_win"))
                                        };
                                        self.update_sel(tag1, &bucket, rtt);
                                        return Ok(self.finish_tcp(
                                            eng, d, bucket, raw_host, tag1.into(), el, false, hint,
                                        ));
                                    }
                                }
                            }
                        }
                        next_idx = 2;
                    }
                }
            }
            for (pos, &idx) in plan.order.iter().enumerate().skip(next_idx) {
                let Some(p) = res.members.get(idx) else {
                    continue;
                };
                let (tag, th, t0) = (p.name(), plan.soft_fail_thresholds[pos], Instant::now());
                let r = p.dial_tcp(meta).await;
                if let Some((d, el, rtt)) = self.eval_tcp_attempt(
                    &eng,
                    &bucket,
                    tag,
                    th,
                    t0,
                    r,
                    &mut err,
                    &mut soft,
                    &mut fail_reason,
                ) {
                    self.update_sel(tag, &bucket, rtt);
                    return Ok(self.finish_tcp(
                        eng,
                        d,
                        bucket,
                        raw_host,
                        tag.into(),
                        el,
                        false,
                        fail_reason,
                    ));
                }
            }
            if let Some((d, tag, el, rtt)) = soft {
                crate::klog_info!(
                    "[Smart] '{}' fallback soft-failed '{tag}' {bucket} ({rtt:.0}ms)",
                    self.base.name
                );
                *self.sel.write() = tag.clone();
                return Ok(self.finish_tcp(
                    eng,
                    d,
                    bucket,
                    raw_host,
                    tag,
                    el,
                    true,
                    Some("soft_fail_latency"),
                ));
            }
            match err {
                Some(e) => Err(e),
                None => self.base.fallback.dial_tcp(meta).await,
            }
        })
        .await
    }
    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        self.base.note_traffic(meta);
        if self.base.disable_udp {
            bail!("UDP disabled on smart group '{}'", self.base.name);
        }
        run_with_group_depth(&self.base.name, async {
            let Some((res, bucket, raw_host, plan)) = self.prepare(meta, Udp) else {
                return self.base.fallback.dial_udp(meta).await;
            };
            let eng = self.engine.load_full();
            let (mut err, mut had_fail) = (None, false);
            for p in plan
                .order
                .into_iter()
                .filter_map(|i| res.members.get(i))
                .filter(|p| p.support_udp())
            {
                let (tag, t0) = (p.name(), Instant::now());
                match p.dial_udp(meta).await {
                    Err(e) => {
                        self.on_fail_elapsed(&eng, Udp, &bucket, tag, t0.elapsed(), &e);
                        err = Some(e);
                        had_fail = true;
                    }
                    Ok(mut d) => {
                        d.chain.push(self.base.name.clone());
                        *self.sel.write() = tag.into();
                        self.record_success_decision(
                            &eng,
                            Udp,
                            &bucket,
                            &raw_host,
                            tag,
                            t0.elapsed(),
                            had_fail.then_some("hard_fail"),
                        );
                        return Ok(d);
                    }
                }
            }
            match err {
                Some(e) => Err(e),
                None => self.base.fallback.dial_udp(meta).await,
            }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{Network, TargetAddr};
    use crate::proxy::group::DynamicProviderLookup;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Clone, Copy)]
    enum MockMode {
        EofAfterWrite,
        HangAfterWrite,
        StallDial,
        OkReply,
    }

    struct MockNode {
        name: String,
        mode: MockMode,
        defer: bool,
        history: DelayHistory,
    }

    impl MockNode {
        fn new(name: &str, mode: MockMode, defer: bool) -> Arc<Self> {
            Arc::new(Self {
                name: name.into(),
                mode,
                defer,
                history: DelayHistory::default(),
            })
        }
    }

    #[async_trait]
    impl OutboundHandler for MockNode {
        fn name(&self) -> &str {
            &self.name
        }
        fn proto_type(&self) -> &str {
            "Mock"
        }
        fn support_udp(&self) -> bool {
            false
        }
        fn delay_history(&self) -> Option<&DelayHistory> {
            Some(&self.history)
        }
        async fn dial_tcp(&self, _meta: &Metadata) -> Result<DialedTcp> {
            let (local, mut peer) = tokio::io::duplex(256);
            match self.mode {
                MockMode::EofAfterWrite => {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 64];
                        let _ = peer.read(&mut buf).await;
                        drop(peer);
                    });
                }
                MockMode::HangAfterWrite => {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 64];
                        let _ = peer.read(&mut buf).await;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        drop(peer);
                    });
                }
                MockMode::StallDial => {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                MockMode::OkReply => {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 64];
                        let _ = peer.read(&mut buf).await;
                        let _ = peer.write_all(b"OK").await;
                    });
                }
            }
            Ok(DialedTcp {
                stream: Box::new(local),
                chain: vec![self.name.clone()],
                needs_handshake_on_first_write: self.defer,
            })
        }
        async fn dial_udp(&self, _meta: &Metadata) -> Result<DialedUdp> {
            bail!("udp unsupported")
        }
    }

    fn make_smart(nodes: Vec<Arc<MockNode>>) -> Arc<SmartGroup> {
        let mut map: HashMap<String, Handler> = HashMap::new();
        let mut names = Vec::new();
        let fallback: Handler = nodes[0].clone();
        for n in nodes {
            names.push(n.name.clone());
            map.insert(n.name.clone(), n);
        }
        let reg = Arc::new(RwLock::new(map));
        let prov: Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>> = Arc::new(RwLock::new(None));
        let src = MemberSource::new(
            names.clone(),
            vec![],
            false,
            false,
            names,
            None,
            None,
            None,
            reg,
            prov,
        );
        SmartGroup::new(
            "Smart".into(),
            "balanced".into(),
            "http://test.invalid/204".into(),
            true,
            false,
            None,
            src,
            fallback,
        )
    }

    fn meta_for(host: &str) -> Metadata {
        Metadata::from_target(
            Network::Tcp,
            "Test",
            None,
            TargetAddr::Domain(host.into(), 80),
        )
    }

    #[tokio::test]
    async fn smart_eof_after_dial_fails_to_offline_for_non_defer_and_defer() {
        for defer in [false, true] {
            // 1. Single dead member: 3 consecutive EOFs must transition alive=false (no 0->1->0 reset)
            let solo_dead = MockNode::new("solo-dead", MockMode::EofAfterWrite, defer);
            let solo = make_smart(vec![solo_dead.clone()]);
            solo.engine().set_url_test_prior_seq("solo-dead", 10, 1);
            for _ in 0..3 {
                let mut d = solo.dial_tcp(&meta_for("eof.example")).await.unwrap();
                d.stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
                let mut buf = [0u8; 8];
                assert_eq!(d.stream.read(&mut buf).await.unwrap(), 0);
            }
            let solo_snap = solo.engine().snapshot(Tcp);
            let solo_st = solo_snap.iter().find(|m| m.tag == "solo-dead").unwrap();
            assert!(!solo_st.alive, "defer={defer}: dead node must turn offline");
            assert!(solo_st.consecutive_fails >= 3, "defer={defer}");

            // 2. Dead first + healthy second: 1st EOF penalizes dead node and 2nd request switches to good
            let dead = MockNode::new("node-dead", MockMode::EofAfterWrite, defer);
            let good = MockNode::new("node-good", MockMode::OkReply, defer);
            let grp = make_smart(vec![dead.clone(), good.clone()]);
            grp.engine().set_url_test_prior_seq("node-dead", 10, 1);
            grp.engine().set_url_test_prior_seq("node-good", 200, 1);

            let mut d1 = grp.dial_tcp(&meta_for("eof.example")).await.unwrap();
            assert_eq!(d1.chain.first().map(String::as_str), Some("node-dead"));
            d1.stream
                .write_all(b"GET / HTTP/1.1\r\n\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 8];
            assert_eq!(d1.stream.read(&mut buf).await.unwrap(), 0);

            let d2 = grp.dial_tcp(&meta_for("eof.example")).await.unwrap();
            assert_eq!(
                d2.chain.first().map(String::as_str),
                Some("node-good"),
                "defer={defer}: second request must fail over to node-good"
            );
            let snap = grp.engine().snapshot(Tcp);
            let dead_st = snap.iter().find(|m| m.tag == "node-dead").unwrap();
            assert!(dead_st.consecutive_fails >= 1, "defer={defer}");
            assert!(dead_st.penalty > 0.0, "defer={defer}");
            assert_eq!(grp.current_selected().as_deref(), Some("node-good"));
        }
    }

    #[tokio::test]
    async fn smart_hang_before_first_byte_records_failure_on_drop() {
        let dead = MockNode::new("node-hang", MockMode::HangAfterWrite, false);
        let good = MockNode::new("node-good", MockMode::OkReply, false);
        let grp = make_smart(vec![dead.clone(), good.clone()]);
        grp.engine().set_url_test_prior_seq("node-hang", 10, 1);
        grp.engine().set_url_test_prior_seq("node-good", 200, 1);

        let mut d = grp.dial_tcp(&meta_for("hang.example")).await.unwrap();
        assert_eq!(d.chain.first().map(String::as_str), Some("node-hang"));
        d.stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(550)).await;
        drop(d);

        let snap = grp.engine().snapshot(Tcp);
        let hang_st = snap.iter().find(|m| m.tag == "node-hang").unwrap();
        assert!(hang_st.consecutive_fails >= 1);
        assert!(hang_st.penalty > 0.0);
        assert_eq!(grp.current_selected().as_deref(), Some("node-good"));
    }

    #[tokio::test]
    async fn smart_hedged_loser_is_penalized_and_inherit_skips_cold_fallback() {
        let slow = MockNode::new("node-slow", MockMode::StallDial, false);
        let fast = MockNode::new("node-fast", MockMode::OkReply, false);
        let grp = make_smart(vec![slow.clone(), fast.clone()]);

        // Before any traffic, inherit_runtime_state must NOT bake cold-start members[0] into sel
        let grp2 = make_smart(vec![slow.clone(), fast.clone()]);
        grp2.inherit_runtime_state(grp.as_ref());
        assert!(grp2.sel.read().is_empty());

        // Set prior so node-slow starts as order[0]
        grp.engine().set_url_test_prior_seq("node-slow", 10, 1);
        grp.engine().set_url_test_prior_seq("node-fast", 40, 1);
        let d = grp.dial_tcp(&meta_for("hedge.example")).await.unwrap();
        assert_eq!(d.chain.first().map(String::as_str), Some("node-fast"));

        let snap = grp.engine().snapshot(Tcp);
        let slow_st = snap.iter().find(|m| m.tag == "node-slow").unwrap();
        assert!(slow_st.consecutive_fails >= 1);
        assert!(slow_st.penalty > 0.0);
        assert_eq!(grp.current_selected().as_deref(), Some("node-fast"));
    }

    #[tokio::test]
    async fn smart_current_selected_skips_offline_first_member() {
        let dead = MockNode::new("node-first-dead", MockMode::EofAfterWrite, false);
        let good = MockNode::new("node-second-good", MockMode::OkReply, false);
        let grp = make_smart(vec![dead.clone(), good.clone()]);

        dead.record_delay("http://test.invalid/204", 0);
        good.record_delay("http://test.invalid/204", 25);
        assert_eq!(grp.current_selected().as_deref(), Some("node-second-good"));

        // Even if sel was stale on node-first-dead, current_selected skips unhealthy sel
        *grp.sel.write() = "node-first-dead".into();
        assert_eq!(grp.current_selected().as_deref(), Some("node-second-good"));
    }
}
