use crate::common::{
    stream::{BoxedStream, FirstByteObserveStream, StreamCb, StreamObserveHooks},
    Metadata,
};
use crate::feedback::{classify_error, classify_io_error, DialFeedbackStore};
use crate::proxy::group::{
    enter_sync_group_depth, run_with_group_depth,
    smart_engine::{
        Outcome::{self, Failure, SoftFail, Success},
        SmartEngine,
        SmartNetwork::{self, Tcp, Udp},
        SmartOptions,
    },
    GroupBase, Handler, MemberSource, ResolvedMembers,
};
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, ProxyInfoJson};
use std::{
    sync::{
        atomic::{
            AtomicBool, AtomicU64,
            Ordering::{AcqRel, Acquire, Relaxed, Release},
        },
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};
use {
    anyhow::{anyhow, bail, Result},
    async_trait::async_trait,
    parking_lot::RwLock,
};
#[inline]
fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}
type DeferCtx = (Arc<SmartEngine>, String, String, String, AtomicBool);
pub struct SmartGroup {
    base: GroupBase,
    mode: String,
    test_url: String,
    engine: Arc<SmartEngine>,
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
        let res = source.resolve_cached();
        let engine = Arc::new(SmartEngine::new(&res.tags, SmartOptions::for_mode(&mode)));
        Arc::new(Self {
            base: GroupBase::new(name, disable_udp, hidden, icon, source, fallback),
            mode,
            test_url,
            engine,
            sel: RwLock::new(String::new()),
            ep: AtomicU64::new(res.epoch),
            pg: AtomicU64::new(res.provider_gen),
            prior_ms: AtomicU64::new(0),
        })
    }
    pub fn mode(&self) -> &str {
        &self.mode
    }
    pub fn engine(&self) -> &Arc<SmartEngine> {
        &self.engine
    }
    fn ensure_synced(&self, force: bool) -> Arc<ResolvedMembers> {
        static EPOCH: OnceLock<Instant> = OnceLock::new();
        let res = self.base.source.resolve_cached();
        let chg = self.ep.load(Acquire) != res.epoch || self.pg.load(Acquire) != res.provider_gen;
        if chg {
            self.engine.sync_members(&res.tags);
            self.ep.store(res.epoch, Release);
            self.pg.store(res.provider_gen, Release);
        }
        if !self.test_url.is_empty() {
            let now = EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1;
            let last = self.prior_ms.load(Relaxed);
            if force || chg || last == 0 || now.saturating_sub(last) >= 500 {
                self.prior_ms.store(now, Relaxed);
                for p in res.members.iter() {
                    if let Some(d) = p.last_delay(&self.test_url) {
                        self.engine.set_url_test_prior(p.name(), d);
                    }
                }
            }
        }
        res
    }
    fn current_member(&self) -> Option<Handler> {
        let (res, cur) = (self.base.source.resolve_cached(), self.sel.read());
        res.tag_index
            .get(cur.as_str())
            .map(|&i| &res.members[i])
            .or_else(|| res.members.first())
            .cloned()
    }
    fn pick_top(&self, m: &Metadata) -> Handler {
        let res = self.ensure_synced(false);
        self.engine
            .select_top_idx(&m.host_key(), Tcp)
            .and_then(|i| res.members.get(i))
            .or_else(|| res.members.first())
            .unwrap_or(&self.base.fallback)
            .clone()
    }
    fn prepare(
        &self,
        m: &Metadata,
        net: SmartNetwork,
    ) -> Option<(Arc<ResolvedMembers>, String, Vec<usize>)> {
        let res = self.ensure_synced(false);
        if res.members.is_empty() {
            return None;
        }
        let (host, mut order) = (m.host_key(), Vec::with_capacity(res.members.len()));
        self.engine.order_indices(&host, net, &mut order);
        Some((res, host, order))
    }
    fn record(&self, net: SmartNetwork, h: &str, tag: &str, o: Outcome, el: Duration, c: &str) {
        let ns = net.as_str();
        self.engine.record_for(h, net, tag, o, ms(el));
        if o == Success {
            self.engine.remember_host_for(h, net, tag);
        } else {
            self.engine.forget_host_for(h, net, tag);
        }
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
    fn on_fail(&self, net: SmartNetwork, h: &str, tag: &str, t0: Instant, e: &anyhow::Error) {
        let (el, n, cls) = (t0.elapsed(), net.as_str(), classify_error(e));
        if cls == "canceled" {
            crate::klog_debug!(
                "[Smart] '{}' {n} '{tag}' canceled {h} ({:.0}ms): {e:#}",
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
            "[Smart] '{}' {n} '{tag}' failed {h} ({:.0}ms): {e:#}",
            self.base.name,
            ms(el)
        );
        let outcome = if cls == "target" { SoftFail } else { Failure };
        self.record(net, h, tag, outcome, el, cls);
    }
    fn commit_defer(c: &DeferCtx, dial: Duration, step: Duration, err: Option<&std::io::Error>) {
        if c.4.swap(true, AcqRel) {
            return;
        }
        let (tot, (out, ok, cls)) = (
            dial + step,
            match err {
                Some(e) => {
                    c.0.forget_host_for(&c.2, Tcp, &c.3);
                    (Failure, false, classify_io_error(e))
                }
                None => {
                    c.0.remember_host_for(&c.2, Tcp, &c.3);
                    (Success, true, "")
                }
            },
        );
        c.0.record_for(&c.2, Tcp, &c.3, out, ms(tot));
        DialFeedbackStore::global().add_legacy_signal_durations(
            &c.1,
            &c.3,
            "tcp",
            "handshake",
            ok,
            step,
            tot,
            cls,
        );
    }
    fn finish_tcp(
        &self,
        mut d: DialedTcp,
        h: String,
        tag: String,
        el: Duration,
        soft: bool,
    ) -> DialedTcp {
        d.chain.push(self.base.name.clone());
        let (fb, defer) = (
            DialFeedbackStore::global(),
            d.needs_handshake_on_first_write,
        );
        let ctx = Arc::new((
            self.engine.clone(),
            self.base.name.clone(),
            h,
            tag,
            AtomicBool::new(false),
        ));
        if defer && !soft {
            fb.add_supplemental_signal(&ctx.1, &ctx.3, "tcp", "tcp", true, el, "");
        } else if !defer && !soft {
            self.record(Tcp, &ctx.2, &ctx.3, Success, el, "");
        }
        let cw = ctx.clone();
        let on_write = defer.then(|| {
            Box::new(move |err: Option<&std::io::Error>, wel: Duration| {
                if err.is_some() {
                    Self::commit_defer(&cw, el, wel, err);
                }
            }) as StreamCb
        });
        let on_byte: StreamCb = Box::new(move |err, fbel| {
            let cls = err.map(classify_io_error).unwrap_or("");
            ctx.0
                .record_first_byte_for(&ctx.2, Tcp, &ctx.3, err.is_none(), ms(fbel));
            fb.add_supplemental_signal(
                &ctx.1,
                &ctx.3,
                "tcp",
                "first-byte",
                err.is_none(),
                fbel,
                cls,
            );
            if defer && (err.is_some() || !soft) {
                Self::commit_defer(&ctx, el, fbel, err);
            }
        });
        d.stream = Box::new(FirstByteObserveStream::from_hooks(
            d.stream,
            StreamObserveHooks {
                on_first_write: on_write,
                on_first_byte: Some(on_byte),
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
        let res = base.source.resolve_cached();
        let engine = Arc::new(SmartEngine::new(
            &res.tags,
            SmartOptions::for_mode(&self.mode),
        ));
        let sel = self.sel.read().clone();
        if !sel.is_empty() && res.tag_index.contains_key(&sel) {
            engine.set_preferred(&sel);
        }
        Some(Arc::new(Self {
            base,
            mode: self.mode.clone(),
            test_url: self.test_url.clone(),
            engine,
            sel: RwLock::new(sel),
            ep: AtomicU64::new(res.epoch),
            pg: AtomicU64::new(res.provider_gen),
            prior_ms: AtomicU64::new(0),
        }))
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
    fn mark_group_touched(&self) {
        self.base.touched.store(true, Release);
    }
    fn take_group_touched(&self) -> bool {
        self.base.touched.swap(false, AcqRel)
    }
    fn relay_endpoint(&self, m: &Metadata) -> Option<(String, u16)> {
        let _g = enter_sync_group_depth()?;
        self.current_member()
            .unwrap_or_else(|| self.base.fallback.clone())
            .relay_endpoint(m)
    }
    fn select_member(&self, name: &str) -> Result<()> {
        if !self.ensure_synced(false).tag_index.contains_key(name) {
            bail!("proxy '{}' not exist in '{}'", name, self.base.name);
        }
        *self.sel.write() = name.into();
        self.engine.set_preferred(name);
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
        self.base.dial_tcp_over_via(self.pick_top(m), s, m).await
    }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        self.base.note_traffic(meta);
        run_with_group_depth(&self.base.name, async {
            let Some((res, host, order)) = self.prepare(meta, Tcp) else {
                return self.base.fallback.dial_tcp(meta).await;
            };
            let (mut err, mut soft): (_, Option<(DialedTcp, String, Duration, f64)>) = (None, None);
            for p in order.into_iter().filter_map(|i| res.members.get(i)) {
                let (tag, t0) = (p.name(), Instant::now());
                match p.dial_tcp(meta).await {
                    Err(e) => {
                        self.on_fail(Tcp, &host, tag, t0, &e);
                        err = Some(e);
                    }
                    Ok(d) => {
                        let (el, th) = (t0.elapsed(), self.engine.soft_fail_threshold_ms(tag));
                        let rtt = ms(el);
                        if th > 0.0 && rtt > th {
                            crate::klog_warn!(
                                "[Smart] '{}' TCP '{tag}' soft-fail {host} ({rtt:.0}>{th:.0}ms)",
                                self.base.name
                            );
                            self.record(Tcp, &host, tag, SoftFail, el, "soft-fail");
                            if soft.as_ref().is_none_or(|(_, _, _, b)| rtt < *b) {
                                soft = Some((d, tag.into(), el, rtt));
                            }
                            err = Some(anyhow!("smart soft-fail: {tag}"));
                            continue;
                        }
                        let mut s = self.sel.write();
                        if !s.is_empty() && *s != tag {
                            crate::klog_info!(
                                "[Smart] '{}' '{}'->'{tag}' {host} ({rtt:.0}ms)",
                                self.base.name,
                                *s
                            );
                        }
                        *s = tag.into();
                        drop(s);
                        return Ok(self.finish_tcp(d, host, tag.into(), el, false));
                    }
                }
            }
            if let Some((d, tag, el, rtt)) = soft {
                crate::klog_info!(
                    "[Smart] '{}' fallback soft-failed '{tag}' {host} ({rtt:.0}ms)",
                    self.base.name
                );
                *self.sel.write() = tag.clone();
                return Ok(self.finish_tcp(d, host, tag, el, true));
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
            let Some((res, host, order)) = self.prepare(meta, Udp) else {
                return self.base.fallback.dial_udp(meta).await;
            };
            let mut err = None;
            for p in order
                .into_iter()
                .filter_map(|i| res.members.get(i))
                .filter(|p| p.support_udp())
            {
                let (tag, t0) = (p.name(), Instant::now());
                match p.dial_udp(meta).await {
                    Err(e) => {
                        self.on_fail(Udp, &host, tag, t0, &e);
                        err = Some(e);
                    }
                    Ok(mut d) => {
                        d.chain.push(self.base.name.clone());
                        *self.sel.write() = tag.into();
                        self.record(Udp, &host, tag, Success, t0.elapsed(), "");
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
