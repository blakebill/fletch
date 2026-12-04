use crate::common::{
    stream::{BoxedStream, FirstByteObserveStream, StreamObserveHooks},
    Metadata,
};
use crate::feedback::{classify_error, classify_io_error, DialFeedbackStore};
use crate::proxy::group::{
    enter_sync_group_depth, run_with_group_depth,
    smart_engine::{Outcome, SmartEngine, SmartNetwork, SmartOptions},
    MemberSource, ResolvedMembers,
};
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, ProxyInfoJson};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use parking_lot::RwLock;
use std::sync::{atomic::{AtomicBool, AtomicU64, Ordering}, Arc, OnceLock};
use std::time::{Duration, Instant};

#[inline]
fn smart_mono_ms() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

pub struct SmartGroup {
    name: String, mode: String, test_url: String, disable_udp: bool, hidden: bool,
    icon: Option<String>, source: Arc<MemberSource>, fallback: Arc<dyn OutboundHandler>,
    engine: Arc<SmartEngine>, selected: RwLock<String>, feedback: &'static DialFeedbackStore,
    history: DelayHistory, synced_epoch: AtomicU64, synced_provider_gen: AtomicU64,
    last_prior_sync_ms: AtomicU64,
}

impl SmartGroup {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String, mode: String, test_url: String, disable_udp: bool, hidden: bool,
        icon: Option<String>, source: Arc<MemberSource>, fallback: Arc<dyn OutboundHandler>,
    ) -> Arc<Self> {
        let resolved = source.resolve_cached();
        let engine = Arc::new(SmartEngine::new(&resolved.tags, SmartOptions::for_mode(&mode)));
        Arc::new(Self {
            name, mode, test_url, disable_udp, hidden, icon, source, fallback, engine,
            selected: RwLock::new(String::new()), feedback: DialFeedbackStore::global(),
            history: DelayHistory::default(),
            synced_epoch: AtomicU64::new(resolved.epoch),
            synced_provider_gen: AtomicU64::new(resolved.provider_gen),
            last_prior_sync_ms: AtomicU64::new(0),
        })
    }

    pub fn mode(&self) -> &str { &self.mode }
    pub fn engine(&self) -> &Arc<SmartEngine> { &self.engine }

    fn ensure_synced(&self, force_priors: bool) -> Arc<ResolvedMembers> {
        let res = self.source.resolve_cached();
        let changed = self.synced_epoch.load(Ordering::Acquire) != res.epoch
            || self.synced_provider_gen.load(Ordering::Acquire) != res.provider_gen;
        if changed {
            self.engine.sync_members(&res.tags);
            self.synced_epoch.store(res.epoch, Ordering::Release);
            self.synced_provider_gen.store(res.provider_gen, Ordering::Release);
        }
        if !self.test_url.is_empty() {
            let (now, last) = (smart_mono_ms(), self.last_prior_sync_ms.load(Ordering::Relaxed));
            if force_priors || changed || last == 0 || now.saturating_sub(last) >= 500 {
                self.last_prior_sync_ms.store(now, Ordering::Relaxed);
                for p in &res.members {
                    if let Some(d) = p.last_delay(&self.test_url).filter(|&v| v > 0) {
                        self.engine.set_url_test_prior(p.name(), d);
                    }
                }
            }
        }
        res
    }

    fn update_selected(&self, tag: &str, host: &str, rtt_ms: f64) {
        let mut sel = self.selected.write();
        if !sel.is_empty() && *sel != tag {
            crate::klog_info!("[Smart] '{}' switched '{}' -> '{}' for {} ({:.0}ms)", self.name, *sel, tag, host, rtt_ms);
        }
        *sel = tag.to_string();
    }

    fn record_dial(&self, net: SmartNetwork, host: &str, tag: &str, outcome: Outcome, elapsed: Duration, cls: &str) {
        let ns = net.as_str();
        self.engine.record_for(host, net, tag, outcome, elapsed.as_secs_f64() * 1000.0);
        if outcome == Outcome::Success { self.engine.remember_host_for(host, net, tag); }
        self.feedback.add_legacy_signal(&self.name, tag, ns, ns, outcome == Outcome::Success, elapsed, cls);
    }

    fn observe_first_byte(&self, stream: BoxedStream, host: String, tag: String) -> BoxedStream {
        let (eng, grp, fb) = (self.engine.clone(), self.name.clone(), self.feedback);
        Box::new(FirstByteObserveStream::new(stream, move |err, lat| {
            eng.record_first_byte_for(&host, SmartNetwork::Tcp, &tag, err.is_none(), lat.as_secs_f64() * 1000.0);
            fb.add_supplemental_signal(&grp, &tag, "tcp", "first-byte", err.is_none(), lat, err.map(classify_io_error).unwrap_or(""));
        }))
    }

    fn wrap_deferred_tcp(&self, stream: BoxedStream, host: String, tag: String, dial_el: Duration) -> BoxedStream {
        self.feedback.add_supplemental_signal(&self.name, &tag, "tcp", "tcp", true, dial_el, "");
        let done = Arc::new(AtomicBool::new(false));
        let (ew, gw, hw, tw, dw, fb) = (
            self.engine.clone(), self.name.clone(), host.clone(), tag.clone(), done.clone(), self.feedback,
        );
        let on_first_write = Box::new(move |err: Option<&std::io::Error>, wel: Duration| {
            if let Some(io_e) = err {
                if !dw.swap(true, Ordering::AcqRel) {
                    let tot = dial_el + wel;
                    ew.record_for(&hw, SmartNetwork::Tcp, &tw, Outcome::Failure, tot.as_secs_f64() * 1000.0);
                    ew.forget_host_for(&hw, SmartNetwork::Tcp, &tw);
                    fb.add_legacy_signal_durations(&gw, &tw, "tcp", "handshake", false, wel, tot, classify_io_error(io_e));
                }
            }
        });
        let (eng, grp) = (self.engine.clone(), self.name.clone());
        let on_first_byte = Box::new(move |err: Option<&std::io::Error>, fbel: Duration| {
            let cls = err.map(classify_io_error).unwrap_or("");
            eng.record_first_byte_for(&host, SmartNetwork::Tcp, &tag, err.is_none(), fbel.as_secs_f64() * 1000.0);
            fb.add_supplemental_signal(&grp, &tag, "tcp", "first-byte", err.is_none(), fbel, cls);
            if done.swap(true, Ordering::AcqRel) { return; }
            let (tot, tot_ms) = (dial_el + fbel, (dial_el + fbel).as_secs_f64() * 1000.0);
            let (out, ok, rcls) = if err.is_some() {
                eng.forget_host_for(&host, SmartNetwork::Tcp, &tag);
                (Outcome::Failure, false, cls)
            } else {
                let th = eng.soft_fail_threshold_ms(&tag);
                if th > 0.0 && tot_ms > th { (Outcome::SoftFail, false, "soft-fail") }
                else { eng.remember_host_for(&host, SmartNetwork::Tcp, &tag); (Outcome::Success, true, "") }
            };
            eng.record_for(&host, SmartNetwork::Tcp, &tag, out, tot_ms);
            fb.add_legacy_signal_durations(&grp, &tag, "tcp", "handshake", ok, fbel, tot, rcls);
        });
        Box::new(FirstByteObserveStream::from_hooks(stream, StreamObserveHooks {
            on_first_write: Some(on_first_write),
            on_first_byte: Some(on_first_byte),
        }))
    }
}

#[async_trait]
impl OutboundHandler for SmartGroup {
    fn name(&self) -> &str { &self.name }
    fn proto_type(&self) -> &str { "Smart" }
    fn delay_history(&self) -> Option<&DelayHistory> { Some(&self.history) }
    fn members(&self) -> Option<Vec<String>> { Some(self.source.resolve_cached().tags.as_ref().clone()) }
    fn sync_dynamic_members(&self) { self.source.invalidate(); let _ = self.ensure_synced(true); }

    fn support_udp(&self) -> bool {
        if self.disable_udp { return false; }
        let Some(_g) = enter_sync_group_depth() else { return false };
        let res = self.ensure_synced(false);
        if res.members.is_empty() { self.fallback.support_udp() } else { res.members.iter().any(|p| p.support_udp()) }
    }

    fn select_member(&self, name: &str) -> Result<()> {
        if !self.ensure_synced(false).tag_index.contains_key(name) {
            bail!("proxy '{}' not exist in smart group '{}'", name, self.name);
        }
        *self.selected.write() = name.to_string();
        self.engine.set_preferred(name);
        Ok(())
    }

    fn current_selected(&self) -> Option<String> {
        let res = self.source.resolve_cached();
        let cur = self.selected.read().clone();
        if !cur.is_empty() && res.tag_index.contains_key(&cur) { return Some(cur); }
        Some(res.tags.first().cloned().unwrap_or_else(|| self.fallback.name().to_string()))
    }

    fn last_delay(&self, test_url: &str) -> Option<u16> {
        enter_sync_group_depth().and_then(|_| {
            let res = self.source.resolve_cached();
            let cur = self.selected.read().clone();
            res.tag_index.get(&cur).map(|&i| &res.members[i]).or_else(|| res.members.first())
                .and_then(|p| p.last_delay(test_url))
        }).or_else(|| self.history.last_delay(test_url))
    }

    fn relay_endpoint(&self, meta: &Metadata) -> Option<(String, u16)> {
        let _g = enter_sync_group_depth()?;
        let res = self.source.resolve_cached();
        let cur = self.selected.read().clone();
        res.tag_index.get(&cur).map(|&i| &res.members[i]).or_else(|| res.members.first())
            .cloned().unwrap_or_else(|| self.fallback.clone()).relay_endpoint(meta)
    }

    fn info_json(&self) -> ProxyInfoJson {
        ProxyInfoJson {
            name: self.name.clone(), proto_type: "Smart".into(), udp: self.support_udp(), alive: true,
            history: Vec::new(), now: self.current_selected(), all: self.members(),
            hidden: self.hidden.then_some(true), icon: self.icon.clone(),
        }
    }

    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async {
            let res = self.ensure_synced(false);
            if res.members.is_empty() { return self.fallback.dial_tcp_over(stream, meta).await; }
            let chosen = self.engine.select_for(&meta.host_key(), SmartNetwork::Tcp).into_iter()
                .find_map(|c| res.tag_index.get(&c.tag).map(|&i| res.members[i].clone()))
                .unwrap_or_else(|| res.members[0].clone());
            let mut d = chosen.dial_tcp_over(stream, meta).await?;
            d.chain.push(self.name.clone());
            Ok(d)
        }).await
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async {
            let res = self.ensure_synced(false);
            if res.members.is_empty() { return self.fallback.dial_tcp(meta).await; }
            let host = meta.host_key();
            let (mut last_err, mut soft_fb): (_, Option<(DialedTcp, String, f64)>) = (None, None);
            for cand in self.engine.select_for(&host, SmartNetwork::Tcp) {
                let Some(&idx) = res.tag_index.get(&cand.tag) else { continue };
                let start = Instant::now();
                match res.members[idx].dial_tcp(meta).await {
                    Err(err) => {
                        let el = start.elapsed();
                        crate::klog_warn!("[Smart] '{}' TCP candidate '{}' failed for {} ({:.0}ms): {err:#}", self.name, cand.tag, host, el.as_secs_f64() * 1000.0);
                        self.record_dial(SmartNetwork::Tcp, &host, &cand.tag, Outcome::Failure, el, classify_error(&err));
                        last_err = Some(err);
                    }
                    Ok(mut d) => {
                        let el = start.elapsed();
                        let rtt_ms = el.as_secs_f64() * 1000.0;
                        let th = self.engine.soft_fail_threshold_ms(&cand.tag);
                        if th > 0.0 && rtt_ms > th {
                            crate::klog_warn!("[Smart] '{}' TCP candidate '{}' soft-fail for {} ({:.0}ms > {:.0}ms)", self.name, cand.tag, host, rtt_ms, th);
                            self.record_dial(SmartNetwork::Tcp, &host, &cand.tag, Outcome::SoftFail, el, "soft-fail");
                            if soft_fb.as_ref().is_none_or(|(_, _, b)| rtt_ms < *b) { soft_fb = Some((d, cand.tag.clone(), rtt_ms)); }
                            last_err = Some(anyhow!("smart soft-fail: {}", cand.tag));
                            continue;
                        }
                        d.chain.push(self.name.clone());
                        self.update_selected(&cand.tag, &host, rtt_ms);
                        if d.needs_handshake_on_first_write {
                            d.stream = self.wrap_deferred_tcp(d.stream, host, cand.tag, el);
                            d.needs_handshake_on_first_write = false;
                        } else {
                            self.record_dial(SmartNetwork::Tcp, &host, &cand.tag, Outcome::Success, el, "");
                            d.stream = self.observe_first_byte(d.stream, host, cand.tag);
                        }
                        return Ok(d);
                    }
                }
            }
            if let Some((mut d, tag, rtt_ms)) = soft_fb {
                crate::klog_info!("[Smart] '{}' falling back to soft-failed candidate '{}' for {} ({:.0}ms)", self.name, tag, host, rtt_ms);
                d.chain.push(self.name.clone());
                *self.selected.write() = tag.clone();
                d.stream = self.observe_first_byte(d.stream, host, tag);
                d.needs_handshake_on_first_write = false;
                return Ok(d);
            }
            match last_err { Some(e) => Err(e), None => self.fallback.dial_tcp(meta).await }
        }).await
    }

    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        if self.disable_udp { bail!("UDP disabled on smart group '{}'", self.name); }
        run_with_group_depth(&self.name, async {
            let res = self.ensure_synced(false);
            if res.members.is_empty() { return self.fallback.dial_udp(meta).await; }
            let (host, mut last_err) = (meta.host_key(), None);
            for cand in self.engine.select_for(&host, SmartNetwork::Udp) {
                let Some(&idx) = res.tag_index.get(&cand.tag) else { continue };
                if !res.members[idx].support_udp() { continue; }
                let start = Instant::now();
                match res.members[idx].dial_udp(meta).await {
                    Err(err) => {
                        let el = start.elapsed();
                        crate::klog_warn!("[Smart] '{}' UDP candidate '{}' failed for {} ({:.0}ms): {err:#}", self.name, cand.tag, host, el.as_secs_f64() * 1000.0);
                        self.record_dial(SmartNetwork::Udp, &host, &cand.tag, Outcome::Failure, el, classify_error(&err));
                        last_err = Some(err);
                    }
                    Ok(mut d) => {
                        d.chain.push(self.name.clone());
                        self.record_dial(SmartNetwork::Udp, &host, &cand.tag, Outcome::Success, start.elapsed(), "");
                        *self.selected.write() = cand.tag;
                        return Ok(d);
                    }
                }
            }
            match last_err { Some(e) => Err(e), None => self.fallback.dial_udp(meta).await }
        }).await
    }
}
