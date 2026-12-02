use crate::common::stream::{BoxedStream, FirstByteObserveStream, FirstWriteCallbackStream};
use crate::common::Metadata;
use crate::feedback::{classify_error, classify_io_error, DialFeedbackStore};
use crate::proxy::group::smart_engine::{Outcome, SmartEngine, SmartNetwork, SmartOptions};
use crate::proxy::group::{enter_sync_group_depth, run_with_group_depth, MemberSource};
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, ProxyInfoJson};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use parking_lot::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct SmartGroup {
    name: String,
    mode: String,
    test_url: String,
    disable_udp: bool,
    hidden: bool,
    icon: Option<String>,
    source: Arc<MemberSource>,
    fallback: Arc<dyn OutboundHandler>,
    engine: Arc<SmartEngine>,
    selected: RwLock<String>,
    feedback: &'static DialFeedbackStore,
    history: DelayHistory,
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
        fallback: Arc<dyn OutboundHandler>,
    ) -> Arc<Self> {
        let initial_tags: Vec<String> = source.resolve().into_iter().map(|p| p.name().to_string()).collect();
        let engine = Arc::new(SmartEngine::new(&initial_tags, SmartOptions::for_mode(&mode)));
        Arc::new(Self {
            name,
            mode,
            test_url,
            disable_udp,
            hidden,
            icon,
            source,
            fallback,
            engine,
            selected: RwLock::new(String::new()),
            feedback: DialFeedbackStore::global(),
            history: DelayHistory::default(),
        })
    }

    pub fn mode(&self) -> &str {
        &self.mode
    }

    pub fn engine(&self) -> &Arc<SmartEngine> {
        &self.engine
    }

    fn sync_and_refresh(&self) -> Vec<Arc<dyn OutboundHandler>> {
        let proxies = self.source.resolve();
        let tags: Vec<String> = proxies.iter().map(|p| p.name().to_string()).collect();
        self.engine.sync_members(&tags);
        if !self.test_url.is_empty() {
            for p in &proxies {
                if let Some(d) = p.last_delay(&self.test_url) {
                    if d > 0 {
                        self.engine.set_url_test_prior(p.name(), d);
                    }
                }
            }
        }
        proxies
    }

    fn observe_first_byte(
        &self,
        stream: BoxedStream,
        host: String,
        tag: String,
    ) -> BoxedStream {
        let eng = self.engine.clone();
        let grp = self.name.clone();
        let fb = self.feedback;
        Box::new(FirstByteObserveStream::new(stream, move |err, latency| {
            eng.record_first_byte_for(
                &host,
                SmartNetwork::Tcp,
                &tag,
                err.is_none(),
                latency.as_secs_f64() * 1000.0,
            );
            let err_cls = err.map(classify_io_error).unwrap_or("");
            fb.add_supplemental_signal(
                &grp,
                &tag,
                "tcp",
                "first-byte",
                err.is_none(),
                latency,
                err_cls,
            );
        }))
    }
}

#[async_trait]
impl OutboundHandler for SmartGroup {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "Smart"
    }

    fn support_udp(&self) -> bool {
        if self.disable_udp {
            return false;
        }
        let Some(_g) = enter_sync_group_depth() else {
            return false;
        };
        let proxies = self.sync_and_refresh();
        if proxies.is_empty() {
            return self.fallback.support_udp();
        }
        proxies.iter().any(|p| p.support_udp())
    }

    fn select_member(&self, name: &str) -> Result<()> {
        let proxies = self.sync_and_refresh();
        if !proxies.iter().any(|p| p.name() == name) {
            bail!("proxy '{}' not exist in smart group '{}'", name, self.name);
        }
        *self.selected.write() = name.to_string();
        self.engine.set_preferred(name);
        Ok(())
    }

    fn current_selected(&self) -> Option<String> {
        let proxies = self.source.resolve();
        let cur = self.selected.read().clone();
        if !cur.is_empty() && proxies.iter().any(|p| p.name() == cur) {
            return Some(cur);
        }
        proxies
            .first()
            .map(|p| p.name().to_string())
            .or_else(|| Some(self.fallback.name().to_string()))
    }

    fn members(&self) -> Option<Vec<String>> {
        Some(
            self.source
                .resolve()
                .into_iter()
                .map(|p| p.name().to_string())
                .collect(),
        )
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    fn last_delay(&self, test_url: &str) -> Option<u16> {
        if let Some(_g) = enter_sync_group_depth() {
            let proxies = self.source.resolve();
            let cur = self.selected.read().clone();
            if let Some(p) = proxies.iter().find(|p| p.name() == cur).or_else(|| proxies.first()) {
                if let Some(d) = p.last_delay(test_url) {
                    return Some(d);
                }
            }
        }
        self.history.last_delay(test_url)
    }

    fn relay_endpoint(&self, meta: &Metadata) -> Option<(String, u16)> {
        let _g = enter_sync_group_depth()?;
        let proxies = self.source.resolve();
        let cur = self.selected.read().clone();
        let chosen = proxies
            .iter()
            .find(|p| p.name() == cur)
            .or_else(|| proxies.first())
            .cloned()
            .unwrap_or_else(|| self.fallback.clone());
        chosen.relay_endpoint(meta)
    }

    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async {
            let proxies = self.sync_and_refresh();
            if proxies.is_empty() {
                return self.fallback.dial_tcp_over(stream, meta).await;
            }
            let host = meta.host_key();
            let candidates = self.engine.select_for(&host, SmartNetwork::Tcp);
            let chosen = candidates
                .into_iter()
                .find_map(|c| proxies.iter().find(|p| p.name() == c.tag).cloned())
                .unwrap_or_else(|| proxies[0].clone());
            let mut res = chosen.dial_tcp_over(stream, meta).await?;
            res.chain.push(self.name.clone());
            Ok(res)
        })
        .await
    }

    fn sync_dynamic_members(&self) {
        let _ = self.sync_and_refresh();
    }

    fn info_json(&self) -> ProxyInfoJson {
        let all = self.members().unwrap_or_default();
        ProxyInfoJson {
            name: self.name.clone(),
            proto_type: "Smart".to_string(),
            udp: self.support_udp(),
            alive: true,
            history: Vec::new(),
            now: self.current_selected(),
            all: Some(all),
            hidden: if self.hidden { Some(true) } else { None },
            icon: self.icon.clone(),
        }
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async {
            let proxies = self.sync_and_refresh();
            if proxies.is_empty() {
                return self.fallback.dial_tcp(meta).await;
            }
            let host = meta.host_key();
            let candidates = self.engine.select_for(&host, SmartNetwork::Tcp);
            let mut last_err: Option<anyhow::Error> = None;
            // Retain the fastest soft-failed dialed connection so we never drop the only working
            // connection if every remaining candidate also fails or soft-fails.
            let mut soft_fallback: Option<(DialedTcp, String, Duration, f64)> = None;

            for cand in candidates {
                let Some(proxy) = proxies.iter().find(|p| p.name() == cand.tag) else {
                    continue;
                };
                let start = Instant::now();
                match proxy.dial_tcp(meta).await {
                    Err(err) => {
                        let elapsed = start.elapsed();
                        let rtt_ms = elapsed.as_secs_f64() * 1000.0;
                        crate::klog_warn!(
                            "[Smart] '{}' TCP candidate '{}' failed for {} ({:.0}ms): {err:#}",
                            self.name,
                            cand.tag,
                            host,
                            rtt_ms
                        );
                        self.engine.record_for(
                            &host,
                            SmartNetwork::Tcp,
                            &cand.tag,
                            Outcome::Failure,
                            rtt_ms,
                        );
                        self.feedback.add_legacy_signal(
                            &self.name,
                            &cand.tag,
                            "tcp",
                            "tcp",
                            false,
                            elapsed,
                            classify_error(&err),
                        );
                        last_err = Some(err);
                    }
                    Ok(mut dialed) => {
                        let elapsed = start.elapsed();
                        let rtt_ms = elapsed.as_secs_f64() * 1000.0;
                        let threshold = self.engine.soft_fail_threshold_ms(&cand.tag);
                        if threshold > 0.0 && rtt_ms > threshold {
                            crate::klog_warn!(
                                "[Smart] '{}' TCP candidate '{}' soft-fail for {} ({:.0}ms > {:.0}ms)",
                                self.name,
                                cand.tag,
                                host,
                                rtt_ms,
                                threshold
                            );
                            self.engine.record_for(
                                &host,
                                SmartNetwork::Tcp,
                                &cand.tag,
                                Outcome::SoftFail,
                                rtt_ms,
                            );
                            self.feedback.add_legacy_signal(
                                &self.name,
                                &cand.tag,
                                "tcp",
                                "tcp",
                                false,
                                elapsed,
                                "soft-fail",
                            );
                            if soft_fallback
                                .as_ref()
                                .map(|(_, _, _, best_ms)| rtt_ms < *best_ms)
                                .unwrap_or(true)
                            {
                                soft_fallback = Some((dialed, cand.tag.clone(), elapsed, rtt_ms));
                            }
                            last_err = Some(anyhow!("smart soft-fail: {}", cand.tag));
                            continue;
                        }

                        dialed.chain.push(self.name.clone());
                        let tag = cand.tag.clone();

                        if dialed.needs_handshake_on_first_write {
                            self.feedback.add_supplemental_signal(
                                &self.name,
                                &tag,
                                "tcp",
                                "tcp",
                                true,
                                elapsed,
                                "",
                            );
                            // Defer `Outcome::Success` and `remember_host_for` until the first response byte
                            // proves the proxy accepted authentication, preventing broken VLESS/Trojan/SS
                            // credentials from being sticky-locked on local buffer writes.
                            let handshake_done = Arc::new(AtomicBool::new(false));
                            let eng_w = self.engine.clone();
                            let fb_w = self.feedback;
                            let grp_w = self.name.clone();
                            let host_w = host.clone();
                            let tag_w = tag.clone();
                            let done_w = handshake_done.clone();
                            let dial_elapsed = elapsed;
                            let wrapped = FirstWriteCallbackStream::new(
                                dialed.stream,
                                move |err, write_elapsed| {
                                    if let Some(io_err) = err {
                                        if !done_w.swap(true, Ordering::AcqRel) {
                                            let total_elapsed = dial_elapsed + write_elapsed;
                                            let total_ms = total_elapsed.as_secs_f64() * 1000.0;
                                            eng_w.record_for(
                                                &host_w,
                                                SmartNetwork::Tcp,
                                                &tag_w,
                                                Outcome::Failure,
                                                total_ms,
                                            );
                                            eng_w.forget_host_for(
                                                &host_w,
                                                SmartNetwork::Tcp,
                                                &tag_w,
                                            );
                                            fb_w.add_legacy_signal_durations(
                                                &grp_w,
                                                &tag_w,
                                                "tcp",
                                                "handshake",
                                                false,
                                                write_elapsed,
                                                total_elapsed,
                                                classify_io_error(io_err),
                                            );
                                        }
                                    }
                                },
                            );
                            {
                                let mut sel = self.selected.write();
                                if !sel.is_empty() && *sel != tag {
                                    crate::klog_info!(
                                        "[Smart] '{}' switched '{}' -> '{}' for {} ({:.0}ms)",
                                        self.name,
                                        *sel,
                                        tag,
                                        host,
                                        rtt_ms
                                    );
                                }
                                *sel = tag.clone();
                            }
                            let eng_fb = self.engine.clone();
                            let fb_fb = self.feedback;
                            let grp_fb = self.name.clone();
                            let host_fb = host;
                            let tag_fb = tag;
                            dialed.stream = Box::new(FirstByteObserveStream::new(
                                Box::new(wrapped),
                                move |err, first_byte_elapsed| {
                                    let fb_ms = first_byte_elapsed.as_secs_f64() * 1000.0;
                                    eng_fb.record_first_byte_for(
                                        &host_fb,
                                        SmartNetwork::Tcp,
                                        &tag_fb,
                                        err.is_none(),
                                        fb_ms,
                                    );
                                    let err_cls = err.map(classify_io_error).unwrap_or("");
                                    fb_fb.add_supplemental_signal(
                                        &grp_fb,
                                        &tag_fb,
                                        "tcp",
                                        "first-byte",
                                        err.is_none(),
                                        first_byte_elapsed,
                                        err_cls,
                                    );
                                    if handshake_done.swap(true, Ordering::AcqRel) {
                                        return;
                                    }
                                    let total_elapsed = dial_elapsed + first_byte_elapsed;
                                    let total_ms = total_elapsed.as_secs_f64() * 1000.0;
                                    if let Some(io_err) = err {
                                        eng_fb.record_for(
                                            &host_fb,
                                            SmartNetwork::Tcp,
                                            &tag_fb,
                                            Outcome::Failure,
                                            total_ms,
                                        );
                                        eng_fb.forget_host_for(
                                            &host_fb,
                                            SmartNetwork::Tcp,
                                            &tag_fb,
                                        );
                                        fb_fb.add_legacy_signal_durations(
                                            &grp_fb,
                                            &tag_fb,
                                            "tcp",
                                            "handshake",
                                            false,
                                            first_byte_elapsed,
                                            total_elapsed,
                                            classify_io_error(io_err),
                                        );
                                        return;
                                    }
                                    let th = eng_fb.soft_fail_threshold_ms(&tag_fb);
                                    if th > 0.0 && total_ms > th {
                                        eng_fb.record_for(
                                            &host_fb,
                                            SmartNetwork::Tcp,
                                            &tag_fb,
                                            Outcome::SoftFail,
                                            total_ms,
                                        );
                                        fb_fb.add_legacy_signal_durations(
                                            &grp_fb,
                                            &tag_fb,
                                            "tcp",
                                            "handshake",
                                            false,
                                            first_byte_elapsed,
                                            total_elapsed,
                                            "soft-fail",
                                        );
                                        return;
                                    }
                                    eng_fb.record_for(
                                        &host_fb,
                                        SmartNetwork::Tcp,
                                        &tag_fb,
                                        Outcome::Success,
                                        total_ms,
                                    );
                                    eng_fb.remember_host_for(
                                        &host_fb,
                                        SmartNetwork::Tcp,
                                        &tag_fb,
                                    );
                                    fb_fb.add_legacy_signal_durations(
                                        &grp_fb,
                                        &tag_fb,
                                        "tcp",
                                        "handshake",
                                        true,
                                        first_byte_elapsed,
                                        total_elapsed,
                                        "",
                                    );
                                },
                            ));
                            dialed.needs_handshake_on_first_write = false;
                            return Ok(dialed);
                        }

                        self.engine.record_for(
                            &host,
                            SmartNetwork::Tcp,
                            &tag,
                            Outcome::Success,
                            rtt_ms,
                        );
                        self.engine.remember_host_for(&host, SmartNetwork::Tcp, &tag);
                        self.feedback.add_legacy_signal(
                            &self.name,
                            &tag,
                            "tcp",
                            "tcp",
                            true,
                            elapsed,
                            "",
                        );
                        {
                            let mut sel = self.selected.write();
                            if !sel.is_empty() && *sel != tag {
                                crate::klog_info!(
                                    "[Smart] '{}' switched '{}' -> '{}' for {} ({:.0}ms)",
                                    self.name,
                                    *sel,
                                    tag,
                                    host,
                                    rtt_ms
                                );
                            }
                            *sel = tag.clone();
                        }
                        dialed.stream = self.observe_first_byte(dialed.stream, host, tag);
                        return Ok(dialed);
                    }
                }
            }

            if let Some((mut dialed, tag, _elapsed, rtt_ms)) = soft_fallback {
                crate::klog_info!(
                    "[Smart] '{}' falling back to soft-failed candidate '{}' for {} ({:.0}ms)",
                    self.name,
                    tag,
                    host,
                    rtt_ms
                );
                dialed.chain.push(self.name.clone());
                *self.selected.write() = tag.clone();
                dialed.stream = self.observe_first_byte(dialed.stream, host, tag);
                dialed.needs_handshake_on_first_write = false;
                return Ok(dialed);
            }

            if let Some(err) = last_err {
                Err(err)
            } else {
                self.fallback.dial_tcp(meta).await
            }
        })
        .await
    }

    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        if self.disable_udp {
            bail!("UDP disabled on smart group '{}'", self.name);
        }
        run_with_group_depth(&self.name, async {
            let proxies = self.sync_and_refresh();
            if proxies.is_empty() {
                return self.fallback.dial_udp(meta).await;
            }
            let host = meta.host_key();
            let candidates = self.engine.select_for(&host, SmartNetwork::Udp);
            let mut last_err: Option<anyhow::Error> = None;

            for cand in candidates {
                let Some(proxy) = proxies.iter().find(|p| p.name() == cand.tag) else {
                    continue;
                };
                if !proxy.support_udp() {
                    continue;
                }
                let start = Instant::now();
                match proxy.dial_udp(meta).await {
                    Err(err) => {
                        let elapsed = start.elapsed();
                        crate::klog_warn!(
                            "[Smart] '{}' UDP candidate '{}' failed for {} ({:.0}ms): {err:#}",
                            self.name,
                            cand.tag,
                            host,
                            elapsed.as_secs_f64() * 1000.0
                        );
                        self.engine.record_for(
                            &host,
                            SmartNetwork::Udp,
                            &cand.tag,
                            Outcome::Failure,
                            elapsed.as_secs_f64() * 1000.0,
                        );
                        self.feedback.add_legacy_signal(
                            &self.name,
                            &cand.tag,
                            "udp",
                            "udp",
                            false,
                            elapsed,
                            classify_error(&err),
                        );
                        last_err = Some(err);
                    }
                    Ok(mut dialed) => {
                        let elapsed = start.elapsed();
                        dialed.chain.push(self.name.clone());
                        self.engine.record_for(
                            &host,
                            SmartNetwork::Udp,
                            &cand.tag,
                            Outcome::Success,
                            elapsed.as_secs_f64() * 1000.0,
                        );
                        self.engine
                            .remember_host_for(&host, SmartNetwork::Udp, &cand.tag);
                        self.feedback.add_legacy_signal(
                            &self.name,
                            &cand.tag,
                            "udp",
                            "udp",
                            true,
                            elapsed,
                            "",
                        );
                        *self.selected.write() = cand.tag;
                        return Ok(dialed);
                    }
                }
            }

            if let Some(err) = last_err {
                Err(err)
            } else {
                self.fallback.dial_udp(meta).await
            }
        })
        .await
    }
}

#[allow(dead_code)]
fn _keep_duration_import(_: Duration) {}
