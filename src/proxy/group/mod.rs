pub mod smart;
pub mod smart_engine;

use crate::common::stream::BoxedStream;
use crate::common::{Metadata, Network, TargetAddr};
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, ProxyInfoJson};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use parking_lot::RwLock;
use regex::Regex;
use std::cell::Cell;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

pub(crate) const MAX_GROUP_RECURSION_DEPTH: usize = 16;

thread_local! {
    static SYNC_GROUP_DEPTH: Cell<usize> = const { Cell::new(0) };
}

pub(crate) struct SyncDepthGuard;

impl Drop for SyncDepthGuard {
    fn drop(&mut self) {
        SYNC_GROUP_DEPTH.with(|c| c.set(c.get().saturating_sub(1)));
    }
}

pub(crate) fn enter_sync_group_depth() -> Option<SyncDepthGuard> {
    SYNC_GROUP_DEPTH.with(|c| {
        let d = c.get();
        if d >= MAX_GROUP_RECURSION_DEPTH {
            None
        } else {
            c.set(d + 1);
            Some(SyncDepthGuard)
        }
    })
}

tokio::task_local! {
    static ASYNC_GROUP_DEPTH: AtomicUsize;
}

struct AsyncDepthGuard;

impl Drop for AsyncDepthGuard {
    fn drop(&mut self) {
        let _ = ASYNC_GROUP_DEPTH.try_with(|c| {
            let cur = c.load(Ordering::Relaxed);
            if cur > 0 {
                c.store(cur - 1, Ordering::Relaxed);
            }
        });
    }
}

pub(crate) async fn run_with_group_depth<F, T>(group_name: &str, fut: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    match ASYNC_GROUP_DEPTH.try_with(|c| c.load(Ordering::Relaxed)) {
        Ok(depth) => {
            if depth >= MAX_GROUP_RECURSION_DEPTH {
                bail!("proxy group cycle or max nesting depth exceeded at '{group_name}'");
            }
            let _ = ASYNC_GROUP_DEPTH.try_with(|c| c.fetch_add(1, Ordering::Relaxed));
            let _guard = AsyncDepthGuard;
            fut.await
        }
        Err(_) => ASYNC_GROUP_DEPTH.scope(AtomicUsize::new(1), fut).await,
    }
}

pub trait DynamicProviderLookup: Send + Sync {
    fn provider_proxies(&self, name: &str) -> Vec<Arc<dyn OutboundHandler>>;
    fn all_provider_proxies(&self) -> Vec<Arc<dyn OutboundHandler>>;
}

/// Resolves static + provider members for any policy group (honoring `filter`, `exclude-filter`, `exclude-type`).
pub struct MemberSource {
    static_names: Vec<String>,
    use_providers: Vec<String>,
    include_all_proxies: bool,
    include_all_providers: bool,
    all_static_proxy_names: Vec<String>,
    filter: Option<Regex>,
    exclude_filter: Option<Regex>,
    exclude_types: Vec<String>,
    registry: Arc<RwLock<HashMap<String, Arc<dyn OutboundHandler>>>>,
    providers: Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
}

impl MemberSource {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        static_names: Vec<String>,
        use_providers: Vec<String>,
        include_all_proxies: bool,
        include_all_providers: bool,
        all_static_proxy_names: Vec<String>,
        filter: Option<Regex>,
        exclude_filter: Option<Regex>,
        exclude_type: Option<&str>,
        registry: Arc<RwLock<HashMap<String, Arc<dyn OutboundHandler>>>>,
        providers: Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    ) -> Arc<Self> {
        let exclude_types = exclude_type
            .unwrap_or("")
            .split('|')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        Arc::new(Self {
            static_names,
            use_providers,
            include_all_proxies,
            include_all_providers,
            all_static_proxy_names,
            filter,
            exclude_filter,
            exclude_types,
            registry,
            providers,
        })
    }

    pub fn resolve(&self) -> Vec<Arc<dyn OutboundHandler>> {
        let mut out = Vec::new();
        let reg = self.registry.read();
        for name in &self.static_names {
            if let Some(p) = reg.get(name) {
                out.push(p.clone());
            }
        }
        if self.include_all_proxies {
            for name in &self.all_static_proxy_names {
                if let Some(p) = reg.get(name) {
                    if self.matches_filters(p.as_ref())
                        && !out.iter().any(|x| x.name() == p.name())
                    {
                        out.push(p.clone());
                    }
                }
            }
        }
        drop(reg);

        if let Some(prov) = self.providers.read().as_ref() {
            if self.include_all_providers {
                for p in prov.all_provider_proxies() {
                    if self.matches_filters(p.as_ref())
                        && !out.iter().any(|x| x.name() == p.name())
                    {
                        out.push(p);
                    }
                }
            } else {
                for pname in &self.use_providers {
                    for p in prov.provider_proxies(pname) {
                        if self.matches_filters(p.as_ref())
                            && !out.iter().any(|x| x.name() == p.name())
                        {
                            out.push(p);
                        }
                    }
                }
            }
        }
        out
    }

    fn matches_filters(&self, p: &dyn OutboundHandler) -> bool {
        let name = p.name();
        if let Some(ref re) = self.filter {
            if !re.is_match(name) {
                return false;
            }
        }
        if let Some(ref re) = self.exclude_filter {
            if re.is_match(name) {
                return false;
            }
        }
        if !self.exclude_types.is_empty() {
            let pt = p.proto_type().to_ascii_lowercase();
            if self.exclude_types.iter().any(|ex| ex == &pt) {
                return false;
            }
        }
        true
    }
}

// ==================== Selector ====================

pub struct SelectorGroup {
    name: String,
    disable_udp: bool,
    hidden: bool,
    icon: Option<String>,
    source: Arc<MemberSource>,
    fallback: Arc<dyn OutboundHandler>,
    selected: RwLock<String>,
    history: DelayHistory,
}

impl SelectorGroup {
    pub fn new(
        name: String,
        disable_udp: bool,
        hidden: bool,
        icon: Option<String>,
        source: Arc<MemberSource>,
        fallback: Arc<dyn OutboundHandler>,
    ) -> Arc<Self> {
        // Initialize lazily so forward-referenced child groups / providers resolve on first use
        // instead of locking onto fallback (`DIRECT`) during construction.
        Arc::new(Self {
            name,
            disable_udp,
            hidden,
            icon,
            source,
            fallback,
            selected: RwLock::new(String::new()),
            history: DelayHistory::default(),
        })
    }

    fn current_proxy(&self) -> Arc<dyn OutboundHandler> {
        let proxies = self.source.resolve();
        if proxies.is_empty() {
            return self.fallback.clone();
        }
        let sel = self.selected.read().clone();
        if let Some(p) = proxies.iter().find(|p| p.name() == sel) {
            return p.clone();
        }
        let first = proxies[0].clone();
        *self.selected.write() = first.name().to_string();
        first
    }
}

#[async_trait]
impl OutboundHandler for SelectorGroup {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "Selector"
    }

    fn support_udp(&self) -> bool {
        if self.disable_udp {
            return false;
        }
        let Some(_g) = enter_sync_group_depth() else {
            return false;
        };
        self.current_proxy().support_udp()
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    fn last_delay(&self, test_url: &str) -> Option<u16> {
        if let Some(_g) = enter_sync_group_depth() {
            if let Some(d) = self.current_proxy().last_delay(test_url) {
                return Some(d);
            }
        }
        self.history.last_delay(test_url)
    }

    fn relay_endpoint(&self, meta: &Metadata) -> Option<(String, u16)> {
        let _g = enter_sync_group_depth()?;
        self.current_proxy().relay_endpoint(meta)
    }

    fn select_member(&self, name: &str) -> Result<()> {
        let proxies = self.source.resolve();
        if !proxies.iter().any(|p| p.name() == name) {
            bail!("proxy '{}' not exist in selector '{}'", name, self.name);
        }
        *self.selected.write() = name.to_string();
        Ok(())
    }

    fn current_selected(&self) -> Option<String> {
        Some(self.current_proxy().name().to_string())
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

    fn info_json(&self) -> ProxyInfoJson {
        let proxies = self.source.resolve();
        let now = self.current_selected();
        let all = proxies.into_iter().map(|p| p.name().to_string()).collect();
        ProxyInfoJson {
            name: self.name.clone(),
            proto_type: "Selector".to_string(),
            udp: self.support_udp(),
            alive: true,
            history: self.history.history_snapshot(),
            now,
            all: Some(all),
            hidden: if self.hidden { Some(true) } else { None },
            icon: self.icon.clone(),
        }
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async {
            let p = self.current_proxy();
            let mut res = p.dial_tcp(meta).await?;
            res.chain.push(self.name.clone());
            Ok(res)
        })
        .await
    }

    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async {
            let p = self.current_proxy();
            let mut res = p.dial_tcp_over(stream, meta).await?;
            res.chain.push(self.name.clone());
            Ok(res)
        })
        .await
    }

    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        if self.disable_udp {
            bail!("UDP disabled on selector '{}'", self.name);
        }
        run_with_group_depth(&self.name, async {
            let p = self.current_proxy();
            let mut res = p.dial_udp(meta).await?;
            res.chain.push(self.name.clone());
            Ok(res)
        })
        .await
    }
}

// ==================== URLTest ====================

pub struct UrlTestGroup {
    name: String,
    test_url: String,
    tolerance: u16,
    disable_udp: bool,
    hidden: bool,
    icon: Option<String>,
    source: Arc<MemberSource>,
    fallback: Arc<dyn OutboundHandler>,
    current: RwLock<String>,
    history: DelayHistory,
}

impl UrlTestGroup {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        test_url: String,
        tolerance: u16,
        disable_udp: bool,
        hidden: bool,
        icon: Option<String>,
        source: Arc<MemberSource>,
        fallback: Arc<dyn OutboundHandler>,
    ) -> Arc<Self> {
        Arc::new(Self {
            name,
            test_url,
            tolerance,
            disable_udp,
            hidden,
            icon,
            source,
            fallback,
            current: RwLock::new(String::new()),
            history: DelayHistory::default(),
        })
    }

    fn pick_best(&self) -> Arc<dyn OutboundHandler> {
        self.pick_best_for(false)
    }

    fn pick_best_for(&self, require_udp: bool) -> Arc<dyn OutboundHandler> {
        let mut proxies = self.source.resolve();
        if require_udp {
            proxies.retain(|p| p.support_udp());
        }
        if proxies.is_empty() {
            return self.fallback.clone();
        }
        let cur_name = self.current.read().clone();
        let mut best: Option<(Arc<dyn OutboundHandler>, u16)> = None;
        let mut cur_entry: Option<(Arc<dyn OutboundHandler>, Option<u16>)> = None;

        for p in &proxies {
            let d = p.last_delay(&self.test_url).filter(|&v| v > 0);
            if p.name() == cur_name {
                cur_entry = Some((p.clone(), d));
            }
            if let Some(delay) = d {
                if best.as_ref().map(|(_, bd)| delay < *bd).unwrap_or(true) {
                    best = Some((p.clone(), delay));
                }
            }
        }

        if let Some((best_p, best_d)) = best {
            if let Some((cur_p, Some(cur_d))) = cur_entry {
                if cur_d <= best_d.saturating_add(self.tolerance) {
                    return cur_p;
                }
            }
            if !require_udp {
                *self.current.write() = best_p.name().to_string();
            }
            return best_p;
        }
        if let Some((cur_p, _)) = cur_entry {
            return cur_p;
        }
        let first = proxies[0].clone();
        if !require_udp {
            *self.current.write() = first.name().to_string();
        }
        first
    }
}

#[async_trait]
impl OutboundHandler for UrlTestGroup {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "URLTest"
    }

    fn support_udp(&self) -> bool {
        if self.disable_udp {
            return false;
        }
        let Some(_g) = enter_sync_group_depth() else {
            return false;
        };
        let proxies = self.source.resolve();
        if proxies.is_empty() {
            return self.fallback.support_udp();
        }
        proxies.iter().any(|p| p.support_udp())
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    fn last_delay(&self, test_url: &str) -> Option<u16> {
        if let Some(_g) = enter_sync_group_depth() {
            let url = if test_url.is_empty() {
                self.test_url.as_str()
            } else {
                test_url
            };
            if let Some(d) = self.pick_best().last_delay(url) {
                return Some(d);
            }
        }
        self.history.last_delay(test_url)
    }

    fn relay_endpoint(&self, meta: &Metadata) -> Option<(String, u16)> {
        let _g = enter_sync_group_depth()?;
        self.pick_best().relay_endpoint(meta)
    }

    fn current_selected(&self) -> Option<String> {
        Some(self.pick_best().name().to_string())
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

    fn info_json(&self) -> ProxyInfoJson {
        ProxyInfoJson {
            name: self.name.clone(),
            proto_type: "URLTest".to_string(),
            udp: self.support_udp(),
            alive: true,
            history: self.history.history_snapshot(),
            now: self.current_selected(),
            all: self.members(),
            hidden: if self.hidden { Some(true) } else { None },
            icon: self.icon.clone(),
        }
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async {
            let p = self.pick_best();
            let mut res = p.dial_tcp(meta).await?;
            res.chain.push(self.name.clone());
            Ok(res)
        })
        .await
    }

    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async {
            let p = self.pick_best();
            let mut res = p.dial_tcp_over(stream, meta).await?;
            res.chain.push(self.name.clone());
            Ok(res)
        })
        .await
    }

    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        if self.disable_udp {
            bail!("UDP disabled on url-test group '{}'", self.name);
        }
        run_with_group_depth(&self.name, async {
            let p = self.pick_best_for(true);
            let mut res = p.dial_udp(meta).await?;
            res.chain.push(self.name.clone());
            Ok(res)
        })
        .await
    }
}

// ==================== Fallback ====================

pub struct FallbackGroup {
    name: String,
    test_url: String,
    disable_udp: bool,
    hidden: bool,
    icon: Option<String>,
    source: Arc<MemberSource>,
    fallback: Arc<dyn OutboundHandler>,
    current: RwLock<String>,
    history: DelayHistory,
}

impl FallbackGroup {
    pub fn new(
        name: String,
        disable_udp: bool,
        hidden: bool,
        icon: Option<String>,
        source: Arc<MemberSource>,
        fallback: Arc<dyn OutboundHandler>,
    ) -> Arc<Self> {
        Self::with_url(
            name,
            "http://www.gstatic.com/generate_204".to_string(),
            disable_udp,
            hidden,
            icon,
            source,
            fallback,
        )
    }

    pub fn with_url(
        name: String,
        test_url: String,
        disable_udp: bool,
        hidden: bool,
        icon: Option<String>,
        source: Arc<MemberSource>,
        fallback: Arc<dyn OutboundHandler>,
    ) -> Arc<Self> {
        Arc::new(Self {
            name,
            test_url,
            disable_udp,
            hidden,
            icon,
            source,
            fallback,
            current: RwLock::new(String::new()),
            history: DelayHistory::default(),
        })
    }

    fn ordered_candidates(&self) -> Vec<Arc<dyn OutboundHandler>> {
        let proxies = self.source.resolve();
        // Prefer alive / untested nodes in config order before trying nodes known-dead (`delay == Some(0)`).
        let mut alive_or_untested = Vec::with_capacity(proxies.len());
        let mut dead = Vec::new();
        for p in proxies {
            if p.last_delay(&self.test_url) == Some(0) {
                dead.push(p);
            } else {
                alive_or_untested.push(p);
            }
        }
        alive_or_untested.extend(dead);
        alive_or_untested
    }
}

#[async_trait]
impl OutboundHandler for FallbackGroup {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "Fallback"
    }

    fn support_udp(&self) -> bool {
        if self.disable_udp {
            return false;
        }
        let Some(_g) = enter_sync_group_depth() else {
            return false;
        };
        let proxies = self.source.resolve();
        if proxies.is_empty() {
            return self.fallback.support_udp();
        }
        proxies.iter().any(|p| p.support_udp())
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    fn last_delay(&self, test_url: &str) -> Option<u16> {
        if let Some(_g) = enter_sync_group_depth() {
            let url = if test_url.is_empty() {
                self.test_url.as_str()
            } else {
                test_url
            };
            let candidates = self.ordered_candidates();
            if let Some(first) = candidates.first() {
                if let Some(d) = first.last_delay(url) {
                    return Some(d);
                }
            }
        }
        self.history.last_delay(test_url)
    }

    fn relay_endpoint(&self, meta: &Metadata) -> Option<(String, u16)> {
        let _g = enter_sync_group_depth()?;
        let candidates = self.ordered_candidates();
        candidates
            .first()
            .cloned()
            .unwrap_or_else(|| self.fallback.clone())
            .relay_endpoint(meta)
    }

    fn current_selected(&self) -> Option<String> {
        let candidates = self.ordered_candidates();
        let cur = self.current.read().clone();
        if !cur.is_empty()
            && candidates
                .iter()
                .any(|p| p.name() == cur && p.last_delay(&self.test_url) != Some(0))
        {
            return Some(cur);
        }
        candidates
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

    fn info_json(&self) -> ProxyInfoJson {
        ProxyInfoJson {
            name: self.name.clone(),
            proto_type: "Fallback".to_string(),
            udp: self.support_udp(),
            alive: true,
            history: self.history.history_snapshot(),
            now: self.current_selected(),
            all: self.members(),
            hidden: if self.hidden { Some(true) } else { None },
            icon: self.icon.clone(),
        }
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async {
            let proxies = self.ordered_candidates();
            if proxies.is_empty() {
                return self.fallback.dial_tcp(meta).await;
            }
            let mut last_err = None;
            for p in proxies {
                match p.dial_tcp(meta).await {
                    Ok(mut res) => {
                        *self.current.write() = p.name().to_string();
                        res.chain.push(self.name.clone());
                        return Ok(res);
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            Err(last_err.unwrap_or_else(|| anyhow!("all fallback members failed")))
        })
        .await
    }

    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async {
            let proxies = self.ordered_candidates();
            let chosen = proxies
                .first()
                .cloned()
                .unwrap_or_else(|| self.fallback.clone());
            let mut res = chosen.dial_tcp_over(stream, meta).await?;
            res.chain.push(self.name.clone());
            Ok(res)
        })
        .await
    }

    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        if self.disable_udp {
            bail!("UDP disabled on fallback group '{}'", self.name);
        }
        run_with_group_depth(&self.name, async {
            let proxies = self.ordered_candidates();
            if proxies.is_empty() {
                return self.fallback.dial_udp(meta).await;
            }
            let mut last_err = None;
            for p in proxies {
                if !p.support_udp() {
                    continue;
                }
                match p.dial_udp(meta).await {
                    Ok(mut res) => {
                        *self.current.write() = p.name().to_string();
                        res.chain.push(self.name.clone());
                        return Ok(res);
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            Err(last_err.unwrap_or_else(|| anyhow!("all UDP fallback members failed")))
        })
        .await
    }
}

// ==================== LoadBalance ====================

pub struct LoadBalanceGroup {
    name: String,
    strategy: String,
    disable_udp: bool,
    hidden: bool,
    icon: Option<String>,
    source: Arc<MemberSource>,
    fallback: Arc<dyn OutboundHandler>,
    rr_cursor: AtomicUsize,
    history: DelayHistory,
}

impl LoadBalanceGroup {
    pub fn new(
        name: String,
        strategy: String,
        disable_udp: bool,
        hidden: bool,
        icon: Option<String>,
        source: Arc<MemberSource>,
        fallback: Arc<dyn OutboundHandler>,
    ) -> Arc<Self> {
        Arc::new(Self {
            name,
            strategy,
            disable_udp,
            hidden,
            icon,
            source,
            fallback,
            rr_cursor: AtomicUsize::new(0),
            history: DelayHistory::default(),
        })
    }

    fn pick_for(&self, meta: &Metadata, require_udp: bool) -> Arc<dyn OutboundHandler> {
        let mut proxies = self.source.resolve();
        if require_udp {
            proxies.retain(|p| p.support_udp());
        }
        if proxies.is_empty() {
            return self.fallback.clone();
        }
        let idx = if self.strategy.eq_ignore_ascii_case("round-robin") {
            self.rr_cursor.fetch_add(1, Ordering::Relaxed) % proxies.len()
        } else {
            let key = meta.host_key();
            let mut h: u64 = 0xcbf29ce484222325;
            for b in key.as_bytes() {
                h ^= *b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            (h as usize) % proxies.len()
        };
        proxies[idx].clone()
    }
}

#[async_trait]
impl OutboundHandler for LoadBalanceGroup {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "LoadBalance"
    }

    fn support_udp(&self) -> bool {
        if self.disable_udp {
            return false;
        }
        let Some(_g) = enter_sync_group_depth() else {
            return false;
        };
        let proxies = self.source.resolve();
        if proxies.is_empty() {
            return self.fallback.support_udp();
        }
        proxies.iter().any(|p| p.support_udp())
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    fn relay_endpoint(&self, meta: &Metadata) -> Option<(String, u16)> {
        let _g = enter_sync_group_depth()?;
        self.pick_for(meta, false).relay_endpoint(meta)
    }

    fn current_selected(&self) -> Option<String> {
        self.source
            .resolve()
            .first()
            .map(|p| p.name().to_string())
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

    fn info_json(&self) -> ProxyInfoJson {
        ProxyInfoJson {
            name: self.name.clone(),
            proto_type: "LoadBalance".to_string(),
            udp: self.support_udp(),
            alive: true,
            history: self.history.history_snapshot(),
            now: self.current_selected(),
            all: self.members(),
            hidden: if self.hidden { Some(true) } else { None },
            icon: self.icon.clone(),
        }
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async {
            let p = self.pick_for(meta, false);
            let mut res = p.dial_tcp(meta).await?;
            res.chain.push(self.name.clone());
            Ok(res)
        })
        .await
    }

    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async {
            let p = self.pick_for(meta, false);
            let mut res = p.dial_tcp_over(stream, meta).await?;
            res.chain.push(self.name.clone());
            Ok(res)
        })
        .await
    }

    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        if self.disable_udp {
            bail!("UDP disabled on load-balance group '{}'", self.name);
        }
        run_with_group_depth(&self.name, async {
            let p = self.pick_for(meta, true);
            let mut res = p.dial_udp(meta).await?;
            res.chain.push(self.name.clone());
            Ok(res)
        })
        .await
    }
}

// ==================== Relay (Multi-Hop Proxy Chain) ====================

pub struct RelayGroup {
    name: String,
    hidden: bool,
    icon: Option<String>,
    source: Arc<MemberSource>,
    fallback: Arc<dyn OutboundHandler>,
    history: DelayHistory,
}

impl RelayGroup {
    pub fn new(
        name: String,
        hidden: bool,
        icon: Option<String>,
        source: Arc<MemberSource>,
        fallback: Arc<dyn OutboundHandler>,
    ) -> Arc<Self> {
        Arc::new(Self {
            name,
            hidden,
            icon,
            source,
            fallback,
            history: DelayHistory::default(),
        })
    }

    fn hop_target_meta(server: String, port: u16) -> Metadata {
        let clean = server
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let target = if let Ok(ip) = clean.parse::<IpAddr>() {
            TargetAddr::Ip(SocketAddr::new(ip, port))
        } else {
            TargetAddr::Domain(clean.to_string(), port)
        };
        Metadata::from_target(Network::Tcp, "Relay", None, target)
    }
}

#[async_trait]
impl OutboundHandler for RelayGroup {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "Relay"
    }

    fn support_udp(&self) -> bool {
        false
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    fn current_selected(&self) -> Option<String> {
        self.source
            .resolve()
            .last()
            .map(|p| p.name().to_string())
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

    fn info_json(&self) -> ProxyInfoJson {
        ProxyInfoJson {
            name: self.name.clone(),
            proto_type: "Relay".to_string(),
            udp: false,
            alive: true,
            history: self.history.history_snapshot(),
            now: self.current_selected(),
            all: self.members(),
            hidden: if self.hidden { Some(true) } else { None },
            icon: self.icon.clone(),
        }
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async {
            let hops = self.source.resolve();
            if hops.is_empty() {
                return self.fallback.dial_tcp(meta).await;
            }
            if hops.len() == 1 {
                let mut res = hops[0].dial_tcp(meta).await?;
                res.chain.push(self.name.clone());
                return Ok(res);
            }

            let mut full_chain: Vec<String> = Vec::with_capacity(hops.len() + 1);
            let (next_srv, next_port) = hops[1].relay_endpoint(meta).ok_or_else(|| {
                anyhow!(
                    "relay group '{}' hop '{}' does not expose a chainable server endpoint",
                    self.name,
                    hops[1].name()
                )
            })?;
            let first_meta = Self::hop_target_meta(next_srv, next_port);
            let first = hops[0].dial_tcp(&first_meta).await?;
            let mut stream = first.stream;
            let mut needs_first_write = first.needs_handshake_on_first_write;
            full_chain.extend(first.chain);

            for i in 1..hops.len() {
                let hop_meta = if i + 1 < hops.len() {
                    let (srv, port) = hops[i + 1].relay_endpoint(meta).ok_or_else(|| {
                        anyhow!(
                            "relay group '{}' hop '{}' does not expose a chainable server endpoint",
                            self.name,
                            hops[i + 1].name()
                        )
                    })?;
                    Self::hop_target_meta(srv, port)
                } else {
                    meta.clone()
                };
                let dialed = hops[i].dial_tcp_over(stream, &hop_meta).await?;
                stream = dialed.stream;
                needs_first_write = needs_first_write || dialed.needs_handshake_on_first_write;
                // Place outer exit hop earlier in `chain` (matching `Tunnel::format_chain_desc` reverse order)
                let mut next_chain = dialed.chain;
                next_chain.extend(full_chain);
                full_chain = next_chain;
            }
            full_chain.push(self.name.clone());

            Ok(DialedTcp {
                stream,
                chain: full_chain,
                needs_handshake_on_first_write: needs_first_write,
            })
        })
        .await
    }

    async fn dial_udp(&self, _meta: &Metadata) -> Result<DialedUdp> {
        bail!("UDP is not supported on multi-hop relay group '{}'", self.name)
    }
}
