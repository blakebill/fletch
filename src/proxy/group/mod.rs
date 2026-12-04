pub mod smart;
pub mod smart_engine;

use crate::common::{stream::BoxedStream, Metadata, Network, TargetAddr};
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, ProxyInfoJson};
use anyhow::{anyhow, bail, Result};
use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use parking_lot::RwLock;
use regex::Regex;
use std::{
    cell::Cell,
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{atomic::{AtomicU64, AtomicUsize, Ordering}, Arc},
};

pub(crate) const MAX_GROUP_RECURSION_DEPTH: usize = 16;
thread_local! { static SYNC_GROUP_DEPTH: Cell<usize> = const { Cell::new(0) }; }
tokio::task_local! { static ASYNC_GROUP_DEPTH: AtomicUsize; }

pub struct SyncDepthGuard;
impl Drop for SyncDepthGuard {
    fn drop(&mut self) { SYNC_GROUP_DEPTH.with(|c| c.set(c.get().saturating_sub(1))); }
}
pub fn enter_sync_group_depth() -> Option<SyncDepthGuard> {
    SYNC_GROUP_DEPTH.with(|c| {
        let d = c.get();
        (d < MAX_GROUP_RECURSION_DEPTH).then(|| { c.set(d + 1); SyncDepthGuard })
    })
}

struct AsyncDepthGuard;
impl Drop for AsyncDepthGuard {
    fn drop(&mut self) {
        let _ = ASYNC_GROUP_DEPTH.try_with(|c| {
            let cur = c.load(Ordering::Relaxed);
            if cur > 0 { c.store(cur - 1, Ordering::Relaxed); }
        });
    }
}

pub async fn run_with_group_depth<F: std::future::Future<Output = Result<T>>, T>(
    group_name: &str, fut: F,
) -> Result<T> {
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
    fn generation(&self) -> u64 { 0 }
}

pub(crate) struct ResolvedMembers {
    pub members: Vec<Arc<dyn OutboundHandler>>,
    pub tags: Arc<Vec<String>>,
    pub tag_index: HashMap<String, usize>,
    pub provider_gen: u64,
    pub epoch: u64,
    reg_len: usize,
    provider_ptr: usize,
}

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
    source_epoch: AtomicU64,
    cache: ArcSwapOption<ResolvedMembers>,
}

impl MemberSource {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        static_names: Vec<String>, use_providers: Vec<String>, include_all_proxies: bool,
        include_all_providers: bool, all_static_proxy_names: Vec<String>,
        filter: Option<Regex>, exclude_filter: Option<Regex>, exclude_type: Option<&str>,
        registry: Arc<RwLock<HashMap<String, Arc<dyn OutboundHandler>>>>,
        providers: Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    ) -> Arc<Self> {
        let exclude_types = exclude_type.unwrap_or("").split('|')
            .map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect();
        Arc::new(Self {
            static_names, use_providers, include_all_proxies, include_all_providers,
            all_static_proxy_names, filter, exclude_filter, exclude_types, registry, providers,
            source_epoch: AtomicU64::new(1), cache: ArcSwapOption::empty(),
        })
    }

    pub fn invalidate(&self) { self.source_epoch.fetch_add(1, Ordering::AcqRel); }

    #[inline]
    fn provider_sig(&self) -> (usize, u64) {
        if !self.include_all_providers && self.use_providers.is_empty() { return (0, 0); }
        self.providers.read().as_ref()
            .map_or((0, 0), |p| (Arc::as_ptr(p) as *const () as usize, p.generation()))
    }

    pub(crate) fn resolve_cached(&self) -> Arc<ResolvedMembers> {
        let epoch = self.source_epoch.load(Ordering::Acquire);
        let (prov_ptr, prov_gen) = self.provider_sig();
        let reg_len = self.registry.read().len();
        let cached = self.cache.load_full();
        if let Some(ref c) = cached {
            if c.epoch == epoch && c.provider_gen == prov_gen
                && c.provider_ptr == prov_ptr && c.reg_len == reg_len
            {
                return c.clone();
            }
        }
        let final_epoch = if cached.as_ref().is_some_and(|c| c.epoch == epoch) {
            self.source_epoch.fetch_add(1, Ordering::AcqRel) + 1
        } else { epoch };

        let (mut members, mut tags, mut tag_index) = (Vec::new(), Vec::new(), HashMap::new());
        let mut push_unique = |p: Arc<dyn OutboundHandler>, filter_check: bool| {
            if filter_check && !self.matches_filters(p.as_ref()) { return; }
            if !tag_index.contains_key(p.name()) {
                let owned = p.name().to_string();
                tag_index.insert(owned.clone(), members.len());
                tags.push(owned);
                members.push(p);
            }
        };
        let reg = self.registry.read();
        let actual_reg_len = reg.len();
        for n in &self.static_names { if let Some(p) = reg.get(n) { push_unique(p.clone(), false); } }
        if self.include_all_proxies {
            for n in &self.all_static_proxy_names {
                if let Some(p) = reg.get(n) { push_unique(p.clone(), true); }
            }
        }
        drop(reg);

        let (actual_ptr, actual_gen) = if self.include_all_providers || !self.use_providers.is_empty() {
            if let Some(prov) = self.providers.read().as_ref() {
                let sig = (Arc::as_ptr(prov) as *const () as usize, prov.generation());
                if self.include_all_providers {
                    for p in prov.all_provider_proxies() { push_unique(p, true); }
                } else {
                    for pn in &self.use_providers {
                        for p in prov.provider_proxies(pn) { push_unique(p, true); }
                    }
                }
                sig
            } else { (0, 0) }
        } else { (0, 0) };

        let resolved = Arc::new(ResolvedMembers {
            members, tags: Arc::new(tags), tag_index, provider_gen: actual_gen,
            epoch: final_epoch, reg_len: actual_reg_len, provider_ptr: actual_ptr,
        });
        self.cache.store(Some(resolved.clone()));
        resolved
    }

    pub fn resolve(&self) -> Vec<Arc<dyn OutboundHandler>> { self.resolve_cached().members.clone() }

    fn matches_filters(&self, p: &dyn OutboundHandler) -> bool {
        let name = p.name();
        if self.filter.as_ref().is_some_and(|re| !re.is_match(name)) { return false; }
        if self.exclude_filter.as_ref().is_some_and(|re| re.is_match(name)) { return false; }
        if !self.exclude_types.is_empty() {
            let pt = p.proto_type().to_ascii_lowercase();
            if self.exclude_types.iter().any(|ex| ex == &pt) { return false; }
        }
        true
    }
}

struct GroupBase {
    name: String, disable_udp: bool, hidden: bool, icon: Option<String>,
    source: Arc<MemberSource>, fallback: Arc<dyn OutboundHandler>, history: DelayHistory,
}

impl GroupBase {
    fn new(
        name: String, disable_udp: bool, hidden: bool, icon: Option<String>,
        source: Arc<MemberSource>, fallback: Arc<dyn OutboundHandler>,
    ) -> Self {
        Self { name, disable_udp, hidden, icon, source, fallback, history: DelayHistory::default() }
    }
    fn support_udp_any(&self) -> bool {
        if self.disable_udp { return false; }
        let Some(_g) = enter_sync_group_depth() else { return false };
        let res = self.source.resolve_cached();
        if res.members.is_empty() { self.fallback.support_udp() } else { res.members.iter().any(|p| p.support_udp()) }
    }
    fn members(&self) -> Option<Vec<String>> { Some(self.source.resolve_cached().tags.as_ref().clone()) }
    fn info_json(&self, proto: &str, udp: bool, now: Option<String>) -> ProxyInfoJson {
        ProxyInfoJson {
            name: self.name.clone(), proto_type: proto.to_string(), udp, alive: true,
            history: self.history.history_snapshot(), now, all: self.members(),
            hidden: self.hidden.then_some(true), icon: self.icon.clone(),
        }
    }
}

macro_rules! impl_group_common {
    ($proto:expr) => {
        fn name(&self) -> &str { &self.base.name }
        fn proto_type(&self) -> &str { $proto }
        fn delay_history(&self) -> Option<&DelayHistory> { Some(&self.base.history) }
        fn members(&self) -> Option<Vec<String>> { self.base.members() }
        fn sync_dynamic_members(&self) { self.base.source.invalidate(); }
        fn info_json(&self) -> ProxyInfoJson {
            self.base.info_json($proto, self.support_udp(), self.current_selected())
        }
    };
}

macro_rules! impl_single_pick_outbound {
    ($ty:ty, $proto:expr, $udp_label:expr, { $($extra:item)* }) => {
        #[async_trait]
        impl OutboundHandler for $ty {
            impl_group_common!($proto);
            fn relay_endpoint(&self, meta: &Metadata) -> Option<(String, u16)> {
                let _g = enter_sync_group_depth()?;
                self.pick_for(meta, false).relay_endpoint(meta)
            }
            async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
                run_with_group_depth(&self.base.name, async {
                    let mut res = self.pick_for(meta, false).dial_tcp(meta).await?;
                    res.chain.push(self.base.name.clone());
                    Ok(res)
                }).await
            }
            async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
                run_with_group_depth(&self.base.name, async {
                    let mut res = self.pick_for(meta, false).dial_tcp_over(stream, meta).await?;
                    res.chain.push(self.base.name.clone());
                    Ok(res)
                }).await
            }
            async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
                if self.base.disable_udp { bail!("UDP disabled on {} '{}'", $udp_label, self.base.name); }
                run_with_group_depth(&self.base.name, async {
                    let mut res = self.pick_for(meta, true).dial_udp(meta).await?;
                    res.chain.push(self.base.name.clone());
                    Ok(res)
                }).await
            }
            $($extra)*
        }
    };
}

pub struct SelectorGroup { base: GroupBase, selected: RwLock<String> }

impl SelectorGroup {
    pub fn new(
        name: String, disable_udp: bool, hidden: bool, icon: Option<String>,
        source: Arc<MemberSource>, fallback: Arc<dyn OutboundHandler>,
    ) -> Arc<Self> {
        Arc::new(Self {
            base: GroupBase::new(name, disable_udp, hidden, icon, source, fallback),
            selected: RwLock::new(String::new()),
        })
    }
    fn current_proxy(&self) -> Arc<dyn OutboundHandler> {
        let res = self.base.source.resolve_cached();
        if res.members.is_empty() { return self.base.fallback.clone(); }
        if let Some(&idx) = res.tag_index.get(self.selected.read().as_str()) { return res.members[idx].clone(); }
        let first = res.members[0].clone();
        *self.selected.write() = first.name().to_string();
        first
    }
    fn pick_for(&self, _: &Metadata, _: bool) -> Arc<dyn OutboundHandler> { self.current_proxy() }
}

impl_single_pick_outbound!(SelectorGroup, "Selector", "selector", {
    fn support_udp(&self) -> bool {
        !self.base.disable_udp && enter_sync_group_depth().is_some_and(|_| self.current_proxy().support_udp())
    }
    fn last_delay(&self, test_url: &str) -> Option<u16> {
        enter_sync_group_depth().and_then(|_| self.current_proxy().last_delay(test_url))
            .or_else(|| self.base.history.last_delay(test_url))
    }
    fn select_member(&self, name: &str) -> Result<()> {
        if !self.base.source.resolve_cached().tag_index.contains_key(name) {
            bail!("proxy '{}' not exist in selector '{}'", name, self.base.name);
        }
        *self.selected.write() = name.to_string();
        Ok(())
    }
    fn current_selected(&self) -> Option<String> { Some(self.current_proxy().name().to_string()) }
});

pub struct UrlTestGroup { base: GroupBase, test_url: String, tolerance: u16, current: RwLock<String> }

impl UrlTestGroup {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String, test_url: String, tolerance: u16, disable_udp: bool, hidden: bool,
        icon: Option<String>, source: Arc<MemberSource>, fallback: Arc<dyn OutboundHandler>,
    ) -> Arc<Self> {
        Arc::new(Self {
            base: GroupBase::new(name, disable_udp, hidden, icon, source, fallback),
            test_url, tolerance, current: RwLock::new(String::new()),
        })
    }
    fn pick_best(&self, require_udp: bool) -> Arc<dyn OutboundHandler> {
        let res = self.base.source.resolve_cached();
        let cur_name = self.current.read().clone();
        let mut first_cand: Option<&Arc<dyn OutboundHandler>> = None;
        let mut best: Option<(&Arc<dyn OutboundHandler>, u16)> = None;
        let mut cur_entry: Option<(&Arc<dyn OutboundHandler>, Option<u16>)> = None;
        for p in &res.members {
            if require_udp && !p.support_udp() { continue; }
            if first_cand.is_none() { first_cand = Some(p); }
            let d = p.last_delay(&self.test_url).filter(|&v| v > 0);
            if p.name() == cur_name { cur_entry = Some((p, d)); }
            if let Some(delay) = d { if best.is_none_or(|(_, bd)| delay < bd) { best = Some((p, delay)); } }
        }
        let Some(first) = first_cand else { return self.base.fallback.clone() };
        if let Some((best_p, best_d)) = best {
            if let Some((cur_p, Some(cur_d))) = cur_entry {
                if cur_d <= best_d.saturating_add(self.tolerance) { return cur_p.clone(); }
            }
            if !require_udp { *self.current.write() = best_p.name().to_string(); }
            return best_p.clone();
        }
        if let Some((cur_p, _)) = cur_entry { return cur_p.clone(); }
        if !require_udp { *self.current.write() = first.name().to_string(); }
        first.clone()
    }
    fn pick_for(&self, _: &Metadata, require_udp: bool) -> Arc<dyn OutboundHandler> { self.pick_best(require_udp) }
}

impl_single_pick_outbound!(UrlTestGroup, "URLTest", "url-test group", {
    fn support_udp(&self) -> bool { self.base.support_udp_any() }
    fn current_selected(&self) -> Option<String> { Some(self.pick_best(false).name().to_string()) }
    fn last_delay(&self, test_url: &str) -> Option<u16> {
        let url = if test_url.is_empty() { &self.test_url } else { test_url };
        enter_sync_group_depth().and_then(|_| self.pick_best(false).last_delay(url))
            .or_else(|| self.base.history.last_delay(test_url))
    }
});

pub struct FallbackGroup { base: GroupBase, test_url: String, current: RwLock<String> }

impl FallbackGroup {
    pub fn new(
        name: String, disable_udp: bool, hidden: bool, icon: Option<String>,
        source: Arc<MemberSource>, fallback: Arc<dyn OutboundHandler>,
    ) -> Arc<Self> {
        Self::with_url(name, "http://www.gstatic.com/generate_204".into(), disable_udp, hidden, icon, source, fallback)
    }
    pub fn with_url(
        name: String, test_url: String, disable_udp: bool, hidden: bool, icon: Option<String>,
        source: Arc<MemberSource>, fallback: Arc<dyn OutboundHandler>,
    ) -> Arc<Self> {
        Arc::new(Self {
            base: GroupBase::new(name, disable_udp, hidden, icon, source, fallback),
            test_url, current: RwLock::new(String::new()),
        })
    }
    fn ordered_candidates(&self) -> Vec<Arc<dyn OutboundHandler>> {
        let res = self.base.source.resolve_cached();
        let (mut alive, mut dead) = (Vec::with_capacity(res.members.len()), Vec::new());
        for p in &res.members {
            if p.last_delay(&self.test_url) == Some(0) { dead.push(p.clone()); } else { alive.push(p.clone()); }
        }
        alive.extend(dead);
        alive
    }
}

#[async_trait]
impl OutboundHandler for FallbackGroup {
    impl_group_common!("Fallback");
    fn support_udp(&self) -> bool { self.base.support_udp_any() }
    fn last_delay(&self, test_url: &str) -> Option<u16> {
        let url = if test_url.is_empty() { &self.test_url } else { test_url };
        enter_sync_group_depth().and_then(|_| self.ordered_candidates().first().and_then(|p| p.last_delay(url)))
            .or_else(|| self.base.history.last_delay(test_url))
    }
    fn relay_endpoint(&self, meta: &Metadata) -> Option<(String, u16)> {
        let _g = enter_sync_group_depth()?;
        self.ordered_candidates().into_iter().next().unwrap_or_else(|| self.base.fallback.clone()).relay_endpoint(meta)
    }
    fn current_selected(&self) -> Option<String> {
        let cands = self.ordered_candidates();
        let cur = self.current.read().clone();
        if !cur.is_empty() && cands.iter().any(|p| p.name() == cur && p.last_delay(&self.test_url) != Some(0)) {
            return Some(cur);
        }
        Some(cands.first().map(|p| p.name()).unwrap_or_else(|| self.base.fallback.name()).to_string())
    }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.base.name, async {
            let proxies = self.ordered_candidates();
            if proxies.is_empty() { return self.base.fallback.dial_tcp(meta).await; }
            let mut last_err = None;
            for p in proxies {
                match p.dial_tcp(meta).await {
                    Ok(mut res) => { *self.current.write() = p.name().to_string(); res.chain.push(self.base.name.clone()); return Ok(res); }
                    Err(e) => last_err = Some(e),
                }
            }
            Err(last_err.unwrap_or_else(|| anyhow!("all fallback members failed")))
        }).await
    }
    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.base.name, async {
            let chosen = self.ordered_candidates().into_iter().next().unwrap_or_else(|| self.base.fallback.clone());
            let mut res = chosen.dial_tcp_over(stream, meta).await?;
            res.chain.push(self.base.name.clone());
            Ok(res)
        }).await
    }
    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        if self.base.disable_udp { bail!("UDP disabled on fallback group '{}'", self.base.name); }
        run_with_group_depth(&self.base.name, async {
            let proxies = self.ordered_candidates();
            if proxies.is_empty() { return self.base.fallback.dial_udp(meta).await; }
            let mut last_err = None;
            for p in proxies {
                if !p.support_udp() { continue; }
                match p.dial_udp(meta).await {
                    Ok(mut res) => { *self.current.write() = p.name().to_string(); res.chain.push(self.base.name.clone()); return Ok(res); }
                    Err(e) => last_err = Some(e),
                }
            }
            Err(last_err.unwrap_or_else(|| anyhow!("all UDP fallback members failed")))
        }).await
    }
}

pub struct LoadBalanceGroup { base: GroupBase, strategy: String, rr_cursor: AtomicUsize }

impl LoadBalanceGroup {
    pub fn new(
        name: String, strategy: String, disable_udp: bool, hidden: bool, icon: Option<String>,
        source: Arc<MemberSource>, fallback: Arc<dyn OutboundHandler>,
    ) -> Arc<Self> {
        Arc::new(Self {
            base: GroupBase::new(name, disable_udp, hidden, icon, source, fallback),
            strategy, rr_cursor: AtomicUsize::new(0),
        })
    }
    fn pick_for(&self, meta: &Metadata, require_udp: bool) -> Arc<dyn OutboundHandler> {
        let res = self.base.source.resolve_cached();
        let mut filt: Vec<&Arc<dyn OutboundHandler>> = if require_udp {
            res.members.iter().filter(|p| p.support_udp()).collect()
        } else { Vec::new() };
        let len = if require_udp { filt.len() } else { res.members.len() };
        if len == 0 { return self.base.fallback.clone(); }
        let idx = if self.strategy.eq_ignore_ascii_case("round-robin") {
            self.rr_cursor.fetch_add(1, Ordering::Relaxed) % len
        } else {
            let h = meta.host_key().as_bytes().iter()
                .fold(0xcbf29ce484222325u64, |h, &b| (h ^ b as u64).wrapping_mul(0x100000001b3));
            (h as usize) % len
        };
        if require_udp { filt.swap_remove(idx).clone() } else { res.members[idx].clone() }
    }
}

impl_single_pick_outbound!(LoadBalanceGroup, "LoadBalance", "load-balance group", {
    fn support_udp(&self) -> bool { self.base.support_udp_any() }
    fn current_selected(&self) -> Option<String> { self.base.source.resolve_cached().tags.first().cloned() }
});

pub struct RelayGroup { base: GroupBase }

impl RelayGroup {
    pub fn new(
        name: String, hidden: bool, icon: Option<String>,
        source: Arc<MemberSource>, fallback: Arc<dyn OutboundHandler>,
    ) -> Arc<Self> {
        Arc::new(Self { base: GroupBase::new(name, true, hidden, icon, source, fallback) })
    }
    fn hop_target_meta(&self, hop: &dyn OutboundHandler, meta: &Metadata) -> Result<Metadata> {
        let (server, port) = hop.relay_endpoint(meta).ok_or_else(|| {
            anyhow!("relay group '{}' hop '{}' does not expose a chainable server endpoint", self.base.name, hop.name())
        })?;
        let clean = server.trim().trim_start_matches('[').trim_end_matches(']');
        let target = match clean.parse::<IpAddr>() {
            Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
            Err(_) => TargetAddr::Domain(clean.to_string(), port),
        };
        Ok(Metadata::from_target(Network::Tcp, "Relay", None, target))
    }
}

#[async_trait]
impl OutboundHandler for RelayGroup {
    impl_group_common!("Relay");
    fn support_udp(&self) -> bool { false }
    fn current_selected(&self) -> Option<String> { self.base.source.resolve_cached().tags.last().cloned() }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.base.name, async {
            let res = self.base.source.resolve_cached();
            let hops = &res.members;
            if hops.is_empty() { return self.base.fallback.dial_tcp(meta).await; }
            if hops.len() == 1 {
                let mut d = hops[0].dial_tcp(meta).await?;
                d.chain.push(self.base.name.clone());
                return Ok(d);
            }
            let first = hops[0].dial_tcp(&self.hop_target_meta(hops[1].as_ref(), meta)?).await?;
            let (mut stream, mut needs_first) = (first.stream, first.needs_handshake_on_first_write);
            let mut full_chain = Vec::with_capacity(hops.len() + 1);
            full_chain.extend(first.chain);
            for i in 1..hops.len() {
                let hop_meta = if i + 1 < hops.len() {
                    self.hop_target_meta(hops[i + 1].as_ref(), meta)?
                } else { meta.clone() };
                let d = hops[i].dial_tcp_over(stream, &hop_meta).await?;
                stream = d.stream;
                needs_first |= d.needs_handshake_on_first_write;
                let mut next = d.chain;
                next.extend(full_chain);
                full_chain = next;
            }
            full_chain.push(self.base.name.clone());
            Ok(DialedTcp { stream, chain: full_chain, needs_handshake_on_first_write: needs_first })
        }).await
    }
    async fn dial_udp(&self, _: &Metadata) -> Result<DialedUdp> {
        bail!("UDP is not supported on multi-hop relay group '{}'", self.base.name)
    }
}
