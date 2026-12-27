pub mod smart;
pub mod smart_engine;
use crate::common::{stream::BoxedStream, Metadata, Network, TargetAddr};
use crate::proxy::outbound::direct::MissingOutbound;
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, ProxyInfoJson};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Weak,
    },
};
use {
    anyhow::{anyhow, bail, Result},
    arc_swap::ArcSwapOption,
    async_trait::async_trait,
};
use {parking_lot::RwLock, regex::Regex, std::cell::Cell, std::collections::HashMap};

pub(crate) type Handler = Arc<dyn OutboundHandler>;
pub(crate) const MAX_GROUP_RECURSION_DEPTH: usize = 16;
thread_local! { static SYNC_GROUP_DEPTH: Cell<usize> = const { Cell::new(0) }; }
tokio::task_local! { static ASYNC_GROUP_DEPTH: AtomicUsize; }

pub struct SyncDepthGuard;
impl Drop for SyncDepthGuard {
    fn drop(&mut self) {
        SYNC_GROUP_DEPTH.with(|c| c.set(c.get().saturating_sub(1)));
    }
}
pub fn enter_sync_group_depth() -> Option<SyncDepthGuard> {
    SYNC_GROUP_DEPTH.with(|c| {
        let d = c.get();
        (d < MAX_GROUP_RECURSION_DEPTH).then(|| {
            c.set(d + 1);
            SyncDepthGuard
        })
    })
}
struct AsyncDepthGuard;
impl Drop for AsyncDepthGuard {
    fn drop(&mut self) {
        let _ = ASYNC_GROUP_DEPTH.try_with(|c| c.fetch_sub(1, Ordering::Relaxed));
    }
}
pub async fn run_with_group_depth<F: std::future::Future<Output = Result<T>>, T>(
    name: &str,
    fut: F,
) -> Result<T> {
    match ASYNC_GROUP_DEPTH.try_with(|c| c.load(Ordering::Relaxed)) {
        Ok(d) if d >= MAX_GROUP_RECURSION_DEPTH => bail!("proxy group cycle at '{name}'"),
        Ok(_) => {
            let _ = ASYNC_GROUP_DEPTH.try_with(|c| c.fetch_add(1, Ordering::Relaxed));
            let _g = AsyncDepthGuard;
            fut.await
        }
        Err(_) => ASYNC_GROUP_DEPTH.scope(AtomicUsize::new(1), fut).await,
    }
}

pub trait DynamicProviderLookup: Send + Sync {
    fn provider_proxies(&self, name: &str) -> Vec<Handler>;
    fn all_provider_proxies(&self) -> Vec<Handler>;
    fn find_proxy(&self, name: &str) -> Option<Handler> {
        self.all_provider_proxies()
            .into_iter()
            .find(|h| h.name() == name)
    }
    fn generation(&self) -> u64 {
        0
    }
}

enum RefSlot<T> {
    Strong(Arc<T>),
    Weak(Weak<T>),
}
impl<T> RefSlot<T> {
    #[inline]
    fn with_ref<R>(&self, f: impl FnOnce(&Arc<T>) -> R) -> Option<R> {
        match self {
            Self::Strong(a) => Some(f(a)),
            Self::Weak(w) => w.upgrade().map(|a| f(&a)),
        }
    }
    #[inline]
    fn is_weak(&self) -> bool {
        matches!(self, Self::Weak(_))
    }
}

struct WeakGroupMember {
    name: String,
    proto: String,
    history: Option<Arc<DelayHistory>>,
    weak: Weak<dyn OutboundHandler>,
}
impl WeakGroupMember {
    #[inline]
    fn resolve(&self) -> Handler {
        self.weak
            .upgrade()
            .unwrap_or_else(|| MissingOutbound::not_found(&self.name))
    }
}
#[async_trait]
impl OutboundHandler for WeakGroupMember {
    fn name(&self) -> &str {
        &self.name
    }
    fn proto_type(&self) -> &str {
        &self.proto
    }
    fn is_registry_group(&self) -> bool {
        true
    }
    fn delay_history(&self) -> Option<&DelayHistory> {
        self.history.as_deref()
    }
    fn delay_history_arc(&self) -> Option<Arc<DelayHistory>> {
        self.history.clone()
    }
    fn support_udp(&self) -> bool {
        self.weak.upgrade().is_some_and(|h| h.support_udp())
    }
    fn last_delay(&self, u: &str) -> Option<u16> {
        self.weak
            .upgrade()
            .and_then(|h| h.last_delay(u))
            .or_else(|| self.history.as_deref().and_then(|h| h.last_delay(u)))
    }
    fn last_delay_with_seq(&self, u: &str) -> Option<(u16, u64)> {
        self.weak
            .upgrade()
            .and_then(|h| h.last_delay_with_seq(u))
            .or_else(|| {
                self.history
                    .as_deref()
                    .and_then(|h| h.last_delay_with_seq(u))
            })
    }
    fn record_delay(&self, u: &str, d: u16) {
        if let Some(h) = self.weak.upgrade() {
            h.record_delay(u, d);
        } else if let Some(ref hist) = self.history {
            hist.record(u, d);
        }
    }
    fn info_json(&self) -> ProxyInfoJson {
        self.resolve().info_json()
    }
    fn select_member(&self, name: &str) -> Result<()> {
        self.resolve().select_member(name)
    }
    fn current_selected(&self) -> Option<String> {
        self.weak.upgrade().and_then(|h| h.current_selected())
    }
    fn members(&self) -> Option<Vec<String>> {
        self.weak.upgrade().and_then(|h| h.members())
    }
    fn sync_dynamic_members(&self) {
        if let Some(h) = self.weak.upgrade() {
            h.sync_dynamic_members();
        }
    }
    fn mark_group_touched(&self) {
        if let Some(h) = self.weak.upgrade() {
            h.mark_group_touched();
        }
    }
    fn take_group_touched(&self) -> bool {
        self.weak.upgrade().is_some_and(|h| h.take_group_touched())
    }
    fn relay_endpoint(&self, m: &Metadata) -> Option<(String, u16)> {
        self.weak.upgrade().and_then(|h| h.relay_endpoint(m))
    }
    fn select_relay_member(&self, m: &Metadata) -> Option<Handler> {
        self.weak.upgrade().and_then(|h| h.select_relay_member(m))
    }
    fn expand_relay_group(&self) -> Option<Vec<Handler>> {
        self.weak.upgrade().and_then(|h| h.expand_relay_group())
    }
    fn relay_candidates(&self, m: &Metadata) -> Option<Vec<Handler>> {
        self.weak.upgrade().and_then(|h| h.relay_candidates(m))
    }
    fn record_relay_feedback(
        &self,
        m: &Metadata,
        tag: &str,
        ok: bool,
        el: std::time::Duration,
        err: Option<&anyhow::Error>,
    ) {
        if let Some(h) = self.weak.upgrade() {
            h.record_relay_feedback(m, tag, ok, el, err);
        }
    }
    fn smart_inspect_json(&self, limit: usize) -> Option<serde_json::Value> {
        self.weak
            .upgrade()
            .and_then(|h| h.smart_inspect_json(limit))
    }
    fn smart_decisions_json(&self, limit: usize) -> Option<Vec<serde_json::Value>> {
        self.weak
            .upgrade()
            .and_then(|h| h.smart_decisions_json(limit))
    }
    fn inherit_runtime_state(&self, prev: &dyn OutboundHandler) {
        if let Some(h) = self.weak.upgrade() {
            h.inherit_runtime_state(prev);
        }
    }
    fn export_smart_engine_any(&self) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        self.weak
            .upgrade()
            .and_then(|h| h.export_smart_engine_any())
    }
    async fn dial_tcp(&self, m: &Metadata) -> Result<DialedTcp> {
        self.resolve().dial_tcp(m).await
    }
    async fn dial_udp(&self, m: &Metadata) -> Result<DialedUdp> {
        self.resolve().dial_udp(m).await
    }
    async fn dial_tcp_over(&self, s: BoxedStream, m: &Metadata) -> Result<DialedTcp> {
        self.resolve().dial_tcp_over(s, m).await
    }
}

pub(crate) struct ResolvedMembers {
    pub members: Arc<[Handler]>,
    pub tags: Vec<String>,
    pub tag_index: HashMap<String, usize>,
    pub provider_gen: u64,
    pub epoch: u64,
    reg_len: usize,
    provider_ptr: usize,
}
pub struct MemberSource {
    static_names: Vec<String>,
    use_providers: Vec<String>,
    all_static_proxy_names: Vec<String>,
    include_all_proxies: bool,
    include_all_providers: bool,
    filter: Option<Regex>,
    exclude_filter: Option<Regex>,
    exclude_types: Vec<String>,
    registry: RefSlot<RwLock<HashMap<String, Handler>>>,
    providers: RefSlot<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    source_epoch: AtomicU64,
    cache: ArcSwapOption<ResolvedMembers>,
}
impl MemberSource {
    #[allow(clippy::too_many_arguments)]
    fn build(
        static_names: Vec<String>,
        use_providers: Vec<String>,
        include_all_proxies: bool,
        include_all_providers: bool,
        all_static_proxy_names: Vec<String>,
        filter: Option<Regex>,
        exclude_filter: Option<Regex>,
        exclude_type: Option<&str>,
        registry: RefSlot<RwLock<HashMap<String, Handler>>>,
        providers: RefSlot<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    ) -> Arc<Self> {
        let exclude_types = exclude_type
            .unwrap_or("")
            .split('|')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        Arc::new(Self {
            static_names,
            use_providers,
            all_static_proxy_names,
            include_all_proxies,
            include_all_providers,
            filter,
            exclude_filter,
            exclude_types,
            registry,
            providers,
            source_epoch: AtomicU64::new(1),
            cache: ArcSwapOption::empty(),
        })
    }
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
        registry: Arc<RwLock<HashMap<String, Handler>>>,
        providers: Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    ) -> Arc<Self> {
        Self::build(
            static_names,
            use_providers,
            include_all_proxies,
            include_all_providers,
            all_static_proxy_names,
            filter,
            exclude_filter,
            exclude_type,
            RefSlot::Strong(registry),
            RefSlot::Strong(providers),
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_weak(
        static_names: Vec<String>,
        use_providers: Vec<String>,
        include_all_proxies: bool,
        include_all_providers: bool,
        all_static_proxy_names: Vec<String>,
        filter: Option<Regex>,
        exclude_filter: Option<Regex>,
        exclude_type: Option<&str>,
        registry: Weak<RwLock<HashMap<String, Handler>>>,
        providers: Weak<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    ) -> Arc<Self> {
        Self::build(
            static_names,
            use_providers,
            include_all_proxies,
            include_all_providers,
            all_static_proxy_names,
            filter,
            exclude_filter,
            exclude_type,
            RefSlot::Weak(registry),
            RefSlot::Weak(providers),
        )
    }
    pub fn fork(
        &self,
        registry: Weak<RwLock<HashMap<String, Handler>>>,
        providers: Weak<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            static_names: self.static_names.clone(),
            use_providers: self.use_providers.clone(),
            all_static_proxy_names: self.all_static_proxy_names.clone(),
            include_all_proxies: self.include_all_proxies,
            include_all_providers: self.include_all_providers,
            filter: self.filter.clone(),
            exclude_filter: self.exclude_filter.clone(),
            exclude_types: self.exclude_types.clone(),
            registry: RefSlot::Weak(registry),
            providers: RefSlot::Weak(providers),
            source_epoch: AtomicU64::new(1),
            cache: ArcSwapOption::empty(),
        })
    }
    pub fn invalidate(&self) {
        self.source_epoch.fetch_add(1, Ordering::AcqRel);
    }
    #[inline]
    fn fast_cached<R>(&self, map: impl FnOnce(&Arc<ResolvedMembers>) -> R) -> R {
        let epoch = self.source_epoch.load(Ordering::Acquire);
        let (ptr, gen) = if !self.include_all_providers && self.use_providers.is_empty() {
            (0, 0)
        } else {
            self.providers
                .with_ref(|slot| {
                    slot.read().as_ref().map_or((0, 0), |p| {
                        (Arc::as_ptr(p) as *const () as usize, p.generation())
                    })
                })
                .unwrap_or((0, 0))
        };
        let rl = if !self.include_all_proxies && self.static_names.is_empty() {
            0
        } else {
            self.registry.with_ref(|reg| reg.read().len()).unwrap_or(0)
        };
        let g = self.cache.load();
        if let Some(c) = (*g).as_ref() {
            if c.epoch == epoch && c.provider_gen == gen && c.provider_ptr == ptr && c.reg_len == rl
            {
                return map(c);
            }
        }
        let same = (*g).as_ref().is_some_and(|c| c.epoch == epoch);
        drop(g);
        map(&self.rebuild(epoch, same))
    }
    #[inline]
    pub fn resolve(&self) -> Arc<[Handler]> {
        self.fast_cached(|c| c.members.clone())
    }
    #[inline]
    pub(crate) fn resolve_cached(&self) -> Arc<ResolvedMembers> {
        self.fast_cached(Arc::clone)
    }
    fn rebuild(&self, epoch: u64, same: bool) -> Arc<ResolvedMembers> {
        let epoch = if same {
            self.source_epoch.fetch_add(1, Ordering::AcqRel) + 1
        } else {
            epoch
        };
        let (mut members, mut tags, mut tag_index) = (Vec::new(), Vec::new(), HashMap::new());
        let weak_reg = self.registry.is_weak();
        let mut push = |p: Handler, filt: bool| {
            if (filt && !self.matches_filters(p.as_ref())) || tag_index.contains_key(p.name()) {
                return;
            }
            let stored: Handler = if weak_reg && p.is_registry_group() {
                Arc::new(WeakGroupMember {
                    name: p.name().into(),
                    proto: p.proto_type().into(),
                    history: p.delay_history_arc(),
                    weak: Arc::downgrade(&p),
                })
            } else {
                p
            };
            tag_index.insert(stored.name().into(), members.len());
            tags.push(stored.name().into());
            members.push(stored);
        };
        let reg_len = if self.include_all_proxies || !self.static_names.is_empty() {
            self.registry
                .with_ref(|r| {
                    let reg = r.read();
                    for n in &self.static_names {
                        if let Some(p) = reg.get(n) {
                            push(p.clone(), false);
                        }
                    }
                    if self.include_all_proxies {
                        for n in &self.all_static_proxy_names {
                            if let Some(p) = reg.get(n) {
                                push(p.clone(), true);
                            }
                        }
                    }
                    reg.len()
                })
                .unwrap_or(0)
        } else {
            0
        };
        let (provider_ptr, provider_gen) =
            if self.include_all_providers || !self.use_providers.is_empty() {
                self.providers
                    .with_ref(|slot| {
                        slot.read().as_ref().map_or((0, 0), |prov| {
                            if self.include_all_providers {
                                for p in prov.all_provider_proxies() {
                                    push(p, true);
                                }
                            } else {
                                for pn in &self.use_providers {
                                    for p in prov.provider_proxies(pn) {
                                        push(p, true);
                                    }
                                }
                            }
                            (Arc::as_ptr(prov) as *const () as usize, prov.generation())
                        })
                    })
                    .unwrap_or((0, 0))
            } else {
                (0, 0)
            };
        let res = Arc::new(ResolvedMembers {
            members: Arc::from(members),
            tags,
            tag_index,
            provider_gen,
            epoch,
            reg_len,
            provider_ptr,
        });
        self.cache.store(Some(res.clone()));
        res
    }
    fn matches_filters(&self, p: &dyn OutboundHandler) -> bool {
        let n = p.name();
        self.filter.as_ref().is_none_or(|r| r.is_match(n))
            && self.exclude_filter.as_ref().is_none_or(|r| !r.is_match(n))
            && !self
                .exclude_types
                .iter()
                .any(|ex| p.proto_type().eq_ignore_ascii_case(ex))
    }
}

pub(crate) struct GroupBase {
    pub name: String,
    pub disable_udp: bool,
    pub hidden: bool,
    pub icon: Option<String>,
    pub source: Arc<MemberSource>,
    pub fallback: Handler,
    pub history: Arc<DelayHistory>,
    pub touched: Arc<AtomicBool>,
}
impl GroupBase {
    pub fn new(
        name: String,
        disable_udp: bool,
        hidden: bool,
        icon: Option<String>,
        source: Arc<MemberSource>,
        fallback: Handler,
    ) -> Self {
        Self {
            name,
            disable_udp,
            hidden,
            icon,
            source,
            fallback,
            history: Arc::new(DelayHistory::default()),
            touched: Arc::new(AtomicBool::new(false)),
        }
    }
    #[inline]
    pub fn note_traffic(&self, meta: &Metadata) {
        if meta.inbound_type != "DelayProbe" {
            self.touched.store(true, Ordering::Relaxed);
        }
    }
    pub fn fork(
        &self,
        dns_view: &Arc<crate::dns::DnsConfigView>,
        local_ports: &Arc<RwLock<std::collections::HashSet<u16>>>,
        rule_sets: &Option<Arc<dyn crate::rules::RuleSetLookup>>,
        registry: &Arc<RwLock<HashMap<String, Handler>>>,
        dyn_slot: &Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    ) -> Self {
        let fallback = self
            .fallback
            .fork_for_snapshot(dns_view, local_ports, rule_sets, registry, dyn_slot)
            .unwrap_or_else(|| self.fallback.clone());
        Self {
            name: self.name.clone(),
            disable_udp: self.disable_udp,
            hidden: self.hidden,
            icon: self.icon.clone(),
            source: self
                .source
                .fork(Arc::downgrade(registry), Arc::downgrade(dyn_slot)),
            fallback,
            history: self.history.clone(),
            touched: self.touched.clone(),
        }
    }
    pub fn support_udp_in(&self, ms: &[Handler]) -> bool {
        !self.disable_udp
            && enter_sync_group_depth().is_some_and(|_g| {
                if ms.is_empty() {
                    self.fallback.support_udp()
                } else {
                    ms.iter().any(|p| p.support_udp())
                }
            })
    }
    pub fn members(&self) -> Option<Vec<String>> {
        Some(self.source.resolve_cached().tags.clone())
    }
    pub fn info_json(&self, proto: &str, udp: bool, now: Option<String>) -> ProxyInfoJson {
        ProxyInfoJson {
            name: self.name.clone(),
            proto_type: proto.into(),
            udp,
            alive: true,
            history: self.history.history_snapshot(),
            now,
            all: self.members(),
            hidden: self.hidden.then_some(true),
            icon: self.icon.clone(),
        }
    }
    pub fn last_delay_of(
        &self,
        url: &str,
        def: &str,
        pick: impl FnOnce() -> Option<Handler>,
    ) -> Option<u16> {
        let q = if url.is_empty() && !def.is_empty() {
            def
        } else {
            url
        };
        enter_sync_group_depth()
            .and_then(|_g| pick()?.last_delay(q))
            .or_else(|| self.history.last_delay(url))
    }
    pub async fn dial_tcp_over_via(
        &self,
        p: Handler,
        s: BoxedStream,
        m: &Metadata,
    ) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async {
            let mut r = p.dial_tcp_over(s, m).await?;
            r.chain.push(self.name.clone());
            Ok(r)
        })
        .await
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SelectionCacheKey {
    epoch: u64,
    provider_gen: u64,
    provider_ptr: usize,
    reg_len: usize,
    state_ver: u64,
}
impl SelectionCacheKey {
    #[inline]
    fn from_resolved(res: &ResolvedMembers, state_ver: u64) -> Self {
        Self {
            epoch: res.epoch,
            provider_gen: res.provider_gen,
            provider_ptr: res.provider_ptr,
            reg_len: res.reg_len,
            state_ver,
        }
    }
}

struct UrlTestSelection {
    tcp: Option<Handler>,
    udp: Handler,
    selected_name: Option<String>,
    primary_delay: Option<u16>,
}

struct FallbackSelection {
    primary: Handler,
    tcp_candidates: Arc<[Handler]>,
    udp_candidates: Arc<[Handler]>,
    selected_name: String,
    primary_delay: Option<u16>,
}

enum SelectionCacheData {
    Selector {
        chosen: Handler,
        selected_name: String,
    },
    UrlTest(UrlTestSelection),
    Fallback(FallbackSelection),
    LoadBalance {
        udp_members: Arc<[Handler]>,
    },
}

struct SelectionCache {
    key: SelectionCacheKey,
    data: SelectionCacheData,
}

#[derive(Clone)]
pub(crate) enum GroupKind {
    Selector(Arc<RwLock<String>>),
    UrlTest {
        url: String,
        tolerance: u16,
        current: Arc<RwLock<String>>,
    },
    Fallback {
        url: String,
        current: Arc<RwLock<String>>,
    },
    LoadBalance {
        round_robin: bool,
        rr: Arc<AtomicUsize>,
    },
    Relay,
}
pub(crate) struct PolicyGroup {
    base: GroupBase,
    kind: GroupKind,
    selection_cache: ArcSwapOption<SelectionCache>,
}
impl PolicyGroup {
    pub(crate) fn new(base: GroupBase, kind: GroupKind) -> Arc<Self> {
        Arc::new(Self {
            base,
            kind,
            selection_cache: ArcSwapOption::empty(),
        })
    }
    fn is_relay(&self) -> bool {
        matches!(self.kind, GroupKind::Relay)
    }
    #[inline]
    fn fast_selection_cache<R>(
        &self,
        res: &ResolvedMembers,
        map: impl FnOnce(&SelectionCacheData) -> Option<R>,
    ) -> Option<R> {
        let key = SelectionCacheKey::from_resolved(res, crate::proxy::proxy_state_version());
        let guard = self.selection_cache.load();
        let entry = (*guard).as_ref()?;
        if entry.key == key {
            map(&entry.data)
        } else {
            None
        }
    }
    fn rebuild_selector(
        &self,
        res: &ResolvedMembers,
        sel: &Arc<RwLock<String>>,
    ) -> Arc<SelectionCache> {
        let ver_before = crate::proxy::proxy_state_version();
        let mut bumped_ver = None;
        let chosen = if res.members.is_empty() {
            self.base.fallback.clone()
        } else {
            let hit = res.tag_index.get(sel.read().as_str()).copied();
            if let Some(i) = hit {
                res.members[i].clone()
            } else {
                let first = res.members[0].clone();
                let mut w = sel.write();
                if *w != first.name() {
                    let was_empty = w.is_empty();
                    *w = first.name().into();
                    drop(w);
                    if !was_empty {
                        bumped_ver = Some(crate::proxy::bump_proxy_state_version());
                    }
                }
                first
            }
        };
        let selected_name = chosen.name().to_string();
        let (store_ver, can_store) = match bumped_ver {
            Some(v) => (v, v == ver_before.wrapping_add(1)),
            None => (
                ver_before,
                crate::proxy::proxy_state_version() == ver_before,
            ),
        };
        let entry = Arc::new(SelectionCache {
            key: SelectionCacheKey::from_resolved(res, store_ver),
            data: SelectionCacheData::Selector {
                chosen,
                selected_name,
            },
        });
        if can_store {
            self.selection_cache.store(Some(Arc::clone(&entry)));
        }
        entry
    }
    fn rebuild_url_test(
        &self,
        res: &ResolvedMembers,
        url: &str,
        tolerance: u16,
        current: &Arc<RwLock<String>>,
        udp: bool,
    ) -> Arc<SelectionCache> {
        let ver_before = crate::proxy::proxy_state_version();
        let cur = current.read().clone();
        let mut first: Option<(&Handler, Option<u16>)> = None;
        let mut best: Option<(&Handler, u16)> = None;
        let mut cur_e: Option<(&Handler, Option<u16>)> = None;
        let mut udp_first: Option<&Handler> = None;
        let mut udp_best: Option<(&Handler, u16)> = None;
        let mut udp_cur_e: Option<(&Handler, Option<u16>)> = None;

        for p in res.members.iter() {
            let raw_d = p.last_delay(url);
            let d = raw_d.filter(|&v| v > 0);
            if first.is_none() {
                first = Some((p, raw_d));
            }
            let is_cur = p.name() == cur;
            if is_cur {
                cur_e = Some((p, raw_d));
            }
            if let Some(ms) = d {
                if best.is_none_or(|(_, b)| ms < b) {
                    best = Some((p, ms));
                }
            }
            if p.support_udp() {
                if udp_first.is_none() {
                    udp_first = Some(p);
                }
                if is_cur {
                    udp_cur_e = Some((p, d));
                }
                if let Some(ms) = d {
                    if udp_best.is_none_or(|(_, b)| ms < b) {
                        udp_best = Some((p, ms));
                    }
                }
            }
        }

        let (tcp_chosen, tcp_delay, tcp_from_members, tcp_switched) = match first {
            None => (
                self.base.fallback.clone(),
                self.base.fallback.last_delay(url),
                false,
                false,
            ),
            Some((fp, fp_raw)) => match (best, cur_e) {
                (Some((_, bd)), Some((cp, raw)))
                    if raw.is_some_and(|cd| cd > 0 && cd <= bd.saturating_add(tolerance)) =>
                {
                    (cp.clone(), raw, true, false)
                }
                (Some((bp, bd)), _) => (bp.clone(), Some(bd), true, cur != bp.name()),
                (None, Some((cp, raw))) => (cp.clone(), raw, true, false),
                (None, None) => (fp.clone(), fp_raw, true, cur != fp.name()),
            },
        };

        let mut bumped_ver = None;
        let udp_chosen = if !udp && tcp_from_members && tcp_switched {
            let mut w = current.write();
            if *w != tcp_chosen.name() {
                let was_empty = w.is_empty();
                *w = tcp_chosen.name().into();
                drop(w);
                if !was_empty {
                    bumped_ver = Some(crate::proxy::bump_proxy_state_version());
                }
            }
            if tcp_chosen.support_udp() {
                tcp_chosen.clone()
            } else {
                udp_best
                    .map(|(p, _)| p)
                    .or(udp_first)
                    .cloned()
                    .unwrap_or_else(|| self.base.fallback.clone())
            }
        } else {
            match udp_first {
                None => self.base.fallback.clone(),
                Some(uf) => match (udp_best, udp_cur_e) {
                    (Some((_, bd)), Some((cp, Some(cd)))) if cd <= bd.saturating_add(tolerance) => {
                        cp.clone()
                    }
                    (Some((bp, _)), _) => bp.clone(),
                    (None, Some((cp, _))) => cp.clone(),
                    (None, None) => uf.clone(),
                },
            }
        };

        let ut = if udp && tcp_from_members && tcp_switched {
            UrlTestSelection {
                tcp: None,
                udp: udp_chosen,
                selected_name: None,
                primary_delay: None,
            }
        } else {
            let selected_name = tcp_chosen.name().to_string();
            UrlTestSelection {
                tcp: Some(tcp_chosen),
                udp: udp_chosen,
                selected_name: Some(selected_name),
                primary_delay: tcp_delay,
            }
        };

        let (store_ver, can_store) = match bumped_ver {
            Some(v) => (v, v == ver_before.wrapping_add(1)),
            None => (
                ver_before,
                crate::proxy::proxy_state_version() == ver_before,
            ),
        };
        let entry = Arc::new(SelectionCache {
            key: SelectionCacheKey::from_resolved(res, store_ver),
            data: SelectionCacheData::UrlTest(ut),
        });
        if can_store {
            self.selection_cache.store(Some(Arc::clone(&entry)));
        }
        entry
    }
    fn rebuild_fallback(
        &self,
        res: &ResolvedMembers,
        url: &str,
        current: &Arc<RwLock<String>>,
    ) -> Arc<SelectionCache> {
        let ver_before = crate::proxy::proxy_state_version();
        let cur = current.read().clone();
        let mut live_tcp = Vec::with_capacity(res.members.len());
        let mut dead_tcp = Vec::new();
        let mut live_udp = Vec::new();
        let mut dead_udp = Vec::new();
        let mut first_live_delay: Option<Option<u16>> = None;
        let mut first_member_delay: Option<Option<u16>> = None;
        let mut cur_is_live = false;

        for p in res.members.iter() {
            let d = p.last_delay(url);
            if first_member_delay.is_none() {
                first_member_delay = Some(d);
            }
            let is_dead = d == Some(0);
            let udp_ok = p.support_udp();
            if is_dead {
                dead_tcp.push(p.clone());
                if udp_ok {
                    dead_udp.push(p.clone());
                }
            } else {
                if first_live_delay.is_none() {
                    first_live_delay = Some(d);
                }
                if !cur.is_empty() && p.name() == cur {
                    cur_is_live = true;
                }
                live_tcp.push(p.clone());
                if udp_ok {
                    live_udp.push(p.clone());
                }
            }
        }
        live_tcp.extend(dead_tcp);
        live_udp.extend(dead_udp);
        let (primary, primary_delay) = match live_tcp.first() {
            Some(p) => (p.clone(), first_live_delay.or(first_member_delay).flatten()),
            None => (
                self.base.fallback.clone(),
                self.base.fallback.last_delay(url),
            ),
        };
        let selected_name = if cur_is_live {
            cur
        } else {
            primary.name().to_string()
        };
        let entry = Arc::new(SelectionCache {
            key: SelectionCacheKey::from_resolved(res, ver_before),
            data: SelectionCacheData::Fallback(FallbackSelection {
                primary,
                tcp_candidates: Arc::from(live_tcp),
                udp_candidates: Arc::from(live_udp),
                selected_name,
                primary_delay,
            }),
        });
        if crate::proxy::proxy_state_version() == ver_before {
            self.selection_cache.store(Some(Arc::clone(&entry)));
        }
        entry
    }
    fn rebuild_load_balance_udp(&self, res: &ResolvedMembers) -> Arc<[Handler]> {
        let ver_before = crate::proxy::proxy_state_version();
        let udp_members: Arc<[Handler]> = res
            .members
            .iter()
            .filter(|p| p.support_udp())
            .cloned()
            .collect();
        if crate::proxy::proxy_state_version() == ver_before {
            self.selection_cache.store(Some(Arc::new(SelectionCache {
                key: SelectionCacheKey::from_resolved(res, ver_before),
                data: SelectionCacheData::LoadBalance {
                    udp_members: Arc::clone(&udp_members),
                },
            })));
        }
        udp_members
    }
    #[inline]
    fn select_load_balance_member(
        &self,
        members: &[Handler],
        meta: Option<&Metadata>,
        round_robin: bool,
        rr: &AtomicUsize,
    ) -> Handler {
        let len = members.len();
        if len == 0 {
            return self.base.fallback.clone();
        }
        let idx = if round_robin {
            rr.fetch_add(1, Ordering::Relaxed) % len
        } else {
            let h = meta
                .map(Metadata::host_key)
                .unwrap_or_default()
                .bytes()
                .fold(0xcbf29ce484222325u64, |h, b| {
                    (h ^ b as u64).wrapping_mul(0x100000001b3)
                });
            (h as usize) % len
        };
        members[idx].clone()
    }
    fn pick(&self, meta: Option<&Metadata>, udp: bool) -> Handler {
        let res = self.base.source.resolve_cached();
        match &self.kind {
            GroupKind::Selector(sel) => {
                if let Some(h) = self.fast_selection_cache(&res, |d| match d {
                    SelectionCacheData::Selector { chosen, .. } => Some(chosen.clone()),
                    _ => None,
                }) {
                    return h;
                }
                let entry = self.rebuild_selector(&res, sel);
                match &entry.data {
                    SelectionCacheData::Selector { chosen, .. } => chosen.clone(),
                    _ => unreachable!(),
                }
            }
            GroupKind::UrlTest {
                url,
                tolerance,
                current,
            } => {
                if let Some(h) = self.fast_selection_cache(&res, |d| match d {
                    SelectionCacheData::UrlTest(ut) => {
                        if udp {
                            Some(ut.udp.clone())
                        } else {
                            ut.tcp.clone()
                        }
                    }
                    _ => None,
                }) {
                    return h;
                }
                let entry = self.rebuild_url_test(&res, url, *tolerance, current, udp);
                match &entry.data {
                    SelectionCacheData::UrlTest(ut) => {
                        if udp {
                            ut.udp.clone()
                        } else {
                            ut.tcp.clone().expect("non-UDP url-test rebuild sets tcp")
                        }
                    }
                    _ => unreachable!(),
                }
            }
            GroupKind::Fallback { url, current } => {
                if let Some(h) = self.fast_selection_cache(&res, |d| match d {
                    SelectionCacheData::Fallback(fb) => Some(fb.primary.clone()),
                    _ => None,
                }) {
                    return h;
                }
                let entry = self.rebuild_fallback(&res, url, current);
                match &entry.data {
                    SelectionCacheData::Fallback(fb) => fb.primary.clone(),
                    _ => unreachable!(),
                }
            }
            GroupKind::LoadBalance { round_robin, rr } => {
                if !udp {
                    return self.select_load_balance_member(&res.members, meta, *round_robin, rr);
                }
                if let Some(h) = self.fast_selection_cache(&res, |d| match d {
                    SelectionCacheData::LoadBalance { udp_members } => {
                        Some(self.select_load_balance_member(udp_members, meta, *round_robin, rr))
                    }
                    _ => None,
                }) {
                    return h;
                }
                let udp_members = self.rebuild_load_balance_udp(&res);
                self.select_load_balance_member(&udp_members, meta, *round_robin, rr)
            }
            GroupKind::Relay => self.base.fallback.clone(),
        }
    }
    async fn dial_policy<T: Send, Fut: std::future::Future<Output = Result<T>> + Send>(
        &self,
        meta: &Metadata,
        udp: bool,
        dial: impl Fn(Handler) -> Fut + Send + Sync,
        chain: fn(&mut T) -> &mut Vec<String>,
    ) -> Result<T> {
        run_with_group_depth(&self.base.name, async {
            if let GroupKind::Fallback { url, current } = &self.kind {
                let (is_empty, candidates) = {
                    let res = self.base.source.resolve_cached();
                    if let Some(pair) = self.fast_selection_cache(&res, |d| match d {
                        SelectionCacheData::Fallback(fb) => Some((
                            fb.tcp_candidates.is_empty(),
                            if udp {
                                Arc::clone(&fb.udp_candidates)
                            } else {
                                Arc::clone(&fb.tcp_candidates)
                            },
                        )),
                        _ => None,
                    }) {
                        pair
                    } else {
                        let entry = self.rebuild_fallback(&res, url, current);
                        match &entry.data {
                            SelectionCacheData::Fallback(fb) => (
                                fb.tcp_candidates.is_empty(),
                                if udp {
                                    Arc::clone(&fb.udp_candidates)
                                } else {
                                    Arc::clone(&fb.tcp_candidates)
                                },
                            ),
                            _ => unreachable!(),
                        }
                    }
                };
                if is_empty {
                    return dial(self.base.fallback.clone()).await;
                }
                let mut err = None;
                for p in candidates.iter() {
                    match dial(p.clone()).await {
                        Ok(mut r) => {
                            if *current.read() != p.name() {
                                let mut w = current.write();
                                if *w != p.name() {
                                    *w = p.name().into();
                                    drop(w);
                                    crate::proxy::bump_proxy_state_version();
                                }
                            }
                            chain(&mut r).push(self.base.name.clone());
                            return Ok(r);
                        }
                        Err(e) => err = Some(e),
                    }
                }
                return Err(err.unwrap_or_else(|| {
                    anyhow!(
                        "all {}fallback members failed",
                        if udp { "UDP " } else { "" }
                    )
                }));
            }
            let mut r = dial(self.pick(Some(meta), udp)).await?;
            chain(&mut r).push(self.base.name.clone());
            Ok(r)
        })
        .await
    }
    fn relay_leaves(&self, meta: &Metadata) -> Result<Vec<Handler>> {
        fn flatten(h: &Handler, m: &Metadata, d: usize, out: &mut Vec<Handler>) -> Result<()> {
            if d >= MAX_GROUP_RECURSION_DEPTH {
                bail!("proxy group cycle at '{}'", h.name());
            }
            if let Some(cs) = h.expand_relay_group() {
                for c in &cs {
                    flatten(c, m, d + 1, out)?;
                }
            } else if h.relay_candidates(m).is_some() {
                out.push(h.clone());
            } else if let Some(c) = h.select_relay_member(m) {
                flatten(&c, m, d + 1, out)?;
            } else {
                out.push(h.clone());
            }
            Ok(())
        }
        let res = self.base.source.resolve_cached();
        let mut leaves = Vec::with_capacity(res.members.len().max(1));
        if res.members.is_empty() {
            flatten(&self.base.fallback, meta, 1, &mut leaves)?;
        } else {
            for hop in res.members.iter() {
                flatten(hop, meta, 1, &mut leaves)?;
            }
        }
        Ok(leaves)
    }
    fn build_hop_meta(&self, nh: &Handler, meta: &Metadata) -> Result<Metadata> {
        let (srv, port) = nh.relay_endpoint(meta).ok_or_else(|| {
            anyhow!(
                "relay '{}' hop '{}' has no chainable endpoint",
                self.base.name,
                nh.name()
            )
        })?;
        let c = srv.trim().trim_start_matches('[').trim_end_matches(']');
        let tgt = c
            .parse::<IpAddr>()
            .map(|ip| TargetAddr::Ip(SocketAddr::new(ip, port)))
            .unwrap_or_else(|_| TargetAddr::Domain(c.into(), port));
        Ok(Metadata::from_target(Network::Tcp, "Relay", None, tgt))
    }
    fn dial_relay_from<'a>(
        &'a self,
        hops: &'a [Handler],
        incoming: Option<BoxedStream>,
        meta: &'a Metadata,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<DialedTcp>> + Send + 'a>> {
        Box::pin(async move {
            let Some(hop) = hops.first() else {
                return match incoming {
                    Some(s) => self.base.fallback.dial_tcp_over(s, meta).await,
                    None => self.base.fallback.dial_tcp(meta).await,
                };
            };
            if hops.len() == 1 {
                return match incoming {
                    Some(s) => hop.dial_tcp_over(s, meta).await,
                    None => hop.dial_tcp(meta).await,
                };
            }
            let (next, rest) = (&hops[1], &hops[1..]);
            if incoming.is_none() {
                let next_meta = if hops.len() == 2 {
                    meta.clone()
                } else {
                    self.build_hop_meta(&hops[2], meta)?
                };
                if let Some(next_cands) = next.relay_candidates(&next_meta) {
                    let mut last_err = None;
                    for nc in next_cands.into_iter().take(3) {
                        if nc.name() == next.name() {
                            continue;
                        }
                        let mut sub = Vec::with_capacity(hops.len());
                        sub.push(hop.clone());
                        sub.push(nc.clone());
                        sub.extend_from_slice(&hops[2..]);
                        let t0 = std::time::Instant::now();
                        match self.dial_relay_from(&sub, None, meta).await {
                            Ok(mut d) => {
                                next.record_relay_feedback(
                                    &next_meta,
                                    nc.name(),
                                    true,
                                    t0.elapsed(),
                                    None,
                                );
                                if let Some(pos) = d.chain.iter().position(|x| x == nc.name()) {
                                    if d.chain.get(pos + 1).map(String::as_str) != Some(next.name())
                                    {
                                        d.chain.insert(pos + 1, next.name().into());
                                    }
                                }
                                return Ok(d);
                            }
                            Err(e) => {
                                next.record_relay_feedback(
                                    &next_meta,
                                    nc.name(),
                                    false,
                                    t0.elapsed(),
                                    Some(&e),
                                );
                                last_err = Some(e);
                            }
                        }
                    }
                    return Err(last_err.unwrap_or_else(|| {
                        anyhow!(
                            "all relay candidates failed on '{}' in relay '{}'",
                            next.name(),
                            self.base.name
                        )
                    }));
                }
            }
            let hm = self.build_hop_meta(next, meta)?;
            if incoming.is_none() {
                if let Some(cands) = hop.relay_candidates(&hm) {
                    let mut last_err = None;
                    for cand in cands.into_iter().take(3) {
                        let t0 = std::time::Instant::now();
                        let d0 = match cand.dial_tcp(&hm).await {
                            Ok(d) => d,
                            Err(e) => {
                                hop.record_relay_feedback(
                                    &hm,
                                    cand.name(),
                                    false,
                                    t0.elapsed(),
                                    Some(&e),
                                );
                                last_err = Some(e);
                                continue;
                            }
                        };
                        match self.dial_relay_from(rest, Some(d0.stream), meta).await {
                            Ok(mut tail) => {
                                hop.record_relay_feedback(
                                    &hm,
                                    cand.name(),
                                    true,
                                    t0.elapsed(),
                                    None,
                                );
                                tail.chain.extend(d0.chain);
                                if tail.chain.last().map(String::as_str) != Some(hop.name()) {
                                    tail.chain.push(hop.name().into());
                                }
                                return Ok(tail);
                            }
                            Err(e) => {
                                hop.record_relay_feedback(
                                    &hm,
                                    cand.name(),
                                    false,
                                    t0.elapsed(),
                                    Some(&e),
                                );
                                last_err = Some(e);
                            }
                        }
                    }
                    return Err(last_err.unwrap_or_else(|| {
                        anyhow!(
                            "all relay candidates failed on '{}' in relay '{}'",
                            hop.name(),
                            self.base.name
                        )
                    }));
                }
            }
            let d0 = match incoming {
                Some(s) => hop.dial_tcp_over(s, &hm).await?,
                None => hop.dial_tcp(&hm).await?,
            };
            let mut tail = self.dial_relay_from(rest, Some(d0.stream), meta).await?;
            tail.chain.extend(d0.chain);
            Ok(tail)
        })
    }
    async fn dial_relay(&self, stream: Option<BoxedStream>, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.base.name, async {
            let leaves = self.relay_leaves(meta)?;
            if leaves.is_empty() {
                return match stream {
                    Some(s) => self.base.fallback.dial_tcp_over(s, meta).await,
                    None => self.base.fallback.dial_tcp(meta).await,
                };
            }
            let mut out = self.dial_relay_from(&leaves, stream, meta).await?;
            out.chain.push(self.base.name.clone());
            Ok(out)
        })
        .await
    }
}

#[async_trait]
impl OutboundHandler for PolicyGroup {
    fn name(&self) -> &str {
        &self.base.name
    }
    fn proto_type(&self) -> &str {
        match self.kind {
            GroupKind::Selector(_) => "Selector",
            GroupKind::UrlTest { .. } => "URLTest",
            GroupKind::Fallback { .. } => "Fallback",
            GroupKind::LoadBalance { .. } => "LoadBalance",
            GroupKind::Relay => "Relay",
        }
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
        self.selection_cache.store(None);
    }
    fn mark_group_touched(&self) {
        self.base.touched.store(true, Ordering::Release);
    }
    fn take_group_touched(&self) -> bool {
        self.base.touched.swap(false, Ordering::AcqRel)
    }
    fn fork_for_snapshot(
        &self,
        dns_view: &Arc<crate::dns::DnsConfigView>,
        local_ports: &Arc<RwLock<std::collections::HashSet<u16>>>,
        rule_sets: &Option<Arc<dyn crate::rules::RuleSetLookup>>,
        registry: &Arc<RwLock<HashMap<String, Handler>>>,
        dyn_slot: &Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    ) -> Option<Handler> {
        Some(Arc::new(Self {
            base: self
                .base
                .fork(dns_view, local_ports, rule_sets, registry, dyn_slot),
            kind: self.kind.clone(),
            selection_cache: ArcSwapOption::empty(),
        }))
    }
    fn info_json(&self) -> ProxyInfoJson {
        self.base.info_json(
            self.proto_type(),
            self.support_udp(),
            self.current_selected(),
        )
    }
    fn support_udp(&self) -> bool {
        match self.kind {
            GroupKind::Relay => false,
            GroupKind::Selector(_) => {
                !self.base.disable_udp
                    && enter_sync_group_depth()
                        .is_some_and(|_g| self.pick(None, false).support_udp())
            }
            _ => {
                !self.base.disable_udp
                    && self
                        .base
                        .support_udp_in(&self.base.source.resolve_cached().members)
            }
        }
    }
    fn last_delay(&self, u: &str) -> Option<u16> {
        match &self.kind {
            GroupKind::Selector(_) => self
                .base
                .last_delay_of(u, "", || Some(self.pick(None, false))),
            GroupKind::UrlTest {
                url,
                tolerance,
                current,
            } => {
                if u.is_empty() || u == url {
                    enter_sync_group_depth()
                        .and_then(|_g| {
                            let res = self.base.source.resolve_cached();
                            if let Some(d) = self.fast_selection_cache(&res, |d| match d {
                                SelectionCacheData::UrlTest(ut) if ut.tcp.is_some() => {
                                    Some(ut.primary_delay)
                                }
                                _ => None,
                            }) {
                                return d;
                            }
                            let entry =
                                self.rebuild_url_test(&res, url, *tolerance, current, false);
                            match &entry.data {
                                SelectionCacheData::UrlTest(ut) => ut.primary_delay,
                                _ => unreachable!(),
                            }
                        })
                        .or_else(|| self.base.history.last_delay(u))
                } else {
                    self.base
                        .last_delay_of(u, url, || Some(self.pick(None, false)))
                }
            }
            GroupKind::Fallback { url, current } => {
                if u.is_empty() || u == url {
                    enter_sync_group_depth()
                        .and_then(|_g| {
                            let res = self.base.source.resolve_cached();
                            if let Some(d) = self.fast_selection_cache(&res, |d| match d {
                                SelectionCacheData::Fallback(fb) => Some(fb.primary_delay),
                                _ => None,
                            }) {
                                return d;
                            }
                            let entry = self.rebuild_fallback(&res, url, current);
                            match &entry.data {
                                SelectionCacheData::Fallback(fb) => fb.primary_delay,
                                _ => unreachable!(),
                            }
                        })
                        .or_else(|| self.base.history.last_delay(u))
                } else {
                    self.base
                        .last_delay_of(u, url, || Some(self.pick(None, false)))
                }
            }
            _ => self.base.history.last_delay(u),
        }
    }
    fn select_member(&self, name: &str) -> Result<()> {
        let GroupKind::Selector(sel) = &self.kind else {
            bail!("outbound '{}' is not selectable", self.base.name)
        };
        if !self
            .base
            .source
            .resolve_cached()
            .tag_index
            .contains_key(name)
        {
            bail!(
                "proxy '{}' not exist in selector '{}'",
                name,
                self.base.name
            );
        }
        *sel.write() = name.into();
        crate::proxy::bump_proxy_state_version();
        Ok(())
    }
    fn current_selected(&self) -> Option<String> {
        match &self.kind {
            GroupKind::LoadBalance { .. } => {
                self.base.source.resolve_cached().tags.first().cloned()
            }
            GroupKind::Relay => self.base.source.resolve_cached().tags.last().cloned(),
            GroupKind::Selector(sel) => {
                let res = self.base.source.resolve_cached();
                if let Some(name) = self.fast_selection_cache(&res, |d| match d {
                    SelectionCacheData::Selector { selected_name, .. } => {
                        Some(selected_name.clone())
                    }
                    _ => None,
                }) {
                    return Some(name);
                }
                let entry = self.rebuild_selector(&res, sel);
                match &entry.data {
                    SelectionCacheData::Selector { selected_name, .. } => {
                        Some(selected_name.clone())
                    }
                    _ => unreachable!(),
                }
            }
            GroupKind::UrlTest {
                url,
                tolerance,
                current,
            } => {
                let res = self.base.source.resolve_cached();
                if let Some(name) = self.fast_selection_cache(&res, |d| match d {
                    SelectionCacheData::UrlTest(ut) => ut.selected_name.clone(),
                    _ => None,
                }) {
                    return Some(name);
                }
                let entry = self.rebuild_url_test(&res, url, *tolerance, current, false);
                match &entry.data {
                    SelectionCacheData::UrlTest(ut) => ut.selected_name.clone(),
                    _ => unreachable!(),
                }
            }
            GroupKind::Fallback { url, current } => {
                let res = self.base.source.resolve_cached();
                if let Some(name) = self.fast_selection_cache(&res, |d| match d {
                    SelectionCacheData::Fallback(fb) => Some(fb.selected_name.clone()),
                    _ => None,
                }) {
                    return Some(name);
                }
                let entry = self.rebuild_fallback(&res, url, current);
                match &entry.data {
                    SelectionCacheData::Fallback(fb) => Some(fb.selected_name.clone()),
                    _ => unreachable!(),
                }
            }
        }
    }
    fn expand_relay_group(&self) -> Option<Vec<Handler>> {
        self.is_relay().then(|| {
            let res = self.base.source.resolve_cached();
            if res.members.is_empty() {
                vec![self.base.fallback.clone()]
            } else {
                res.members.to_vec()
            }
        })
    }
    fn relay_endpoint(&self, m: &Metadata) -> Option<(String, u16)> {
        let _g = enter_sync_group_depth()?;
        if self.is_relay() {
            self.relay_leaves(m).ok()?.first()?.relay_endpoint(m)
        } else {
            self.pick(Some(m), false).relay_endpoint(m)
        }
    }
    fn select_relay_member(&self, m: &Metadata) -> Option<Handler> {
        self.base.note_traffic(m);
        (!self.is_relay()).then(|| self.pick(Some(m), false))
    }
    async fn dial_tcp_over(&self, s: BoxedStream, m: &Metadata) -> Result<DialedTcp> {
        self.base.note_traffic(m);
        if self.is_relay() {
            return self.dial_relay(Some(s), m).await;
        }
        self.base
            .dial_tcp_over_via(self.pick(Some(m), false), s, m)
            .await
    }
    async fn dial_tcp(&self, m: &Metadata) -> Result<DialedTcp> {
        self.base.note_traffic(m);
        if self.is_relay() {
            return self.dial_relay(None, m).await;
        }
        self.dial_policy(
            m,
            false,
            |p| async move { p.dial_tcp(m).await },
            |r| &mut r.chain,
        )
        .await
    }
    async fn dial_udp(&self, m: &Metadata) -> Result<DialedUdp> {
        self.base.note_traffic(m);
        if self.is_relay() {
            bail!("UDP unsupported on relay '{}'", self.base.name);
        }
        if self.base.disable_udp {
            bail!("UDP disabled on {} '{}'", self.proto_type(), self.base.name);
        }
        self.dial_policy(
            m,
            true,
            |p| async move { p.dial_udp(m).await },
            |r| &mut r.chain,
        )
        .await
    }
}
