use crate::common::{stream::BoxedStream, Metadata, Network, TargetAddr};
use crate::config::RawConfig;
use crate::dns::DnsResolver;
use crate::geodata::GeoDatabase;
use crate::proxy::{
    group::{
        enter_sync_group_depth, run_with_group_depth, smart::SmartGroup, DynamicProviderLookup,
        GroupBase, GroupKind, MemberSource, PolicyGroup,
    },
    outbound::{
        build_outbound_with_context,
        direct::{DirectOutbound, MissingOutbound, RejectOutbound},
    },
    DialedTcp, DialedUdp, OutboundHandler, ProxyInfoJson,
};
use crate::rules::{RuleEngine, RuleSetLookup};
use crate::sniffer::Sniffer;
use anyhow::Result;
use async_trait::async_trait;
use parking_lot::RwLock;
use regex::Regex;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{atomic::AtomicUsize, Arc, Weak},
};

pub type Handler = Arc<dyn OutboundHandler>;
pub type ProxyRegistry = HashMap<String, Handler>;
pub const DEFAULT_TEST_URL: &str = "http://www.gstatic.com/generate_204";

pub(crate) fn strip_brackets(s: &str) -> &str {
    s.trim().trim_start_matches('[').trim_end_matches(']')
}

pub(crate) fn parse_target_hp(host: &str, port: u16) -> TargetAddr {
    let c = strip_brackets(host);
    c.parse::<IpAddr>()
        .map(|ip| TargetAddr::Ip(SocketAddr::new(ip, port)))
        .unwrap_or_else(|_| TargetAddr::Domain(c.into(), port))
}

pub fn canonical_builtin_proxy(name: &str) -> Option<&'static str> {
    if name.eq_ignore_ascii_case("DIRECT") {
        Some("DIRECT")
    } else if name.eq_ignore_ascii_case("REJECT") {
        Some("REJECT")
    } else if name.eq_ignore_ascii_case("REJECT-DROP") {
        Some("REJECT-DROP")
    } else if name.eq_ignore_ascii_case("PASS") {
        Some("PASS")
    } else if name.eq_ignore_ascii_case("COMPATIBLE") {
        Some("COMPATIBLE")
    } else if name.eq_ignore_ascii_case("GLOBAL") {
        Some("GLOBAL")
    } else {
        None
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TunnelMode {
    #[default]
    Rule = 0,
    Global = 1,
    Direct = 2,
}

impl TunnelMode {
    pub fn try_parse(s: &str) -> std::result::Result<Self, String> {
        let t = s.trim();
        if t.eq_ignore_ascii_case("rule") {
            Ok(Self::Rule)
        } else if t.eq_ignore_ascii_case("global") {
            Ok(Self::Global)
        } else if t.eq_ignore_ascii_case("direct") {
            Ok(Self::Direct)
        } else {
            Err(format!(
                "invalid mode '{t}' (expected 'rule', 'global', or 'direct')"
            ))
        }
    }

    pub fn parse(s: &str) -> Self {
        let t = s.trim();
        if t.eq_ignore_ascii_case("global") {
            Self::Global
        } else if t.eq_ignore_ascii_case("direct") {
            Self::Direct
        } else {
            Self::Rule
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }
}

struct LazyNamedFallback {
    name: String,
    reg: Weak<RwLock<ProxyRegistry>>,
    dyn_p: Weak<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
}

impl LazyNamedFallback {
    fn res(&self) -> Handler {
        let from_reg = self.reg.upgrade().and_then(|r| {
            let reg = r.read();
            reg.get(&self.name)
                .or_else(|| canonical_builtin_proxy(&self.name).and_then(|c| reg.get(c)))
                .cloned()
        });
        from_reg
            .or_else(|| {
                self.dyn_p
                    .upgrade()
                    .and_then(|d| d.read().as_ref().and_then(|p| p.find_proxy(&self.name)))
            })
            .unwrap_or_else(|| MissingOutbound::not_found(&self.name))
    }
}

#[async_trait]
impl OutboundHandler for LazyNamedFallback {
    fn name(&self) -> &str {
        &self.name
    }
    fn proto_type(&self) -> &str {
        "FallbackRef"
    }
    fn is_registry_group(&self) -> bool {
        true
    }
    fn support_udp(&self) -> bool {
        enter_sync_group_depth().is_some_and(|_g| self.res().support_udp())
    }
    fn relay_endpoint(&self, m: &Metadata) -> Option<(String, u16)> {
        let _g = enter_sync_group_depth()?;
        self.res().relay_endpoint(m)
    }
    fn select_relay_member(&self, _: &Metadata) -> Option<Handler> {
        Some(self.res())
    }
    fn relay_candidates(&self, m: &Metadata) -> Option<Vec<Handler>> {
        let _g = enter_sync_group_depth()?;
        self.res().relay_candidates(m)
    }
    fn record_relay_feedback(
        &self,
        m: &Metadata,
        tag: &str,
        ok: bool,
        el: std::time::Duration,
        err: Option<&anyhow::Error>,
    ) {
        if let Some(_g) = enter_sync_group_depth() {
            self.res().record_relay_feedback(m, tag, ok, el, err);
        }
    }
    fn smart_inspect_json(&self, limit: usize) -> Option<serde_json::Value> {
        let _g = enter_sync_group_depth()?;
        self.res().smart_inspect_json(limit)
    }
    fn smart_decisions_json(&self, limit: usize) -> Option<Vec<serde_json::Value>> {
        let _g = enter_sync_group_depth()?;
        self.res().smart_decisions_json(limit)
    }
    async fn dial_tcp(&self, m: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async { self.res().dial_tcp(m).await }).await
    }
    async fn dial_tcp_over(&self, s: BoxedStream, m: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async { self.res().dial_tcp_over(s, m).await }).await
    }
    async fn dial_udp(&self, m: &Metadata) -> Result<DialedUdp> {
        run_with_group_depth(&self.name, async { self.res().dial_udp(m).await }).await
    }
    fn fork_for_snapshot(
        &self,
        _dns_view: &Arc<crate::dns::DnsConfigView>,
        _local_ports: &Arc<RwLock<HashSet<u16>>>,
        _rule_sets: &Option<Arc<dyn RuleSetLookup>>,
        registry: &Arc<RwLock<ProxyRegistry>>,
        dyn_slot: &Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    ) -> Option<Handler> {
        Some(Arc::new(Self {
            name: self.name.clone(),
            reg: Arc::downgrade(registry),
            dyn_p: Arc::downgrade(dyn_slot),
        }))
    }
}

struct DialerProxyOutbound {
    inner: Handler,
    dialer_name: String,
    reg: Weak<RwLock<ProxyRegistry>>,
    dyn_p: Weak<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
}

impl DialerProxyOutbound {
    fn resolve_dialer(&self) -> Handler {
        let from_reg = self.reg.upgrade().and_then(|r| {
            let reg = r.read();
            reg.get(&self.dialer_name)
                .or_else(|| canonical_builtin_proxy(&self.dialer_name).and_then(|c| reg.get(c)))
                .cloned()
        });
        from_reg
            .or_else(|| {
                self.dyn_p.upgrade().and_then(|d| {
                    d.read()
                        .as_ref()
                        .and_then(|p| p.find_proxy(&self.dialer_name))
                })
            })
            .unwrap_or_else(|| MissingOutbound::not_found(&self.dialer_name))
    }
}

#[async_trait]
impl OutboundHandler for DialerProxyOutbound {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn proto_type(&self) -> &str {
        self.inner.proto_type()
    }
    fn is_registry_group(&self) -> bool {
        true
    }
    fn support_udp(&self) -> bool {
        false
    }
    fn delay_history(&self) -> Option<&crate::proxy::DelayHistory> {
        self.inner.delay_history()
    }
    fn delay_history_arc(&self) -> Option<Arc<crate::proxy::DelayHistory>> {
        self.inner.delay_history_arc()
    }
    fn last_delay(&self, u: &str) -> Option<u16> {
        self.inner.last_delay(u)
    }
    fn record_delay(&self, u: &str, d: u16) {
        self.inner.record_delay(u, d);
    }
    fn info_json(&self) -> ProxyInfoJson {
        let mut info = self.inner.info_json();
        info.udp = false;
        info
    }
    fn relay_endpoint(&self, m: &Metadata) -> Option<(String, u16)> {
        self.inner.relay_endpoint(m)
    }
    async fn dial_tcp_over(&self, s: BoxedStream, m: &Metadata) -> Result<DialedTcp> {
        self.inner.dial_tcp_over(s, m).await
    }
    async fn dial_udp(&self, _m: &Metadata) -> Result<DialedUdp> {
        anyhow::bail!(
            "UDP unsupported over dialer-proxy '{}' -> '{}'",
            self.inner.name(),
            self.dialer_name
        )
    }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(self.inner.name(), async {
            let (srv, port) = self.inner.relay_endpoint(meta).ok_or_else(|| {
                anyhow::anyhow!(
                    "proxy '{}' ({}) cannot use dialer-proxy '{}' (no chainable endpoint)",
                    self.inner.name(),
                    self.inner.proto_type(),
                    self.dialer_name
                )
            })?;
            let hop_meta = Metadata::from_target(
                Network::Tcp,
                "DialerProxy",
                None,
                parse_target_hp(&srv, port),
            );
            let underlying = self.resolve_dialer();
            if let Some(cands) = underlying.relay_candidates(&hop_meta) {
                let mut last_err = None;
                for cand in cands.into_iter().take(3) {
                    let t0 = std::time::Instant::now();
                    let d = match cand.dial_tcp(&hop_meta).await {
                        Ok(d) => d,
                        Err(e) => {
                            underlying.record_relay_feedback(
                                &hop_meta,
                                cand.name(),
                                false,
                                t0.elapsed(),
                                Some(&e),
                            );
                            last_err = Some(e);
                            continue;
                        }
                    };
                    match self.inner.dial_tcp_over(d.stream, meta).await {
                        Ok(mut out) => {
                            underlying.record_relay_feedback(
                                &hop_meta,
                                cand.name(),
                                true,
                                t0.elapsed(),
                                None,
                            );
                            out.chain.extend(d.chain);
                            if out.chain.last().map(String::as_str) != Some(underlying.name()) {
                                out.chain.push(underlying.name().into());
                            }
                            return Ok(out);
                        }
                        Err(e) => {
                            underlying.record_relay_feedback(
                                &hop_meta,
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
                    anyhow::anyhow!(
                        "all dialer-proxy '{}' candidates failed for '{}'",
                        self.dialer_name,
                        self.inner.name()
                    )
                }));
            }
            let d = underlying.dial_tcp(&hop_meta).await?;
            let mut out = self.inner.dial_tcp_over(d.stream, meta).await?;
            out.chain.extend(d.chain);
            Ok(out)
        })
        .await
    }
    fn bind_routing_snapshot(
        &self,
        dns_view: &Arc<crate::dns::DnsConfigView>,
        local_ports: &Arc<RwLock<HashSet<u16>>>,
        rule_sets: &Option<Arc<dyn RuleSetLookup>>,
    ) -> Option<Handler> {
        let inner = self
            .inner
            .bind_routing_snapshot(dns_view, local_ports, rule_sets)?;
        Some(Arc::new(Self {
            inner,
            dialer_name: self.dialer_name.clone(),
            reg: self.reg.clone(),
            dyn_p: self.dyn_p.clone(),
        }))
    }
    fn fork_for_snapshot(
        &self,
        dns_view: &Arc<crate::dns::DnsConfigView>,
        local_ports: &Arc<RwLock<HashSet<u16>>>,
        rule_sets: &Option<Arc<dyn RuleSetLookup>>,
        registry: &Arc<RwLock<ProxyRegistry>>,
        dyn_slot: &Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    ) -> Option<Handler> {
        let inner = self
            .inner
            .fork_for_snapshot(dns_view, local_ports, rule_sets, registry, dyn_slot)
            .unwrap_or_else(|| self.inner.clone());
        Some(Arc::new(Self {
            inner,
            dialer_name: self.dialer_name.clone(),
            reg: Arc::downgrade(registry),
            dyn_p: Arc::downgrade(dyn_slot),
        }))
    }
}

struct SnapshotPinnedHandler {
    inner: Handler,
    _reg: Arc<RwLock<ProxyRegistry>>,
    _dyn_slot: Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
}

impl SnapshotPinnedHandler {
    #[inline]
    fn pin(&self, h: Handler) -> Handler {
        if h.is_registry_group() {
            Arc::new(Self {
                inner: h,
                _reg: self._reg.clone(),
                _dyn_slot: self._dyn_slot.clone(),
            })
        } else {
            h
        }
    }
}

#[async_trait]
impl OutboundHandler for SnapshotPinnedHandler {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn proto_type(&self) -> &str {
        self.inner.proto_type()
    }
    fn support_udp(&self) -> bool {
        self.inner.support_udp()
    }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        self.inner.dial_tcp(meta).await
    }
    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        self.inner.dial_udp(meta).await
    }
    async fn dial_tcp_over(&self, s: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        self.inner.dial_tcp_over(s, meta).await
    }
    fn relay_endpoint(&self, meta: &Metadata) -> Option<(String, u16)> {
        self.inner.relay_endpoint(meta)
    }
    fn select_relay_member(&self, meta: &Metadata) -> Option<Handler> {
        self.inner.select_relay_member(meta).map(|h| self.pin(h))
    }
    fn expand_relay_group(&self) -> Option<Vec<Handler>> {
        self.inner
            .expand_relay_group()
            .map(|v| v.into_iter().map(|h| self.pin(h)).collect())
    }
    fn relay_candidates(&self, meta: &Metadata) -> Option<Vec<Handler>> {
        self.inner
            .relay_candidates(meta)
            .map(|v| v.into_iter().map(|h| self.pin(h)).collect())
    }
    fn record_relay_feedback(
        &self,
        meta: &Metadata,
        tag: &str,
        ok: bool,
        el: std::time::Duration,
        err: Option<&anyhow::Error>,
    ) {
        self.inner.record_relay_feedback(meta, tag, ok, el, err);
    }
    fn smart_inspect_json(&self, limit: usize) -> Option<serde_json::Value> {
        self.inner.smart_inspect_json(limit)
    }
    fn smart_decisions_json(&self, limit: usize) -> Option<Vec<serde_json::Value>> {
        self.inner.smart_decisions_json(limit)
    }
    fn inherit_runtime_state(&self, prev: &dyn OutboundHandler) {
        self.inner.inherit_runtime_state(prev);
    }
    fn export_smart_engine_any(&self) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        self.inner.export_smart_engine_any()
    }
    fn delay_history(&self) -> Option<&crate::proxy::DelayHistory> {
        self.inner.delay_history()
    }
    fn delay_history_arc(&self) -> Option<Arc<crate::proxy::DelayHistory>> {
        self.inner.delay_history_arc()
    }
    fn last_delay(&self, u: &str) -> Option<u16> {
        self.inner.last_delay(u)
    }
    fn record_delay(&self, u: &str, d: u16) {
        self.inner.record_delay(u, d);
    }
    fn info_json(&self) -> ProxyInfoJson {
        self.inner.info_json()
    }
    fn select_member(&self, name: &str) -> Result<()> {
        self.inner.select_member(name)
    }
    fn current_selected(&self) -> Option<String> {
        self.inner.current_selected()
    }
    fn members(&self) -> Option<Vec<String>> {
        self.inner.members()
    }
    fn sync_dynamic_members(&self) {
        self.inner.sync_dynamic_members();
    }
    fn mark_group_touched(&self) {
        self.inner.mark_group_touched();
    }
    fn take_group_touched(&self) -> bool {
        self.inner.take_group_touched()
    }
    fn bind_routing_snapshot(
        &self,
        dns_view: &Arc<crate::dns::DnsConfigView>,
        local_ports: &Arc<RwLock<HashSet<u16>>>,
        rule_sets: &Option<Arc<dyn RuleSetLookup>>,
    ) -> Option<Handler> {
        self.inner
            .bind_routing_snapshot(dns_view, local_ports, rule_sets)
    }
    fn fork_for_snapshot(
        &self,
        dns_view: &Arc<crate::dns::DnsConfigView>,
        local_ports: &Arc<RwLock<HashSet<u16>>>,
        rule_sets: &Option<Arc<dyn RuleSetLookup>>,
        registry: &Arc<RwLock<ProxyRegistry>>,
        dyn_slot: &Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    ) -> Option<Handler> {
        self.inner
            .fork_for_snapshot(dns_view, local_ports, rule_sets, registry, dyn_slot)
    }
    fn is_registry_group(&self) -> bool {
        false
    }
}

pub struct RouteDecision {
    pub generation: u64,
    pub handler: Handler,
    pub rule_type: String,
    pub rule_payload: String,
}

struct SnapshotBoundProviderLookup {
    inner: Arc<dyn DynamicProviderLookup>,
    dns_cfg: Arc<crate::dns::DnsConfigView>,
    local_ports: Arc<RwLock<HashSet<u16>>>,
    rule_providers: Option<Arc<dyn RuleSetLookup>>,
}

impl SnapshotBoundProviderLookup {
    #[inline]
    fn bind(&self, h: Handler) -> Handler {
        h.bind_routing_snapshot(&self.dns_cfg, &self.local_ports, &self.rule_providers)
            .unwrap_or(h)
    }
}

impl DynamicProviderLookup for SnapshotBoundProviderLookup {
    fn provider_proxies(&self, name: &str) -> Vec<Handler> {
        self.inner
            .provider_proxies(name)
            .into_iter()
            .map(|h| self.bind(h))
            .collect()
    }

    fn all_provider_proxies(&self) -> Vec<Handler> {
        self.inner
            .all_provider_proxies()
            .into_iter()
            .map(|h| self.bind(h))
            .collect()
    }

    fn find_proxy(&self, name: &str) -> Option<Handler> {
        self.inner.find_proxy(name).map(|h| self.bind(h))
    }

    fn generation(&self) -> u64 {
        self.inner.generation()
    }
}

fn wrap_dynamic_providers(
    inner: Option<Arc<dyn DynamicProviderLookup>>,
    dns_cfg: &Arc<crate::dns::DnsConfigView>,
    local_ports: &Arc<RwLock<HashSet<u16>>>,
    rule_providers: &Option<Arc<dyn RuleSetLookup>>,
) -> Option<Arc<dyn DynamicProviderLookup>> {
    inner.map(|p| {
        Arc::new(SnapshotBoundProviderLookup {
            inner: p,
            dns_cfg: dns_cfg.clone(),
            local_ports: local_ports.clone(),
            rule_providers: rule_providers.clone(),
        }) as Arc<dyn DynamicProviderLookup>
    })
}

#[derive(Clone)]
pub struct RoutingSnapshot {
    pub generation: u64,
    pub mode: TunnelMode,
    pub sniffer: Arc<Sniffer>,
    pub rules: Arc<RuleEngine>,
    pub geo_deps: crate::geodata::GeoDependencyCounts,
    pub rule_providers: Option<Arc<dyn RuleSetLookup>>,
    pub proxies: Arc<RwLock<HashMap<String, Handler>>>,
    pub dynamic_providers: Option<Arc<dyn DynamicProviderLookup>>,
    pub find_process: bool,
    pub unified_delay: bool,
    pub skipped_proxies: usize,
    pub(crate) dns_cfg: Arc<crate::dns::DnsConfigView>,
    pub(crate) local_ports: Arc<RwLock<HashSet<u16>>>,
    pub(crate) dynamic_provider_slot: Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
}

pub type ProxyRegistryBuild = (
    Arc<RwLock<ProxyRegistry>>,
    Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
    usize,
);

pub(crate) fn build_proxy_registry_with_dns_view(
    cfg: &RawConfig,
    dns: Arc<DnsResolver>,
    dns_cfg: Arc<crate::dns::DnsConfigView>,
    local_ports: Arc<RwLock<HashSet<u16>>>,
    dynamic_providers: Option<Arc<dyn DynamicProviderLookup>>,
    rule_providers: Option<Arc<dyn RuleSetLookup>>,
) -> ProxyRegistryBuild {
    let registry = Arc::new(RwLock::new(HashMap::with_capacity(
        6 + cfg.proxies.len() + cfg.proxy_groups.len(),
    )));
    let dyn_slot = Arc::new(RwLock::new(wrap_dynamic_providers(
        dynamic_providers,
        &dns_cfg,
        &local_ports,
        &rule_providers,
    )));

    let dir: Handler = DirectOutbound::with_context(
        "DIRECT",
        dns.clone(),
        cfg.tcp_concurrent,
        Some(local_ports.clone()),
        Some(dns_cfg.clone()),
        rule_providers.clone(),
    );
    let (mut staged, rej) = (
        HashMap::with_capacity(6 + cfg.proxies.len() + cfg.proxy_groups.len()),
        |n| -> Handler { RejectOutbound::new(n) },
    );
    for (k, v) in [
        ("DIRECT", dir.clone()),
        ("REJECT", rej("REJECT")),
        ("REJECT-DROP", rej("REJECT-DROP")),
        ("PASS", dir.clone()),
        ("COMPATIBLE", dir.clone()),
    ] {
        staged.insert(k.into(), v);
    }
    let mut static_names = Vec::new();
    let mut skipped_proxies = 0usize;
    for p in &cfg.proxies {
        match build_outbound_with_context(
            p,
            dns.clone(),
            Some(dns_cfg.clone()),
            Some(local_ports.clone()),
            rule_providers.clone(),
            cfg.tcp_concurrent,
        ) {
            Ok(mut h) => {
                if let Some(dp) = p
                    .dialer_proxy
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    h = Arc::new(DialerProxyOutbound {
                        inner: h,
                        dialer_name: dp.into(),
                        reg: Arc::downgrade(&registry),
                        dyn_p: Arc::downgrade(&dyn_slot),
                    });
                }
                static_names.push(p.name.clone());
                staged.insert(p.name.clone(), h);
            }
            Err(e) => {
                skipped_proxies += 1;
                crate::klog_warn!("skipping proxy '{}': {e:#}", p.name);
            }
        }
    }
    let cre = |o: &Option<String>| {
        o.as_deref()
            .filter(|s| !s.is_empty())
            .and_then(|p| Regex::new(p).ok())
    };
    let (mut has_global, rw) = (false, || Arc::new(RwLock::new(String::new())));
    for g in &cfg.proxy_groups {
        has_global |= g.name == "GLOBAL";
        let inc = g.include_all.unwrap_or(false);
        let src = MemberSource::new_weak(
            g.proxies.clone(),
            g.use_providers.clone(),
            inc || g.include_all_proxies.unwrap_or(false),
            inc || g.include_all_providers.unwrap_or(false),
            static_names.clone(),
            cre(&g.filter),
            cre(&g.exclude_filter),
            g.exclude_type.as_deref(),
            Arc::downgrade(&registry),
            Arc::downgrade(&dyn_slot),
        );
        let fb: Handler = g
            .empty_fallback
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(
                || MissingOutbound::empty_group(&g.name) as Handler,
                |n| {
                    staged
                        .get(n)
                        .or_else(|| canonical_builtin_proxy(n).and_then(|c| staged.get(c)))
                        .filter(|h| !h.is_registry_group())
                        .cloned()
                        .unwrap_or_else(|| {
                            Arc::new(LazyNamedFallback {
                                name: n.into(),
                                reg: Arc::downgrade(&registry),
                                dyn_p: Arc::downgrade(&dyn_slot),
                            })
                        })
                },
            );
        let (du, hid, icon) = (
            g.disable_udp.unwrap_or(false),
            g.hidden.unwrap_or(false),
            g.icon.clone(),
        );
        let (url, gt) = (
            g.url.clone().unwrap_or_else(|| DEFAULT_TEST_URL.into()),
            g.group_type.trim().to_ascii_lowercase(),
        );
        let group: Handler = match gt.as_str() {
            "smart" => SmartGroup::new_with_geo(
                g.name.clone(),
                g.mode.clone().unwrap_or_else(|| "balanced".into()),
                url,
                du,
                hid,
                icon,
                src,
                fb,
                Some(dns.geodata().clone()),
            ),
            s => {
                let kind = match s {
                    "url-test" => GroupKind::UrlTest {
                        url,
                        tolerance: g.tolerance.unwrap_or(150),
                        current: rw(),
                    },
                    "fallback" => GroupKind::Fallback { url, current: rw() },
                    "relay" => GroupKind::Relay,
                    "load-balance" => GroupKind::LoadBalance {
                        round_robin: g
                            .strategy
                            .as_deref()
                            .is_some_and(|x| x.eq_ignore_ascii_case("round-robin")),
                        rr: Arc::new(AtomicUsize::new(0)),
                    },
                    _ => GroupKind::Selector(rw()),
                };
                PolicyGroup::new(
                    GroupBase::new(g.name.clone(), du || s == "relay", hid, icon, src, fb),
                    kind,
                )
            }
        };
        staged.insert(g.name.clone(), group);
    }
    if !has_global {
        let mut ms: Vec<_> = cfg
            .proxy_groups
            .iter()
            .map(|g| g.name.clone())
            .chain(static_names.iter().cloned())
            .collect();
        ms.push("DIRECT".into());
        let src = MemberSource::new_weak(
            ms,
            vec![],
            false,
            true,
            static_names,
            None,
            None,
            None,
            Arc::downgrade(&registry),
            Arc::downgrade(&dyn_slot),
        );
        staged.insert(
            "GLOBAL".into(),
            PolicyGroup::new(
                GroupBase::new("GLOBAL".into(), false, false, None, src, dir),
                GroupKind::Selector(rw()),
            ),
        );
    }
    *registry.write() = staged;
    let handlers: Vec<Handler> = registry.read().values().cloned().collect();
    for h in handlers {
        h.sync_dynamic_members();
    }
    (registry, dyn_slot, skipped_proxies)
}

impl RoutingSnapshot {
    pub fn from_config(
        generation: u64,
        cfg: &RawConfig,
        geo: Arc<GeoDatabase>,
        dns: Arc<DnsResolver>,
        local_ports: Arc<RwLock<HashSet<u16>>>,
        dynamic_providers: Option<Arc<dyn DynamicProviderLookup>>,
        rule_providers: Option<Arc<dyn RuleSetLookup>>,
    ) -> Self {
        let dns_cfg = dns.current_config_view();
        Self::from_config_with_dns_view(
            generation,
            cfg,
            geo,
            dns,
            dns_cfg,
            local_ports,
            dynamic_providers,
            rule_providers,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_config_with_dns_view(
        generation: u64,
        cfg: &RawConfig,
        geo: Arc<GeoDatabase>,
        dns: Arc<DnsResolver>,
        dns_cfg: Arc<crate::dns::DnsConfigView>,
        local_ports: Arc<RwLock<HashSet<u16>>>,
        dynamic_providers: Option<Arc<dyn DynamicProviderLookup>>,
        rule_providers: Option<Arc<dyn RuleSetLookup>>,
    ) -> Self {
        let sniffer = Arc::new(Sniffer::from_config(&cfg.sniffer));
        let rules = Arc::new(RuleEngine::compile(&cfg.rules, geo));
        let geo_deps = crate::geodata::GeoDependencyCounts::from_parts(rules.geo_deps(), &cfg.dns);
        let (proxies, dynamic_provider_slot, skipped_proxies) = build_proxy_registry_with_dns_view(
            cfg,
            dns,
            dns_cfg.clone(),
            local_ports.clone(),
            dynamic_providers.clone(),
            rule_providers.clone(),
        );
        Self {
            generation,
            mode: TunnelMode::parse(&cfg.mode),
            sniffer,
            rules,
            geo_deps,
            rule_providers,
            proxies,
            dynamic_providers,
            find_process: !cfg.find_process_mode.eq_ignore_ascii_case("off"),
            unified_delay: cfg.unified_delay,
            skipped_proxies,
            dns_cfg,
            local_ports,
            dynamic_provider_slot,
        }
    }

    pub fn with_mode(&self, mode: TunnelMode) -> Self {
        let mut next = self.clone();
        next.mode = mode;
        next
    }

    pub(crate) fn fork_with_providers(
        &self,
        dp: Option<Arc<dyn DynamicProviderLookup>>,
        rp: Option<Arc<dyn RuleSetLookup>>,
    ) -> Self {
        let new_dyn_slot = Arc::new(RwLock::new(wrap_dynamic_providers(
            dp.clone(),
            &self.dns_cfg,
            &self.local_ports,
            &rp,
        )));
        let entries: Vec<(String, Handler)> = self
            .proxies
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let new_reg = Arc::new(RwLock::new(HashMap::with_capacity(entries.len())));
        let mut staged = HashMap::with_capacity(entries.len());
        for (k, h) in entries {
            let nh = h
                .fork_for_snapshot(
                    &self.dns_cfg,
                    &self.local_ports,
                    &rp,
                    &new_reg,
                    &new_dyn_slot,
                )
                .unwrap_or(h);
            staged.insert(k, nh);
        }
        *new_reg.write() = staged;
        let handlers: Vec<Handler> = new_reg.read().values().cloned().collect();
        for h in handlers {
            h.sync_dynamic_members();
        }
        let mut next = self.clone();
        next.proxies = new_reg;
        next.dynamic_providers = dp;
        next.rule_providers = rp;
        next.dynamic_provider_slot = new_dyn_slot;
        next
    }

    pub fn with_providers(
        &self,
        pp: Arc<dyn DynamicProviderLookup>,
        rp: Arc<dyn RuleSetLookup>,
    ) -> Self {
        self.fork_with_providers(Some(pp), Some(rp))
    }

    pub fn sync_all_groups(&self) {
        let handlers: Vec<Handler> = self.proxies.read().values().cloned().collect();
        for h in handlers {
            h.sync_dynamic_members();
        }
    }

    pub fn get_proxy(&self, name: &str) -> Option<Handler> {
        let from_reg = {
            let reg = self.proxies.read();
            reg.get(name)
                .or_else(|| canonical_builtin_proxy(name).and_then(|c| reg.get(c)))
                .cloned()
        };
        let resolved = from_reg.or_else(|| {
            self.dynamic_providers
                .as_ref()
                .and_then(|p| p.find_proxy(name))
                .map(|h| {
                    h.bind_routing_snapshot(&self.dns_cfg, &self.local_ports, &self.rule_providers)
                        .unwrap_or(h)
                })
        })?;
        Some(if resolved.is_registry_group() {
            Arc::new(SnapshotPinnedHandler {
                inner: resolved,
                _reg: self.proxies.clone(),
                _dyn_slot: self.dynamic_provider_slot.clone(),
            })
        } else {
            resolved
        })
    }

    pub fn resolve_outbound(&self, target: &str) -> Handler {
        self.get_proxy(target)
            .unwrap_or_else(|| MissingOutbound::not_found(target))
    }

    pub fn all_proxies_json(&self) -> HashMap<String, ProxyInfoJson> {
        let entries: Vec<(String, Handler)> = self
            .proxies
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut map: HashMap<_, _> = entries
            .into_iter()
            .map(|(k, v)| (k, v.info_json()))
            .collect();
        if let Some(prov) = self.dynamic_providers.as_ref() {
            for p in prov.all_provider_proxies() {
                map.entry(p.name().into()).or_insert_with(|| p.info_json());
            }
        }
        map
    }

    pub fn try_resolve_route_decision_fast(
        &self,
        dns: &DnsResolver,
        meta: &mut Metadata,
    ) -> Option<RouteDecision> {
        if let Some(sp) = meta
            .special_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(RouteDecision {
                generation: self.generation,
                handler: self.resolve_outbound(sp),
                rule_type: "LISTENER".into(),
                rule_payload: meta.inbound_name.clone(),
            });
        }
        let (target, rule_type, rule_payload) = match self.mode {
            TunnelMode::Direct => ("DIRECT".into(), "DIRECT".into(), String::new()),
            TunnelMode::Global => ("GLOBAL".into(), "GLOBAL".into(), String::new()),
            TunnelMode::Rule => self.rules.try_match_rule_fast_with_dns_view(
                meta,
                dns,
                &self.dns_cfg,
                self.rule_providers.as_deref(),
            )?,
        };
        Some(RouteDecision {
            generation: self.generation,
            handler: self.resolve_outbound(&target),
            rule_type,
            rule_payload,
        })
    }

    pub async fn resolve_route_decision(
        &self,
        dns: &DnsResolver,
        meta: &mut Metadata,
    ) -> RouteDecision {
        if let Some(sp) = meta
            .special_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return RouteDecision {
                generation: self.generation,
                handler: self.resolve_outbound(sp),
                rule_type: "LISTENER".into(),
                rule_payload: meta.inbound_name.clone(),
            };
        }
        let (target, rule_type, rule_payload) = match self.mode {
            TunnelMode::Direct => ("DIRECT".into(), "DIRECT".into(), String::new()),
            TunnelMode::Global => ("GLOBAL".into(), "GLOBAL".into(), String::new()),
            TunnelMode::Rule => {
                self.rules
                    .match_rule_with_dns_view(
                        meta,
                        dns,
                        &self.dns_cfg,
                        self.rule_providers.as_deref(),
                    )
                    .await
            }
        };
        RouteDecision {
            generation: self.generation,
            handler: self.resolve_outbound(&target),
            rule_type,
            rule_payload,
        }
    }

    pub fn sniff_can_change_outcome(&self, meta: &Metadata, in_fake: bool) -> bool {
        let is_terminal = |target: &str| {
            target.eq_ignore_ascii_case("REJECT")
                || target.eq_ignore_ascii_case("REJECT-DROP")
                || self
                    .get_proxy(target)
                    .is_none_or(|h| h.proto_type() == "Missing")
        };
        if let Some(sp) = meta
            .special_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if is_terminal(sp) {
                return false;
            }
            return self.sniffer.override_destination || (in_fake && meta.dst_host.is_empty());
        }
        match self.mode {
            TunnelMode::Direct | TunnelMode::Global => {
                self.sniffer.override_destination || (in_fake && meta.dst_host.is_empty())
            }
            TunnelMode::Rule => match self.rules.try_match_host_independent(
                meta,
                in_fake,
                self.rule_providers.as_deref(),
            ) {
                Some((target, _, _)) => {
                    if is_terminal(target) {
                        false
                    } else {
                        self.sniffer.override_destination || (in_fake && meta.dst_host.is_empty())
                    }
                }
                None => true,
            },
        }
    }

    pub fn resolve_dns_detour(
        &self,
        net: Network,
        host: &str,
        port: u16,
        dns: &DnsResolver,
    ) -> Option<String> {
        match self.mode {
            TunnelMode::Direct => None,
            TunnelMode::Global => Some("GLOBAL".into()),
            TunnelMode::Rule => {
                let clean = strip_brackets(host).trim_end_matches('.');
                let mut m = Metadata::from_target(net, "DNS", None, parse_target_hp(clean, port));
                if m.dst_ip.is_none() {
                    m.dst_ip = dns
                        .lookup_cached_ips_any_with_view(&self.dns_cfg, clean)
                        .into_iter()
                        .find(|&ip| !self.dns_cfg.is_fake_ip(ip));
                }
                let (t, _, _) = self
                    .rules
                    .match_rule_sync(&m, self.rule_providers.as_deref());
                (!t.eq_ignore_ascii_case("DIRECT")
                    && !t.eq_ignore_ascii_case("PASS")
                    && !t.eq_ignore_ascii_case("COMPATIBLE"))
                .then(|| t.into())
            }
        }
    }
}
