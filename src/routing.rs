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
        build_outbound,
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
    sync::{atomic::AtomicUsize, Arc},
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
    reg: Arc<RwLock<ProxyRegistry>>,
    dyn_p: Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
}

impl LazyNamedFallback {
    fn res(&self) -> Handler {
        let from_reg = {
            let reg = self.reg.read();
            reg.get(&self.name)
                .or_else(|| canonical_builtin_proxy(&self.name).and_then(|c| reg.get(c)))
                .cloned()
        };
        from_reg
            .or_else(|| {
                self.dyn_p
                    .read()
                    .as_ref()
                    .and_then(|p| p.find_proxy(&self.name))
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
    async fn dial_tcp(&self, m: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async { self.res().dial_tcp(m).await }).await
    }
    async fn dial_tcp_over(&self, s: BoxedStream, m: &Metadata) -> Result<DialedTcp> {
        run_with_group_depth(&self.name, async { self.res().dial_tcp_over(s, m).await }).await
    }
    async fn dial_udp(&self, m: &Metadata) -> Result<DialedUdp> {
        run_with_group_depth(&self.name, async { self.res().dial_udp(m).await }).await
    }
}

pub struct RouteDecision {
    pub generation: u64,
    pub handler: Handler,
    pub rule_type: String,
    pub rule_payload: String,
}

#[derive(Clone)]
pub struct RoutingSnapshot {
    pub generation: u64,
    pub mode: TunnelMode,
    pub sniffer: Arc<Sniffer>,
    pub rules: Arc<RuleEngine>,
    pub rule_providers: Option<Arc<dyn RuleSetLookup>>,
    pub proxies: Arc<RwLock<HashMap<String, Handler>>>,
    pub dynamic_providers: Option<Arc<dyn DynamicProviderLookup>>,
    pub find_process: bool,
    pub unified_delay: bool,
    pub(crate) dynamic_provider_slot: Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
}

pub fn build_proxy_registry(
    cfg: &RawConfig,
    dns: Arc<DnsResolver>,
    local_ports: Arc<RwLock<HashSet<u16>>>,
    dynamic_providers: Option<Arc<dyn DynamicProviderLookup>>,
) -> (
    Arc<RwLock<ProxyRegistry>>,
    Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>>,
) {
    let registry = Arc::new(RwLock::new(HashMap::with_capacity(
        6 + cfg.proxies.len() + cfg.proxy_groups.len(),
    )));
    let dyn_slot = Arc::new(RwLock::new(dynamic_providers));

    let dir: Handler =
        DirectOutbound::with_local_ports("DIRECT", dns.clone(), cfg.tcp_concurrent, local_ports);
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
    for p in &cfg.proxies {
        match build_outbound(p, dns.clone(), cfg.tcp_concurrent) {
            Ok(h) => {
                static_names.push(p.name.clone());
                staged.insert(p.name.clone(), h);
            }
            Err(e) => crate::klog_warn!("skipping proxy '{}': {e:#}", p.name),
        }
    }
    let cre = |o: &Option<String>| {
        o.as_deref()
            .filter(|s| !s.is_empty())
            .and_then(|p| Regex::new(p).ok())
    };
    let (mut has_global, rw) = (false, || RwLock::new(String::new()));
    for g in &cfg.proxy_groups {
        has_global |= g.name == "GLOBAL";
        let inc = g.include_all.unwrap_or(false);
        let src = MemberSource::new(
            g.proxies.clone(),
            g.use_providers.clone(),
            inc || g.include_all_proxies.unwrap_or(false),
            inc || g.include_all_providers.unwrap_or(false),
            static_names.clone(),
            cre(&g.filter),
            cre(&g.exclude_filter),
            g.exclude_type.as_deref(),
            registry.clone(),
            dyn_slot.clone(),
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
                        .cloned()
                        .unwrap_or_else(|| {
                            Arc::new(LazyNamedFallback {
                                name: n.into(),
                                reg: registry.clone(),
                                dyn_p: dyn_slot.clone(),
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
            "smart" => SmartGroup::new(
                g.name.clone(),
                g.mode.clone().unwrap_or_else(|| "balanced".into()),
                url,
                du,
                hid,
                icon,
                src,
                fb,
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
                        rr: AtomicUsize::new(0),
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
        let src = MemberSource::new(
            ms,
            vec![],
            false,
            true,
            static_names,
            None,
            None,
            None,
            registry.clone(),
            dyn_slot.clone(),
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
    (registry, dyn_slot)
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
        let sniffer = Arc::new(Sniffer::from_config(&cfg.sniffer));
        let rules = Arc::new(RuleEngine::compile(&cfg.rules, geo));
        let (proxies, dynamic_provider_slot) =
            build_proxy_registry(cfg, dns, local_ports, dynamic_providers.clone());
        Self {
            generation,
            mode: TunnelMode::parse(&cfg.mode),
            sniffer,
            rules,
            rule_providers,
            proxies,
            dynamic_providers,
            find_process: !cfg.find_process_mode.eq_ignore_ascii_case("off"),
            unified_delay: cfg.unified_delay,
            dynamic_provider_slot,
        }
    }

    pub fn with_mode(&self, mode: TunnelMode) -> Self {
        let mut next = self.clone();
        next.mode = mode;
        next
    }

    pub fn with_providers(
        &self,
        pp: Arc<dyn DynamicProviderLookup>,
        rp: Arc<dyn RuleSetLookup>,
    ) -> Self {
        *self.dynamic_provider_slot.write() = Some(pp.clone());
        let mut next = self.clone();
        next.dynamic_providers = Some(pp);
        next.rule_providers = Some(rp);
        next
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
        from_reg.or_else(|| {
            self.dynamic_providers
                .as_ref()
                .and_then(|p| p.find_proxy(name))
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
            TunnelMode::Rule => {
                self.rules
                    .try_match_rule_fast(meta, dns, self.rule_providers.as_deref())?
            }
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
                    .match_rule(meta, dns, self.rule_providers.as_deref())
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
                        .lookup_cached_ips_any(clean)
                        .into_iter()
                        .find(|&ip| !dns.fakeip.is_fake_ip(ip));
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
