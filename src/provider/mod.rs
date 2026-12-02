pub mod http_fetch;
pub mod mrs;
pub mod proxy_provider;
pub mod rule_provider;

use crate::config::RawConfig;
use crate::hub::ProviderControllerHook;
use crate::provider::proxy_provider::ProxyProviderRegistry;
use crate::provider::rule_provider::RuleProviderRegistry;
use crate::tunnel::Tunnel;
use serde_json::Value as JsonValue;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub struct ProviderManager {
    pub proxies: Arc<ProxyProviderRegistry>,
    pub rules: Arc<RuleProviderRegistry>,
    tunnel: Arc<Tunnel>,
    tcp_concurrent: bool,
}

impl ProviderManager {
    pub fn new(cfg: &RawConfig, workdir: &Path, tunnel: Arc<Tunnel>) -> Arc<Self> {
        let proxies = ProxyProviderRegistry::new(&cfg.proxy_providers, workdir);
        let rules = RuleProviderRegistry::new(&cfg.rule_providers, workdir, tunnel.geo.clone());
        tunnel.set_providers(proxies.clone(), rules.clone());
        Arc::new(Self {
            proxies,
            rules,
            tunnel,
            tcp_concurrent: cfg.tcp_concurrent,
        })
    }

    /// Loads all disk caches immediately, fetches uncached HTTP providers concurrently (and
    /// refreshes cached HTTP providers in the background so startup never blocks on slow URLs),
    /// then spawns interval refresh loops.
    pub async fn start(self: &Arc<Self>, shutdown: CancellationToken) {
        let mut initial_proxy_fetches = Vec::new();
        for entry in self.proxies.entries() {
            let cached_ok = match entry.load_from_disk(&self.tunnel.dns, self.tcp_concurrent) {
                Ok(n) => n > 0,
                Err(err) => {
                    if entry.vehicle_type != "HTTP" {
                        crate::klog_warn!(
                            "proxy-provider '{}' failed to load file '{}': {err:#}",
                            entry.name,
                            entry.cache_path.display()
                        );
                    }
                    false
                }
            };
            if entry.vehicle_type == "HTTP" {
                let mgr = self.clone();
                let ent = entry.clone();
                if cached_ok {
                    // Disk cache is already active; refresh asynchronously in background.
                    tokio::spawn(async move {
                        match ent.refresh(&mgr.tunnel.dns, mgr.tcp_concurrent).await {
                            Ok(n) => {
                                mgr.tunnel.sync_all_groups();
                                crate::klog_info!("proxy-provider '{}' refreshed {} proxies", ent.name, n);
                            }
                            Err(err) => crate::klog_warn!(
                                "proxy-provider '{}' background refresh failed (keeping disk cache): {err:#}",
                                ent.name
                            ),
                        }
                    });
                } else {
                    initial_proxy_fetches.push(async move {
                        match ent.refresh(&mgr.tunnel.dns, mgr.tcp_concurrent).await {
                            Ok(n) => crate::klog_info!("proxy-provider '{}' loaded {} proxies", ent.name, n),
                            Err(err) => crate::klog_warn!(
                                "proxy-provider '{}' initial fetch failed: {err:#}",
                                ent.name
                            ),
                        }
                    });
                }
            }
            if let Some(secs) = entry.config.interval.filter(|&i| i > 0) {
                let mgr = self.clone();
                let ent = entry.clone();
                let stop = shutdown.clone();
                tokio::spawn(async move {
                    let mut tick = tokio::time::interval(Duration::from_secs(secs.max(30)));
                    tick.tick().await;
                    loop {
                        tokio::select! {
                            _ = stop.cancelled() => break,
                            _ = tick.tick() => {
                                if ent.refresh(&mgr.tunnel.dns, mgr.tcp_concurrent).await.is_ok() {
                                    mgr.tunnel.sync_all_groups();
                                }
                            }
                        }
                    }
                });
            }
        }
        if !initial_proxy_fetches.is_empty() {
            futures_util::future::join_all(initial_proxy_fetches).await;
        }
        self.tunnel.sync_all_groups();

        let mut initial_rule_fetches = Vec::new();
        for entry in self.rules.entries() {
            let cached_ok = match entry.load_from_disk(&self.tunnel.geo) {
                Ok(n) => n > 0,
                Err(err) => {
                    if entry.vehicle_type != "HTTP" {
                        crate::klog_warn!(
                            "rule-provider '{}' failed to load file '{}': {err:#}",
                            entry.name,
                            entry.cache_path.display()
                        );
                    }
                    false
                }
            };
            if entry.vehicle_type == "HTTP" {
                let mgr = self.clone();
                let ent = entry.clone();
                if cached_ok {
                    tokio::spawn(async move {
                        match ent.refresh(&mgr.tunnel.dns, &mgr.tunnel.geo).await {
                            Ok(n) => crate::klog_info!("rule-provider '{}' refreshed {} rules", ent.name, n),
                            Err(err) => crate::klog_warn!(
                                "rule-provider '{}' background refresh failed (keeping disk cache): {err:#}",
                                ent.name
                            ),
                        }
                    });
                } else {
                    initial_rule_fetches.push(async move {
                        match ent.refresh(&mgr.tunnel.dns, &mgr.tunnel.geo).await {
                            Ok(n) => crate::klog_info!("rule-provider '{}' loaded {} rules", ent.name, n),
                            Err(err) => crate::klog_warn!(
                                "rule-provider '{}' initial fetch failed: {err:#}",
                                ent.name
                            ),
                        }
                    });
                }
            }
            if let Some(secs) = entry.config.interval.filter(|&i| i > 0) {
                let mgr = self.clone();
                let ent = entry.clone();
                let stop = shutdown.clone();
                tokio::spawn(async move {
                    let mut tick = tokio::time::interval(Duration::from_secs(secs.max(60)));
                    tick.tick().await;
                    loop {
                        tokio::select! {
                            _ = stop.cancelled() => break,
                            _ = tick.tick() => {
                                let _ = ent.refresh(&mgr.tunnel.dns, &mgr.tunnel.geo).await;
                            }
                        }
                    }
                });
            }
        }
        if !initial_rule_fetches.is_empty() {
            futures_util::future::join_all(initial_rule_fetches).await;
        }
    }
}

#[async_trait::async_trait]
impl ProviderControllerHook for ProviderManager {
    fn proxy_providers_json(&self) -> JsonValue {
        self.proxies.to_json()
    }

    fn rule_providers_json(&self) -> JsonValue {
        self.rules.to_json()
    }

    async fn refresh_proxy_provider(&self, name: &str) -> Option<anyhow::Result<usize>> {
        let entry = self.proxies.get(name)?;
        let res = entry.refresh(&self.tunnel.dns, self.tcp_concurrent).await;
        if res.is_ok() {
            self.tunnel.sync_all_groups();
        }
        Some(res)
    }

    async fn refresh_rule_provider(&self, name: &str) -> Option<anyhow::Result<usize>> {
        let entry = self.rules.get(name)?;
        Some(entry.refresh(&self.tunnel.dns, &self.tunnel.geo).await)
    }
}
