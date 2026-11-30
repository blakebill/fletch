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

    /// Loads all file/cached providers synchronously or over HTTP on startup, then spawns interval refresh loops.
    pub async fn start(self: &Arc<Self>, shutdown: CancellationToken) {
        for entry in self.proxies.entries() {
            // Load cached file first so nodes are immediately usable even if remote HTTP is momentarily slow
            let _ = entry.load_from_disk(&self.tunnel.dns, self.tcp_concurrent);
            if entry.vehicle_type == "HTTP" {
                match entry.refresh(&self.tunnel.dns, self.tcp_concurrent).await {
                    Ok(n) => crate::klog_info!("proxy-provider '{}' loaded {} proxies", entry.name, n),
                    Err(err) => crate::klog_warn!("proxy-provider '{}' initial fetch failed: {err:#}", entry.name),
                }
            }
            if entry.vehicle_type == "HTTP" {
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
        }
        self.tunnel.sync_all_groups();

        for entry in self.rules.entries() {
            let _ = entry.load_from_disk(&self.tunnel.geo);
            if entry.vehicle_type == "HTTP" {
                match entry.refresh(&self.tunnel.dns, &self.tunnel.geo).await {
                    Ok(n) => crate::klog_info!("rule-provider '{}' loaded {} rules", entry.name, n),
                    Err(err) => crate::klog_warn!("rule-provider '{}' initial fetch failed: {err:#}", entry.name),
                }
            }
            if entry.vehicle_type == "HTTP" {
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
        }
    }
}

impl ProviderControllerHook for ProviderManager {
    fn proxy_providers_json(&self) -> JsonValue {
        self.proxies.to_json()
    }

    fn rule_providers_json(&self) -> JsonValue {
        self.rules.to_json()
    }

    fn refresh_proxy_provider(&self, name: &str) -> bool {
        let Some(entry) = self.proxies.get(name) else {
            return false;
        };
        let dns = self.tunnel.dns.clone();
        let tcp_concurrent = self.tcp_concurrent;
        let tunnel = self.tunnel.clone();
        tokio::spawn(async move {
            if entry.refresh(&dns, tcp_concurrent).await.is_ok() {
                tunnel.sync_all_groups();
            }
        });
        true
    }

    fn refresh_rule_provider(&self, name: &str) -> bool {
        let Some(entry) = self.rules.get(name) else {
            return false;
        };
        let dns = self.tunnel.dns.clone();
        let geo = self.tunnel.geo.clone();
        tokio::spawn(async move {
            let _ = entry.refresh(&dns, &geo).await;
        });
        true
    }
}
