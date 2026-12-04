pub mod http_fetch;
pub mod mrs;
pub mod proxy_provider;
pub mod rule_provider;

use crate::common::{absolutize_path, normalize_path_lexical, write_bytes_atomic};
use crate::config::{ProxyProviderConfig, RawConfig, RuleProviderConfig};
use crate::dns::DnsResolver;
use crate::hub::ProviderControllerHook;
use crate::provider::http_fetch::fetch_url_bytes;
use crate::provider::proxy_provider::{ProxyProviderEntry, ProxyProviderRegistry};
use crate::provider::rule_provider::{RuleProviderEntry, RuleProviderRegistry};
use crate::tunnel::Tunnel;
use anyhow::{anyhow, bail, Context, Result};
use parking_lot::RwLock;
use serde_json::Value as JsonValue;
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::ops::Deref;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;

pub(crate) fn file_sig(path: &Path) -> Option<(u64, u128)> {
    let md = std::fs::metadata(path).ok()?;
    let mtime_ns = md.modified().ok()?.duration_since(UNIX_EPOCH).ok().map_or(0, |d| d.as_nanos());
    Some((md.len(), mtime_ns))
}

/// Shared path/cache/refresh metadata embedded by both proxy and rule providers.
pub struct ProviderMeta {
    pub name: String, pub vehicle_type: String, pub cache_path: PathBuf,
    pub updated_at: RwLock<String>, kind: &'static str, url: Option<String>,
    pub(crate) interval: Option<u64>, path_error: Option<String>,
    source_sig: RwLock<Option<(u64, u128)>>,
    pub(crate) refresh_lock: tokio::sync::Mutex<()>,
}

impl ProviderMeta {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        kind: &'static str, subdir: &str, name: String, provider_type: &str, url: Option<String>,
        interval: Option<u64>, configured_path: Option<&str>, ext: &str, workdir: &Path,
    ) -> Self {
        let is_http = provider_type.trim().eq_ignore_ascii_case("http");
        let (cache_path, path_error) = match resolve_provider_path_checked(
            workdir, subdir, &name, configured_path, ext, is_http,
        ) {
            Ok(p) => (p, None),
            Err(err) => {
                crate::klog_warn!("{kind}-provider '{name}' invalid path: {err:#}");
                (resolve_provider_path(workdir, subdir, &name, None, ext), Some(err.to_string()))
            }
        };
        Self {
            name,
            vehicle_type: if is_http { "HTTP" } else { "File" }.into(),
            cache_path,
            updated_at: RwLock::new(chrono::Utc::now().to_rfc3339()),
            kind, url, interval, path_error,
            source_sig: RwLock::new(None),
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub(crate) fn is_http(&self) -> bool { self.vehicle_type == "HTTP" }
    pub(crate) fn record_cache_sig(&self) { *self.source_sig.write() = file_sig(&self.cache_path); }
    pub(crate) fn is_source_unchanged(&self) -> bool {
        self.is_http() || matches!((file_sig(&self.cache_path), *self.source_sig.read()), (Some(a), Some(b)) if a == b)
    }
    pub(crate) fn check_path(&self) -> Result<()> {
        if let Some(ref e) = self.path_error {
            bail!("{}-provider '{}' rejected unsafe path: {e}", self.kind, self.name);
        }
        Ok(())
    }
    pub(crate) fn read_cached_bytes(&self) -> Result<Vec<u8>> {
        let bytes = std::fs::read(&self.cache_path).with_context(|| format!("read {}", self.cache_path.display()))?;
        self.record_cache_sig();
        Ok(bytes)
    }
    pub(crate) async fn fetch_source_bytes(&self, dns: &Arc<DnsResolver>) -> Result<(Vec<u8>, bool)> {
        if self.is_http() {
            let url = self.url.as_deref().filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow!("http {}-provider '{}' missing url", self.kind, self.name))?;
            Ok((fetch_url_bytes(url, dns, Duration::from_secs(20)).await?, true))
        } else {
            Ok((self.read_cached_bytes()?, false))
        }
    }
    pub(crate) fn persist_raw(&self, bytes: &[u8]) {
        if let Err(e) = write_bytes_atomic(&self.cache_path, bytes) {
            crate::klog_warn!(
                "{}-provider '{}' persist {} failed: {e}", self.kind, self.name, self.cache_path.display()
            );
        } else {
            self.record_cache_sig();
        }
    }
    pub(crate) fn touch_updated(&self) { *self.updated_at.write() = chrono::Utc::now().to_rfc3339(); }
}

pub(crate) fn sanitize_provider_filename(name: &str) -> String {
    let mut special = false;
    let mut safe: String = name.chars().map(|c| {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { special = true; '_' }
    }).collect();
    let t = safe.trim_matches(|c| c == '.' || c == ' ').to_string();
    if t != safe { special = true; safe = t; }
    if safe.is_empty() { special = true; safe = "provider".into(); }
    let base = safe.split('.').next().unwrap_or(&safe).to_ascii_uppercase();
    let win_dev = matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((base.starts_with("COM") || base.starts_with("LPT"))
            && base.len() == 4 && matches!(base.as_bytes()[3], b'1'..=b'9'));
    if win_dev { special = true; safe = format!("_{safe}"); }
    if special { format!("{safe}_{}", hex::encode(&Sha256::digest(name.as_bytes())[..4])) } else { safe }
}

pub(crate) fn path_is_inside(path: &Path, root: &Path) -> bool {
    let (np, nr) = (absolutize_path(path), absolutize_path(root));
    #[cfg(windows)]
    {
        let (p, r) = (np.to_string_lossy().to_ascii_lowercase(), nr.to_string_lossy().to_ascii_lowercase());
        let pfx = if r.ends_with('\\') || r.ends_with('/') { r.clone() } else { format!("{r}\\") };
        p == r || p.starts_with(&pfx)
    }
    #[cfg(not(windows))]
    { np.starts_with(&nr) }
}

pub fn resolve_provider_path_checked(
    workdir: &Path, subdir: &str, name: &str, configured: Option<&str>, default_ext: &str, is_http: bool,
) -> Result<PathBuf> {
    let abs_w = absolutize_path(workdir);
    if let Some(p) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        let pb = PathBuf::from(p);
        if pb.components().any(|c| matches!(c, Component::ParentDir)) {
            bail!("provider path '{p}' contains parent directory traversal ('..')");
        }
        let resolved = normalize_path_lexical(&if pb.is_absolute() { pb.clone() } else { abs_w.join(&pb) });
        if (!pb.is_absolute() || is_http) && !path_is_inside(&resolved, &abs_w) {
            bail!("provider path '{p}' escapes workdir '{}'", abs_w.display());
        }
        return Ok(resolved);
    }
    Ok(abs_w.join(subdir).join(format!("{}.{default_ext}", sanitize_provider_filename(name))))
}

pub fn resolve_provider_path(
    workdir: &Path, subdir: &str, name: &str, configured: Option<&str>, default_ext: &str,
) -> PathBuf {
    resolve_provider_path_checked(workdir, subdir, name, configured, default_ext, false)
        .unwrap_or_else(|_| {
            let file = format!("{}.{default_ext}", sanitize_provider_filename(name));
            absolutize_path(workdir).join(subdir).join(file)
        })
}

/// One generation of providers; replaced (and its refresh timers cancelled) on `PUT /configs`.
struct ProviderEpoch {
    proxies: Arc<ProxyProviderRegistry>, rules: Arc<RuleProviderRegistry>,
    proxy_cfgs: HashMap<String, ProxyProviderConfig>, rule_cfgs: HashMap<String, RuleProviderConfig>,
    tcp_concurrent: bool, cancel: CancellationToken,
}

pub struct ProviderManager {
    workdir: PathBuf, tunnel: Arc<Tunnel>, shutdown: RwLock<CancellationToken>, epoch: RwLock<ProviderEpoch>,
}
fn spawn_interval<F, Fut>(secs: Option<u64>, min_s: u64, stop: &CancellationToken, mut f: F)
where F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send {
    let Some(s) = secs.filter(|&i| i > 0) else { return };
    let stop = stop.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(s.max(min_s)));
        tick.tick().await;
        loop { tokio::select! { _ = stop.cancelled() => break, _ = tick.tick() => f().await } }
    });
}

fn arm_reused_intervals<E, Fut>(
    entries: Vec<Arc<E>>, min_s: u64, stop: &CancellationToken,
    refresh: impl Fn(Arc<E>) -> Fut + Send + Sync + Clone + 'static,
    on_refresh: impl Fn() + Send + Sync + Clone + 'static,
) where
    E: Deref<Target = ProviderMeta> + Send + Sync + 'static,
    Fut: Future<Output = Result<usize>> + Send + 'static,
{
    for ent in entries {
        let (e, rf, cb) = (ent, refresh.clone(), on_refresh.clone());
        spawn_interval(e.interval, min_s, stop, move || {
            let (e, rf, cb) = (e.clone(), rf.clone(), cb.clone());
            async move { if rf(e).await.is_ok() { cb(); } }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn start_provider_group<E, Fut>(
    entries: Vec<Arc<E>>, kind: &'static str, unit: &'static str, min_s: u64, stop: &CancellationToken,
    load: impl Fn(&E) -> Result<usize> + Send + Sync,
    refresh: impl Fn(Arc<E>) -> Fut + Send + Sync + Clone + 'static,
    on_refresh: impl Fn() + Send + Sync + Clone + 'static,
) where
    E: Deref<Target = ProviderMeta> + Send + Sync + 'static,
    Fut: Future<Output = Result<usize>> + Send + 'static,
{
    let mut initial = Vec::new();
    for ent in entries {
        let cached = load(&ent).map_or_else(|e| {
            if !ent.is_http() {
                crate::klog_warn!(
                    "{kind}-provider '{}' load '{}' failed: {e:#}", ent.name, ent.cache_path.display()
                );
            }
            false
        }, |n| n > 0);
        if ent.is_http() {
            let (e, rf, cb) = (ent.clone(), refresh.clone(), on_refresh.clone());
            let fut = async move {
                let res = rf(e.clone()).await;
                if res.is_ok() && cached { cb(); }
                match &res {
                    Ok(n) => crate::klog_info!(
                        "{kind}-provider '{}' {} {n} {unit}", e.name, if cached { "refreshed" } else { "loaded" }
                    ),
                    Err(err) => crate::klog_warn!(
                        "{kind}-provider '{}' {} failed: {err:#}", e.name,
                        if cached { "background refresh" } else { "initial fetch" }
                    ),
                }
            };
            if cached { tokio::spawn(fut); } else { initial.push(fut); }
        }
        let (e, rf, cb) = (ent.clone(), refresh.clone(), on_refresh.clone());
        spawn_interval(ent.interval, min_s, stop, move || {
            let (e, rf, cb) = (e.clone(), rf.clone(), cb.clone());
            async move { if rf(e).await.is_ok() { cb(); } }
        });
    }
    if !initial.is_empty() { futures_util::future::join_all(initial).await; }
}

impl ProviderManager {
    pub fn new(cfg: &RawConfig, workdir: &Path, tunnel: Arc<Tunnel>) -> Arc<Self> {
        let shutdown = CancellationToken::new();
        let proxies = ProxyProviderRegistry::new(&cfg.proxy_providers, workdir);
        let rules = RuleProviderRegistry::new(&cfg.rule_providers, workdir, tunnel.geo.clone());
        tunnel.set_providers(proxies.clone(), rules.clone());
        let epoch = ProviderEpoch {
            proxies, rules, proxy_cfgs: cfg.proxy_providers.clone(), rule_cfgs: cfg.rule_providers.clone(),
            tcp_concurrent: cfg.tcp_concurrent, cancel: shutdown.child_token(),
        };
        Arc::new(Self { workdir: workdir.into(), tunnel, shutdown: RwLock::new(shutdown), epoch: RwLock::new(epoch) })
    }

    async fn run_epoch(
        &self, fresh_p: Vec<Arc<ProxyProviderEntry>>, reused_p: Vec<Arc<ProxyProviderEntry>>,
        fresh_r: Vec<Arc<RuleProviderEntry>>, reused_r: Vec<Arc<RuleProviderEntry>>,
        tc: bool, stop: CancellationToken,
    ) {
        let (t1, t2, t3, t4, t5, t6) = (
            self.tunnel.clone(), self.tunnel.clone(), self.tunnel.clone(),
            self.tunnel.clone(), self.tunnel.clone(), self.tunnel.clone(),
        );
        arm_reused_intervals(
            reused_p, 30, &stop,
            move |e| { let t = t1.clone(); async move { e.refresh(&t.dns, tc).await } },
            move || t2.sync_all_groups(),
        );
        start_provider_group(
            fresh_p, "proxy", "proxies", 30, &stop,
            |e| e.load_from_disk(&self.tunnel.dns, tc),
            move |e| { let t = t3.clone(); async move { e.refresh(&t.dns, tc).await } },
            move || t4.sync_all_groups(),
        ).await;
        self.tunnel.sync_all_groups();
        arm_reused_intervals(
            reused_r, 60, &stop,
            move |e| { let t = t5.clone(); async move { e.refresh(&t.dns, &t.geo).await } },
            || {},
        );
        start_provider_group(
            fresh_r, "rule", "rules", 60, &stop,
            |e| e.load_from_disk(&self.tunnel.geo),
            move |e| { let t = t6.clone(); async move { e.refresh(&t.dns, &t.geo).await } },
            || {},
        ).await;
    }

    pub async fn start(self: &Arc<Self>, shutdown: CancellationToken) {
        let (fp, fr, tc, stop) = {
            let mut ep = self.epoch.write();
            ep.cancel.cancel();
            ep.cancel = shutdown.child_token();
            (ep.proxies.entries(), ep.rules.entries(), ep.tcp_concurrent, ep.cancel.clone())
        };
        *self.shutdown.write() = shutdown;
        self.run_epoch(fp, Vec::new(), fr, Vec::new(), tc, stop).await;
    }
}

#[async_trait::async_trait]
impl ProviderControllerHook for ProviderManager {
    fn proxy_providers_json(&self) -> JsonValue { self.epoch.read().proxies.to_json() }
    fn rule_providers_json(&self) -> JsonValue { self.epoch.read().rules.to_json() }
    async fn refresh_proxy_provider(&self, name: &str) -> Option<Result<usize>> {
        let (entry, tc) = { let ep = self.epoch.read(); (ep.proxies.get(name)?, ep.tcp_concurrent) };
        let res = entry.refresh(&self.tunnel.dns, tc).await;
        if res.is_ok() { self.tunnel.sync_all_groups(); }
        Some(res)
    }
    async fn refresh_rule_provider(&self, name: &str) -> Option<Result<usize>> {
        let entry = self.epoch.read().rules.get(name)?;
        Some(entry.refresh(&self.tunnel.dns, &self.tunnel.geo).await)
    }
    async fn reload_providers(&self, cfg: &RawConfig) {
        let stop = self.shutdown.read().child_token();
        let (proxies, rules, fp, rp, fr, rr) = {
            let mut ep = self.epoch.write();
            let (proxies, fp, rp) = ProxyProviderRegistry::from_previous(
                &cfg.proxy_providers, &self.workdir, Some((&ep.proxies, &ep.proxy_cfgs, ep.tcp_concurrent)), cfg.tcp_concurrent,
            );
            let (rules, fr, rr) = RuleProviderRegistry::from_previous(
                &cfg.rule_providers, &self.workdir, self.tunnel.geo.clone(), Some((&ep.rules, &ep.rule_cfgs)),
            );
            let next = ProviderEpoch {
                proxies: proxies.clone(), rules: rules.clone(),
                proxy_cfgs: cfg.proxy_providers.clone(), rule_cfgs: cfg.rule_providers.clone(),
                tcp_concurrent: cfg.tcp_concurrent, cancel: stop.clone(),
            };
            std::mem::replace(&mut *ep, next).cancel.cancel();
            (proxies, rules, fp, rp, fr, rr)
        };
        self.tunnel.set_providers(proxies, rules);
        self.run_epoch(fp, rp, fr, rr, cfg.tcp_concurrent, stop).await;
    }
}