pub mod mrs;
pub mod proxy_provider;
pub mod rule_provider;
use self::proxy_provider::{ProxyProviderEntry, ProxyProviderRegistry};
use self::rule_provider::{RuleProviderEntry, RuleProviderRegistry};
use crate::common::{
    absolutize_path, normalize_path_lexical, sha256_bytes, stream::BoxedStream, write_bytes_atomic,
};
use crate::config::{ProxyProviderConfig, RawConfig, RuleProviderConfig};
use crate::transport::{
    tcp::dial_direct_tcp,
    tls::{connect_tls, TlsOptions},
};
use crate::{
    dns::DnsResolver,
    hub::{ProviderControllerHook, StagedProviders},
    proxy::group::DynamicProviderLookup,
    rules::RuleSetLookup,
    tunnel::Tunnel,
};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{
    client::conn::http1::handshake,
    header::{AUTHORIZATION, HOST, LOCATION, USER_AGENT},
};
use hyper_util::rt::TokioIo;
use parking_lot::RwLock;
use std::{
    any::Any,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant, UNIX_EPOCH},
};
use std::{
    collections::HashMap,
    future::Future,
    ops::Deref,
    path::{Component, Path, PathBuf},
};
use tokio_util::sync::CancellationToken;
type PReg = Arc<ProxyProviderRegistry>;
type RReg = Arc<RuleProviderRegistry>;
type PVec = Vec<Arc<ProxyProviderEntry>>;
type RVec = Vec<Arc<RuleProviderEntry>>;
static PROVIDER_BLOCKING_SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> =
    std::sync::OnceLock::new();
pub(crate) fn provider_blocking_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    PROVIDER_BLOCKING_SEM.get_or_init(|| {
        let permits = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(2)
            .clamp(2, 4);
        Arc::new(tokio::sync::Semaphore::new(permits))
    })
}
pub(crate) async fn run_provider_blocking<F, T>(f: F) -> Result<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let permit = provider_blocking_semaphore()
        .clone()
        .acquire_owned()
        .await
        .map_err(|e| anyhow!("provider blocking semaphore closed: {e}"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(|e| anyhow!("provider blocking task failed: {e}"))
}
pub async fn fetch_url_bytes(
    u: &str,
    dns: &Arc<DnsResolver>,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let (mut cur, dl) = (
        url::Url::parse(u.trim()).with_context(|| format!("bad url: {u}"))?,
        Instant::now() + timeout,
    );
    for _ in 0..=5 {
        let (tls, dp) = match cur.scheme() {
            "https" => (true, 443),
            "http" => (false, 80),
            s => bail!("scheme: {s}"),
        };
        let rh = cur.host_str().ok_or_else(|| anyhow!("URL missing host"))?;
        let (host, port) = (
            rh.trim_matches(['[', ']']),
            cur.port_or_known_default().unwrap_or(dp),
        );
        let p = if cur.path().is_empty() {
            "/"
        } else {
            cur.path()
        };
        let pq = cur.query().map_or_else(|| p.into(), |q| format!("{p}?{q}"));
        let hh = if port == dp {
            rh.to_string()
        } else {
            format!("{rh}:{port}")
        };
        let auth = (!cur.username().is_empty() || cur.password().is_some()).then(|| {
            let dec = |s| {
                percent_encoding::percent_decode_str(s)
                    .decode_utf8_lossy()
                    .into_owned()
            };
            let c = format!(
                "{}:{}",
                dec(cur.username()),
                cur.password().map(dec).unwrap_or_default()
            );
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(c)
            )
        });
        let mut res = Err(anyhow!("HTTP fetch failed"));
        for att in 0..2 {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                bail!("HTTP timeout");
            }
            let to = if att == 0 {
                (rem / 2).max(Duration::from_secs(3)).min(rem)
            } else {
                rem
            };
            res = tokio::time::timeout(to, async {
                let tcp = dial_direct_tcp(dns, host, None, port, true, to).await?;
                let strm: BoxedStream = if tls {
                    let alpn = vec!["http/1.1".into()];
                    let o = TlsOptions {
                        sni: host.into(),
                        alpn,
                        skip_cert_verify: false,
                    };
                    Box::new(connect_tls(tcp, &o, to).await?)
                } else {
                    Box::new(tcp)
                };
                let (mut snd, conn) = handshake(TokioIo::new(strm)).await?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let ua = format!("Fletch/{}", crate::cli::FLETCH_VERSION);
                let mut rq = hyper::Request::builder()
                    .method(hyper::Method::GET)
                    .uri(&pq)
                    .header(HOST, hh.as_str())
                    .header(USER_AGENT, ua.as_str());
                if let Some(ref a) = auth {
                    rq = rq.header(AUTHORIZATION, a.as_str());
                }
                let resp = snd
                    .send_request(rq.body(Empty::<bytes::Bytes>::new())?)
                    .await?;
                let st = resp.status();
                let loc = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let b = Limited::new(resp.into_body(), 64 << 20)
                    .collect()
                    .await
                    .map_err(|e| anyhow!("{e}"))?;
                Ok::<_, anyhow::Error>((st, loc, b.to_bytes().to_vec()))
            })
            .await
            .map_err(|_| anyhow!("HTTP fetch timed out"))
            .and_then(|r| r);
            if res.is_ok() || att == 1 || dl <= Instant::now() + Duration::from_millis(100) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let (st, loc, body) = res?;
        if let (true, Some(l)) = (st.is_redirection(), loc) {
            let mut nx = cur.join(&l)?;
            if nx.origin() != cur.origin() {
                let _ = nx.set_username("");
                let _ = nx.set_password(None);
            }
            cur = nx;
            continue;
        }
        if !st.is_success() {
            bail!("HTTP status {}", st.as_u16());
        }
        return Ok(body);
    }
    bail!("HTTP redirect limit")
}
pub(crate) type FileSig = (u64, u128);
pub(crate) fn file_sig(path: &Path) -> Option<FileSig> {
    let md = std::fs::metadata(path).ok()?;
    Some((
        md.len(),
        md.modified()
            .ok()?
            .duration_since(UNIX_EPOCH)
            .ok()
            .map_or(0, |d| d.as_nanos()),
    ))
}
pub struct ProviderMeta {
    pub name: String,
    pub vehicle_type: String,
    pub cache_path: PathBuf,
    pub updated_at: RwLock<String>,
    kind: &'static str,
    url: Option<String>,
    pub(crate) interval: Option<u64>,
    path_error: Option<String>,
    source_sig: RwLock<Option<(u64, u128)>>,
    pub(crate) refresh_lock: tokio::sync::Mutex<()>,
}
impl ProviderMeta {
    pub(crate) fn new(
        kind: &'static str,
        name: String,
        ptype: &str,
        url: Option<String>,
        interval: Option<u64>,
        cfg: Option<&str>,
        (ext, w): (&str, &Path),
    ) -> Self {
        let (sub, http) = (
            if kind == "proxy" { "proxies" } else { "rules" },
            ptype.trim().eq_ignore_ascii_case("http"),
        );
        let (cache_path, path_error) = resolve_provider_path_checked(w, sub, &name, cfg, ext, http)
            .map_or_else(
                |e| {
                    crate::klog_warn!("{kind}-provider '{name}' invalid path: {e:#}");
                    (def_path(w, sub, &name, ext), Some(e.to_string()))
                },
                |p| (p, None),
            );
        Self {
            name,
            vehicle_type: if http { "HTTP" } else { "File" }.into(),
            cache_path,
            updated_at: RwLock::new(chrono::Utc::now().to_rfc3339()),
            kind,
            url,
            interval,
            path_error,
            source_sig: RwLock::new(None),
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }
    pub(crate) fn clone_shell(&self) -> Self {
        Self {
            name: self.name.clone(),
            vehicle_type: self.vehicle_type.clone(),
            cache_path: self.cache_path.clone(),
            updated_at: RwLock::new(self.updated_at.read().clone()),
            kind: self.kind,
            url: self.url.clone(),
            interval: self.interval,
            path_error: self.path_error.clone(),
            source_sig: RwLock::new(*self.source_sig.read()),
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }
    pub(crate) fn is_http(&self) -> bool {
        self.vehicle_type == "HTTP"
    }
    pub(crate) fn record_cache_sig(&self) {
        *self.source_sig.write() = file_sig(&self.cache_path);
    }
    pub(crate) fn set_cache_sig(&self, sig: Option<(u64, u128)>) {
        *self.source_sig.write() = sig;
    }
    pub(crate) fn touch_updated(&self) {
        *self.updated_at.write() = chrono::Utc::now().to_rfc3339();
    }
    pub(crate) fn is_source_unchanged(&self) -> bool {
        self.is_http()
            || matches!((file_sig(&self.cache_path), *self.source_sig.read()), (Some(a), Some(b)) if a == b)
    }
    pub(crate) fn check_path(&self) -> Result<()> {
        if let Some(ref e) = self.path_error {
            bail!("{} '{}' unsafe: {e}", self.kind, self.name);
        }
        Ok(())
    }
    pub(crate) fn read_cached_bytes(&self) -> Result<Vec<u8>> {
        let b = std::fs::read(&self.cache_path)
            .with_context(|| format!("read {:?}", self.cache_path))?;
        self.record_cache_sig();
        Ok(b)
    }
    pub(crate) async fn fetch_source_bytes(
        &self,
        dns: &Arc<DnsResolver>,
    ) -> Result<(Vec<u8>, bool)> {
        if !self.is_http() {
            let path = self.cache_path.clone();
            let (b, sig) = run_provider_blocking(move || {
                let b = std::fs::read(&path).with_context(|| format!("read {:?}", path))?;
                let sig = file_sig(&path);
                Ok::<_, anyhow::Error>((b, sig))
            })
            .await??;
            self.set_cache_sig(sig);
            return Ok((b, false));
        }
        let u = self
            .url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("http {}-provider '{}' missing url", self.kind, self.name))?;
        Ok((
            fetch_url_bytes(u, dns, Duration::from_secs(20)).await?,
            true,
        ))
    }
    pub(crate) fn persist_raw_to_path(
        kind: &str,
        name: &str,
        cache_path: &Path,
        bytes: &[u8],
    ) -> Option<Option<(u64, u128)>> {
        if let Err(e) = write_bytes_atomic(cache_path, bytes) {
            crate::klog_warn!("{kind}-provider '{name}' persist failed: {e}");
            None
        } else {
            Some(file_sig(cache_path))
        }
    }
}
pub(crate) fn sanitize_provider_filename(name: &str) -> String {
    let raw: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut s = raw.trim_matches(['.', ' ']).to_string();
    if s.is_empty() {
        s = "provider".into();
    }
    let b = s.split('.').next().unwrap_or(&s).to_ascii_uppercase();
    if matches!(b.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (b.len() == 4
            && matches!(&b[..3], "COM" | "LPT")
            && matches!(b.as_bytes()[3], b'1'..=b'9'))
    {
        s.insert(0, '_');
    }
    if s != name {
        format!("{s}_{}", hex::encode(&sha256_bytes(name.as_bytes())[..4]))
    } else {
        s
    }
}
fn def_path(w: &Path, sub: &str, name: &str, ext: &str) -> PathBuf {
    absolutize_path(w)
        .join(sub)
        .join(format!("{}.{ext}", sanitize_provider_filename(name)))
}
pub(crate) fn path_is_inside(path: &Path, root: &Path) -> bool {
    let (np, nr) = (absolutize_path(path), absolutize_path(root));
    #[cfg(windows)]
    {
        let (p, r) = (
            np.to_string_lossy().to_ascii_lowercase(),
            nr.to_string_lossy().to_ascii_lowercase(),
        );
        p == r
            || p.starts_with(&if r.ends_with(['\\', '/']) {
                r
            } else {
                format!("{r}\\")
            })
    }
    #[cfg(not(windows))]
    {
        np.starts_with(&nr)
    }
}
pub fn resolve_provider_path_checked(
    w: &Path,
    sub: &str,
    name: &str,
    cfg: Option<&str>,
    ext: &str,
    is_http: bool,
) -> Result<PathBuf> {
    let abs_w = absolutize_path(w);
    let Some(p) = cfg.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(def_path(&abs_w, sub, name, ext));
    };
    let pb = PathBuf::from(p);
    if pb.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!("path '{p}' has '..'");
    }
    let res = normalize_path_lexical(&if pb.is_absolute() {
        pb.clone()
    } else {
        abs_w.join(&pb)
    });
    if (!pb.is_absolute() || is_http) && !path_is_inside(&res, &abs_w) {
        bail!("'{p}' escapes workdir");
    }
    #[cfg(windows)]
    let same = res
        .to_string_lossy()
        .eq_ignore_ascii_case(&abs_w.to_string_lossy());
    #[cfg(not(windows))]
    let same = res == abs_w;
    if same {
        bail!("path '{p}' must reference a file, not workdir");
    }
    Ok(res)
}
pub(crate) type RebuiltRegistry<E> = (HashMap<String, Arc<E>>, Vec<Arc<E>>, Vec<Arc<E>>);
pub(crate) fn rebuild_registry<C: PartialEq, E: Deref<Target = ProviderMeta>>(
    cfgs: &HashMap<String, C>,
    mut reuse: impl FnMut(&str, &C) -> Option<Arc<E>>,
    mut make: impl FnMut(String, &C) -> Arc<E>,
) -> RebuiltRegistry<E> {
    let (mut map, mut fresh, mut reused) = (HashMap::with_capacity(cfgs.len()), vec![], vec![]);
    for (n, c) in cfgs {
        if let Some(old) = reuse(n, c).filter(|e| e.is_source_unchanged()) {
            reused.push(old.clone());
            map.insert(n.clone(), old);
        } else {
            let ent = make(n.clone(), c);
            fresh.push(ent.clone());
            map.insert(n.clone(), ent);
        }
    }
    (map, fresh, reused)
}
struct ProviderEpoch {
    proxies: PReg,
    rules: RReg,
    proxy_cfgs: HashMap<String, ProxyProviderConfig>,
    rule_cfgs: HashMap<String, RuleProviderConfig>,
    tcp_concurrent: bool,
    cancel: CancellationToken,
}
struct PreparedReload {
    proxies: PReg,
    rules: RReg,
    proxy_cfgs: HashMap<String, ProxyProviderConfig>,
    rule_cfgs: HashMap<String, RuleProviderConfig>,
    tcp_concurrent: bool,
    fresh_proxies: Vec<(Arc<ProxyProviderEntry>, bool)>,
    reused_proxies: PVec,
    fresh_rules: Vec<(Arc<RuleProviderEntry>, bool)>,
    reused_rules: RVec,
}
pub struct ProviderManager {
    workdir: PathBuf,
    tunnel: Arc<Tunnel>,
    shutdown: RwLock<CancellationToken>,
    epoch: RwLock<ProviderEpoch>,
    epoch_seq: AtomicU64,
}
async fn load_disk_async<E>(
    es: Vec<Arc<E>>,
    k: &'static str,
    f: impl Fn(&E) -> Result<usize> + Send + Sync + 'static,
) -> Vec<(Arc<E>, bool)>
where
    E: Deref<Target = ProviderMeta> + Send + Sync + 'static,
{
    if es.is_empty() {
        return Vec::new();
    }
    let f = Arc::new(f);
    let mut futs = Vec::with_capacity(es.len());
    for e in es {
        let f = f.clone();
        futs.push(async move {
            let e_clone = e.clone();
            let loaded = match run_provider_blocking(move || f(&e_clone)).await {
                Ok(Ok(n)) => n > 0,
                Ok(Err(err)) | Err(err) => {
                    if !e.is_http() {
                        crate::klog_warn!("{k}-provider '{}' load failed: {err:#}", e.name);
                    }
                    false
                }
            };
            (e, loaded)
        });
    }
    futures_util::future::join_all(futs).await
}
async fn run_group<E, Fut>(
    fresh: Vec<(Arc<E>, bool)>,
    reused: Vec<Arc<E>>,
    (k, u, min_s): (&'static str, &'static str, u64),
    stop: &CancellationToken,
    rf: impl Fn(Arc<E>) -> Fut + Send + Sync + Clone + 'static,
    cb: impl Fn() + Send + Sync + Clone + 'static,
) where
    E: Deref<Target = ProviderMeta> + Send + Sync + 'static,
    Fut: Future<Output = Result<usize>> + Send + 'static,
{
    let spawn = |ent: Arc<E>| {
        let Some(s) = ent.interval.filter(|&i| i > 0) else {
            return;
        };
        let (stop, rf, cb) = (stop.clone(), rf.clone(), cb.clone());
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(s.max(min_s)));
            tick.tick().await;
            while tokio::select! { _ = stop.cancelled() => false, _ = tick.tick() => true } {
                if rf(ent.clone()).await.is_ok() {
                    cb();
                }
            }
        });
    };
    for ent in reused {
        spawn(ent);
    }
    let mut initial = Vec::new();
    for (ent, cached) in fresh {
        if ent.is_http() {
            let (e, rf, cb) = (ent.clone(), rf.clone(), cb.clone());
            let fut = async move {
                let (ow, ew) = if cached {
                    ("refreshed", "refresh")
                } else {
                    ("loaded", "fetch")
                };
                match rf(e.clone()).await {
                    Ok(n) => {
                        if cached {
                            cb();
                        }
                        crate::klog_info!("{k}-provider '{}' {ow} {n} {u}", e.name);
                    }
                    Err(err) => crate::klog_warn!("{k}-provider '{}' {ew} failed: {err:#}", e.name),
                }
            };
            if cached {
                let s = stop.clone();
                tokio::spawn(async move {
                    tokio::select! { _ = s.cancelled() => {}, _ = fut => {} }
                });
            } else {
                initial.push(fut);
            }
        }
        spawn(ent);
    }
    if !initial.is_empty() {
        tokio::select! { _ = stop.cancelled() => {}, _ = futures_util::future::join_all(initial) => {} }
    }
}
impl ProviderManager {
    pub fn new(cfg: &RawConfig, workdir: &Path, tunnel: Arc<Tunnel>) -> Arc<Self> {
        let shutdown = CancellationToken::new();
        let proxies = ProxyProviderRegistry::new(&cfg.proxy_providers, workdir);
        let rules = RuleProviderRegistry::new(&cfg.rule_providers, workdir, tunnel.geo.clone());
        tunnel.set_providers(proxies.clone(), rules.clone());
        let epoch = ProviderEpoch {
            proxies,
            rules,
            proxy_cfgs: cfg.proxy_providers.clone(),
            rule_cfgs: cfg.rule_providers.clone(),
            tcp_concurrent: cfg.tcp_concurrent,
            cancel: shutdown.child_token(),
        };
        Arc::new(Self {
            workdir: workdir.into(),
            tunnel,
            shutdown: RwLock::new(shutdown),
            epoch: RwLock::new(epoch),
            epoch_seq: AtomicU64::new(1),
        })
    }
    async fn run_epoch_tasks(
        &self,
        fp: Vec<(Arc<ProxyProviderEntry>, bool)>,
        rp: PVec,
        fr: Vec<(Arc<RuleProviderEntry>, bool)>,
        rr: RVec,
        tc: bool,
        stop: CancellationToken,
    ) {
        let (t1, t2, t3, stop_cb) = (
            self.tunnel.clone(),
            self.tunnel.clone(),
            self.tunnel.clone(),
            stop.clone(),
        );
        let p_fut = async {
            run_group(
                fp,
                rp,
                ("proxy", "proxies", 30),
                &stop,
                move |e| {
                    let t = t1.clone();
                    async move { e.refresh(&t.dns, tc).await }
                },
                move || {
                    if !stop_cb.is_cancelled() {
                        t2.sync_all_groups();
                    }
                },
            )
            .await;
            if !stop.is_cancelled() {
                self.tunnel.sync_all_groups();
            }
        };
        let r_fut = run_group(
            fr,
            rr,
            ("rule", "rules", 60),
            &stop,
            move |e| {
                let t = t3.clone();
                async move { e.refresh(&t.dns, &t.geo).await }
            },
            || {},
        );
        tokio::join!(p_fut, r_fut);
    }
    async fn finish_epoch(
        &self,
        (fp, rp): (PVec, PVec),
        (fr, rr): (RVec, RVec),
        tc: bool,
        stop: CancellationToken,
        my_seq: u64,
        swap: Option<(PReg, RReg)>,
    ) {
        let dns = self.tunnel.dns.clone();
        let geo = self.tunnel.geo.clone();
        let (fp, fr) = tokio::join!(
            load_disk_async(fp, "proxy", move |e| e.load_from_disk(&dns, tc)),
            load_disk_async(fr, "rule", move |e| e.load_from_disk(&geo)),
        );
        if stop.is_cancelled() || self.epoch_seq.load(Ordering::Acquire) != my_seq {
            return;
        }
        match swap {
            Some((p, r)) => self.tunnel.set_providers(p, r),
            None => self.tunnel.sync_all_groups(),
        }
        self.run_epoch_tasks(fp, rp, fr, rr, tc, stop).await;
    }
    pub async fn start(self: &Arc<Self>, shutdown: CancellationToken) {
        let (fp, fr, tc, stop, my_seq) = {
            let mut ep = self.epoch.write();
            let my_seq = self.epoch_seq.fetch_add(1, Ordering::AcqRel) + 1;
            ep.cancel.cancel();
            ep.cancel = shutdown.child_token();
            (
                ep.proxies.entries(),
                ep.rules.entries(),
                ep.tcp_concurrent,
                ep.cancel.clone(),
                my_seq,
            )
        };
        *self.shutdown.write() = shutdown;
        self.finish_epoch((fp, vec![]), (fr, vec![]), tc, stop, my_seq, None)
            .await;
    }
}
#[async_trait::async_trait]
impl ProviderControllerHook for ProviderManager {
    fn proxy_providers_json(&self) -> serde_json::Value {
        self.epoch.read().proxies.to_json()
    }
    fn rule_providers_json(&self) -> serde_json::Value {
        self.epoch.read().rules.to_json()
    }
    async fn refresh_proxy_provider(&self, name: &str) -> Option<Result<usize>> {
        let (e, tc) = {
            let ep = self.epoch.read();
            (ep.proxies.get(name)?, ep.tcp_concurrent)
        };
        let res = e.refresh(&self.tunnel.dns, tc).await;
        if res.is_ok() {
            self.tunnel.sync_all_groups();
        }
        Some(res)
    }
    async fn refresh_rule_provider(&self, name: &str) -> Option<Result<usize>> {
        let e = {
            let ep = self.epoch.read();
            ep.rules.get(name)
        }?;
        Some(e.refresh(&self.tunnel.dns, &self.tunnel.geo).await)
    }
    async fn prepare_reload_providers(
        &self,
        cfg: &RawConfig,
    ) -> Option<(StagedProviders, Box<dyn Any + Send + Sync>)> {
        let (prev_proxies, prev_proxy_cfgs, prev_tc, prev_rules, prev_rule_cfgs) = {
            let ep = self.epoch.read();
            (
                ep.proxies.clone(),
                ep.proxy_cfgs.clone(),
                ep.tcp_concurrent,
                ep.rules.clone(),
                ep.rule_cfgs.clone(),
            )
        };
        let next_proxy_cfgs = cfg.proxy_providers.clone();
        let next_rule_cfgs = cfg.rule_providers.clone();
        let tc = cfg.tcp_concurrent;
        let workdir = self.workdir.clone();
        let geo = self.tunnel.geo.clone();
        let (ps, fp, rp, rs, fr, rr) = run_provider_blocking(move || {
            let (ps, fp, rp) = ProxyProviderRegistry::from_previous(
                &next_proxy_cfgs,
                &workdir,
                Some((&prev_proxies, &prev_proxy_cfgs, prev_tc)),
                tc,
            );
            let (rs, fr, rr) = RuleProviderRegistry::from_previous(
                &next_rule_cfgs,
                &workdir,
                geo,
                Some((&prev_rules, &prev_rule_cfgs)),
            );
            (ps, fp, rp, rs, fr, rr)
        })
        .await
        .ok()?;
        let dns = self.tunnel.dns.clone();
        let geo = self.tunnel.geo.clone();
        let (fresh_proxies, fresh_rules) = tokio::join!(
            load_disk_async(fp, "proxy", move |e| e.load_from_disk(&dns, tc)),
            load_disk_async(fr, "rule", move |e| e.load_from_disk(&geo)),
        );
        let lookups: StagedProviders = (
            ps.clone() as Arc<dyn DynamicProviderLookup>,
            rs.clone() as Arc<dyn RuleSetLookup>,
        );
        let prepared = PreparedReload {
            proxies: ps,
            rules: rs,
            proxy_cfgs: cfg.proxy_providers.clone(),
            rule_cfgs: cfg.rule_providers.clone(),
            tcp_concurrent: cfg.tcp_concurrent,
            fresh_proxies,
            reused_proxies: rp,
            fresh_rules,
            reused_rules: rr,
        };
        Some((lookups, Box::new(prepared)))
    }
    async fn commit_prepared_reload(&self, staged: Box<dyn Any + Send + Sync>) {
        let Ok(prep) = staged.downcast::<PreparedReload>() else {
            return;
        };
        let stop = self.shutdown.read().child_token();
        let next = ProviderEpoch {
            proxies: prep.proxies,
            rules: prep.rules,
            proxy_cfgs: prep.proxy_cfgs,
            rule_cfgs: prep.rule_cfgs,
            tcp_concurrent: prep.tcp_concurrent,
            cancel: stop.clone(),
        };
        {
            let mut ep = self.epoch.write();
            let _ = self.epoch_seq.fetch_add(1, Ordering::AcqRel);
            std::mem::replace(&mut *ep, next).cancel.cancel();
        }
        self.tunnel.sync_all_groups();
        self.run_epoch_tasks(
            prep.fresh_proxies,
            prep.reused_proxies,
            prep.fresh_rules,
            prep.reused_rules,
            prep.tcp_concurrent,
            stop,
        )
        .await;
    }
    async fn reload_providers(&self, cfg: &RawConfig) {
        let stop = self.shutdown.read().child_token();
        let (ps, rs, fp, rp, fr, rr, my_seq) = {
            let mut ep = self.epoch.write();
            let my_seq = self.epoch_seq.fetch_add(1, Ordering::AcqRel) + 1;
            let (ps, fp, rp) = ProxyProviderRegistry::from_previous(
                &cfg.proxy_providers,
                &self.workdir,
                Some((&ep.proxies, &ep.proxy_cfgs, ep.tcp_concurrent)),
                cfg.tcp_concurrent,
            );
            let (rs, fr, rr) = RuleProviderRegistry::from_previous(
                &cfg.rule_providers,
                &self.workdir,
                self.tunnel.geo.clone(),
                Some((&ep.rules, &ep.rule_cfgs)),
            );
            let next = ProviderEpoch {
                proxies: ps.clone(),
                rules: rs.clone(),
                proxy_cfgs: cfg.proxy_providers.clone(),
                rule_cfgs: cfg.rule_providers.clone(),
                tcp_concurrent: cfg.tcp_concurrent,
                cancel: stop.clone(),
            };
            std::mem::replace(&mut *ep, next).cancel.cancel();
            (ps, rs, fp, rp, fr, rr, my_seq)
        };
        self.finish_epoch(
            (fp, rp),
            (fr, rr),
            cfg.tcp_concurrent,
            stop,
            my_seq,
            Some((ps, rs)),
        )
        .await;
    }
}
