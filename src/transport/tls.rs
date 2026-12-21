use rustls::client::{
    danger::{HandshakeSignatureValid as Hsv, ServerCertVerified as Scv, ServerCertVerifier},
    Resumption,
};
use rustls::{
    pki_types::{
        pem::PemObject, CertificateDer as Cert, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
        UnixTime,
    },
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
    ClientConfig, DigitallySignedStruct as Dss, ServerConfig,
};
use tokio_rustls::{
    client::TlsStream, server::TlsStream as ServerTlsStream, TlsAcceptor, TlsConnector,
};
use {
    super::{timed, unix_secs},
    anyhow::{anyhow, bail, Context, Result},
    dashmap::DashMap,
    parking_lot::RwLock,
};
use {
    rustls::RootCertStore,
    std::{
        path::{Path, PathBuf},
        sync::{
            atomic::{AtomicBool, AtomicU64, Ordering},
            Arc, OnceLock,
        },
        time::{Duration, SystemTime},
    },
    tokio::io::{AsyncRead, AsyncWrite},
};
#[derive(Debug, Clone)]
pub struct TlsOptions {
    pub sni: String,
    pub alpn: Vec<String>,
    pub skip_cert_verify: bool,
}
type R<T> = std::result::Result<T, rustls::Error>;
#[derive(Debug)]
struct NoVerify;
impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &Cert<'_>,
        _: &[Cert<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> R<Scv> {
        Ok(Scv::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &Cert<'_>, _: &Dss) -> R<Hsv> {
        Ok(Hsv::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &Cert<'_>, _: &Dss) -> R<Hsv> {
        Ok(Hsv::assertion())
    }
    #[allow(deprecated)] // Strictly pinned to ring crypto provider.
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
type ClientCfgCache = DashMap<(bool, Vec<Vec<u8>>), Arc<ClientConfig>>;
static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();

fn build_client_config_cached(
    opts: &TlsOptions,
    cache_slot: &OnceLock<ClientCfgCache>,
    enable_early_data: bool,
) -> Arc<ClientConfig> {
    crate::init_crypto_provider();
    let cache = cache_slot.get_or_init(DashMap::new);
    let alpn: Vec<Vec<u8>> = opts.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    let key = (opts.skip_cert_verify, alpn.clone());
    if let Some(e) = cache.get(&key) {
        return e.clone();
    }
    let mut cfg = if opts.skip_cert_verify {
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth()
    } else {
        let r = ROOTS.get_or_init(|| {
            Arc::new(RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            })
        });
        ClientConfig::builder()
            .with_root_certificates(r.clone())
            .with_no_client_auth()
    };
    cfg.resumption = Resumption::in_memory_sessions(1024);
    if enable_early_data {
        cfg.enable_early_data = true;
    }
    if !alpn.is_empty() {
        cfg.alpn_protocols = alpn;
    }
    let arc = Arc::new(cfg);
    if cache.len() < 64 {
        cache.entry(key).or_insert(arc).clone()
    } else {
        arc
    }
}

pub fn build_rustls_client_config(opts: &TlsOptions) -> Arc<ClientConfig> {
    static CACHE: OnceLock<ClientCfgCache> = OnceLock::new();
    build_client_config_cached(opts, &CACHE, false)
}

pub fn build_quic_rustls_client_config(opts: &TlsOptions) -> Arc<ClientConfig> {
    static QUIC_CACHE: OnceLock<ClientCfgCache> = OnceLock::new();
    build_client_config_cached(opts, &QUIC_CACHE, true)
}
pub fn normalize_tls_sni(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return "localhost".into();
    }
    if let Some(e) = s.strip_prefix('[').and_then(|r| r.find(']')) {
        return s[1..1 + e].into();
    }
    if let Some((h, _)) = (s.matches(':').count() == 1)
        .then(|| s.rsplit_once(':'))
        .flatten()
        .filter(|(h, p)| !h.is_empty() && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return h.into();
    }
    s.into()
}
pub async fn connect_tls<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    opts: &TlsOptions,
    timeout: Duration,
) -> Result<TlsStream<S>> {
    let sni = normalize_tls_sni(&opts.sni);
    let name = ServerName::try_from(sni.clone()).map_err(|_| anyhow!("invalid TLS SNI: {sni}"))?;
    let fut = TlsConnector::from(build_rustls_client_config(opts)).connect(name, stream);
    timed(timeout, fut, &format!("TLS timeout for {sni}")).await
}

#[derive(Debug, Clone)]
pub struct ServerTlsOptions {
    pub cert: Option<String>,
    pub key: Option<String>,
    pub self_signed: bool,
    pub sni_hint: Option<String>,
    pub alpn: Vec<String>,
    pub workdir: PathBuf,
    pub reload_interval_secs: u64,
}

fn is_inline_pem(raw: &str) -> bool {
    raw.trim_start().starts_with("-----BEGIN ")
}

fn resolve_cert_path(raw: &str, workdir: &Path) -> PathBuf {
    let p = PathBuf::from(raw.trim());
    if p.is_absolute() {
        p
    } else {
        workdir.join(p)
    }
}

fn load_certified_key_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Arc<CertifiedKey>> {
    let certs: Vec<Cert<'static>> = Cert::pem_slice_iter(cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| anyhow!("invalid PEM certificate: {e}"))?;
    if certs.is_empty() {
        bail!("PEM certificate file contains no certificates");
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|e| anyhow!("invalid PEM private key: {e}"))?;
    #[allow(deprecated)]
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|e| anyhow!("unsupported private key algorithm: {e}"))?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

fn generate_self_signed_certified_key(sni_hint: Option<&str>) -> Result<Arc<CertifiedKey>> {
    let mut sans = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    if let Some(s) = sni_hint.map(str::trim).filter(|s| !s.is_empty()) {
        if !sans.iter().any(|x| x.eq_ignore_ascii_case(s)) {
            sans.push(s.to_string());
        }
    }
    let cert = rcgen::generate_simple_self_signed(sans)
        .map_err(|e| anyhow!("self-signed certificate generation failed: {e}"))?;
    let cert_der = cert.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    #[allow(deprecated)]
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)
        .map_err(|e| anyhow!("self-signed signing key failed: {e}"))?;
    Ok(Arc::new(CertifiedKey::new(vec![cert_der], signing_key)))
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).ok()?.modified().ok()
}

type CertReloadState = RwLock<(Arc<CertifiedKey>, Option<SystemTime>, Option<SystemTime>)>;

fn reload_cert_files(cp: &Path, kp: &Path, state: &CertReloadState) {
    let (cm, km) = (file_mtime(cp), file_mtime(kp));
    let unchanged = {
        let guard = state.read();
        guard.1 == cm && guard.2 == km
    };
    if unchanged {
        return;
    }
    let (Ok(cb), Ok(kb)) = (std::fs::read(cp), std::fs::read(kp)) else {
        return;
    };
    if let Ok(ck) = load_certified_key_from_pem(&cb, &kb) {
        let mut w = state.write();
        *w = (ck, cm, km);
        crate::klog_info!("[TLS] Hot-reloaded certificate {}", cp.display());
    }
}

#[derive(Debug)]
struct HotReloadCertResolver {
    files: Option<(PathBuf, PathBuf)>,
    interval_secs: u64,
    last_check: AtomicU64,
    reloading: Arc<AtomicBool>,
    state: Arc<CertReloadState>,
}

impl HotReloadCertResolver {
    fn from_options(opts: &ServerTlsOptions) -> Result<Self> {
        let cert_raw = opts
            .cert
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let key_raw = opts.key.as_deref().map(str::trim).filter(|s| !s.is_empty());
        match (cert_raw, key_raw) {
            (Some(c), Some(k)) => {
                if is_inline_pem(c) || is_inline_pem(k) {
                    let cb = if is_inline_pem(c) {
                        c.as_bytes().to_vec()
                    } else {
                        let p = resolve_cert_path(c, &opts.workdir);
                        std::fs::read(&p).with_context(|| format!("read cert {}", p.display()))?
                    };
                    let kb = if is_inline_pem(k) {
                        k.as_bytes().to_vec()
                    } else {
                        let p = resolve_cert_path(k, &opts.workdir);
                        std::fs::read(&p).with_context(|| format!("read key {}", p.display()))?
                    };
                    let ck = load_certified_key_from_pem(&cb, &kb)?;
                    Ok(Self {
                        files: None,
                        interval_secs: opts.reload_interval_secs,
                        last_check: AtomicU64::new(unix_secs()),
                        reloading: Arc::new(AtomicBool::new(false)),
                        state: Arc::new(RwLock::new((ck, None, None))),
                    })
                } else {
                    let cp = resolve_cert_path(c, &opts.workdir);
                    let kp = resolve_cert_path(k, &opts.workdir);
                    let cb = std::fs::read(&cp)
                        .with_context(|| format!("read certificate {}", cp.display()))?;
                    let kb = std::fs::read(&kp)
                        .with_context(|| format!("read private-key {}", kp.display()))?;
                    let ck = load_certified_key_from_pem(&cb, &kb)?;
                    let (cm, km) = (file_mtime(&cp), file_mtime(&kp));
                    Ok(Self {
                        files: Some((cp, kp)),
                        interval_secs: opts.reload_interval_secs,
                        last_check: AtomicU64::new(unix_secs()),
                        reloading: Arc::new(AtomicBool::new(false)),
                        state: Arc::new(RwLock::new((ck, cm, km))),
                    })
                }
            }
            (None, None) if opts.self_signed => {
                let ck = generate_self_signed_certified_key(opts.sni_hint.as_deref())?;
                Ok(Self {
                    files: None,
                    interval_secs: opts.reload_interval_secs,
                    last_check: AtomicU64::new(unix_secs()),
                    reloading: Arc::new(AtomicBool::new(false)),
                    state: Arc::new(RwLock::new((ck, None, None))),
                })
            }
            _ => {
                bail!("server TLS requires both certificate and private-key (or self-signed: true)")
            }
        }
    }

    fn maybe_reload(&self) {
        let Some((cp, kp)) = &self.files else {
            return;
        };
        if self.interval_secs == 0 {
            reload_cert_files(cp, kp, &self.state);
            return;
        }
        let now = unix_secs();
        let prev = self.last_check.load(Ordering::Relaxed);
        if now.saturating_sub(prev) < self.interval_secs {
            return;
        }
        if self
            .last_check
            .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        if self
            .reloading
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let (cp, kp, state, flag) = (
                cp.clone(),
                kp.clone(),
                self.state.clone(),
                self.reloading.clone(),
            );
            handle.spawn_blocking(move || {
                struct ResetFlag(Arc<AtomicBool>);
                impl Drop for ResetFlag {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::Release);
                    }
                }
                let _reset = ResetFlag(flag);
                reload_cert_files(&cp, &kp, &state);
            });
        } else {
            reload_cert_files(cp, kp, &self.state);
            self.reloading.store(false, Ordering::Release);
        }
    }
}

impl ResolvesServerCert for HotReloadCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.maybe_reload();
        let ck = self.state.read().0.clone();
        Some(ck)
    }
}

fn build_server_config_inner(
    opts: &ServerTlsOptions,
    max_early_data_size: u32,
) -> Result<Arc<ServerConfig>> {
    crate::init_crypto_provider();
    let resolver = Arc::new(HotReloadCertResolver::from_options(opts)?);
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.session_storage = rustls::server::ServerSessionMemoryCache::new(2048);
    cfg.send_tls13_tickets = 4;
    if max_early_data_size > 0 {
        cfg.max_early_data_size = max_early_data_size;
    }
    if !opts.alpn.is_empty() {
        cfg.alpn_protocols = opts.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    }
    Ok(Arc::new(cfg))
}

pub fn build_rustls_server_config(opts: &ServerTlsOptions) -> Result<Arc<ServerConfig>> {
    build_server_config_inner(opts, 0)
}

pub fn build_quic_rustls_server_config(opts: &ServerTlsOptions) -> Result<Arc<ServerConfig>> {
    build_server_config_inner(opts, u32::MAX)
}

pub async fn accept_tls<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    cfg: Arc<ServerConfig>,
    timeout: Duration,
) -> Result<ServerTlsStream<S>> {
    let fut = TlsAcceptor::from(cfg).accept(stream);
    timed(timeout, fut, "server TLS handshake timeout").await
}
