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
    super::{
        inv_err, read_hs_record, timed, unix_secs, RecordBufs, TlsRecordEngine, TlsRecordStream,
        RECORD_SLAB_CAP,
    },
    anyhow::{anyhow, bail, Context, Result},
    bytes::{Buf, BufMut, BytesMut},
    parking_lot::RwLock,
    rustls::{ClientConnection, Connection, ServerConnection},
    std::io::{Cursor, ErrorKind as K, IoSlice, Read, Result as IoRes, Write},
    tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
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
type ClientCfgEntry = ((bool, bool, Vec<Vec<u8>>), Arc<ClientConfig>);
static CLIENT_CFG_CACHE: OnceLock<RwLock<Vec<ClientCfgEntry>>> = OnceLock::new();
static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();

#[inline]
fn alpn_matches(cached: &[Vec<u8>], opts: &[String]) -> bool {
    cached.len() == opts.len()
        && cached
            .iter()
            .zip(opts.iter())
            .all(|(c, o)| c.as_slice() == o.as_bytes())
}

fn build_client_config_cached(opts: &TlsOptions, enable_early_data: bool) -> Arc<ClientConfig> {
    crate::init_crypto_provider();
    let cache = CLIENT_CFG_CACHE.get_or_init(|| RwLock::new(Vec::with_capacity(8)));
    let hit = cache
        .read()
        .iter()
        .find(|((skip, early, alpn), _)| {
            *skip == opts.skip_cert_verify
                && *early == enable_early_data
                && alpn_matches(alpn, &opts.alpn)
        })
        .map(|(_, cfg)| cfg.clone());
    if let Some(cfg) = hit {
        return cfg;
    }
    let alpn: Vec<Vec<u8>> = opts.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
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
        cfg.alpn_protocols = alpn.clone();
    }
    let arc = Arc::new(cfg);
    let mut w = cache.write();
    if let Some((_, existing)) = w.iter().find(|((skip, early, a), _)| {
        *skip == opts.skip_cert_verify && *early == enable_early_data && a == &alpn
    }) {
        return existing.clone();
    }
    if w.len() < 64 {
        w.push((
            (opts.skip_cert_verify, enable_early_data, alpn),
            arc.clone(),
        ));
    }
    arc
}

pub fn build_rustls_client_config(opts: &TlsOptions) -> Arc<ClientConfig> {
    build_client_config_cached(opts, false)
}

pub fn build_quic_rustls_client_config(opts: &TlsOptions) -> Arc<ClientConfig> {
    build_client_config_cached(opts, true)
}

pub struct RustlsEngine(Connection);
pub type RustlsRecordStream<S> = TlsRecordStream<RustlsEngine, S>;
impl RustlsEngine {
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.0.alpn_protocol()
    }
    pub fn export_keying_material(&self, out: &mut [u8], label: &[u8], ctx: &[u8]) -> IoRes<()> {
        self.0
            .export_keying_material(out, label, Some(ctx))
            .map_err(inv_err)?;
        Ok(())
    }
    fn flush_tx(&mut self, out: &mut BytesMut) -> IoRes<()> {
        while self.0.wants_write() {
            self.0.write_tls(&mut (&mut *out).writer())?;
        }
        Ok(())
    }
    fn feed(&mut self, raw: &mut BytesMut, rl: usize) -> IoRes<rustls::IoState> {
        let (tot, mut cur) = (5 + rl, Cursor::new(&raw[..5 + rl]));
        while (cur.position() as usize) < tot && self.0.read_tls(&mut cur)? > 0 {}
        raw.advance(tot);
        self.0.process_new_packets().map_err(inv_err)
    }
}
impl TlsRecordEngine for RustlsEngine {
    fn drain_pending(&mut self, b: &mut RecordBufs, dst: &mut ReadBuf<'_>) -> IoRes<bool> {
        let mut got = false;
        while dst.remaining() > 0 {
            let unfilled = dst.initialize_unfilled();
            match self.0.reader().read(unfilled) {
                Ok(0) => {
                    b.eof = true;
                    return Ok(got);
                }
                Ok(n) => {
                    dst.advance(n);
                    got = true;
                }
                Err(e) if e.kind() == K::WouldBlock => return Ok(got),
                Err(e) => return Err(e),
            }
        }
        let mut tmp = [0u8; 4096];
        loop {
            match self.0.reader().read(&mut tmp) {
                Ok(0) => {
                    b.eof = true;
                    break;
                }
                Ok(n) => {
                    got = true;
                    b.plain.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == K::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        Ok(got)
    }
    fn on_record(&mut self, rl: usize, b: &mut RecordBufs, dst: &mut ReadBuf<'_>) -> IoRes<bool> {
        let st = self.feed(&mut b.raw, rl)?;
        if !b.tx_raw {
            self.flush_tx(&mut b.wb)?;
        }
        if st.plaintext_bytes_to_read() > 0 && self.drain_pending(b, dst)? {
            return Ok(true);
        }
        if st.peer_has_closed() {
            b.eof = true;
            return Ok(true);
        }
        Ok(false)
    }
    fn write_app(&mut self, b: &[u8], o: &mut BytesMut) -> IoRes<usize> {
        let n = self.0.writer().write(b)?;
        self.flush_tx(o)?;
        Ok(n)
    }
    fn write_app_vectored(&mut self, bufs: &[IoSlice<'_>], o: &mut BytesMut) -> IoRes<usize> {
        let n = self.0.writer().write_vectored(bufs)?;
        self.flush_tx(o)?;
        Ok(n)
    }
    fn close_notify(&mut self, o: &mut BytesMut) -> IoRes<()> {
        self.0.send_close_notify();
        self.flush_tx(o)
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> RustlsRecordStream<S> {
    async fn run_handshake(
        mut inner: S,
        conn: Connection,
        to: Duration,
        label: &str,
    ) -> Result<Self> {
        let (mut eng, mut raw, mut wb) = (
            RustlsEngine(conn),
            BytesMut::with_capacity(RECORD_SLAB_CAP),
            BytesMut::new(),
        );
        timed(
            to,
            async {
                loop {
                    eng.flush_tx(&mut wb)?;
                    if !wb.is_empty() {
                        inner.write_all(&wb).await?;
                        inner.flush().await?;
                        wb.clear();
                    }
                    if !eng.0.is_handshaking() {
                        break;
                    }
                    if eng.0.wants_read() {
                        let rl = read_hs_record(&mut inner, &mut raw).await?;
                        eng.feed(&mut raw, rl)?;
                    }
                }
                Ok::<(), anyhow::Error>(())
            },
            label,
        )
        .await?;
        Ok(TlsRecordStream::new(inner, eng, raw))
    }
    pub async fn connect(inner: S, opts: &TlsOptions, to: Duration) -> Result<Self> {
        let sni = normalize_tls_sni(&opts.sni);
        let name =
            ServerName::try_from(sni.clone()).map_err(|_| anyhow!("invalid TLS SNI: {sni}"))?;
        let conn = ClientConnection::new(build_rustls_client_config(opts), name)
            .map_err(|e| anyhow!("rustls: {e}"))?;
        Self::run_handshake(
            inner,
            Connection::Client(conn),
            to,
            &format!("TLS timeout {sni}"),
        )
        .await
    }
    pub async fn accept(inner: S, cfg: Arc<ServerConfig>, to: Duration) -> Result<Self> {
        let conn = ServerConnection::new(cfg).map_err(|e| anyhow!("rustls server: {e}"))?;
        Self::run_handshake(
            inner,
            Connection::Server(conn),
            to,
            "server TLS record handshake timeout",
        )
        .await
    }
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
    load_certified_key_from_pem_with_labels(cert_pem, key_pem, None, None)
}

fn load_certified_key_from_pem_with_labels(
    cert_pem: &[u8],
    key_pem: &[u8],
    cert_label: Option<&Path>,
    key_label: Option<&Path>,
) -> Result<Arc<CertifiedKey>> {
    crate::init_crypto_provider();
    let cert_ctx = |msg: String| match cert_label {
        Some(p) => anyhow!("invalid PEM certificate '{}': {msg}", p.display()),
        None => anyhow!("invalid PEM certificate: {msg}"),
    };
    let key_ctx = |msg: String| match key_label {
        Some(p) => anyhow!("invalid PEM private key '{}': {msg}", p.display()),
        None => anyhow!("invalid PEM private key: {msg}"),
    };
    let certs: Vec<Cert<'static>> = Cert::pem_slice_iter(cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| cert_ctx(e.to_string()))?;
    if certs.is_empty() {
        return Err(cert_ctx("file contains no certificates".into()));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| key_ctx(e.to_string()))?;
    #[allow(deprecated)]
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|e| key_ctx(format!("unsupported private key algorithm: {e}")))?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

/// Dry-run validation for listener TLS PEM certificate and private-key inputs.
/// Resolves relative file paths against `workdir` and parses both PEM payloads
/// without binding sockets or starting background hot-reload tasks.
pub fn validate_server_tls_pem(cert: &str, key: &str, workdir: &Path) -> Result<()> {
    let c = cert.trim();
    let k = key.trim();
    if c.is_empty() || k.is_empty() {
        bail!("server TLS requires both certificate and private-key");
    }
    let (cb, cert_path) = if is_inline_pem(c) {
        (c.as_bytes().to_vec(), None)
    } else {
        let cp = resolve_cert_path(c, workdir);
        let bytes = std::fs::read(&cp)
            .with_context(|| format!("failed to read certificate '{}'", cp.display()))?;
        (bytes, Some(cp))
    };
    let (kb, key_path) = if is_inline_pem(k) {
        (k.as_bytes().to_vec(), None)
    } else {
        let kp = resolve_cert_path(k, workdir);
        let bytes = std::fs::read(&kp)
            .with_context(|| format!("failed to read private-key '{}'", kp.display()))?;
        (bytes, Some(kp))
    };
    let _ = load_certified_key_from_pem_with_labels(
        &cb,
        &kb,
        cert_path.as_deref(),
        key_path.as_deref(),
    )?;
    Ok(())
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
        let (files, ck, cm, km) = match (cert_raw, key_raw) {
            (Some(c), Some(k)) if is_inline_pem(c) || is_inline_pem(k) => {
                let load_part = |raw: &str, lbl: &str| -> Result<Vec<u8>> {
                    if is_inline_pem(raw) {
                        Ok(raw.as_bytes().to_vec())
                    } else {
                        let p = resolve_cert_path(raw, &opts.workdir);
                        std::fs::read(&p).with_context(|| format!("read {lbl} {}", p.display()))
                    }
                };
                let (cb, kb) = (load_part(c, "cert")?, load_part(k, "key")?);
                (None, load_certified_key_from_pem(&cb, &kb)?, None, None)
            }
            (Some(c), Some(k)) => {
                let cp = resolve_cert_path(c, &opts.workdir);
                let kp = resolve_cert_path(k, &opts.workdir);
                let cb = std::fs::read(&cp)
                    .with_context(|| format!("read certificate {}", cp.display()))?;
                let kb = std::fs::read(&kp)
                    .with_context(|| format!("read private-key {}", kp.display()))?;
                let ck = load_certified_key_from_pem_with_labels(
                    &cb,
                    &kb,
                    Some(cp.as_path()),
                    Some(kp.as_path()),
                )?;
                let (cm, km) = (file_mtime(&cp), file_mtime(&kp));
                (Some((cp, kp)), ck, cm, km)
            }
            (None, None) if opts.self_signed => (
                None,
                generate_self_signed_certified_key(opts.sni_hint.as_deref())?,
                None,
                None,
            ),
            _ => {
                bail!("server TLS requires both certificate and private-key (or self-signed: true)")
            }
        };
        Ok(Self {
            files,
            interval_secs: opts.reload_interval_secs,
            last_check: AtomicU64::new(unix_secs()),
            reloading: Arc::new(AtomicBool::new(false)),
            state: Arc::new(RwLock::new((ck, cm, km))),
        })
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
