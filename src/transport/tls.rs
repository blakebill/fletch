use anyhow::{anyhow, Result};
use dashmap::DashMap;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::Resumption;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const MAX_TLS_CONFIG_CACHE_ENTRIES: usize = 64;
const TLS_SESSION_CACHE_CAPACITY: usize = 512;

#[derive(Debug, Clone)]
pub struct TlsOptions {
    pub sni: String,
    pub alpn: Vec<String>,
    pub skip_cert_verify: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TlsConfigCacheKey {
    skip_cert_verify: bool,
    alpn: Vec<Vec<u8>>,
}

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Process-wide cached Mozilla WebPKI root store (built at most once).
pub fn shared_root_cert_store() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(roots)
        })
        .clone()
}

fn shared_no_cert_verifier() -> Arc<NoCertificateVerification> {
    static NO_VERIFY: OnceLock<Arc<NoCertificateVerification>> = OnceLock::new();
    NO_VERIFY
        .get_or_init(|| Arc::new(NoCertificateVerification))
        .clone()
}

fn client_config_cache() -> &'static DashMap<TlsConfigCacheKey, Arc<ClientConfig>> {
    static CACHE: OnceLock<DashMap<TlsConfigCacheKey, Arc<ClientConfig>>> = OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}

/// Returns a cached `Arc<rustls::ClientConfig>` keyed by `(skip_cert_verify, alpn)` with
/// in-memory TLS 1.2/1.3 session ticket resumption enabled across connections.
pub fn build_rustls_client_config(opts: &TlsOptions) -> Arc<ClientConfig> {
    crate::init_crypto_provider();
    let alpn: Vec<Vec<u8>> = opts.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    let key = TlsConfigCacheKey {
        skip_cert_verify: opts.skip_cert_verify,
        alpn,
    };

    let cache = client_config_cache();
    if let Some(existing) = cache.get(&key) {
        return existing.value().clone();
    }

    let mut cfg = if opts.skip_cert_verify {
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(shared_no_cert_verifier())
            .with_no_client_auth()
    } else {
        ClientConfig::builder()
            .with_root_certificates(shared_root_cert_store())
            .with_no_client_auth()
    };

    cfg.resumption = Resumption::in_memory_sessions(TLS_SESSION_CACHE_CAPACITY);
    if !key.alpn.is_empty() {
        cfg.alpn_protocols = key.alpn.clone();
    }

    let arc = Arc::new(cfg);
    if cache.len() < MAX_TLS_CONFIG_CACHE_ENTRIES {
        cache.entry(key).or_insert_with(|| arc.clone()).value().clone()
    } else {
        arc
    }
}

pub fn normalize_tls_sni(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return "localhost".to_string();
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
    }
    // Keep bare IPv6 literal intact (multiple colons) so ServerName::try_from parses IpAddress.
    if s.matches(':').count() > 1 {
        return s.to_string();
    }
    if let Some((host, port_part)) = s.rsplit_once(':') {
        if !host.is_empty() && !port_part.is_empty() && port_part.chars().all(|c| c.is_ascii_digit())
        {
            return host.to_string();
        }
    }
    s.to_string()
}

pub async fn connect_tls<S>(
    stream: S,
    opts: &TlsOptions,
    timeout: Duration,
) -> Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let cfg = build_rustls_client_config(opts);
    let connector = TlsConnector::from(cfg);
    let sni = normalize_tls_sni(&opts.sni);
    let server_name =
        ServerName::try_from(sni.clone()).map_err(|_| anyhow!("invalid TLS SNI: {sni}"))?;
    let tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| anyhow!("TLS handshake timeout for {sni}"))??;
    Ok(tls_stream)
}
