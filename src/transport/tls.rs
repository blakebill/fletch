use anyhow::{anyhow, Result};
use dashmap::DashMap;
use rustls::client::{danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier}, Resumption};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::{sync::{Arc, OnceLock}, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{client::TlsStream, TlsConnector};

#[derive(Debug, Clone)]
pub struct TlsOptions { pub sni: String, pub alpn: Vec<String>, pub skip_cert_verify: bool }

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TlsConfigCacheKey { skip_cert_verify: bool, alpn: Vec<Vec<u8>> }

#[derive(Debug)]
struct NoCertificateVerification;
impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    #[allow(deprecated)] // Intentionally pinned to ring backend (never aws-lc-rs).
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

pub fn shared_root_cert_store() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut r = RootCertStore::empty();
        r.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(r)
    }).clone()
}

fn make_client_config(skip_cert_verify: bool, alpn: Vec<Vec<u8>>) -> Arc<ClientConfig> {
    static NO_VERIFY: OnceLock<Arc<NoCertificateVerification>> = OnceLock::new();
    let mut cfg = if skip_cert_verify {
        ClientConfig::builder().dangerous().with_custom_certificate_verifier(NO_VERIFY.get_or_init(|| Arc::new(NoCertificateVerification)).clone()).with_no_client_auth()
    } else {
        ClientConfig::builder().with_root_certificates(shared_root_cert_store()).with_no_client_auth()
    };
    cfg.resumption = Resumption::in_memory_sessions(512);
    if !alpn.is_empty() { cfg.alpn_protocols = alpn; }
    Arc::new(cfg)
}

pub fn build_rustls_client_config(opts: &TlsOptions) -> Arc<ClientConfig> {
    crate::init_crypto_provider();
    static FAST: [OnceLock<Arc<ClientConfig>>; 10] = [
        OnceLock::new(), OnceLock::new(), OnceLock::new(), OnceLock::new(), OnceLock::new(),
        OnceLock::new(), OnceLock::new(), OnceLock::new(), OnceLock::new(), OnceLock::new(),
    ];
    let fast: Option<(usize, &[&[u8]])> = match opts.alpn.as_slice() {
        [] => Some((0, &[])),
        [a, b] if a == "h2" && b == "http/1.1" => Some((1, &[b"h2".as_slice(), b"http/1.1".as_slice()])),
        [a] if a == "http/1.1" => Some((2, &[b"http/1.1".as_slice()])),
        [a] if a == "h2" => Some((3, &[b"h2".as_slice()])),
        [a] if a == "h3" => Some((4, &[b"h3".as_slice()])),
        _ => None,
    };
    if let Some((idx, protos)) = fast {
        return FAST[idx + usize::from(opts.skip_cert_verify) * 5]
            .get_or_init(|| make_client_config(opts.skip_cert_verify, protos.iter().map(|p| p.to_vec()).collect()))
            .clone();
    }
    static CACHE: OnceLock<DashMap<TlsConfigCacheKey, Arc<ClientConfig>>> = OnceLock::new();
    let cache = CACHE.get_or_init(DashMap::new);
    let key = TlsConfigCacheKey { skip_cert_verify: opts.skip_cert_verify, alpn: opts.alpn.iter().map(|a| a.as_bytes().to_vec()).collect() };
    if let Some(e) = cache.get(&key) { return e.value().clone(); }
    let arc = make_client_config(opts.skip_cert_verify, key.alpn.clone());
    if cache.len() < 64 { cache.entry(key).or_insert_with(|| arc.clone()).value().clone() } else { arc }
}

pub fn normalize_tls_sni(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() { return "localhost".into(); }
    if let Some(end) = s.strip_prefix('[').and_then(|r| r.find(']')) { return s[1..1 + end].into(); }
    if s.matches(':').count() > 1 { return s.into(); }
    if let Some((h, p)) = s.rsplit_once(':') {
        if !h.is_empty() && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) { return h.into(); }
    }
    s.into()
}

pub async fn connect_tls<S: AsyncRead + AsyncWrite + Unpin>(stream: S, opts: &TlsOptions, timeout: Duration) -> Result<TlsStream<S>> {
    let sni = normalize_tls_sni(&opts.sni);
    let name = ServerName::try_from(sni.clone()).map_err(|_| anyhow!("invalid TLS SNI: {sni}"))?;
    let conn = TlsConnector::from(build_rustls_client_config(opts));
    tokio::time::timeout(timeout, conn.connect(name, stream)).await.map_err(|_| anyhow!("TLS handshake timeout for {sni}"))?.map_err(Into::into)
}
