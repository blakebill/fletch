use rustls::client::{
    danger::{HandshakeSignatureValid as Hsv, ServerCertVerified as Scv, ServerCertVerifier},
    Resumption,
};
use rustls::{
    pki_types::{CertificateDer as Cert, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct as Dss,
};
use tokio_rustls::{client::TlsStream, TlsConnector};
use {
    super::timed,
    anyhow::{anyhow, Result},
    dashmap::DashMap,
};
use {
    rustls::RootCertStore,
    std::{
        sync::{Arc, OnceLock},
        time::Duration,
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
pub fn build_rustls_client_config(opts: &TlsOptions) -> Arc<ClientConfig> {
    crate::init_crypto_provider();
    static CACHE: OnceLock<DashMap<(bool, Vec<Vec<u8>>), Arc<ClientConfig>>> = OnceLock::new();
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    let cache = CACHE.get_or_init(DashMap::new);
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
    cfg.resumption = Resumption::in_memory_sessions(512);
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
