#[cfg(feature = "bench")]
pub mod bench;
pub mod cli;
pub mod common;
pub mod config;
pub mod dns;
pub mod feedback;
pub mod geodata;
pub mod hub;
pub mod inbound;
pub mod log_store;
pub mod provider;
pub mod proxy;
pub mod routing;
pub mod rules;
pub mod sniffer;
pub mod transport;
pub use transport::egress;
pub mod tunnel;
#[allow(deprecated)] // Intentionally pinned to ring backend (never aws-lc-rs).
fn build_ring_provider(include_p384_kx: bool) -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::ring::{default_provider, kx_group};
    let mut p = default_provider();
    // rustls >= 0.23.48 places SECP384R1 first in ring::ALL_KX_GROUPS, and 0.23.49 ranks
    // secp384r1 ahead of X25519/secp256r1 on servers (forcing a 2-RTT HelloRetryRequest and
    // rejecting 0-RTT whenever a client sends an X25519 key share). Keep X25519 first on
    // clients (with P-256/P-384 HRR fallback) and restrict servers to 1-RTT X25519 + P-256.
    p.kx_groups = if include_p384_kx {
        vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1]
    } else {
        vec![kx_group::X25519, kx_group::SECP256R1]
    };
    std::sync::Arc::new(p)
}

pub fn ring_crypto_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: std::sync::OnceLock<std::sync::Arc<rustls::crypto::CryptoProvider>> =
        std::sync::OnceLock::new();
    PROVIDER.get_or_init(|| build_ring_provider(true)).clone()
}

pub fn ring_server_crypto_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: std::sync::OnceLock<std::sync::Arc<rustls::crypto::CryptoProvider>> =
        std::sync::OnceLock::new();
    PROVIDER.get_or_init(|| build_ring_provider(false)).clone()
}

pub fn init_crypto_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = ring_crypto_provider().as_ref().clone().install_default();
    });
}

pub fn ring_client_config_builder(
) -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier> {
    rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("ring supports default TLS protocol versions")
}

pub fn ring_server_config_builder(
) -> rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier> {
    rustls::ServerConfig::builder_with_provider(ring_server_crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("ring supports default TLS protocol versions")
}
