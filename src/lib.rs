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
pub mod tunnel;
#[allow(deprecated)] // Intentionally pinned to ring backend (never aws-lc-rs).
pub fn init_crypto_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}
