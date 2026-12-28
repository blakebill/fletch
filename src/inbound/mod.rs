mod fake_rev;
pub mod mixed;
mod rebinder;
#[cfg(feature = "server")]
pub mod server;
pub mod tproxy;
#[cfg(feature = "client")]
pub mod tun;
mod udp_pool;

#[cfg(any(feature = "server", target_os = "linux"))]
pub(crate) use fake_rev::inbound_mono_ms;
pub use fake_rev::{canon_ip, FakeRev, PlannedUdpSlot, UdpReturnMode, UdpSlotKey, MAX_FAKE_REV};
pub use rebinder::{
    bind_mixed_listeners, should_use_system_tcp, tun_same_cfg, LiveInboundRebinder,
};
pub use udp_pool::UdpPoolStatsSnapshot;
pub(crate) use udp_pool::{FastDispatchOutcome, PreRoutedUdp, UdpPoolStats};
#[doc(hidden)]
pub use udp_pool::{UdpRelayPool, UdpRelayPoolHandle, MAX_UDP_RELAYS};
