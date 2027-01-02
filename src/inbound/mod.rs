mod fake_rev;
pub mod mixed;
mod rebinder;
#[cfg(feature = "server")]
pub mod server;
pub mod tproxy;
#[cfg(feature = "client")]
pub mod tun;
#[cfg(any(feature = "client", target_os = "linux"))]
mod udp_nat;
mod udp_pool;

#[cfg(any(feature = "server", target_os = "linux"))]
pub(crate) use fake_rev::inbound_mono_ms;
pub use fake_rev::{canon_ip, FakeRev, PlannedUdpSlot, UdpReturnMode, UdpSlotKey, MAX_FAKE_REV};
pub use rebinder::{
    bind_mixed_listeners, should_use_system_tcp, tun_same_cfg, LiveInboundRebinder,
};
#[cfg(any(feature = "client", target_os = "linux"))]
#[doc(hidden)]
pub use udp_nat::{UdpNatBackend, UdpNatTable, MAX_UDP_NAT_SESSIONS};
pub use udp_pool::UdpPoolStatsSnapshot;
pub(crate) use udp_pool::{FastDispatchOutcome, PreRoutedUdp, UdpPoolStats};
#[doc(hidden)]
pub use udp_pool::{
    NoopUdpRxHandler, SyncUdpRxHandler, UdpRelayPool, UdpRelayPoolHandle, UdpRxHandler,
    MAX_UDP_RELAYS,
};
