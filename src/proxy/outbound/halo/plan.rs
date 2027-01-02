//! Normalized Halo transport dispatch plan and pool capability scoping.
//!
//! Resolves the `(HaloCarrier, HaloFlow, UdpRelayMode)` configuration triple once at
//! outbound construction into flat, exhaustive TCP and UDP dispatch enums plus exact
//! pool-capability flags (`uses_quic`, `uses_h2`, `uses_tcp_standby`) so unused pools
//! and background reapers are never allocated or spawned.

macro_rules! str_enum {
    ($name:ident { $($v:ident => $s:expr),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) enum $name {
            $($v),+
        }
        impl $name {
            pub(super) fn as_str(self) -> &'static str {
                match self {
                    $(Self::$v => $s),+
                }
            }
        }
    };
}

str_enum!(HaloCarrier { Auto => "auto", Quic => "quic", H2 => "h2", TcpSplice => "tcp" });
str_enum!(HaloFlow { Auto => "auto", Splice => "halo-splice", Cdn => "halo-cdn" });
str_enum!(UdpRelayMode { Auto => "auto", Quic => "quic", Stream => "stream" });
str_enum!(TrafficClass { Auto => "auto", Interactive => "interactive", Standard => "standard", Bulk => "bulk" });
str_enum!(AutoPolicy { Dynamic => "dynamic", Fixed => "fixed" });

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TcpDispatchPlan {
    QuicOnly,
    H2Only,
    TcpSpliceOnly,
    AutoQuicOrFallback { splice_fallback: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UdpDispatchPlan {
    QuicDatagramOnly,
    TcpSpliceStream,
    H2StreamOnly,
    HybridStreamQuicOrH2,
    AdaptiveQuicWithQuicStream,
    AdaptiveAutoQuicOrH2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct EffectiveHaloPlan {
    pub(super) carrier: HaloCarrier,
    pub(super) flow: HaloFlow,
    pub(super) udp_mode: UdpRelayMode,
    pub(super) tcp: TcpDispatchPlan,
    pub(super) udp: UdpDispatchPlan,
    pub(super) uses_quic: bool,
    pub(super) uses_h2: bool,
    pub(super) uses_tcp_standby: bool,
}

impl EffectiveHaloPlan {
    pub(super) fn resolve(carrier: HaloCarrier, flow: HaloFlow, udp_mode: UdpRelayMode) -> Self {
        let tcp = match carrier {
            HaloCarrier::Quic => TcpDispatchPlan::QuicOnly,
            HaloCarrier::H2 => TcpDispatchPlan::H2Only,
            HaloCarrier::TcpSplice => TcpDispatchPlan::TcpSpliceOnly,
            HaloCarrier::Auto => TcpDispatchPlan::AutoQuicOrFallback {
                splice_fallback: flow == HaloFlow::Splice,
            },
        };
        let udp = match udp_mode {
            UdpRelayMode::Quic => UdpDispatchPlan::QuicDatagramOnly,
            UdpRelayMode::Stream => {
                if carrier == HaloCarrier::TcpSplice || flow == HaloFlow::Splice {
                    UdpDispatchPlan::TcpSpliceStream
                } else if carrier == HaloCarrier::Auto {
                    UdpDispatchPlan::HybridStreamQuicOrH2
                } else {
                    UdpDispatchPlan::H2StreamOnly
                }
            }
            UdpRelayMode::Auto => match carrier {
                HaloCarrier::Quic => UdpDispatchPlan::AdaptiveQuicWithQuicStream,
                HaloCarrier::H2 => UdpDispatchPlan::H2StreamOnly,
                HaloCarrier::TcpSplice => UdpDispatchPlan::TcpSpliceStream,
                HaloCarrier::Auto => UdpDispatchPlan::AdaptiveAutoQuicOrH2,
            },
        };
        let uses_quic = matches!(
            tcp,
            TcpDispatchPlan::QuicOnly | TcpDispatchPlan::AutoQuicOrFallback { .. }
        ) || matches!(
            udp,
            UdpDispatchPlan::QuicDatagramOnly
                | UdpDispatchPlan::HybridStreamQuicOrH2
                | UdpDispatchPlan::AdaptiveQuicWithQuicStream
                | UdpDispatchPlan::AdaptiveAutoQuicOrH2
        );
        let uses_h2 = matches!(
            tcp,
            TcpDispatchPlan::H2Only
                | TcpDispatchPlan::AutoQuicOrFallback {
                    splice_fallback: false
                }
        ) || matches!(
            udp,
            UdpDispatchPlan::H2StreamOnly
                | UdpDispatchPlan::HybridStreamQuicOrH2
                | UdpDispatchPlan::AdaptiveAutoQuicOrH2
        );
        let uses_tcp_standby = matches!(
            tcp,
            TcpDispatchPlan::TcpSpliceOnly
                | TcpDispatchPlan::AutoQuicOrFallback {
                    splice_fallback: true
                }
        ) || matches!(udp, UdpDispatchPlan::TcpSpliceStream);
        Self {
            carrier,
            flow,
            udp_mode,
            tcp,
            udp,
            uses_quic,
            uses_h2,
            uses_tcp_standby,
        }
    }
}
