mod aead;
pub mod anytls;
pub mod direct;
pub mod halo;
pub mod hysteria2;
mod quic;
mod quic_bbr;
pub mod shadowsocks;
pub mod socks5;
mod standby;
pub mod trojan;
pub mod tuic;
mod udp_relay;
pub mod vless;
pub mod vmess;

pub(crate) use crate::common::is_transient_udp_err;
pub(crate) use crate::common::mono_ms;
pub use aead::AeadStream;
pub(crate) use aead::{
    inc_nonce_le, AeadChunkCore, AeadCodec, RingAead, AEAD_TAG_LEN, WRITE_BATCH_SIZE,
};
pub(crate) use quic::{
    apply_quic_congestion, base_quic_transport, build_quic_client_config, dial_quic_connection,
    dial_quic_connection_0rtt, halo_quic_transport, new_quic_client_udp_with_egress,
    open_h3_ctrl_uni, parse_salamander_pw, FragAssembler, OwnedQuicBiStream, QuicConn,
    QuicEndpointPool,
};
#[cfg(feature = "server")]
pub(crate) use quic::{halo_quic_server_transport, parse_salamander_pw_opt};
#[doc(hidden)]
pub use quic::{quic_chunks, QuicChunks};
pub use quic::{QuicBiStream, SalamanderUdpSocket};
pub(crate) use standby::{
    is_delay_probe, pre_connect_limits, StandbyLimits, StandbyPool, StreamStandby,
};
pub(crate) use udp_relay::{recv_queued_or_wait, write_or_drain};
#[doc(hidden)]
pub use udp_relay::{
    FramedStreamUdpRelay, PerTargetStreamUdpRelay, SubstreamDialer, UdpStreamCodec,
};
#[doc(hidden)]
pub use vless::XudpStreamRelay;
pub(crate) mod prelude {
    pub(crate) use super::{copy_out, impl_outbound_core, is_transient_udp_err, OutboundCore};
    pub(crate) use ext::*;
    pub(crate) mod ext {
        pub(crate) use crate::transport::{arr, be16, copy_buf, eof_err, inv_err, io_err, oth_err};
        pub(crate) use crate::transport::{
            poll_drain_tx, put_or_spill, rand_bytes, timed, unix_secs,
        };
        pub(crate) use crate::transport::{LazyHeaderStream, ReadFlushTimer, RespHeaderMode};
        pub(crate) use crate::{
            common::{stream::BoxedStream as BoxS, Metadata, TargetAddr},
            config::ProxyConfig,
        };
        pub(crate) use crate::{
            dns::DnsResolver,
            proxy::{DialedTcp, DialedUdp, OutboundHandler, PacketRelay},
        };
        pub(crate) use std::task::{
            ready, Context as Ctx,
            Poll::{self, Pending, Ready},
        };
        pub(crate) use std::{
            io::{ErrorKind as K, Result as IoRes},
            net::SocketAddr,
            pin::Pin,
            sync::Arc,
            time::Duration,
        };
        pub(crate) use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
        pub(crate) use {
            anyhow::{anyhow, bail, Result},
            async_trait::async_trait,
            bytes::{Buf, BufMut, Bytes, BytesMut},
        };
        pub(crate) type P<T> = Poll<IoRes<T>>;
        #[inline]
        pub(crate) fn secs(n: u64) -> Duration {
            Duration::from_secs(n)
        }
    }
}

use crate::config::ProxyIpVersion;
use crate::proxy::DelayHistory;
use crate::transport::{
    dial_proxy_tcp_with_ip_version, dial_stream_transport_with_ip_version, wrap_stream_transport,
    StreamTransportOptions,
};
use prelude::ext::*;
pub(crate) struct OutboundCore {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub udp: bool,
    pub ip_version: ProxyIpVersion,
    pub history: DelayHistory,
}
impl OutboundCore {
    pub(crate) fn from_config(cfg: &ProxyConfig, udp: bool) -> Self {
        Self {
            name: cfg.name.clone(),
            server: cfg.server.clone(),
            port: cfg.port,
            udp: cfg.udp.unwrap_or(udp),
            ip_version: cfg.effective_ip_version(),
            history: Default::default(),
        }
    }
    pub(crate) fn local(name: &str, udp: bool) -> Self {
        Self {
            name: name.into(),
            server: String::new(),
            port: 0,
            udp,
            ip_version: ProxyIpVersion::Dual,
            history: Default::default(),
        }
    }
    pub(crate) fn require_udp(&self, p: &str) -> Result<()> {
        if !self.udp {
            bail!("UDP disabled on {p} '{}'", self.name);
        }
        Ok(())
    }
    pub(crate) fn lazy_tcp(&self, stream: BoxS) -> DialedTcp {
        DialedTcp {
            stream,
            chain: vec![self.name.clone()],
            needs_handshake_on_first_write: true,
        }
    }
    pub(crate) async fn resolve_first(&self, dns: &DnsResolver, p: &str) -> Result<SocketAddr> {
        let ips = self
            .ip_version
            .apply(dns.resolve_proxy_server(&self.server).await?);
        Ok(SocketAddr::new(
            *ips.first().ok_or_else(|| {
                anyhow!("no {} IP for {p} {}", self.ip_version.label(), self.server)
            })?,
            self.port,
        ))
    }
    pub(crate) async fn dial_tcp(
        &self,
        dns: &DnsResolver,
        conc: bool,
        to: Duration,
    ) -> Result<tokio::net::TcpStream> {
        dial_proxy_tcp_with_ip_version(dns, &self.server, self.port, conc, to, self.ip_version)
            .await
    }
    pub(crate) async fn dial_stream(
        &self,
        d: &DnsResolver,
        tr: &StreamTransportOptions,
    ) -> Result<BoxS> {
        dial_stream_transport_with_ip_version(
            d,
            &self.server,
            self.port,
            tr,
            secs(10),
            self.ip_version,
        )
        .await
    }
    pub(crate) async fn wrap_stream(&self, s: BoxS, tr: &StreamTransportOptions) -> Result<BoxS> {
        wrap_stream_transport(s, &self.server, self.port, tr, secs(10)).await
    }
}
macro_rules! impl_outbound_core {
    ($($f:ident).+, $p:expr) => {
        fn name(&self) -> &str { &self.$($f).+.name } fn proto_type(&self) -> &str { $p }
        fn support_udp(&self) -> bool { self.$($f).+.udp }
        fn delay_history(&self) -> Option<&crate::proxy::DelayHistory> { Some(&self.$($f).+.history) } };
    (relay $($f:ident).+, $p:expr) => { impl_outbound_core!($($f).+, $p);
        fn relay_endpoint(&self, _: &Metadata) -> Option<(String, u16)> {
            Some((self.$($f).+.server.clone(), self.$($f).+.port)) } }; }
pub(crate) use impl_outbound_core;
#[inline]
pub(crate) fn copy_out(src: &[u8], dst: &mut [u8]) -> usize {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    n
}
#[inline]
pub fn is_local_pseudo_proxy_type(proto: &str) -> bool {
    matches!(
        proto.trim().to_ascii_lowercase().as_str(),
        "direct" | "reject" | "reject-drop"
    )
}

/// Validates a proxy entry through the exact same protocol dispatch and
/// configuration checks as `build_outbound_with_context`, without allocating
/// sockets, spawning background tasks, or performing network I/O.
pub fn validate_outbound_dry_run(cfg: &ProxyConfig, conc: bool) -> Result<()> {
    let pr = cfg.proto.trim().to_ascii_lowercase();
    if pr.is_empty() {
        bail!("proxy '{}' missing type", cfg.name);
    }
    if is_local_pseudo_proxy_type(&pr) {
        return Ok(());
    }
    match pr.as_str() {
        "socks5" | "socks" | "http" | "https" | "anytls" | "ss" | "shadowsocks" | "trojan"
        | "vless" | "vmess" | "halo" | "hysteria2" | "hy2" | "tuic" => {}
        other => bail!(
            "proxy '{}' uses unsupported protocol type '{other}'",
            cfg.name
        ),
    }
    if cfg.server.trim().is_empty() || cfg.port == 0 {
        bail!("proxy '{}' missing valid server/port", cfg.name);
    }
    match pr.as_str() {
        "socks5" | "socks" | "http" | "https" | "anytls" => Ok(()),
        "ss" | "shadowsocks" => {
            let _ = shadowsocks::ShadowsocksOutbound::validate_config(cfg)?;
            Ok(())
        }
        "trojan" => {
            let _ = trojan::TrojanOutbound::validate_config(cfg, conc)?;
            Ok(())
        }
        "vless" => {
            let _ = vless::VlessOutbound::validate_config(cfg, conc)?;
            Ok(())
        }
        "vmess" => {
            let _ = vmess::VmessOutbound::validate_config(cfg, conc)?;
            Ok(())
        }
        "halo" => halo::HaloOutbound::validate_config(cfg),
        "hysteria2" | "hy2" => {
            let _ = hysteria2::Hysteria2Outbound::validate_config(cfg)?;
            Ok(())
        }
        "tuic" => {
            let _ = tuic::TuicOutbound::validate_config(cfg)?;
            Ok(())
        }
        _ => unreachable!(),
    }
}

pub fn build_outbound(
    cfg: &ProxyConfig,
    dns: Arc<DnsResolver>,
    conc: bool,
) -> Result<Arc<dyn OutboundHandler>> {
    build_outbound_with_context(cfg, dns, None, None, None, conc)
}
pub(crate) fn build_outbound_with_context(
    cfg: &ProxyConfig,
    dns: Arc<DnsResolver>,
    dns_view: Option<Arc<crate::dns::DnsConfigView>>,
    local_ports: Option<Arc<parking_lot::RwLock<std::collections::HashSet<u16>>>>,
    rule_sets: Option<Arc<dyn crate::rules::RuleSetLookup>>,
    conc: bool,
) -> Result<Arc<dyn OutboundHandler>> {
    match cfg.proto.trim().to_ascii_lowercase().as_str() {
        "direct" => Ok(direct::DirectOutbound::with_context(
            &cfg.name,
            dns,
            conc,
            local_ports,
            dns_view,
            rule_sets,
        )),
        "reject" | "reject-drop" => Ok(direct::RejectOutbound::new(&cfg.name)),
        "socks5" | "socks" => Ok(socks5::Socks5Outbound::from_config_with_concurrency(
            cfg, dns, conc,
        )),
        "http" | "https" => Ok(socks5::HttpOutbound::from_config_with_concurrency(
            cfg, dns, conc,
        )),
        "ss" | "shadowsocks" => {
            Ok(shadowsocks::ShadowsocksOutbound::from_config_with_concurrency(cfg, dns, conc)?)
        }
        "trojan" => Ok(trojan::TrojanOutbound::from_config_with_concurrency(
            cfg, dns, conc,
        )?),
        "vless" => Ok(vless::VlessOutbound::from_config_with_concurrency(
            cfg, dns, conc,
        )?),
        "vmess" => Ok(vmess::VmessOutbound::from_config_with_concurrency(
            cfg, dns, conc,
        )?),
        "anytls" => Ok(anytls::AnyTlsOutbound::from_config_with_concurrency(
            cfg, dns, conc,
        )),
        "halo" => Ok(halo::HaloOutbound::from_config_with_concurrency(
            cfg, dns, conc,
        )?),
        "hysteria2" | "hy2" => Ok(hysteria2::Hysteria2Outbound::from_config(cfg, dns)?),
        "tuic" => Ok(tuic::TuicOutbound::from_config(cfg, dns)?),
        other => bail!(
            "proxy '{}' uses unsupported protocol type '{other}'",
            cfg.name
        ),
    }
}
