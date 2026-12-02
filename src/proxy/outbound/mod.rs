pub mod anytls;
pub mod direct;
pub mod hysteria2;
pub mod shadowsocks;
pub mod socks5;
pub mod trojan;
pub mod tuic;
pub mod vless;
pub mod vmess;

use crate::config::ProxyConfig;
use crate::dns::DnsResolver;
use crate::proxy::OutboundHandler;
use anyhow::{bail, Result};
use std::sync::Arc;

pub fn build_outbound(
    cfg: &ProxyConfig,
    dns: Arc<DnsResolver>,
    tcp_concurrent: bool,
) -> Result<Arc<dyn OutboundHandler>> {
    match cfg.proto.trim().to_ascii_lowercase().as_str() {
        "direct" => Ok(direct::DirectOutbound::new(&cfg.name, dns, tcp_concurrent)),
        "reject" | "reject-drop" => Ok(direct::RejectOutbound::new(&cfg.name)),
        "socks5" | "socks" => Ok(socks5::Socks5Outbound::from_config_with_concurrency(
            cfg,
            dns,
            tcp_concurrent,
        )),
        "http" | "https" => Ok(socks5::HttpOutbound::from_config_with_concurrency(
            cfg,
            dns,
            tcp_concurrent,
        )),
        "ss" | "shadowsocks" => Ok(shadowsocks::ShadowsocksOutbound::from_config_with_concurrency(
            cfg,
            dns,
            tcp_concurrent,
        )?),
        "trojan" => Ok(trojan::TrojanOutbound::from_config_with_concurrency(
            cfg,
            dns,
            tcp_concurrent,
        )),
        "vless" => Ok(vless::VlessOutbound::from_config_with_concurrency(
            cfg,
            dns,
            tcp_concurrent,
        )?),
        "vmess" => Ok(vmess::VmessOutbound::from_config_with_concurrency(
            cfg,
            dns,
            tcp_concurrent,
        )?),
        "anytls" => Ok(anytls::AnyTlsOutbound::from_config_with_concurrency(
            cfg,
            dns,
            tcp_concurrent,
        )),
        "hysteria2" | "hy2" => Ok(hysteria2::Hysteria2Outbound::from_config(cfg, dns)),
        "tuic" => Ok(tuic::TuicOutbound::from_config(cfg, dns)?),
        other => bail!(
            "proxy '{}' uses unsupported protocol type '{other}' (Tier-1 Rust core supports direct/reject/socks5/http/ss/trojan/vless/vmess/anytls/hysteria2/tuic)",
            cfg.name
        ),
    }
}
