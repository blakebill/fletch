use anyhow::{bail, Result};
use bytes::{BufMut, BytesMut};
use serde::Serialize;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Tcp,
    Udp,
}

impl Network {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn host_str(&self) -> String {
        match self {
            Self::Ip(sa) => sa.ip().to_string(),
            Self::Domain(h, _) => h.clone(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(sa) => sa.port(),
            Self::Domain(_, p) => *p,
        }
    }

    pub fn host_port_string(&self) -> String {
        match self {
            Self::Ip(SocketAddr::V6(v6)) => format!("[{}]:{}", v6.ip(), v6.port()),
            Self::Ip(SocketAddr::V4(v4)) => format!("{}:{}", v4.ip(), v4.port()),
            Self::Domain(h, p) => format!("{h}:{p}"),
        }
    }

    pub fn parse_host_port(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if let Ok(sa) = s.parse::<SocketAddr>() {
            return Ok(Self::Ip(sa));
        }
        if let Some(rest) = s.strip_prefix('[') {
            let close = rest
                .find(']')
                .ok_or_else(|| anyhow::anyhow!("invalid bracketed address: {raw}"))?;
            let host = rest[..close].trim();
            if host.is_empty() {
                bail!("empty host in bracketed address: {raw}");
            }
            let port_str = rest[close + 1..]
                .strip_prefix(':')
                .ok_or_else(|| anyhow::anyhow!("missing port in {raw}"))?;
            let port: u16 = port_str.parse()?;
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Ok(Self::Ip(SocketAddr::new(ip, port)));
            }
            return Ok(Self::Domain(host.to_string(), port));
        }
        let colon = s
            .rfind(':')
            .ok_or_else(|| anyhow::anyhow!("missing port in {raw}"))?;
        let host = s[..colon].trim();
        if host.is_empty() {
            bail!("empty host in {raw}");
        }
        if host.contains(':') {
            bail!("unbracketed IPv6 address must be enclosed in brackets: {raw}");
        }
        let port: u16 = s[colon + 1..].parse()?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            Ok(Self::Ip(SocketAddr::new(ip, port)))
        } else {
            Ok(Self::Domain(host.to_string(), port))
        }
    }

    /// SOCKS5 / Shadowsocks / Trojan wire format:
    /// `[0x01 + IPv4(4)] | [0x03 + Len(1) + Domain] | [0x04 + IPv6(16)]` + `Port(2 BE)`
    pub fn write_socks5(&self, buf: &mut BytesMut) -> Result<()> {
        match self {
            Self::Ip(SocketAddr::V4(v4)) => {
                buf.put_u8(0x01);
                buf.put_slice(&v4.ip().octets());
                buf.put_u16(v4.port());
            }
            Self::Domain(domain, port) => {
                let bytes = domain.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    bail!("domain length out of range for SOCKS5 address: {}", domain);
                }
                buf.put_u8(0x03);
                buf.put_u8(bytes.len() as u8);
                buf.put_slice(bytes);
                buf.put_u16(*port);
            }
            Self::Ip(SocketAddr::V6(v6)) => {
                buf.put_u8(0x04);
                buf.put_slice(&v6.ip().octets());
                buf.put_u16(v6.port());
            }
        }
        Ok(())
    }

    pub fn parse_socks5_slice(data: &[u8]) -> Result<(Self, usize)> {
        if data.is_empty() {
            bail!("empty SOCKS5 address");
        }
        match data[0] {
            0x01 => {
                if data.len() < 7 {
                    bail!("truncated SOCKS5 IPv4 address");
                }
                let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
                let port = u16::from_be_bytes([data[5], data[6]]);
                Ok((Self::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7))
            }
            0x03 => {
                if data.len() < 2 {
                    bail!("truncated SOCKS5 domain len");
                }
                let len = data[1] as usize;
                if len == 0 {
                    bail!("empty SOCKS5 domain");
                }
                if data.len() < 2 + len + 2 {
                    bail!("truncated SOCKS5 domain payload");
                }
                let host = String::from_utf8(data[2..2 + len].to_vec())?;
                if host.trim().is_empty() {
                    bail!("empty SOCKS5 domain");
                }
                let port = u16::from_be_bytes([data[2 + len], data[2 + len + 1]]);
                Ok((Self::Domain(host, port), 2 + len + 2))
            }
            0x04 => {
                if data.len() < 19 {
                    bail!("truncated SOCKS5 IPv6 address");
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&data[1..17]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([data[17], data[18]]);
                Ok((Self::Ip(SocketAddr::new(IpAddr::V6(ip), port)), 19))
            }
            other => bail!("invalid SOCKS5 address type: 0x{other:02x}"),
        }
    }

    pub async fn read_socks5<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self> {
        let atyp = r.read_u8().await?;
        match atyp {
            0x01 => {
                let mut ip = [0u8; 4];
                r.read_exact(&mut ip).await?;
                let port = r.read_u16().await?;
                Ok(Self::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port)))
            }
            0x03 => {
                let len = r.read_u8().await? as usize;
                if len == 0 {
                    bail!("empty SOCKS5 domain");
                }
                let mut host_bytes = vec![0u8; len];
                r.read_exact(&mut host_bytes).await?;
                let host = String::from_utf8(host_bytes)?;
                if host.trim().is_empty() {
                    bail!("empty SOCKS5 domain");
                }
                let port = r.read_u16().await?;
                Ok(Self::Domain(host, port))
            }
            0x04 => {
                let mut ip = [0u8; 16];
                r.read_exact(&mut ip).await?;
                let port = r.read_u16().await?;
                Ok(Self::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port)))
            }
            other => bail!("invalid SOCKS5 address type: 0x{other:02x}"),
        }
    }

    /// VLESS / VMess wire format:
    /// `Port(2 BE)` + `[0x01 + IPv4(4)] | [0x02 + Len(1) + Domain] | [0x03 + IPv6(16)]`
    pub fn write_vless(&self, buf: &mut BytesMut) -> Result<()> {
        buf.put_u16(self.port());
        match self {
            Self::Ip(SocketAddr::V4(v4)) => {
                buf.put_u8(0x01);
                buf.put_slice(&v4.ip().octets());
            }
            Self::Domain(domain, _) => {
                let bytes = domain.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    bail!("domain length out of range for VLESS/VMess address: {}", domain);
                }
                buf.put_u8(0x02);
                buf.put_u8(bytes.len() as u8);
                buf.put_slice(bytes);
            }
            Self::Ip(SocketAddr::V6(v6)) => {
                buf.put_u8(0x03);
                buf.put_slice(&v6.ip().octets());
            }
        }
        Ok(())
    }

    /// TUIC v5 wire format:
    /// `[0x00 + Len(1) + Domain] | [0x01 + IPv4(4)] | [0x02 + IPv6(16)]` + `Port(2 BE)`
    pub fn write_tuic(&self, buf: &mut BytesMut) -> Result<()> {
        match self {
            Self::Domain(domain, port) => {
                let bytes = domain.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    bail!("domain length out of range for TUIC address: {}", domain);
                }
                buf.put_u8(0x00);
                buf.put_u8(bytes.len() as u8);
                buf.put_slice(bytes);
                buf.put_u16(*port);
            }
            Self::Ip(SocketAddr::V4(v4)) => {
                buf.put_u8(0x01);
                buf.put_slice(&v4.ip().octets());
                buf.put_u16(v4.port());
            }
            Self::Ip(SocketAddr::V6(v6)) => {
                buf.put_u8(0x02);
                buf.put_slice(&v6.ip().octets());
                buf.put_u16(v6.port());
            }
        }
        Ok(())
    }

    pub fn parse_tuic_slice(data: &[u8]) -> Result<(Option<Self>, usize)> {
        if data.is_empty() {
            bail!("empty TUIC address");
        }
        match data[0] {
            0xff => Ok((None, 1)),
            0x00 => {
                if data.len() < 2 {
                    bail!("truncated TUIC domain len");
                }
                let len = data[1] as usize;
                if len == 0 {
                    bail!("empty TUIC domain");
                }
                if data.len() < 2 + len + 2 {
                    bail!("truncated TUIC domain payload");
                }
                let host = String::from_utf8(data[2..2 + len].to_vec())?;
                if host.trim().is_empty() {
                    bail!("empty TUIC domain");
                }
                let port = u16::from_be_bytes([data[2 + len], data[2 + len + 1]]);
                Ok((Some(Self::Domain(host, port)), 2 + len + 2))
            }
            0x01 => {
                if data.len() < 7 {
                    bail!("truncated TUIC IPv4");
                }
                let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
                let port = u16::from_be_bytes([data[5], data[6]]);
                Ok((Some(Self::Ip(SocketAddr::new(IpAddr::V4(ip), port))), 7))
            }
            0x02 => {
                if data.len() < 19 {
                    bail!("truncated TUIC IPv6");
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&data[1..17]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([data[17], data[18]]);
                Ok((Some(Self::Ip(SocketAddr::new(IpAddr::V6(ip), port))), 19))
            }
            other => bail!("invalid TUIC address type: 0x{other:02x}"),
        }
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.host_port_string())
    }
}

#[derive(Debug, Clone)]
pub struct Metadata {
    pub network: Network,
    pub inbound_type: String,
    pub src_addr: Option<SocketAddr>,
    pub dst_host: String,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub sniffed_host: Option<String>,
    pub is_fake_ip: bool,
}

impl Metadata {
    pub fn from_target(network: Network, inbound_type: &str, src_addr: Option<SocketAddr>, target: TargetAddr) -> Self {
        match target {
            TargetAddr::Ip(sa) => Self {
                network,
                inbound_type: inbound_type.to_string(),
                src_addr,
                dst_host: String::new(),
                dst_ip: Some(sa.ip()),
                dst_port: sa.port(),
                process_name: None,
                process_path: None,
                sniffed_host: None,
                is_fake_ip: false,
            },
            TargetAddr::Domain(host, port) => Self {
                network,
                inbound_type: inbound_type.to_string(),
                src_addr,
                dst_host: host,
                dst_ip: None,
                dst_port: port,
                process_name: None,
                process_path: None,
                sniffed_host: None,
                is_fake_ip: false,
            },
        }
    }

    pub fn effective_host(&self) -> &str {
        if let Some(s) = &self.sniffed_host {
            if !s.is_empty() {
                return s.as_str();
            }
        }
        self.dst_host.as_str()
    }

    pub fn host_key(&self) -> String {
        let h = self.effective_host();
        if !h.is_empty() {
            return h.to_ascii_lowercase();
        }
        if let Some(ip) = self.dst_ip {
            return ip.to_string();
        }
        String::new()
    }

    pub fn target_addr(&self) -> TargetAddr {
        // Use `dst_host` (NOT `effective_host()` / `sniffed_host`) so dialing honors
        // `sniffer.override-destination: false`: tunnel only copies `sniffed_host` into
        // `dst_host` when `override_destination` is true (or for unmapped Fake-IPs).
        let h = self.dst_host.trim();
        if !h.is_empty() {
            let bare = h.trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = bare.parse::<IpAddr>() {
                return TargetAddr::Ip(SocketAddr::new(ip, self.dst_port));
            }
            return TargetAddr::Domain(h.to_string(), self.dst_port);
        }
        if let Some(ip) = self.dst_ip {
            return TargetAddr::Ip(SocketAddr::new(ip, self.dst_port));
        }
        let fallback = self.effective_host().trim();
        TargetAddr::Domain(fallback.to_string(), self.dst_port)
    }

    pub fn destination_ip_string(&self) -> String {
        self.dst_ip.map(|ip| ip.to_string()).unwrap_or_default()
    }
}
