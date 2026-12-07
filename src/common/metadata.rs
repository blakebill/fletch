use anyhow::{bail, Result};
use bytes::{BufMut, BytesMut};
use serde::Serialize;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Network { Tcp, Udp }
impl Network {
    pub fn as_str(&self) -> &'static str { match self { Self::Tcp => "tcp", Self::Udp => "udp" } }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr { Ip(SocketAddr), Domain(String, u16) }

fn from_host_port(host: &str, port: u16) -> TargetAddr {
    host.parse::<IpAddr>().map_or_else(
        |_| TargetAddr::Domain(host.to_string(), port),
        |ip| TargetAddr::Ip(SocketAddr::new(ip, port)),
    )
}

fn parse_wire_slice(d: &[u8], v4: u8, dom: u8, v6: u8, p: &str) -> Result<(TargetAddr, usize)> {
    let &atyp = d.first().ok_or_else(|| anyhow::anyhow!("empty {p} address"))?;
    if atyp == v4 {
        if d.len() < 7 { bail!("truncated {p} IPv4 address"); }
        let ip = Ipv4Addr::new(d[1], d[2], d[3], d[4]);
        Ok((TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), u16::from_be_bytes([d[5], d[6]]))), 7))
    } else if atyp == dom {
        let len = *d.get(1).ok_or_else(|| anyhow::anyhow!("truncated {p} domain len"))? as usize;
        if len == 0 { bail!("empty {p} domain"); }
        if d.len() < 4 + len { bail!("truncated {p} domain payload"); }
        let host = String::from_utf8(d[2..2 + len].to_vec())?;
        if host.trim().is_empty() { bail!("empty {p} domain"); }
        Ok((TargetAddr::Domain(host, u16::from_be_bytes([d[2 + len], d[3 + len]])), 4 + len))
    } else if atyp == v6 {
        if d.len() < 19 { bail!("truncated {p} IPv6 address"); }
        let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&d[1..17]).unwrap());
        Ok((TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), u16::from_be_bytes([d[17], d[18]]))), 19))
    } else { bail!("invalid {p} address type: 0x{atyp:02x}") }
}

async fn read_ip<const N: usize, R: AsyncRead + Unpin>(r: &mut R) -> Result<TargetAddr>
where IpAddr: From<[u8; N]> {
    let mut ip = [0u8; N];
    r.read_exact(&mut ip).await?;
    Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::from(ip), r.read_u16().await?)))
}

impl TargetAddr {
    pub fn host_str(&self) -> String {
        match self { Self::Ip(sa) => sa.ip().to_string(), Self::Domain(h, _) => h.clone() }
    }
    pub fn port(&self) -> u16 { match self { Self::Ip(sa) => sa.port(), Self::Domain(_, p) => *p } }
    pub fn host_port_string(&self) -> String {
        match self {
            Self::Ip(SocketAddr::V6(v6)) => format!("[{}]:{}", v6.ip(), v6.port()),
            Self::Ip(SocketAddr::V4(v4)) => format!("{}:{}", v4.ip(), v4.port()),
            Self::Domain(h, p) => format!("{h}:{p}"),
        }
    }

    pub fn parse_host_port(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if let Ok(sa) = s.parse::<SocketAddr>() { return Ok(Self::Ip(sa)); }
        if let Some(rest) = s.strip_prefix('[') {
            let close = rest.find(']').ok_or_else(|| anyhow::anyhow!("invalid bracketed address: {raw}"))?;
            let host = rest[..close].trim();
            if host.is_empty() { bail!("empty host in bracketed address: {raw}"); }
            let ps = rest[close + 1..].strip_prefix(':')
                .ok_or_else(|| anyhow::anyhow!("missing port in {raw}"))?;
            return Ok(from_host_port(host, ps.parse()?));
        }
        let colon = s.rfind(':').ok_or_else(|| anyhow::anyhow!("missing port in {raw}"))?;
        let host = s[..colon].trim();
        if host.is_empty() { bail!("empty host in {raw}"); }
        if host.contains(':') { bail!("unbracketed IPv6 address must be enclosed in brackets: {raw}"); }
        Ok(from_host_port(host, s[colon + 1..].parse()?))
    }

    fn wire(&self, buf: &mut BytesMut, tags: [u8; 3], port_first: bool, proto: &str) -> Result<()> {
        if port_first { buf.put_u16(self.port()); }
        match self {
            Self::Ip(SocketAddr::V4(a)) => { buf.put_u8(tags[0]); buf.put_slice(&a.ip().octets()); }
            Self::Domain(d, _) => {
                let b = d.as_bytes();
                if b.is_empty() || b.len() > 255 {
                    bail!("domain length out of range for {proto} address: {d}");
                }
                buf.put_u8(tags[1]); buf.put_u8(b.len() as u8); buf.put_slice(b);
            }
            Self::Ip(SocketAddr::V6(a)) => { buf.put_u8(tags[2]); buf.put_slice(&a.ip().octets()); }
        }
        if !port_first { buf.put_u16(self.port()); }
        Ok(())
    }
    pub fn write_socks5(&self, b: &mut BytesMut) -> Result<()> { self.wire(b, [1, 3, 4], false, "SOCKS5") }
    pub fn parse_socks5_slice(d: &[u8]) -> Result<(Self, usize)> { parse_wire_slice(d, 1, 3, 4, "SOCKS5") }
    pub fn write_vless(&self, b: &mut BytesMut) -> Result<()> { self.wire(b, [1, 2, 3], true, "VLESS/VMess") }
    pub fn parse_vless_slice(d: &[u8]) -> Result<(Self, usize)> {
        if d.len() < 3 { bail!("truncated VLESS address"); }
        let port = u16::from_be_bytes([d[0], d[1]]);
        match d[2] {
            1 => {
                if d.len() < 7 { bail!("truncated VLESS IPv4 address"); }
                let ip = Ipv4Addr::new(d[3], d[4], d[5], d[6]);
                Ok((Self::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7))
            }
            2 => {
                let len = *d.get(3).ok_or_else(|| anyhow::anyhow!("truncated VLESS domain len"))? as usize;
                if len == 0 { bail!("empty VLESS domain"); }
                if d.len() < 4 + len { bail!("truncated VLESS domain payload"); }
                let host = String::from_utf8(d[4..4 + len].to_vec())?;
                if host.trim().is_empty() { bail!("empty VLESS domain"); }
                Ok((Self::Domain(host, port), 4 + len))
            }
            3 => {
                if d.len() < 19 { bail!("truncated VLESS IPv6 address"); }
                let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&d[3..19]).unwrap());
                Ok((Self::Ip(SocketAddr::new(IpAddr::V6(ip), port)), 19))
            }
            atyp => bail!("invalid VLESS address type: 0x{atyp:02x}"),
        }
    }
    pub fn write_tuic(&self, b: &mut BytesMut) -> Result<()> { self.wire(b, [1, 0, 2], false, "TUIC") }
    pub fn parse_tuic_slice(d: &[u8]) -> Result<(Option<Self>, usize)> {
        if d.first() == Some(&0xff) { return Ok((None, 1)); }
        parse_wire_slice(d, 1, 0, 2, "TUIC").map(|(a, n)| (Some(a), n))
    }

    pub async fn read_socks5<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self> {
        match r.read_u8().await? {
            0x01 => read_ip::<4, _>(r).await,
            0x04 => read_ip::<16, _>(r).await,
            0x03 => {
                let len = r.read_u8().await? as usize;
                if len == 0 { bail!("empty SOCKS5 domain"); }
                let mut bytes = vec![0u8; len];
                r.read_exact(&mut bytes).await?;
                let host = String::from_utf8(bytes)?;
                if host.trim().is_empty() { bail!("empty SOCKS5 domain"); }
                Ok(Self::Domain(host, r.read_u16().await?))
            }
            other => bail!("invalid SOCKS5 address type: 0x{other:02x}"),
        }
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.host_port_string()) }
}

#[derive(Debug, Clone)]
pub struct Metadata {
    pub network: Network, pub inbound_type: String, pub src_addr: Option<SocketAddr>,
    pub dst_host: String, pub dst_ip: Option<IpAddr>, pub dst_port: u16,
    pub process_name: Option<String>, pub process_path: Option<String>,
    pub sniffed_host: Option<String>, pub is_fake_ip: bool,
}

impl Metadata {
    pub fn from_target(
        network: Network, inbound_type: &str, src_addr: Option<SocketAddr>, target: TargetAddr,
    ) -> Self {
        let (dst_host, dst_ip, dst_port) = match target {
            TargetAddr::Ip(sa) => (String::new(), Some(sa.ip()), sa.port()),
            TargetAddr::Domain(host, port) => (host, None, port),
        };
        Self {
            network, inbound_type: inbound_type.to_string(), src_addr, dst_host, dst_ip, dst_port,
            process_name: None, process_path: None, sniffed_host: None, is_fake_ip: false,
        }
    }
    pub fn effective_host(&self) -> &str {
        self.sniffed_host.as_deref().filter(|s| !s.is_empty()).unwrap_or(&self.dst_host)
    }
    pub fn host_key(&self) -> String {
        let h = self.effective_host();
        if !h.is_empty() { h.to_ascii_lowercase() } else { self.destination_ip_string() }
    }
    pub fn target_addr(&self) -> TargetAddr {
        let h = self.dst_host.trim();
        if !h.is_empty() {
            let bare = h.trim_start_matches('[').trim_end_matches(']');
            return bare.parse::<IpAddr>().map_or_else(
                |_| TargetAddr::Domain(h.to_string(), self.dst_port),
                |ip| TargetAddr::Ip(SocketAddr::new(ip, self.dst_port)),
            );
        }
        self.dst_ip.map_or_else(
            || TargetAddr::Domain(self.effective_host().trim().to_string(), self.dst_port),
            |ip| TargetAddr::Ip(SocketAddr::new(ip, self.dst_port)),
        )
    }
    pub fn destination_ip_string(&self) -> String { self.dst_ip.map(|ip| ip.to_string()).unwrap_or_default() }
}
