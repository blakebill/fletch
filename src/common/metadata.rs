use {
    anyhow::{anyhow, bail, Result},
    bytes::{BufMut, BytesMut},
    serde::Serialize,
};
use {
    std::{
        fmt,
        net::{IpAddr, SocketAddr},
    },
    tokio::io::{AsyncRead, AsyncReadExt},
};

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

fn wire_parse(d: &[u8], [t4, td, t6]: [u8; 3], pf: bool, p: &str) -> Result<(TargetAddr, usize)> {
    let (pre, b, base) = if pf {
        if d.len() < 3 {
            bail!("truncated {p} address");
        }
        (Some(u16::from_be_bytes([d[0], d[1]])), &d[2..], 2)
    } else {
        (None, d, 0)
    };
    let (&atyp, pn) = (
        b.first().ok_or_else(|| anyhow!("empty {p} address"))?,
        if pf { 0 } else { 2 },
    );
    let port = |o: usize| pre.unwrap_or_else(|| u16::from_be_bytes([b[o], b[o + 1]]));
    if atyp == t4 && b.len() >= 5 + pn {
        Ok((
            TargetAddr::Ip((<[u8; 4]>::try_from(&b[1..5]).unwrap(), port(5)).into()),
            base + 5 + pn,
        ))
    } else if atyp == t6 && b.len() >= 17 + pn {
        Ok((
            TargetAddr::Ip((<[u8; 16]>::try_from(&b[1..17]).unwrap(), port(17)).into()),
            base + 17 + pn,
        ))
    } else if atyp == td {
        let len = *b
            .get(1)
            .ok_or_else(|| anyhow!("truncated {p} domain len"))? as usize;
        if len == 0 || b.len() < 2 + len + pn {
            bail!("invalid {p} domain payload");
        }
        let host = String::from_utf8(b[2..2 + len].to_vec())?;
        if host.trim().is_empty() {
            bail!("empty {p} domain");
        }
        Ok((TargetAddr::Domain(host, port(2 + len)), base + 2 + len + pn))
    } else if atyp == t4 || atyp == t6 {
        bail!("truncated {p} IP address")
    } else {
        bail!("invalid {p} address type: 0x{atyp:02x}")
    }
}

impl TargetAddr {
    pub fn host_str(&self) -> String {
        match self {
            Self::Ip(a) => a.ip().to_string(),
            Self::Domain(h, _) => h.clone(),
        }
    }
    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(a) => a.port(),
            Self::Domain(_, p) => *p,
        }
    }
    pub fn host_port_string(&self) -> String {
        match self {
            Self::Ip(a) => a.to_string(),
            Self::Domain(h, p) => format!("{h}:{p}"),
        }
    }
    pub fn parse_host_port(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if let Ok(sa) = s.parse::<SocketAddr>() {
            return Ok(Self::Ip(sa));
        }
        if let Some(rest) = s.strip_prefix('[') {
            let (h, tail) = rest
                .split_once(']')
                .ok_or_else(|| anyhow!("invalid bracketed: {raw}"))?;
            let ip: IpAddr = h
                .trim()
                .parse()
                .map_err(|_| anyhow!("invalid IP literal: {raw}"))?;
            let p = tail
                .strip_prefix(':')
                .ok_or_else(|| anyhow!("missing port: {raw}"))?
                .parse()?;
            return Ok(Self::Ip(SocketAddr::new(ip, p)));
        }
        let (h, p) = s
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("missing port: {raw}"))?;
        let host = h.trim();
        if host.is_empty() || host.contains([':', '[', ']']) {
            bail!("invalid host: {raw}");
        }
        let port = p.parse()?;
        Ok(host.parse::<IpAddr>().map_or_else(
            |_| Self::Domain(host.into(), port),
            |ip| Self::Ip((ip, port).into()),
        ))
    }
    fn wire_write(&self, buf: &mut BytesMut, t: [u8; 3], pf: bool, p: &str) -> Result<()> {
        if pf {
            buf.put_u16(self.port());
        }
        match self {
            Self::Ip(SocketAddr::V4(a)) => {
                buf.put_u8(t[0]);
                buf.put_slice(&a.ip().octets());
            }
            Self::Ip(SocketAddr::V6(a)) => {
                buf.put_u8(t[2]);
                buf.put_slice(&a.ip().octets());
            }
            Self::Domain(d, _) => {
                if d.trim().is_empty() || d.len() > 255 {
                    bail!("invalid {p} domain: {d}");
                }
                buf.put_u8(t[1]);
                buf.put_u8(d.len() as u8);
                buf.put_slice(d.as_bytes());
            }
        }
        if !pf {
            buf.put_u16(self.port());
        }
        Ok(())
    }
    pub fn write_socks5(&self, b: &mut BytesMut) -> Result<()> {
        self.wire_write(b, [1, 3, 4], false, "SOCKS5")
    }
    pub fn parse_socks5_slice(d: &[u8]) -> Result<(Self, usize)> {
        wire_parse(d, [1, 3, 4], false, "SOCKS5")
    }
    pub fn write_vless(&self, b: &mut BytesMut) -> Result<()> {
        self.wire_write(b, [1, 2, 3], true, "VLESS")
    }
    pub fn parse_vless_slice(d: &[u8]) -> Result<(Self, usize)> {
        wire_parse(d, [1, 2, 3], true, "VLESS")
    }
    pub fn write_tuic(&self, b: &mut BytesMut) -> Result<()> {
        self.wire_write(b, [1, 0, 2], false, "TUIC")
    }
    pub fn write_tuic_stack(&self, buf: &mut [u8; 260]) -> Result<usize> {
        match self {
            Self::Ip(SocketAddr::V4(a)) => {
                buf[0] = 1;
                buf[1..5].copy_from_slice(&a.ip().octets());
                buf[5..7].copy_from_slice(&a.port().to_be_bytes());
                Ok(7)
            }
            Self::Ip(SocketAddr::V6(a)) => {
                buf[0] = 2;
                buf[1..17].copy_from_slice(&a.ip().octets());
                buf[17..19].copy_from_slice(&a.port().to_be_bytes());
                Ok(19)
            }
            Self::Domain(d, port) => {
                if d.trim().is_empty() || d.len() > 255 {
                    bail!("invalid TUIC domain: {d}");
                }
                let db = d.as_bytes();
                buf[0] = 0;
                buf[1] = db.len() as u8;
                buf[2..2 + db.len()].copy_from_slice(db);
                buf[2 + db.len()..4 + db.len()].copy_from_slice(&port.to_be_bytes());
                Ok(4 + db.len())
            }
        }
    }
    pub fn parse_tuic_slice(d: &[u8]) -> Result<(Option<Self>, usize)> {
        if d.first() == Some(&0xff) {
            Ok((None, 1))
        } else {
            wire_parse(d, [1, 0, 2], false, "TUIC").map(|(a, n)| (Some(a), n))
        }
    }
    async fn wire_read_after_atyp<R: AsyncRead + Unpin>(
        r: &mut R,
        b0: u8,
        [t4, td, t6]: [u8; 3],
        p: &str,
    ) -> Result<Self> {
        let mut buf = [0u8; 260];
        buf[0] = b0;
        let (s, e) = if b0 == t4 {
            (1, 7)
        } else if b0 == t6 {
            (1, 19)
        } else if b0 == td {
            buf[1] = r.read_u8().await?;
            if buf[1] == 0 {
                bail!("empty {p} domain");
            }
            (2, 4 + buf[1] as usize)
        } else {
            bail!("invalid {p} address type: 0x{b0:02x}");
        };
        r.read_exact(&mut buf[s..e]).await?;
        Ok(wire_parse(&buf[..e], [t4, td, t6], false, p)?.0)
    }
    pub async fn read_socks5<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self> {
        let b0 = r.read_u8().await?;
        Self::wire_read_after_atyp(r, b0, [1, 3, 4], "SOCKS5").await
    }
    pub async fn read_tuic<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Self>> {
        let b0 = r.read_u8().await?;
        if b0 == 0xff {
            Ok(None)
        } else {
            Self::wire_read_after_atyp(r, b0, [1, 0, 2], "TUIC")
                .await
                .map(Some)
        }
    }
    pub async fn read_vless<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self> {
        let mut buf = [0u8; 260];
        r.read_exact(&mut buf[..3]).await?;
        let (s, e) = match buf[2] {
            1 => (3, 7),
            3 => (3, 19),
            2 => {
                buf[3] = r.read_u8().await?;
                if buf[3] == 0 {
                    bail!("empty VLESS domain");
                }
                (4, 4 + buf[3] as usize)
            }
            t => bail!("invalid VLESS address type: 0x{t:02x}"),
        };
        r.read_exact(&mut buf[s..e]).await?;
        Ok(wire_parse(&buf[..e], [1, 2, 3], true, "VLESS")?.0)
    }
}
impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.host_port_string())
    }
}

#[derive(Debug, Clone)]
pub struct Metadata {
    pub network: Network,
    pub inbound_type: String,
    pub inbound_name: String,
    pub inbound_port: u16,
    pub inbound_user: Option<String>,
    pub special_proxy: Option<String>,
    pub src_addr: Option<SocketAddr>,
    pub dst_host: String,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub sniffed_host: Option<String>,
    pub is_fake_ip: bool,
    pub block_private_egress: bool,
}
impl Metadata {
    pub fn from_target(
        net: Network,
        inbound: &str,
        src: Option<SocketAddr>,
        tgt: TargetAddr,
    ) -> Self {
        let (dst_host, dst_ip, dst_port) = match tgt {
            TargetAddr::Ip(sa) => (String::new(), Some(sa.ip()), sa.port()),
            TargetAddr::Domain(h, p) => (h, None, p),
        };
        Self {
            network: net,
            inbound_type: inbound.into(),
            inbound_name: String::new(),
            inbound_port: 0,
            inbound_user: None,
            special_proxy: None,
            src_addr: src,
            dst_host,
            dst_ip,
            dst_port,
            process_name: None,
            process_path: None,
            sniffed_host: None,
            is_fake_ip: false,
            block_private_egress: false,
        }
    }
    pub fn effective_host(&self) -> &str {
        self.sniffed_host
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.dst_host)
    }
    pub fn host_key(&self) -> String {
        let h = self.effective_host();
        if !h.is_empty() {
            h.to_ascii_lowercase()
        } else {
            self.destination_ip_string()
        }
    }
    pub fn destination_ip_string(&self) -> String {
        self.dst_ip.map(|ip| ip.to_string()).unwrap_or_default()
    }
    pub fn target_addr(&self) -> TargetAddr {
        let h = self.dst_host.trim();
        let ip = if !h.is_empty() {
            h.trim_start_matches('[').trim_end_matches(']').parse().ok()
        } else {
            self.dst_ip
        };
        match ip {
            Some(ip) => TargetAddr::Ip((ip, self.dst_port).into()),
            None => TargetAddr::Domain(
                (if !h.is_empty() {
                    h
                } else {
                    self.effective_host().trim()
                })
                .into(),
                self.dst_port,
            ),
        }
    }
}
