use crate::common::stream::BoxedStream;
use crate::common::{Metadata, TargetAddr};
use crate::config::ProxyConfig;
use crate::dns::{create_physical_udp_socket, DnsResolver};
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
use crate::transport::tcp::dial_proxy_tcp;
use crate::transport::tls::{connect_tls, TlsOptions};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use base64::Engine;
use bytes::{BufMut, BytesMut};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

pub struct Socks5Outbound {
    name: String,
    server: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    udp: bool,
    dns: Arc<DnsResolver>,
    history: DelayHistory,
}

impl Socks5Outbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Arc<Self> {
        Arc::new(Self {
            name: cfg.name.clone(),
            server: cfg.server.clone(),
            port: cfg.port,
            username: cfg.username.clone().filter(|s| !s.is_empty()),
            password: cfg.password.clone().filter(|s| !s.is_empty()),
            udp: cfg.udp.unwrap_or(true),
            dns,
            history: DelayHistory::default(),
        })
    }

    async fn handshake_auth(&self, stream: &mut tokio::net::TcpStream) -> Result<()> {
        if let (Some(user), Some(pass)) = (&self.username, &self.password) {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
            let mut resp = [0u8; 2];
            stream.read_exact(&mut resp).await?;
            if resp[0] != 0x05 {
                bail!("invalid SOCKS5 server version");
            }
            match resp[1] {
                0x00 => Ok(()),
                0x02 => {
                    let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
                    auth.push(0x01);
                    auth.push(user.len() as u8);
                    auth.extend_from_slice(user.as_bytes());
                    auth.push(pass.len() as u8);
                    auth.extend_from_slice(pass.as_bytes());
                    stream.write_all(&auth).await?;
                    let mut aresp = [0u8; 2];
                    stream.read_exact(&mut aresp).await?;
                    if aresp[1] != 0x00 {
                        bail!("SOCKS5 username/password auth failed");
                    }
                    Ok(())
                }
                other => bail!("SOCKS5 unsupported auth method 0x{other:02x}"),
            }
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
            let mut resp = [0u8; 2];
            stream.read_exact(&mut resp).await?;
            if resp != [0x05, 0x00] {
                bail!("SOCKS5 no-auth rejected");
            }
            Ok(())
        }
    }
}

struct Socks5UdpRelay {
    _ctrl: tokio::sync::Mutex<tokio::net::TcpStream>,
    udp: UdpSocket,
    relay_addr: SocketAddr,
}

#[async_trait]
impl PacketRelay for Socks5UdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let mut pkt = BytesMut::with_capacity(32 + data.len());
        pkt.put_slice(&[0x00, 0x00, 0x00]); // RSV(2) + FRAG(0)
        target.write_socks5(&mut pkt)?;
        pkt.put_slice(data);
        self.udp.send_to(&pkt, self.relay_addr).await?;
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut raw = vec![0u8; 65535];
        let (n, _) = self.udp.recv_from(&mut raw).await?;
        if n < 4 {
            bail!("truncated SOCKS5 UDP packet");
        }
        let (addr, consumed) = TargetAddr::parse_socks5_slice(&raw[3..n])?;
        let payload = &raw[3 + consumed..n];
        let copy_len = payload.len().min(buf.len());
        buf[..copy_len].copy_from_slice(&payload[..copy_len]);
        Ok((copy_len, addr))
    }
}

#[async_trait]
impl OutboundHandler for Socks5Outbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "Socks5"
    }

    fn support_udp(&self) -> bool {
        self.udp
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let mut stream =
            dial_proxy_tcp(&self.dns, &self.server, self.port, true, Duration::from_secs(8))
                .await?;
        self.handshake_auth(&mut stream).await?;
        let mut req = BytesMut::with_capacity(64);
        req.put_slice(&[0x05, 0x01, 0x00]);
        meta.target_addr().write_socks5(&mut req)?;
        stream.write_all(&req).await?;

        let mut head = [0u8; 3];
        stream.read_exact(&mut head).await?;
        if head[0] != 0x05 || head[1] != 0x00 {
            bail!("SOCKS5 CONNECT failed with code 0x{:02x}", head[1]);
        }
        let _bound = TargetAddr::read_socks5(&mut stream).await?;
        Ok(DialedTcp::simple(Box::new(stream), &self.name))
    }

    async fn dial_udp(&self, _meta: &Metadata) -> Result<DialedUdp> {
        if !self.udp {
            bail!("UDP disabled on SOCKS5 outbound '{}'", self.name);
        }
        let mut stream =
            dial_proxy_tcp(&self.dns, &self.server, self.port, true, Duration::from_secs(8))
                .await?;
        let peer_ip = stream.peer_addr()?.ip();
        self.handshake_auth(&mut stream).await?;
        stream
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;

        let mut head = [0u8; 3];
        stream.read_exact(&mut head).await?;
        if head[0] != 0x05 || head[1] != 0x00 {
            bail!("SOCKS5 UDP ASSOCIATE failed with code 0x{:02x}", head[1]);
        }
        let bound = TargetAddr::read_socks5(&mut stream).await?;
        let relay_addr = match bound {
            TargetAddr::Ip(mut sa) => {
                if sa.ip().is_unspecified() {
                    sa.set_ip(peer_ip);
                }
                sa
            }
            TargetAddr::Domain(h, p) => {
                let ips = self.dns.resolve_proxy_server(&h).await?;
                SocketAddr::new(*ips.first().ok_or_else(|| anyhow!("no UDP relay IP"))?, p)
            }
        };
        let udp = create_physical_udp_socket(relay_addr.is_ipv6())?;
        Ok(DialedUdp::simple(
            Arc::new(Socks5UdpRelay {
                _ctrl: tokio::sync::Mutex::new(stream),
                udp,
                relay_addr,
            }),
            &self.name,
        ))
    }
}

pub struct HttpOutbound {
    name: String,
    server: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    tls: bool,
    sni: String,
    skip_cert_verify: bool,
    dns: Arc<DnsResolver>,
    history: DelayHistory,
}

impl HttpOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Arc<Self> {
        Arc::new(Self {
            name: cfg.name.clone(),
            server: cfg.server.clone(),
            port: cfg.port,
            username: cfg.username.clone().filter(|s| !s.is_empty()),
            password: cfg.password.clone().filter(|s| !s.is_empty()),
            tls: cfg.tls.unwrap_or(false) || cfg.proto.eq_ignore_ascii_case("https"),
            sni: cfg.effective_sni(),
            skip_cert_verify: cfg.skip_cert_verify.unwrap_or(false),
            dns,
            history: DelayHistory::default(),
        })
    }
}

#[async_trait]
impl OutboundHandler for HttpOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "Http"
    }

    fn support_udp(&self) -> bool {
        false
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let tcp =
            dial_proxy_tcp(&self.dns, &self.server, self.port, true, Duration::from_secs(8))
                .await?;
        let mut stream: BoxedStream = if self.tls {
            let tls_opts = TlsOptions {
                sni: self.sni.clone(),
                alpn: vec!["http/1.1".to_string()],
                skip_cert_verify: self.skip_cert_verify,
            };
            Box::new(connect_tls(tcp, &tls_opts, Duration::from_secs(8)).await?)
        } else {
            Box::new(tcp)
        };

        let target = meta.target_addr().host_port_string();
        let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
        if let (Some(u), Some(p)) = (&self.username, &self.password) {
            let cred = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
            req.push_str(&format!("Proxy-Authorization: Basic {cred}\r\n"));
        }
        req.push_str("Proxy-Connection: Keep-Alive\r\n\r\n");
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut header = Vec::with_capacity(256);
        let mut b = [0u8; 1];
        while header.len() < 8192 {
            let n = stream.read(&mut b).await?;
            if n == 0 {
                bail!("EOF waiting for HTTP CONNECT response");
            }
            header.push(b[0]);
            if header.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let line = std::str::from_utf8(&header)
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("");
        if !line.contains(" 200") {
            bail!("HTTP CONNECT rejected: {line}");
        }
        Ok(DialedTcp::simple(stream, &self.name))
    }

    async fn dial_udp(&self, _meta: &Metadata) -> Result<DialedUdp> {
        bail!("HTTP outbound '{}' does not support UDP", self.name)
    }
}
