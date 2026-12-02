use crate::common::stream::{BoxedStream, PrefixedStream};
use crate::common::{Metadata, TargetAddr};
use crate::config::ProxyConfig;
use crate::dns::{create_udp_socket_for_ip, DnsResolver};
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
    tls: bool,
    sni: String,
    skip_cert_verify: bool,
    tcp_concurrent: bool,
    udp: bool,
    dns: Arc<DnsResolver>,
    history: DelayHistory,
}

impl Socks5Outbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Arc<Self> {
        Self::from_config_with_concurrency(cfg, dns, true)
    }

    pub fn from_config_with_concurrency(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        tcp_concurrent: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            name: cfg.name.clone(),
            server: cfg.server.clone(),
            port: cfg.port,
            username: cfg.username.clone().filter(|s| !s.is_empty()),
            password: cfg.password.clone(),
            tls: cfg.tls.unwrap_or(false),
            sni: cfg.effective_sni(),
            skip_cert_verify: cfg.skip_cert_verify.unwrap_or(false),
            tcp_concurrent,
            udp: cfg.udp.unwrap_or(true),
            dns,
            history: DelayHistory::default(),
        })
    }

    async fn wrap_tls_if_needed(&self, stream: BoxedStream) -> Result<BoxedStream> {
        if self.tls {
            let tls_opts = TlsOptions {
                sni: self.sni.clone(),
                alpn: Vec::new(),
                skip_cert_verify: self.skip_cert_verify,
            };
            Ok(Box::new(
                connect_tls(stream, &tls_opts, Duration::from_secs(8)).await?,
            ))
        } else {
            Ok(stream)
        }
    }

    async fn handshake_auth(&self, stream: &mut BoxedStream) -> Result<()> {
        if let Some(ref user) = self.username {
            let pass = self.password.as_deref().unwrap_or("");
            if user.len() > 255 || pass.len() > 255 {
                bail!("SOCKS5 username or password exceeds 255 bytes");
            }
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
            stream.flush().await?;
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
                    stream.flush().await?;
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
            stream.flush().await?;
            let mut resp = [0u8; 2];
            stream.read_exact(&mut resp).await?;
            if resp != [0x05, 0x00] {
                bail!("SOCKS5 no-auth rejected");
            }
            Ok(())
        }
    }

    async fn handshake_connect(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        let mut stream = self.wrap_tls_if_needed(stream).await?;
        let target = meta.target_addr();
        let leftover = tokio::time::timeout(Duration::from_secs(8), async {
            self.handshake_auth(&mut stream).await?;
            let mut req = [0u8; 300];
            req[0] = 0x05;
            req[1] = 0x01;
            req[2] = 0x00;
            let req_len = match &target {
                TargetAddr::Ip(SocketAddr::V4(v4)) => {
                    req[3] = 0x01;
                    req[4..8].copy_from_slice(&v4.ip().octets());
                    req[8..10].copy_from_slice(&v4.port().to_be_bytes());
                    10
                }
                TargetAddr::Domain(domain, port) => {
                    let b = domain.as_bytes();
                    if b.is_empty() || b.len() > 255 {
                        bail!("domain length out of range for SOCKS5 address: {}", domain);
                    }
                    req[3] = 0x03;
                    req[4] = b.len() as u8;
                    req[5..5 + b.len()].copy_from_slice(b);
                    req[5 + b.len()..7 + b.len()].copy_from_slice(&port.to_be_bytes());
                    7 + b.len()
                }
                TargetAddr::Ip(SocketAddr::V6(v6)) => {
                    req[3] = 0x04;
                    req[4..20].copy_from_slice(&v6.ip().octets());
                    req[20..22].copy_from_slice(&v6.port().to_be_bytes());
                    22
                }
            };
            stream.write_all(&req[..req_len]).await?;
            stream.flush().await?;

            // Batched SOCKS5 reply read (1 syscall instead of 4 separate read_exact calls)
            let mut rep = [0u8; 300];
            let mut filled = 0usize;
            while filled < 4 {
                let n = stream.read(&mut rep[filled..]).await?;
                if n == 0 {
                    bail!("unexpected EOF reading SOCKS5 CONNECT reply");
                }
                filled += n;
            }
            if rep[0] != 0x05 || rep[1] != 0x00 {
                bail!("SOCKS5 CONNECT failed with code 0x{:02x}", rep[1]);
            }
            let rep_len = match rep[3] {
                0x01 => 4 + 4 + 2,
                0x04 => 4 + 16 + 2,
                0x03 => {
                    while filled < 5 {
                        let n = stream.read(&mut rep[filled..]).await?;
                        if n == 0 {
                            bail!("unexpected EOF reading SOCKS5 CONNECT domain length");
                        }
                        filled += n;
                    }
                    5 + (rep[4] as usize) + 2
                }
                other => bail!("invalid SOCKS5 reply address type: 0x{other:02x}"),
            };
            while filled < rep_len {
                let n = stream.read(&mut rep[filled..]).await?;
                if n == 0 {
                    bail!("unexpected EOF reading SOCKS5 CONNECT bound address");
                }
                filled += n;
            }
            let trailing = if filled > rep_len {
                Some(rep[rep_len..filled].to_vec())
            } else {
                None
            };
            Ok::<Option<Vec<u8>>, anyhow::Error>(trailing)
        })
        .await
        .map_err(|_| anyhow!("SOCKS5 TCP handshake timeout"))??;
        let boxed: BoxedStream = match leftover {
            Some(prefix) => Box::new(PrefixedStream::new(prefix, stream)),
            None => stream,
        };
        Ok(DialedTcp::simple(boxed, &self.name))
    }
}

struct Socks5UdpRelay {
    ctrl: tokio::sync::Mutex<BoxedStream>,
    udp: UdpSocket,
    relay_addr: SocketAddr,
    recv_buf: tokio::sync::Mutex<Vec<u8>>,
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
        let mut raw = self.recv_buf.lock().await;
        if raw.is_empty() {
            raw.resize(65535, 0);
        }
        let mut ctrl = self.ctrl.lock().await;
        let mut ctrl_scratch = [0u8; 16];
        loop {
            let (n, src) = tokio::select! {
                res = self.udp.recv_from(&mut raw) => match res {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset
                        || matches!(e.raw_os_error(), Some(10040) | Some(10054)) => continue,
                    Err(e) => return Err(e.into()),
                },
                cres = ctrl.read(&mut ctrl_scratch) => {
                    match cres {
                        Ok(0) | Err(_) => bail!("SOCKS5 UDP control TCP connection closed"),
                        Ok(_) => continue,
                    }
                }
            };
            if src != self.relay_addr {
                continue;
            }
            if n < 4 || raw[2] != 0x00 {
                continue;
            }
            let Ok((addr, consumed)) = TargetAddr::parse_socks5_slice(&raw[3..n]) else {
                continue;
            };
            let payload = &raw[3 + consumed..n];
            let copy_len = payload.len().min(buf.len());
            buf[..copy_len].copy_from_slice(&payload[..copy_len]);
            return Ok((copy_len, addr));
        }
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

    fn relay_endpoint(&self, _meta: &Metadata) -> Option<(String, u16)> {
        Some((self.server.clone(), self.port))
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let tcp = dial_proxy_tcp(
            &self.dns,
            &self.server,
            self.port,
            self.tcp_concurrent,
            Duration::from_secs(8),
        )
        .await?;
        self.handshake_connect(Box::new(tcp), meta).await
    }

    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        self.handshake_connect(stream, meta).await
    }

    async fn dial_udp(&self, _meta: &Metadata) -> Result<DialedUdp> {
        if !self.udp {
            bail!("UDP disabled on SOCKS5 outbound '{}'", self.name);
        }
        let tcp = dial_proxy_tcp(
            &self.dns,
            &self.server,
            self.port,
            self.tcp_concurrent,
            Duration::from_secs(8),
        )
        .await?;
        let peer_ip = tcp.peer_addr()?.ip();
        let mut stream = self.wrap_tls_if_needed(Box::new(tcp)).await?;
        let bound = tokio::time::timeout(Duration::from_secs(8), async {
            self.handshake_auth(&mut stream).await?;
            stream
                .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            stream.flush().await?;

            let mut head = [0u8; 3];
            stream.read_exact(&mut head).await?;
            if head[0] != 0x05 || head[1] != 0x00 {
                bail!("SOCKS5 UDP ASSOCIATE failed with code 0x{:02x}", head[1]);
            }
            TargetAddr::read_socks5(&mut stream).await
        })
        .await
        .map_err(|_| anyhow!("SOCKS5 UDP ASSOCIATE handshake timeout"))??;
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
        let udp = create_udp_socket_for_ip(relay_addr.is_ipv6(), relay_addr.ip().is_loopback())?;
        Ok(DialedUdp::simple(
            Arc::new(Socks5UdpRelay {
                ctrl: tokio::sync::Mutex::new(stream),
                udp,
                relay_addr,
                recv_buf: tokio::sync::Mutex::new(Vec::new()),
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
    tcp_concurrent: bool,
    dns: Arc<DnsResolver>,
    history: DelayHistory,
}

impl HttpOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Arc<Self> {
        Self::from_config_with_concurrency(cfg, dns, true)
    }

    pub fn from_config_with_concurrency(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        tcp_concurrent: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            name: cfg.name.clone(),
            server: cfg.server.clone(),
            port: cfg.port,
            username: cfg.username.clone().filter(|s| !s.is_empty()),
            password: cfg.password.clone(),
            tls: cfg.tls.unwrap_or(false) || cfg.proto.eq_ignore_ascii_case("https"),
            sni: cfg.effective_sni(),
            skip_cert_verify: cfg.skip_cert_verify.unwrap_or(false),
            tcp_concurrent,
            dns,
            history: DelayHistory::default(),
        })
    }

    async fn handshake_connect(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        let mut stream: BoxedStream = if self.tls {
            let tls_opts = TlsOptions {
                sni: self.sni.clone(),
                alpn: vec!["http/1.1".to_string()],
                skip_cert_verify: self.skip_cert_verify,
            };
            Box::new(connect_tls(stream, &tls_opts, Duration::from_secs(8)).await?)
        } else {
            stream
        };

        let target = meta.target_addr().host_port_string();
        let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
        if let Some(ref u) = self.username {
            let p = self.password.as_deref().unwrap_or("");
            let cred = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
            req.push_str(&format!("Proxy-Authorization: Basic {cred}\r\n"));
        }
        req.push_str("Proxy-Connection: Keep-Alive\r\n\r\n");
        let leftover = tokio::time::timeout(Duration::from_secs(8), async {
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;

            let mut header = Vec::with_capacity(512);
            let mut tmp = [0u8; 512];
            let mut end_idx = None;
            while header.len() < 8192 {
                let prev_len = header.len();
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    bail!("EOF waiting for HTTP CONNECT response");
                }
                header.extend_from_slice(&tmp[..n]);
                let scan_from = prev_len.saturating_sub(3);
                if let Some(pos) = header[scan_from..]
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                {
                    end_idx = Some(scan_from + pos + 4);
                    break;
                }
            }
            let Some(end_idx) = end_idx else {
                bail!("HTTP CONNECT response header exceeded 8192 bytes");
            };
            let line = std::str::from_utf8(&header[..end_idx])
                .unwrap_or("")
                .lines()
                .next()
                .unwrap_or("")
                .trim();
            let status_code = line.split_whitespace().nth(1).unwrap_or("");
            if !line.starts_with("HTTP/") || status_code != "200" {
                bail!("HTTP CONNECT rejected: {line}");
            }
            Ok::<Vec<u8>, anyhow::Error>(header[end_idx..].to_vec())
        })
        .await
        .map_err(|_| anyhow!("HTTP CONNECT handshake timeout"))??;
        let final_stream: BoxedStream = if leftover.is_empty() {
            stream
        } else {
            Box::new(PrefixedStream::new(leftover, stream))
        };
        Ok(DialedTcp::simple(final_stream, &self.name))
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

    fn relay_endpoint(&self, _meta: &Metadata) -> Option<(String, u16)> {
        Some((self.server.clone(), self.port))
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let tcp = dial_proxy_tcp(
            &self.dns,
            &self.server,
            self.port,
            self.tcp_concurrent,
            Duration::from_secs(8),
        )
        .await?;
        self.handshake_connect(Box::new(tcp), meta).await
    }

    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        self.handshake_connect(stream, meta).await
    }

    async fn dial_udp(&self, _meta: &Metadata) -> Result<DialedUdp> {
        bail!("HTTP outbound '{}' does not support UDP", self.name)
    }
}
