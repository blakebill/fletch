use super::prelude::*;
use crate::common::stream::PrefixedStream;
use crate::transport::{
    read_http_headers,
    tls::{connect_tls, TlsOptions},
};
use {
    base64::Engine,
    tokio::{net::UdpSocket, sync::Mutex},
};
struct ProxyEndpoint {
    core: OutboundCore,
    user: Option<String>,
    pass: Option<String>,
    tls: bool,
    sni: String,
    skip: bool,
    tcp_conc: bool,
    dns: Arc<DnsResolver>,
}
impl ProxyEndpoint {
    fn new(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        tcp_conc: bool,
        force_tls: bool,
        allow_udp: bool,
    ) -> Self {
        let mut core = OutboundCore::from_config(cfg, allow_udp);
        if !allow_udp {
            core.udp = false;
        }
        Self {
            core,
            user: cfg.username.clone().filter(|s| !s.is_empty()),
            pass: cfg.password.clone(),
            tls: force_tls || cfg.tls.unwrap_or(false),
            sni: cfg.effective_sni(),
            skip: cfg.skip_cert_verify.unwrap_or(false),
            tcp_conc,
            dns,
        }
    }
    async fn dial_raw(&self) -> Result<tokio::net::TcpStream> {
        self.core.dial_tcp(&self.dns, self.tcp_conc, secs(8)).await
    }
    async fn wrap_tls(&self, s: BoxS, alpn: Vec<String>) -> Result<BoxS> {
        if !self.tls {
            return Ok(s);
        }
        Ok(Box::new(
            connect_tls(
                s,
                &TlsOptions {
                    sni: self.sni.clone(),
                    alpn,
                    skip_cert_verify: self.skip,
                },
                secs(8),
            )
            .await?,
        ))
    }
}
pub struct Socks5Outbound {
    ep: ProxyEndpoint,
}
impl Socks5Outbound {
    pub fn from_config_with_concurrency(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        conc: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            ep: ProxyEndpoint::new(cfg, dns, conc, false, true),
        })
    }
    async fn auth(&self, s: &mut BoxS) -> Result<()> {
        let greet: &[u8] = if self.ep.user.is_some() {
            &[5, 2, 0, 2]
        } else {
            &[5, 1, 0]
        };
        let mut r = [0u8; 2];
        s.write_all(greet).await?;
        s.flush().await?;
        s.read_exact(&mut r).await?;
        if r[0] != 5 {
            bail!("invalid SOCKS5 version");
        }
        match (r[1], &self.ep.user) {
            (0, _) => Ok(()),
            (2, Some(u)) => {
                let p = self.ep.pass.as_deref().unwrap_or("");
                if u.len() > 255 || p.len() > 255 {
                    bail!("SOCKS5 creds > 255B");
                }
                let mut a = BytesMut::with_capacity(3 + u.len() + p.len());
                a.put_slice(&[1, u.len() as u8]);
                a.put_slice(u.as_bytes());
                a.put_u8(p.len() as u8);
                a.put_slice(p.as_bytes());
                s.write_all(&a).await?;
                s.flush().await?;
                s.read_exact(&mut r).await?;
                if r[1] != 0 {
                    bail!("SOCKS5 auth failed");
                }
                Ok(())
            }
            (m, _) => bail!("SOCKS5 auth 0x{m:02x}"),
        }
    }
    async fn connect(&self, stream: BoxS, meta: &Metadata) -> Result<DialedTcp> {
        let (mut s, target) = (
            self.ep.wrap_tls(stream, Vec::new()).await?,
            meta.target_addr(),
        );
        timed(
            secs(8),
            async {
                self.auth(&mut s).await?;
                let mut req = BytesMut::with_capacity(64);
                req.put_slice(&[5, 1, 0]);
                target.write_socks5(&mut req)?;
                s.write_all(&req).await?;
                s.flush().await?;
                let mut h = [0u8; 4];
                s.read_exact(&mut h).await?;
                if h[0] != 5 || h[1] != 0 {
                    bail!("SOCKS5 CONNECT: 0x{:02x}", h[1]);
                }
                let skip = match h[3] {
                    1 => 6,
                    4 => 18,
                    3 => 2 + s.read_u8().await? as usize,
                    o => bail!("atyp 0x{o:02x}"),
                };
                let mut b = [0u8; 257];
                s.read_exact(&mut b[..skip]).await?;
                Ok::<(), anyhow::Error>(())
            },
            "SOCKS5 TCP timeout",
        )
        .await?;
        Ok(DialedTcp::simple(s, &self.ep.core.name))
    }
}
struct Socks5UdpRelay {
    ctrl: Mutex<BoxS>,
    udp: UdpSocket,
    relay: SocketAddr,
    rbuf: Mutex<Vec<u8>>,
    sbuf: Mutex<BytesMut>,
}
#[async_trait]
impl PacketRelay for Socks5UdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let mut pkt = self.sbuf.lock().await;
        pkt.clear();
        pkt.reserve(32 + data.len());
        pkt.put_slice(&[0, 0, 0]);
        target.write_socks5(&mut pkt)?;
        pkt.put_slice(data);
        self.udp.send_to(&pkt, self.relay).await?;
        Ok(data.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut raw = self.rbuf.lock().await;
        if raw.is_empty() {
            raw.resize(65535, 0);
        }
        let (mut ctrl, mut cs) = (self.ctrl.lock().await, [0u8; 16]);
        loop {
            let (n, src) = tokio::select! {
            r = self.udp.recv_from(&mut raw) => match r {
                Ok(v) => v, Err(e) if is_transient_udp_err(&e) => continue, Err(e) => return Err(e.into()) },
            c = ctrl.read(&mut cs) => match c { Ok(0) | Err(_) => bail!("SOCKS5 UDP closed"), Ok(_) => continue } };
            if src != self.relay || n < 4 || raw[2] != 0 {
                continue;
            }
            let Ok((addr, c)) = TargetAddr::parse_socks5_slice(&raw[3..n]) else {
                continue;
            };
            return Ok((copy_out(&raw[3 + c..n], buf), addr));
        }
    }
}
#[async_trait]
impl OutboundHandler for Socks5Outbound {
    impl_outbound_core!(relay ep.core, "Socks5");
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        self.connect(Box::new(self.ep.dial_raw().await?), meta)
            .await
    }
    async fn dial_tcp_over(&self, s: BoxS, meta: &Metadata) -> Result<DialedTcp> {
        self.connect(s, meta).await
    }
    async fn dial_udp(&self, _: &Metadata) -> Result<DialedUdp> {
        self.ep.core.require_udp("SOCKS5")?;
        let tcp = self.ep.dial_raw().await?;
        let peer_ip = tcp.peer_addr()?.ip();
        let mut s = self.ep.wrap_tls(Box::new(tcp), Vec::new()).await?;
        let bound = timed(
            secs(8),
            async {
                self.auth(&mut s).await?;
                s.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                s.flush().await?;
                let mut h = [0u8; 3];
                s.read_exact(&mut h).await?;
                if h[0] != 5 || h[1] != 0 {
                    bail!("SOCKS5 UDP ASSOC: 0x{:02x}", h[1]);
                }
                TargetAddr::read_socks5(&mut s).await
            },
            "SOCKS5 UDP ASSOC timeout",
        )
        .await?;
        let relay = match bound {
            TargetAddr::Ip(mut sa) => {
                if sa.ip().is_unspecified() {
                    sa.set_ip(peer_ip);
                }
                sa
            }
            TargetAddr::Domain(h, p) => {
                let ips = self
                    .ep
                    .core
                    .ip_version
                    .apply(self.ep.dns.resolve_proxy_server(&h).await?);
                SocketAddr::new(*ips.first().ok_or_else(|| anyhow!("no UDP relay IP"))?, p)
            }
        };
        let udp = self
            .ep
            .dns
            .egress()
            .create_udp_socket_for_ip(relay.is_ipv6(), relay.ip().is_loopback())?;
        let r = Socks5UdpRelay {
            ctrl: Mutex::new(s),
            udp,
            relay,
            rbuf: Mutex::new(Vec::new()),
            sbuf: Mutex::new(BytesMut::new()),
        };
        Ok(DialedUdp::simple(Arc::new(r), &self.ep.core.name))
    }
}
pub struct HttpOutbound {
    ep: ProxyEndpoint,
}
impl HttpOutbound {
    pub fn from_config_with_concurrency(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        conc: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            ep: ProxyEndpoint::new(
                cfg,
                dns,
                conc,
                cfg.proto.eq_ignore_ascii_case("https"),
                false,
            ),
        })
    }
    async fn connect(&self, stream: BoxS, meta: &Metadata) -> Result<DialedTcp> {
        let (mut s, target) = (
            self.ep.wrap_tls(stream, vec!["http/1.1".into()]).await?,
            meta.target_addr().host_port_string(),
        );
        let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
        if let Some(ref u) = self.ep.user {
            let raw = format!("{u}:{}", self.ep.pass.as_deref().unwrap_or(""));
            req.push_str(&format!(
                "Proxy-Authorization: Basic {}\r\n",
                base64::engine::general_purpose::STANDARD.encode(raw)
            ));
        }
        req.push_str("Proxy-Connection: Keep-Alive\r\n\r\n");
        let left = timed(
            secs(8),
            async {
                s.write_all(req.as_bytes()).await?;
                s.flush().await?;
                let (code, line, left) =
                    read_http_headers(&mut s, 8192, "EOF HTTP CONNECT").await?;
                if code != Some(200) {
                    bail!("HTTP CONNECT: {line}");
                }
                Ok::<_, anyhow::Error>(left)
            },
            "HTTP CONNECT timeout",
        )
        .await?;
        let s = if left.is_empty() {
            s
        } else {
            Box::new(PrefixedStream::new(left, s))
        };
        Ok(DialedTcp::simple(s, &self.ep.core.name))
    }
}
#[async_trait]
impl OutboundHandler for HttpOutbound {
    impl_outbound_core!(relay ep.core, "Http");
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        self.connect(Box::new(self.ep.dial_raw().await?), meta)
            .await
    }
    async fn dial_tcp_over(&self, s: BoxS, meta: &Metadata) -> Result<DialedTcp> {
        self.connect(s, meta).await
    }
    async fn dial_udp(&self, _: &Metadata) -> Result<DialedUdp> {
        bail!("HTTP outbound '{}' does not support UDP", self.ep.core.name)
    }
}
