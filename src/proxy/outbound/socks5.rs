use super::is_transient_udp_err;
use crate::{
    common::{stream::{BoxedStream, PrefixedStream}, Metadata, TargetAddr},
    config::ProxyConfig, dns::{create_udp_socket_for_ip, DnsResolver},
    proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay},
    transport::{read_http_headers, tcp::dial_proxy_tcp, tls::{connect_tls, TlsOptions}},
};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use base64::Engine;
use bytes::{BufMut, BytesMut};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::UdpSocket};

struct ProxyEndpoint {
    name: String, server: String, port: u16, username: Option<String>, password: Option<String>,
    tls: bool, sni: String, skip_cert_verify: bool, tcp_concurrent: bool, dns: Arc<DnsResolver>, history: DelayHistory,
}
impl ProxyEndpoint {
    fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>, tcp_concurrent: bool, force_tls: bool) -> Self {
        Self {
            name: cfg.name.clone(), server: cfg.server.clone(), port: cfg.port,
            username: cfg.username.clone().filter(|s| !s.is_empty()), password: cfg.password.clone(),
            tls: force_tls || cfg.tls.unwrap_or(false), sni: cfg.effective_sni(),
            skip_cert_verify: cfg.skip_cert_verify.unwrap_or(false), tcp_concurrent, dns, history: DelayHistory::default(),
        }
    }
    async fn dial_raw(&self) -> Result<tokio::net::TcpStream> {
        dial_proxy_tcp(&self.dns, &self.server, self.port, self.tcp_concurrent, Duration::from_secs(8)).await
    }
    async fn wrap_tls(&self, stream: BoxedStream, alpn: Vec<String>) -> Result<BoxedStream> {
        if !self.tls { return Ok(stream); }
        let opts = TlsOptions { sni: self.sni.clone(), alpn, skip_cert_verify: self.skip_cert_verify };
        Ok(Box::new(connect_tls(stream, &opts, Duration::from_secs(8)).await?))
    }
}

pub struct Socks5Outbound { ep: ProxyEndpoint, udp: bool }
impl Socks5Outbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Arc<Self> { Self::from_config_with_concurrency(cfg, dns, true) }
    pub fn from_config_with_concurrency(cfg: &ProxyConfig, dns: Arc<DnsResolver>, tcp_concurrent: bool) -> Arc<Self> {
        Arc::new(Self { ep: ProxyEndpoint::from_config(cfg, dns, tcp_concurrent, false), udp: cfg.udp.unwrap_or(true) })
    }

    async fn handshake_auth(&self, stream: &mut BoxedStream) -> Result<()> {
        let mut r = [0u8; 2];
        let Some(ref user) = self.ep.username else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
            stream.flush().await?;
            stream.read_exact(&mut r).await?;
            if r != [0x05, 0x00] { bail!("SOCKS5 no-auth rejected"); }
            return Ok(());
        };
        let pass = self.ep.password.as_deref().unwrap_or("");
        if user.len() > 255 || pass.len() > 255 { bail!("SOCKS5 credentials exceed 255B"); }
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        stream.flush().await?;
        stream.read_exact(&mut r).await?;
        if r[0] != 0x05 { bail!("invalid SOCKS5 server version"); }
        match r[1] {
            0x00 => Ok(()),
            0x02 => {
                let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
                auth.extend_from_slice(&[0x01, user.len() as u8]);
                auth.extend_from_slice(user.as_bytes());
                auth.push(pass.len() as u8);
                auth.extend_from_slice(pass.as_bytes());
                stream.write_all(&auth).await?;
                stream.flush().await?;
                stream.read_exact(&mut r).await?;
                if r[1] != 0x00 { bail!("SOCKS5 username/password auth failed"); }
                Ok(())
            }
            other => bail!("SOCKS5 unsupported auth method 0x{other:02x}"),
        }
    }

    async fn handshake_connect(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        let mut stream = self.ep.wrap_tls(stream, Vec::new()).await?;
        let target = meta.target_addr();
        let left = tokio::time::timeout(Duration::from_secs(8), async {
            self.handshake_auth(&mut stream).await?;
            let mut req = BytesMut::with_capacity(64);
            req.put_slice(&[0x05, 0x01, 0x00]);
            target.write_socks5(&mut req)?;
            stream.write_all(&req).await?;
            stream.flush().await?;
            let (mut rep, mut filled) = ([0u8; 300], 0usize);
            async fn fill(s: &mut BoxedStream, rep: &mut [u8], filled: &mut usize, need: usize) -> Result<()> {
                while *filled < need {
                    let n = s.read(&mut rep[*filled..]).await?;
                    if n == 0 { bail!("EOF reading SOCKS5 CONNECT reply"); }
                    *filled += n;
                }
                Ok(())
            }
            fill(&mut stream, &mut rep, &mut filled, 4).await?;
            if rep[0] != 0x05 || rep[1] != 0x00 { bail!("SOCKS5 CONNECT failed: 0x{:02x}", rep[1]); }
            let rep_len = match rep[3] {
                0x01 => 10,
                0x04 => 22,
                0x03 => { fill(&mut stream, &mut rep, &mut filled, 5).await?; 7 + rep[4] as usize }
                other => bail!("invalid SOCKS5 reply atyp: 0x{other:02x}"),
            };
            fill(&mut stream, &mut rep, &mut filled, rep_len).await?;
            Ok::<Vec<u8>, anyhow::Error>(rep[rep_len..filled].to_vec())
        }).await.map_err(|_| anyhow!("SOCKS5 TCP handshake timeout"))??;
        let boxed: BoxedStream = if left.is_empty() { stream } else { Box::new(PrefixedStream::new(left, stream)) };
        Ok(DialedTcp::simple(boxed, &self.ep.name))
    }
}

struct Socks5UdpRelay { ctrl: tokio::sync::Mutex<BoxedStream>, udp: UdpSocket, relay_addr: SocketAddr, recv_buf: tokio::sync::Mutex<Vec<u8>> }
#[async_trait]
impl PacketRelay for Socks5UdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let mut pkt = BytesMut::with_capacity(32 + data.len());
        pkt.put_slice(&[0x00, 0x00, 0x00]);
        target.write_socks5(&mut pkt)?;
        pkt.put_slice(data);
        self.udp.send_to(&pkt, self.relay_addr).await?;
        Ok(data.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut raw = self.recv_buf.lock().await;
        if raw.is_empty() { raw.resize(65535, 0); }
        let (mut ctrl, mut cs) = (self.ctrl.lock().await, [0u8; 16]);
        loop {
            let (n, src) = tokio::select! {
                res = self.udp.recv_from(&mut raw) => match res {
                    Ok(v) => v, Err(e) if is_transient_udp_err(&e) => continue, Err(e) => return Err(e.into()),
                },
                cres = ctrl.read(&mut cs) => match cres {
                    Ok(0) | Err(_) => bail!("SOCKS5 UDP control TCP closed"), Ok(_) => continue,
                },
            };
            if src != self.relay_addr || n < 4 || raw[2] != 0x00 { continue; }
            let Ok((addr, c)) = TargetAddr::parse_socks5_slice(&raw[3..n]) else { continue };
            let p = &raw[3 + c..n];
            let k = p.len().min(buf.len());
            buf[..k].copy_from_slice(&p[..k]);
            return Ok((k, addr));
        }
    }
}

#[async_trait]
impl OutboundHandler for Socks5Outbound {
    fn name(&self) -> &str { &self.ep.name }
    fn proto_type(&self) -> &str { "Socks5" }
    fn support_udp(&self) -> bool { self.udp }
    fn delay_history(&self) -> Option<&DelayHistory> { Some(&self.ep.history) }
    fn relay_endpoint(&self, _: &Metadata) -> Option<(String, u16)> { Some((self.ep.server.clone(), self.ep.port)) }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> { self.handshake_connect(Box::new(self.ep.dial_raw().await?), meta).await }
    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> { self.handshake_connect(stream, meta).await }
    async fn dial_udp(&self, _: &Metadata) -> Result<DialedUdp> {
        if !self.udp { bail!("UDP disabled on SOCKS5 outbound '{}'", self.ep.name); }
        let tcp = self.ep.dial_raw().await?;
        let peer_ip = tcp.peer_addr()?.ip();
        let mut stream = self.ep.wrap_tls(Box::new(tcp), Vec::new()).await?;
        let bound = tokio::time::timeout(Duration::from_secs(8), async {
            self.handshake_auth(&mut stream).await?;
            stream.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
            stream.flush().await?;
            let mut h = [0u8; 3];
            stream.read_exact(&mut h).await?;
            if h[0] != 0x05 || h[1] != 0x00 { bail!("SOCKS5 UDP ASSOCIATE failed: 0x{:02x}", h[1]); }
            TargetAddr::read_socks5(&mut stream).await
        }).await.map_err(|_| anyhow!("SOCKS5 UDP ASSOCIATE timeout"))??;
        let relay_addr = match bound {
            TargetAddr::Ip(mut sa) => { if sa.ip().is_unspecified() { sa.set_ip(peer_ip); } sa }
            TargetAddr::Domain(h, p) => SocketAddr::new(*self.ep.dns.resolve_proxy_server(&h).await?.first().ok_or_else(|| anyhow!("no UDP relay IP"))?, p),
        };
        let udp = create_udp_socket_for_ip(relay_addr.is_ipv6(), relay_addr.ip().is_loopback())?;
        Ok(DialedUdp::simple(Arc::new(Socks5UdpRelay {
            ctrl: tokio::sync::Mutex::new(stream), udp, relay_addr, recv_buf: tokio::sync::Mutex::new(Vec::new()),
        }), &self.ep.name))
    }
}

pub struct HttpOutbound { ep: ProxyEndpoint }
impl HttpOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Arc<Self> { Self::from_config_with_concurrency(cfg, dns, true) }
    pub fn from_config_with_concurrency(cfg: &ProxyConfig, dns: Arc<DnsResolver>, tcp_concurrent: bool) -> Arc<Self> {
        Arc::new(Self { ep: ProxyEndpoint::from_config(cfg, dns, tcp_concurrent, cfg.proto.eq_ignore_ascii_case("https")) })
    }
    async fn handshake_connect(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        let mut stream = self.ep.wrap_tls(stream, vec!["http/1.1".into()]).await?;
        let target = meta.target_addr().host_port_string();
        let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
        if let Some(ref u) = self.ep.username {
            let cred = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{}", self.ep.password.as_deref().unwrap_or("")));
            req.push_str(&format!("Proxy-Authorization: Basic {cred}\r\n"));
        }
        req.push_str("Proxy-Connection: Keep-Alive\r\n\r\n");
        let left = tokio::time::timeout(Duration::from_secs(8), async {
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;
            let (line, left) = read_http_headers(&mut stream, 8192, "EOF waiting for HTTP CONNECT response").await?;
            if !line.starts_with("HTTP/") || line.split_whitespace().nth(1) != Some("200") { bail!("HTTP CONNECT rejected: {line}"); }
            Ok::<Vec<u8>, anyhow::Error>(left)
        }).await.map_err(|_| anyhow!("HTTP CONNECT handshake timeout"))??;
        Ok(DialedTcp::simple(if left.is_empty() { stream } else { Box::new(PrefixedStream::new(left, stream)) }, &self.ep.name))
    }
}

#[async_trait]
impl OutboundHandler for HttpOutbound {
    fn name(&self) -> &str { &self.ep.name }
    fn proto_type(&self) -> &str { "Http" }
    fn support_udp(&self) -> bool { false }
    fn delay_history(&self) -> Option<&DelayHistory> { Some(&self.ep.history) }
    fn relay_endpoint(&self, _: &Metadata) -> Option<(String, u16)> { Some((self.ep.server.clone(), self.ep.port)) }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> { self.handshake_connect(Box::new(self.ep.dial_raw().await?), meta).await }
    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> { self.handshake_connect(stream, meta).await }
    async fn dial_udp(&self, _: &Metadata) -> Result<DialedUdp> { bail!("HTTP outbound '{}' does not support UDP", self.ep.name) }
}
