use super::{FramedStreamUdpRelay, UdpStreamCodec};
use crate::common::{stream::BoxedStream, Metadata, TargetAddr};
use crate::config::ProxyConfig;
use crate::dns::DnsResolver;
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler};
use crate::transport::{
    delegate_async_io, dial_stream_transport, wrap_stream_transport, LazyHeaderStream,
    RespHeaderMode, StreamTransportOptions,
};
use anyhow::{bail, Result};
use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use sha2::{Digest, Sha224};
use std::{sync::Arc, time::Duration};
use tokio::io::AsyncWriteExt;

pub struct TrojanStream(LazyHeaderStream<BoxedStream>);
impl TrojanStream {
    pub fn new(inner: BoxedStream, req_header: BytesMut) -> Self {
        Self(LazyHeaderStream::new(inner, req_header, RespHeaderMode::None))
    }
}
delegate_async_io!(TrojanStream, 0);

pub struct TrojanOutbound {
    name: String, server: String, port: u16,
    password_hash: [u8; 56],
    transport: StreamTransportOptions,
    udp: bool,
    dns: Arc<DnsResolver>,
    history: DelayHistory,
}

impl TrojanOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Arc<Self> {
        Self::from_config_with_concurrency(cfg, dns, true)
    }
    pub fn from_config_with_concurrency(cfg: &ProxyConfig, dns: Arc<DnsResolver>, tcp_concurrent: bool) -> Arc<Self> {
        let hex_str = hex::encode(Sha224::digest(cfg.password.as_deref().unwrap_or("").as_bytes()));
        let mut password_hash = [0u8; 56];
        password_hash.copy_from_slice(&hex_str.as_bytes()[..56]);
        let transport = StreamTransportOptions::from_proxy_with_concurrency(cfg, cfg.tls.unwrap_or(true), tcp_concurrent);
        Arc::new(Self {
            name: cfg.name.clone(), server: cfg.server.clone(), port: cfg.port,
            password_hash, transport, udp: cfg.udp.unwrap_or(true), dns, history: DelayHistory::default(),
        })
    }

    fn build_header(&self, cmd: u8, target: &TargetAddr) -> Result<BytesMut> {
        let mut buf = BytesMut::with_capacity(96);
        buf.put_slice(&self.password_hash);
        buf.put_slice(b"\r\n");
        buf.put_u8(cmd);
        target.write_socks5(&mut buf)?;
        buf.put_slice(b"\r\n");
        Ok(buf)
    }

    fn finish_tcp(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        let hdr = self.build_header(0x01, &meta.target_addr())?;
        Ok(DialedTcp { stream: Box::new(TrojanStream::new(stream, hdr)), chain: vec![self.name.clone()], needs_handshake_on_first_write: true })
    }
}

#[async_trait]
impl OutboundHandler for TrojanOutbound {
    fn name(&self) -> &str { &self.name }
    fn proto_type(&self) -> &str { "Trojan" }
    fn support_udp(&self) -> bool { self.udp }
    fn delay_history(&self) -> Option<&DelayHistory> { Some(&self.history) }
    fn relay_endpoint(&self, _: &Metadata) -> Option<(String, u16)> { Some((self.server.clone(), self.port)) }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let s = dial_stream_transport(&self.dns, &self.server, self.port, &self.transport, Duration::from_secs(10)).await?;
        self.finish_tcp(s, meta)
    }
    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        let s = wrap_stream_transport(stream, &self.server, self.port, &self.transport, Duration::from_secs(10)).await?;
        self.finish_tcp(s, meta)
    }
    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        if !self.udp { bail!("UDP disabled on Trojan outbound '{}'", self.name); }
        let mut s = dial_stream_transport(&self.dns, &self.server, self.port, &self.transport, Duration::from_secs(10)).await?;
        s.write_all(&self.build_header(0x03, &meta.target_addr())?).await?;
        s.flush().await?;
        Ok(DialedUdp::simple(Arc::new(FramedStreamUdpRelay::spawn(s, UdpStreamCodec::Trojan)), &self.name))
    }
}
