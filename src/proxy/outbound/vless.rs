use super::PerTargetStreamUdpRelay;
use crate::common::{stream::BoxedStream, Metadata, TargetAddr};
use crate::config::ProxyConfig;
use crate::dns::DnsResolver;
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler};
use crate::transport::{
    delegate_async_io, dial_stream_transport, wrap_stream_transport, LazyHeaderStream,
    RespHeaderMode, StreamTransportOptions,
};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use std::{sync::Arc, time::Duration};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

pub struct VlessStream(LazyHeaderStream<BoxedStream>);
impl VlessStream {
    pub fn new(inner: BoxedStream) -> Self { Self::with_request_header(inner, BytesMut::new()) }
    pub fn with_request_header(inner: BoxedStream, req_header: BytesMut) -> Self {
        Self(LazyHeaderStream::new(inner, req_header, RespHeaderMode::Vless { skip_addons: None }))
    }
}
delegate_async_io!(VlessStream, 0);

#[derive(Clone)]
struct VlessDialParams {
    server: String, port: u16, uuid: [u8; 16],
    transport: StreamTransportOptions, dns: Arc<DnsResolver>,
}

impl VlessDialParams {
    fn build_header(&self, cmd: u8, target: &TargetAddr) -> Result<BytesMut> {
        let mut buf = BytesMut::with_capacity(64);
        buf.put_u8(0x00);
        buf.put_slice(&self.uuid);
        buf.put_slice(&[0x00, cmd]);
        target.write_vless(&mut buf)?;
        Ok(buf)
    }

    async fn open_udp_substream(&self, target: &TargetAddr) -> Result<VlessStream> {
        let mut s = dial_stream_transport(&self.dns, &self.server, self.port, &self.transport, Duration::from_secs(10)).await?;
        s.write_all(&self.build_header(0x02, target)?).await?;
        s.flush().await?;
        Ok(VlessStream::new(s))
    }
}

pub struct VlessOutbound {
    name: String, params: VlessDialParams, udp: bool, history: DelayHistory,
}

impl VlessOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Result<Arc<Self>> {
        Self::from_config_with_concurrency(cfg, dns, true)
    }
    pub fn from_config_with_concurrency(cfg: &ProxyConfig, dns: Arc<DnsResolver>, tcp_concurrent: bool) -> Result<Arc<Self>> {
        let uuid_str = cfg.uuid.as_deref().unwrap_or("");
        let parsed = Uuid::parse_str(uuid_str.trim()).map_err(|e| anyhow!("invalid VLESS UUID '{uuid_str}': {e}"))?;
        if let Some(flow) = cfg.flow.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            bail!("VLESS proxy '{}' specifies unsupported flow '{flow}' (XTLS Vision is not supported)", cfg.name);
        }
        if cfg.extra.get("reality-opts").is_some_and(|v| !v.is_null()) {
            bail!("VLESS proxy '{}' uses reality-opts which is not supported", cfg.name);
        }
        let transport = StreamTransportOptions::from_proxy_with_concurrency(cfg, false, tcp_concurrent);
        transport.validate_network()?;
        Ok(Arc::new(Self {
            name: cfg.name.clone(),
            params: VlessDialParams { server: cfg.server.clone(), port: cfg.port, uuid: *parsed.as_bytes(), transport, dns },
            udp: cfg.udp.unwrap_or(true),
            history: DelayHistory::default(),
        }))
    }

    fn finish_tcp(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        let hdr = self.params.build_header(0x01, &meta.target_addr())?;
        Ok(DialedTcp { stream: Box::new(VlessStream::with_request_header(stream, hdr)), chain: vec![self.name.clone()], needs_handshake_on_first_write: true })
    }
}

#[async_trait]
impl OutboundHandler for VlessOutbound {
    fn name(&self) -> &str { &self.name }
    fn proto_type(&self) -> &str { "Vless" }
    fn support_udp(&self) -> bool { self.udp }
    fn delay_history(&self) -> Option<&DelayHistory> { Some(&self.history) }
    fn relay_endpoint(&self, _: &Metadata) -> Option<(String, u16)> { Some((self.params.server.clone(), self.params.port)) }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let p = &self.params;
        let s = dial_stream_transport(&p.dns, &p.server, p.port, &p.transport, Duration::from_secs(10)).await?;
        self.finish_tcp(s, meta)
    }
    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        let p = &self.params;
        let s = wrap_stream_transport(stream, &p.server, p.port, &p.transport, Duration::from_secs(10)).await?;
        self.finish_tcp(s, meta)
    }
    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        if !self.udp { bail!("UDP disabled on VLESS outbound '{}'", self.name); }
        let target = meta.target_addr();
        let init = self.params.open_udp_substream(&target).await?;
        let params = self.params.clone();
        let dialer = Box::new(move |t: TargetAddr| {
            let p = params.clone();
            Box::pin(async move { p.open_udp_substream(&t).await })
                as std::pin::Pin<Box<dyn std::future::Future<Output = Result<VlessStream>> + Send>>
        });
        Ok(DialedUdp::simple(Arc::new(PerTargetStreamUdpRelay::new_with_initial(dialer, target, init, true, u16::MAX as usize, "VLESS")), &self.name))
    }
}
