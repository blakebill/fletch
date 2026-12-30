use super::{prelude::*, FramedStreamUdpRelay, StreamStandby, UdpStreamCodec};
use {
    crate::transport::StreamTransportOptions,
    sha2::{Digest, Sha224},
};
pub struct TrojanOutbound {
    core: OutboundCore,
    pw_hash: [u8; 56],
    tr: StreamTransportOptions,
    dns: Arc<DnsResolver>,
    standby: Option<StreamStandby>,
}
impl TrojanOutbound {
    pub(crate) fn validate_config(cfg: &ProxyConfig, conc: bool) -> Result<StreamTransportOptions> {
        let tr =
            StreamTransportOptions::from_proxy_with_concurrency(cfg, cfg.tls.unwrap_or(true), conc);
        tr.validate_network()?;
        Ok(tr)
    }
    pub fn from_config_with_concurrency(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        conc: bool,
    ) -> Result<Arc<Self>> {
        let hex = hex::encode(Sha224::digest(
            cfg.password.as_deref().unwrap_or("").as_bytes(),
        ));
        let mut pw_hash = [0u8; 56];
        pw_hash.copy_from_slice(&hex.as_bytes()[..56]);
        let tr = Self::validate_config(cfg, conc)?;
        let core = OutboundCore::from_config(cfg, true);
        let standby = StreamStandby::for_proxy(cfg, &core, &tr, &dns);
        Ok(Arc::new(Self {
            core,
            pw_hash,
            tr,
            dns,
            standby,
        }))
    }
    fn build_hdr(&self, cmd: u8, target: &TargetAddr) -> Result<BytesMut> {
        let mut b = BytesMut::with_capacity(96);
        b.put_slice(&self.pw_hash);
        b.put_slice(b"\r\n");
        b.put_u8(cmd);
        target.write_socks5(&mut b)?;
        b.put_slice(b"\r\n");
        Ok(b)
    }
    fn finish_tcp(&self, s: BoxS, meta: &Metadata) -> Result<DialedTcp> {
        let hdr = self.build_hdr(1, &meta.target_addr())?;
        Ok(self.core.lazy_tcp(Box::new(LazyHeaderStream::new(
            s,
            hdr,
            RespHeaderMode::None,
        ))))
    }
    async fn dial_carrier(&self, replenish: bool) -> Result<BoxS> {
        match &self.standby {
            Some(sb) => sb.dial(replenish).await,
            None => self.core.dial_stream(&self.dns, &self.tr).await,
        }
    }
}
#[async_trait]
impl OutboundHandler for TrojanOutbound {
    impl_outbound_core!(relay core, "Trojan");
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        self.finish_tcp(self.dial_carrier(!super::is_delay_probe(meta)).await?, meta)
    }
    async fn dial_tcp_over(&self, s: BoxS, meta: &Metadata) -> Result<DialedTcp> {
        self.finish_tcp(self.core.wrap_stream(s, &self.tr).await?, meta)
    }
    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        self.core.require_udp("Trojan")?;
        let mut s = self.dial_carrier(true).await?;
        s.write_all(&self.build_hdr(3, &meta.target_addr())?)
            .await?;
        s.flush().await?;
        let relay = FramedStreamUdpRelay::spawn(s, UdpStreamCodec::Trojan);
        Ok(DialedUdp::simple(Arc::new(relay), &self.core.name))
    }
}
