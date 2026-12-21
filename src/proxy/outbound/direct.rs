use super::prelude::*;
use crate::{
    dns::create_udp_socket_for_ip as mk_udp,
    geodata::fgd::normalize_ip,
    proxy::TrySendUdp,
    transport::{dial_ips_tcp, parse_ip_literal},
    tunnel::Tunnel,
};
use tokio::{net::UdpSocket, sync::Notify};
use {
    parking_lot::RwLock,
    std::{
        collections::HashSet,
        net::IpAddr,
        sync::atomic::{AtomicU64, Ordering},
    },
};
type PortSet = Option<Arc<RwLock<HashSet<u16>>>>;
fn is_unroutable(
    dns: &DnsResolver,
    dns_view: Option<&crate::dns::DnsConfigView>,
    ip: IpAddr,
    bc: bool,
) -> bool {
    ip.is_multicast()
        || ip.is_unspecified()
        || dns_view.map_or_else(|| dns.fakeip.is_fake_ip(ip), |v| v.is_fake_ip(ip))
        || (bc && matches!(ip, IpAddr::V4(v) if v.is_broadcast()))
}
fn is_private_or_local(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            let s0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s0 & 0xfe00) == 0xfc00
                || (s0 & 0xffc0) == 0xfe80
        }
    }
}
fn is_self_loop(p: &PortSet, ip: IpAddr, port: u16) -> bool {
    p.as_ref()
        .is_some_and(|s| Tunnel::is_self_loop_ip(&s.read(), ip, port))
}
pub struct DirectOutbound {
    core: Arc<OutboundCore>,
    dns: Arc<DnsResolver>,
    dns_view: Option<Arc<crate::dns::DnsConfigView>>,
    rule_sets: Option<Arc<dyn crate::rules::RuleSetLookup>>,
    tcp_conc: bool,
    local_ports: PortSet,
}
impl DirectOutbound {
    pub fn new(n: &str, dns: Arc<DnsResolver>, c: bool) -> Arc<Self> {
        Self::with_context(n, dns, c, None, None, None)
    }
    pub fn with_local_ports(
        n: &str,
        dns: Arc<DnsResolver>,
        c: bool,
        p: Arc<RwLock<HashSet<u16>>>,
    ) -> Arc<Self> {
        Self::with_context(n, dns, c, Some(p), None, None)
    }
    pub(crate) fn with_context(
        n: &str,
        dns: Arc<DnsResolver>,
        c: bool,
        local_ports: PortSet,
        dns_view: Option<Arc<crate::dns::DnsConfigView>>,
        rule_sets: Option<Arc<dyn crate::rules::RuleSetLookup>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            core: Arc::new(OutboundCore::local(n, true)),
            dns,
            dns_view,
            rule_sets,
            tcp_conc: c,
            local_ports,
        })
    }
}
struct DirectUdpRelay {
    socks: [RwLock<Option<Arc<UdpSocket>>>; 4],
    egress_gen: AtomicU64,
    sock_added: Notify,
    dns: Arc<DnsResolver>,
    dns_view: Option<Arc<crate::dns::DnsConfigView>>,
    rule_sets: Option<Arc<dyn crate::rules::RuleSetLookup>>,
    local_ports: PortSet,
    block_private: bool,
}
impl DirectUdpRelay {
    fn get_or_open(&self, v6: bool, lp: bool) -> Result<Arc<UdpSocket>> {
        let cur = crate::dns::current_egress_generation();
        if !lp
            && self.egress_gen.load(Ordering::Acquire) != cur
            && self.egress_gen.swap(cur, Ordering::AcqRel) != cur
        {
            (*self.socks[0].write(), *self.socks[2].write()) = (None, None);
        }
        let slot = &self.socks[(v6 as usize) * 2 + lp as usize];
        if let Some(s) = slot.read().as_ref() {
            return Ok(s.clone());
        }
        let mut g = slot.write();
        if let Some(s) = g.as_ref() {
            return Ok(s.clone());
        }
        let s = Arc::new(mk_udp(v6, lp)?);
        *g = Some(s.clone());
        drop(g);
        self.sock_added.notify_waiters();
        Ok(s)
    }
    fn validate_udp_dst(&self, sa: SocketAddr) -> Result<()> {
        if is_self_loop(&self.local_ports, sa.ip(), sa.port()) {
            bail!("direct UDP self-loop {sa}");
        }
        if self.block_private && is_private_or_local(sa.ip()) {
            bail!("blocked private/local UDP egress to {sa}");
        }
        if is_unroutable(&self.dns, self.dns_view.as_deref(), sa.ip(), true) {
            bail!("direct UDP unroutable/fake {sa}");
        }
        Ok(())
    }
}
#[async_trait]
impl PacketRelay for DirectUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let sa = match target {
            TargetAddr::Ip(sa) => SocketAddr::new(normalize_ip(sa.ip()), sa.port()),
            TargetAddr::Domain(h, p) => {
                let ips = if let Some(ref view) = self.dns_view {
                    self.dns
                        .resolve_direct_with_view(view, self.rule_sets.as_deref(), h)
                        .await?
                } else {
                    self.dns.resolve_direct(h).await?
                };
                SocketAddr::new(
                    normalize_ip(*ips.first().ok_or_else(|| anyhow!("no direct IP for {h}"))?),
                    *p,
                )
            }
        };
        self.validate_udp_dst(sa)?;
        Ok(self
            .get_or_open(sa.is_ipv6(), sa.ip().is_loopback())?
            .send_to(data, sa)
            .await?)
    }
    fn try_send_to(&self, data: &[u8], target: &TargetAddr) -> TrySendUdp {
        let cur = crate::dns::current_egress_generation();
        let (sa, sock) = match target {
            TargetAddr::Ip(sa) => {
                let sa = SocketAddr::new(normalize_ip(sa.ip()), sa.port());
                let lp = sa.ip().is_loopback();
                if !lp && self.egress_gen.load(Ordering::Acquire) != cur {
                    return TrySendUdp::NeedAsync;
                }
                let Some(sock) = self.socks[(sa.is_ipv6() as usize) * 2 + lp as usize]
                    .read()
                    .clone()
                else {
                    return TrySendUdp::NeedAsync;
                };
                (sa, sock)
            }
            TargetAddr::Domain(h, p) => {
                let Some(ips) = (match self.dns_view.as_ref() {
                    Some(view) => self.dns.try_resolve_direct_cached_with_view(view, h),
                    None => self.dns.try_resolve_direct_cached(h),
                }) else {
                    return TrySendUdp::NeedAsync;
                };
                let mut hit = None;
                for ip in ips.into_iter().map(normalize_ip) {
                    let lp = ip.is_loopback();
                    if !lp && self.egress_gen.load(Ordering::Acquire) != cur {
                        continue;
                    }
                    if let Some(sock) = self.socks[(ip.is_ipv6() as usize) * 2 + lp as usize]
                        .read()
                        .clone()
                    {
                        hit = Some((SocketAddr::new(ip, *p), sock));
                        break;
                    }
                }
                let Some(pair) = hit else {
                    return TrySendUdp::NeedAsync;
                };
                pair
            }
        };
        if let Err(e) = self.validate_udp_dst(sa) {
            return TrySendUdp::Sent(Err(e));
        }
        match sock.try_send_to(data, sa) {
            Ok(n) => TrySendUdp::Sent(Ok(n)),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => TrySendUdp::NeedAsync,
            Err(e) => TrySendUdp::Sent(Err(e.into())),
        }
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        async fn rdy(s: &Option<Arc<UdpSocket>>) -> IoRes<()> {
            match s {
                Some(sk) => sk.readable().await,
                None => std::future::pending().await,
            }
        }
        loop {
            let ntf = self.sock_added.notified();
            tokio::pin!(ntf);
            ntf.as_mut().enable();
            let s: [Option<Arc<UdpSocket>>; 4] =
                std::array::from_fn(|i| self.socks[i].read().clone());
            if s.iter().all(Option::is_none) {
                ntf.await;
                continue;
            }
            let (i, r) = tokio::select! { _ = &mut ntf => continue,
            r = rdy(&s[0]) => (0, r), r = rdy(&s[1]) => (1, r), r = rdy(&s[2]) => (2, r), r = rdy(&s[3]) => (3, r) };
            match r.and_then(|()| s[i].as_ref().unwrap().try_recv_from(buf)) {
                Ok((n, sa)) => return Ok((n, TargetAddr::Ip(sa))),
                Err(e) if is_transient_udp_err(&e) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
}
#[async_trait]
impl OutboundHandler for DirectOutbound {
    impl_outbound_core!(core, "Direct");
    fn bind_routing_snapshot(
        &self,
        dns_view: &Arc<crate::dns::DnsConfigView>,
        local_ports: &Arc<RwLock<HashSet<u16>>>,
        rule_sets: &Option<Arc<dyn crate::rules::RuleSetLookup>>,
    ) -> Option<Arc<dyn OutboundHandler>> {
        Some(Arc::new(Self {
            core: self.core.clone(),
            dns: self.dns.clone(),
            dns_view: Some(dns_view.clone()),
            rule_sets: rule_sets.clone(),
            tcp_conc: self.tcp_conc,
            local_ports: Some(local_ports.clone()),
        }))
    }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let dst_ip = (!meta.is_fake_ip).then_some(meta.dst_ip).flatten();
        let host = if !meta.dst_host.is_empty() {
            &meta.dst_host
        } else if dst_ip.is_some() {
            ""
        } else {
            meta.effective_host()
        };
        let ips = if let Some(ip) = dst_ip.or_else(|| parse_ip_literal(host)) {
            vec![ip]
        } else if let Some(ref view) = self.dns_view {
            self.dns
                .resolve_direct_with_view(view, self.rule_sets.as_deref(), host)
                .await?
        } else {
            self.dns.resolve_direct(host).await?
        };
        let mut safe = Vec::with_capacity(ips.len());
        for ip in ips
            .into_iter()
            .map(normalize_ip)
            .filter(|&ip| !is_unroutable(&self.dns, self.dns_view.as_deref(), ip, false))
        {
            if is_self_loop(&self.local_ports, ip, meta.dst_port) {
                bail!("direct self-loop {ip}:{}", meta.dst_port);
            }
            if meta.block_private_egress && is_private_or_local(ip) {
                bail!("blocked private/local egress to {ip}:{}", meta.dst_port);
            }
            safe.push(ip);
        }
        if safe.is_empty() {
            bail!("direct TCP: no routable IPs");
        }
        Ok(DialedTcp::simple(
            Box::new(dial_ips_tcp(&safe, meta.dst_port, self.tcp_conc, secs(8)).await?),
            &self.core.name,
        ))
    }
    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        let lp = !meta.is_fake_ip && meta.dst_ip.is_some_and(|ip| ip.is_loopback());
        let (v4, v6) = match (meta.is_fake_ip, meta.dst_ip) {
            (false, Some(IpAddr::V4(_))) => (true, false),
            (false, Some(IpAddr::V6(v))) if v.to_ipv4_mapped().is_none() => (false, true),
            _ => (
                true,
                self.dns_view
                    .as_ref()
                    .map_or_else(|| self.dns.is_ipv6(), |v| v.ipv6),
            ),
        };
        let mut socks: [Option<Arc<UdpSocket>>; 4] = Default::default();
        if v4 {
            socks[lp as usize] = Some(Arc::new(mk_udp(false, lp)?));
        }
        if v6 {
            let s = mk_udp(true, lp).map(Arc::new);
            socks[2 + lp as usize] = if !v4 { Some(s?) } else { s.ok() };
        }
        let r = DirectUdpRelay {
            socks: socks.map(RwLock::new),
            egress_gen: AtomicU64::new(crate::dns::current_egress_generation()),
            sock_added: Notify::new(),
            dns: self.dns.clone(),
            dns_view: self.dns_view.clone(),
            rule_sets: self.rule_sets.clone(),
            local_ports: self.local_ports.clone(),
            block_private: meta.block_private_egress,
        };
        Ok(DialedUdp::simple(Arc::new(r), &self.core.name))
    }
}
#[derive(Debug, Clone, Copy)]
pub struct UdpRejectedActive;
impl std::fmt::Display for UdpRejectedActive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UDP rejected by REJECT outbound")
    }
}
impl std::error::Error for UdpRejectedActive {}
pub struct RejectOutbound {
    core: OutboundCore,
}
impl RejectOutbound {
    pub fn new(name: &str) -> Arc<Self> {
        Arc::new(Self {
            core: OutboundCore::local(name, false),
        })
    }
}
#[async_trait]
impl OutboundHandler for RejectOutbound {
    impl_outbound_core!(core, "Reject");
    async fn dial_tcp(&self, _: &Metadata) -> Result<DialedTcp> {
        bail!("connection rejected by REJECT outbound")
    }
    async fn dial_udp(&self, _: &Metadata) -> Result<DialedUdp> {
        if self.core.name.eq_ignore_ascii_case("REJECT-DROP") {
            bail!("UDP dropped by REJECT-DROP")
        }
        Err(anyhow::Error::new(UdpRejectedActive))
    }
}
pub struct MissingOutbound {
    core: OutboundCore,
    reason: String,
}
impl MissingOutbound {
    pub fn new(name: &str, reason: String) -> Arc<Self> {
        Arc::new(Self {
            core: OutboundCore::local(name, false),
            reason,
        })
    }
    pub fn not_found(name: &str) -> Arc<Self> {
        Self::new(name, format!("outbound proxy '{name}' not found"))
    }
    pub fn empty_group(group: &str) -> Arc<Self> {
        Self::new(
            group,
            format!("proxy group '{group}' has no available proxies"),
        )
    }
}
#[async_trait]
impl OutboundHandler for MissingOutbound {
    impl_outbound_core!(core, "Missing");
    async fn dial_tcp(&self, _: &Metadata) -> Result<DialedTcp> {
        bail!("{}", self.reason)
    }
    async fn dial_tcp_over(&self, _: BoxS, _: &Metadata) -> Result<DialedTcp> {
        bail!("{}", self.reason)
    }
    async fn dial_udp(&self, _: &Metadata) -> Result<DialedUdp> {
        bail!("{}", self.reason)
    }
}
