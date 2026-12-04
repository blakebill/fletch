use super::is_transient_udp_err;
use crate::{
    common::{Metadata, TargetAddr}, dns::{create_udp_socket_for_ip, DnsResolver},
    proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay},
    transport::tcp::{dial_ips_tcp, parse_ip_literal}, tunnel::Tunnel,
};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use parking_lot::RwLock;
use std::{collections::HashSet, net::{IpAddr, SocketAddr}, sync::{atomic::{AtomicU64, Ordering}, Arc}, time::Duration};
use tokio::{net::UdpSocket, sync::{Mutex, Notify}};

pub struct DirectOutbound {
    name: String, dns: Arc<DnsResolver>, tcp_concurrent: bool,
    local_inbound_ports: Option<Arc<RwLock<HashSet<u16>>>>, history: DelayHistory,
}
impl DirectOutbound {
    pub fn new(name: &str, dns: Arc<DnsResolver>, tcp_concurrent: bool) -> Arc<Self> {
        Arc::new(Self { name: name.into(), dns, tcp_concurrent, local_inbound_ports: None, history: DelayHistory::default() })
    }
    pub fn with_local_ports(name: &str, dns: Arc<DnsResolver>, tcp_concurrent: bool, ports: Arc<RwLock<HashSet<u16>>>) -> Arc<Self> {
        Arc::new(Self { name: name.into(), dns, tcp_concurrent, local_inbound_ports: Some(ports), history: DelayHistory::default() })
    }
}

struct DirectUdpRelay {
    socks: [RwLock<Option<Arc<UdpSocket>>>; 4],
    egress_gen: AtomicU64,
    sock_added: Notify,
    recv_scratch: Mutex<[Vec<u8>; 4]>,
    dns: Arc<DnsResolver>,
    local_inbound_ports: Option<Arc<RwLock<HashSet<u16>>>>,
}
impl DirectUdpRelay {
    fn get_or_open(&self, is_v6: bool, is_loop: bool) -> Result<Arc<UdpSocket>> {
        let cur = crate::dns::current_egress_generation();
        if !is_loop && self.egress_gen.load(Ordering::Acquire) != cur && self.egress_gen.swap(cur, Ordering::AcqRel) != cur {
            (*self.socks[0].write(), *self.socks[2].write()) = (None, None);
        }
        let slot = &self.socks[(is_v6 as usize) * 2 + (is_loop as usize)];
        if let Some(s) = slot.read().as_ref() { return Ok(s.clone()); }
        let mut g = slot.write();
        if let Some(s) = g.as_ref() { return Ok(s.clone()); }
        let s = Arc::new(create_udp_socket_for_ip(is_v6, is_loop)?);
        *g = Some(s.clone());
        drop(g);
        self.sock_added.notify_waiters();
        Ok(s)
    }
}

#[async_trait]
impl PacketRelay for DirectUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let mut sa = match target {
            TargetAddr::Ip(sa) => *sa,
            TargetAddr::Domain(h, p) => SocketAddr::new(*self.dns.resolve_direct(h).await?.first().ok_or_else(|| anyhow!("no direct IP for {h}"))?, *p),
        };
        if let SocketAddr::V6(v6) = sa {
            if let Some(v4) = v6.ip().to_ipv4_mapped() { sa = SocketAddr::new(IpAddr::V4(v4), v6.port()); }
        }
        if self.local_inbound_ports.as_ref().is_some_and(|p| Tunnel::is_self_loop_ip(&p.read(), sa.ip(), sa.port())) {
            bail!("refusing direct UDP self-loop send to {sa}");
        }
        let ip = sa.ip();
        if ip.is_multicast() || ip.is_unspecified() || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast()) || self.dns.fakeip.is_fake_ip(ip) {
            bail!("refusing direct UDP send to unroutable/fake address {sa}");
        }
        Ok(self.get_or_open(sa.is_ipv6(), ip.is_loopback())?.send_to(data, sa).await?)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut scratch = self.recv_scratch.lock().await;
        for b in scratch.iter_mut() { if b.len() < buf.len() { b.resize(buf.len(), 0); } }
        let ([b0, b1, b2, b3], len) = (&mut *scratch, buf.len());
        async fn recv_opt(s: &Option<Arc<UdpSocket>>, dst: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
            match s { Some(sock) => sock.recv_from(dst).await, None => std::future::pending().await }
        }
        loop {
            let notified = self.sock_added.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let s: [Option<Arc<UdpSocket>>; 4] = std::array::from_fn(|i| self.socks[i].read().clone());
            if s.iter().all(Option::is_none) { notified.await; continue; }
            let res = tokio::select! {
                _ = &mut notified => continue,
                r = recv_opt(&s[0], &mut b0[..len]) => (0usize, r),
                r = recv_opt(&s[1], &mut b1[..len]) => (1usize, r),
                r = recv_opt(&s[2], &mut b2[..len]) => (2usize, r),
                r = recv_opt(&s[3], &mut b3[..len]) => (3usize, r),
            };
            match res {
                (idx, Ok((n, sa))) => {
                    buf[..n].copy_from_slice([&b0[..n], &b1[..n], &b2[..n], &b3[..n]][idx]);
                    return Ok((n, TargetAddr::Ip(sa)));
                }
                (_, Err(e)) if is_transient_udp_err(&e) => continue,
                (_, Err(e)) => return Err(e.into()),
            }
        }
    }
}

#[async_trait]
impl OutboundHandler for DirectOutbound {
    fn name(&self) -> &str { &self.name }
    fn proto_type(&self) -> &str { "Direct" }
    fn support_udp(&self) -> bool { true }
    fn delay_history(&self) -> Option<&DelayHistory> { Some(&self.history) }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let dst_ip = (!meta.is_fake_ip).then_some(meta.dst_ip).flatten();
        let host = if !meta.dst_host.is_empty() { meta.dst_host.as_str() } else if dst_ip.is_some() { "" } else { meta.effective_host() };
        let ips = match dst_ip.or_else(|| parse_ip_literal(host)) { Some(ip) => vec![ip], None => self.dns.resolve_direct(host).await? };
        let mut safe = Vec::with_capacity(ips.len());
        for ip in ips {
            let ip = match ip { IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4), v4 => v4 };
            if ip.is_multicast() || ip.is_unspecified() || self.dns.fakeip.is_fake_ip(ip) { continue; }
            if self.local_inbound_ports.as_ref().is_some_and(|p| Tunnel::is_self_loop_ip(&p.read(), ip, meta.dst_port)) {
                bail!("refusing direct self-loop dial to {ip}:{}", meta.dst_port);
            }
            safe.push(ip);
        }
        if safe.is_empty() { bail!("refusing direct TCP dial: no routable non-fake IP addresses"); }
        Ok(DialedTcp::simple(Box::new(dial_ips_tcp(&safe, meta.dst_port, self.tcp_concurrent, Duration::from_secs(8)).await?), &self.name))
    }
    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        let is_loop = !meta.is_fake_ip && meta.dst_ip.is_some_and(|ip| ip.is_loopback());
        let (need_v4, need_v6) = match (meta.is_fake_ip, meta.dst_ip) {
            (false, Some(IpAddr::V4(_))) => (true, false),
            (false, Some(IpAddr::V6(v6))) if v6.to_ipv4_mapped().is_none() => (false, true),
            _ => (true, self.dns.is_ipv6()),
        };
        let egress_gen = AtomicU64::new(crate::dns::current_egress_generation());
        let mut socks: [Option<Arc<UdpSocket>>; 4] = [None, None, None, None];
        if need_v4 { socks[is_loop as usize] = Some(Arc::new(create_udp_socket_for_ip(false, is_loop)?)); }
        if need_v6 {
            socks[2 + (is_loop as usize)] = if !need_v4 { Some(Arc::new(create_udp_socket_for_ip(true, is_loop)?)) }
            else { create_udp_socket_for_ip(true, is_loop).ok().map(Arc::new) };
        }
        Ok(DialedUdp::simple(Arc::new(DirectUdpRelay {
            socks: socks.map(RwLock::new), egress_gen, sock_added: Notify::new(),
            recv_scratch: Mutex::new([Vec::new(), Vec::new(), Vec::new(), Vec::new()]),
            dns: self.dns.clone(), local_inbound_ports: self.local_inbound_ports.clone(),
        }), &self.name))
    }
}

#[derive(Debug, Clone, Copy)]
pub struct UdpRejectedActive;
impl std::fmt::Display for UdpRejectedActive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("UDP rejected by REJECT outbound") }
}
impl std::error::Error for UdpRejectedActive {}

pub struct RejectOutbound { name: String, history: DelayHistory }
impl RejectOutbound {
    pub fn new(name: &str) -> Arc<Self> { Arc::new(Self { name: name.into(), history: DelayHistory::default() }) }
}
#[async_trait]
impl OutboundHandler for RejectOutbound {
    fn name(&self) -> &str { &self.name }
    fn proto_type(&self) -> &str { "Reject" }
    fn support_udp(&self) -> bool { false }
    fn delay_history(&self) -> Option<&DelayHistory> { Some(&self.history) }
    async fn dial_tcp(&self, _: &Metadata) -> Result<DialedTcp> { bail!("connection rejected by REJECT outbound") }
    async fn dial_udp(&self, _: &Metadata) -> Result<DialedUdp> {
        if self.name.eq_ignore_ascii_case("REJECT-DROP") { bail!("UDP silently dropped by REJECT-DROP outbound") }
        Err(anyhow::Error::new(UdpRejectedActive))
    }
}
