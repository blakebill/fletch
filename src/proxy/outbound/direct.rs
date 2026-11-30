use crate::common::{Metadata, TargetAddr};
use crate::dns::{create_udp_socket_for_ip, DnsResolver};
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
use crate::transport::tcp::dial_direct_tcp;
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use parking_lot::RwLock;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Notify;

pub struct DirectOutbound {
    name: String,
    dns: Arc<DnsResolver>,
    tcp_concurrent: bool,
    history: DelayHistory,
}

impl DirectOutbound {
    pub fn new(name: &str, dns: Arc<DnsResolver>, tcp_concurrent: bool) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_string(),
            dns,
            tcp_concurrent,
            history: DelayHistory::default(),
        })
    }
}

struct DirectUdpRelay {
    sock_v4: RwLock<Option<Arc<UdpSocket>>>,
    sock_v6: RwLock<Option<Arc<UdpSocket>>>,
    sock_added: Notify,
    dns: Arc<DnsResolver>,
}

impl DirectUdpRelay {
    fn get_or_open_v4(&self, is_loopback: bool) -> Result<Arc<UdpSocket>> {
        if let Some(s) = self.sock_v4.read().as_ref() {
            return Ok(s.clone());
        }
        let mut guard = self.sock_v4.write();
        if let Some(s) = guard.as_ref() {
            return Ok(s.clone());
        }
        let s = Arc::new(create_udp_socket_for_ip(false, is_loopback)?);
        *guard = Some(s.clone());
        drop(guard);
        self.sock_added.notify_waiters();
        Ok(s)
    }

    fn get_or_open_v6(&self, is_loopback: bool) -> Result<Arc<UdpSocket>> {
        if let Some(s) = self.sock_v6.read().as_ref() {
            return Ok(s.clone());
        }
        let mut guard = self.sock_v6.write();
        if let Some(s) = guard.as_ref() {
            return Ok(s.clone());
        }
        let s = Arc::new(create_udp_socket_for_ip(true, is_loopback)?);
        *guard = Some(s.clone());
        drop(guard);
        self.sock_added.notify_waiters();
        Ok(s)
    }
}

#[async_trait]
impl PacketRelay for DirectUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let mut sa = match target {
            TargetAddr::Ip(sa) => *sa,
            TargetAddr::Domain(host, port) => {
                let ips = self.dns.resolve_direct(host).await?;
                let ip = *ips
                    .first()
                    .ok_or_else(|| anyhow!("no direct IP resolved for {host}"))?;
                SocketAddr::new(ip, *port)
            }
        };
        if let SocketAddr::V6(v6) = sa {
            if let Some(mapped_v4) = v6.ip().to_ipv4_mapped() {
                sa = SocketAddr::new(IpAddr::V4(mapped_v4), v6.port());
            }
        }
        match sa {
            SocketAddr::V4(v4) => {
                let ip = *v4.ip();
                if ip.is_multicast()
                    || ip.is_broadcast()
                    || ip.is_unspecified()
                    || self.dns.fakeip.is_fake_ip(IpAddr::V4(ip))
                {
                    bail!("refusing direct UDP send to unroutable/fake address {sa}");
                }
                let s4 = self.get_or_open_v4(ip.is_loopback())?;
                Ok(s4.send_to(data, sa).await?)
            }
            SocketAddr::V6(v6) => {
                let ip = *v6.ip();
                if ip.is_multicast()
                    || ip.is_unspecified()
                    || self.dns.fakeip.is_fake_ip(IpAddr::V6(ip))
                {
                    bail!("refusing direct UDP send to unroutable/fake address {sa}");
                }
                let s6 = self.get_or_open_v6(ip.is_loopback())?;
                Ok(s6.send_to(data, sa).await?)
            }
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        loop {
            let notified = self.sock_added.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let s4 = self.sock_v4.read().clone();
            let s6 = self.sock_v6.read().clone();
            match (s4, s6) {
                (Some(s4), None) => {
                    tokio::select! {
                        res = s4.recv_from(buf) => {
                            let (n, sa) = res?;
                            return Ok((n, TargetAddr::Ip(sa)));
                        }
                        _ = &mut notified => continue,
                    }
                }
                (None, Some(s6)) => {
                    tokio::select! {
                        res = s6.recv_from(buf) => {
                            let (n, sa) = res?;
                            return Ok((n, TargetAddr::Ip(sa)));
                        }
                        _ = &mut notified => continue,
                    }
                }
                (Some(s4), Some(s6)) => {
                    let mut b4 = vec![0u8; buf.len()];
                    let mut b6 = vec![0u8; buf.len()];
                    tokio::select! {
                        res = s4.recv_from(&mut b4) => {
                            let (n, sa) = res?;
                            buf[..n].copy_from_slice(&b4[..n]);
                            return Ok((n, TargetAddr::Ip(sa)));
                        }
                        res = s6.recv_from(&mut b6) => {
                            let (n, sa) = res?;
                            buf[..n].copy_from_slice(&b6[..n]);
                            return Ok((n, TargetAddr::Ip(sa)));
                        }
                    }
                }
                (None, None) => bail!("no direct UDP socket available"),
            }
        }
    }
}

#[async_trait]
impl OutboundHandler for DirectOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "Direct"
    }

    fn support_udp(&self) -> bool {
        true
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let dst_ip = if meta.is_fake_ip { None } else { meta.dst_ip };
        if let Some(ip) = dst_ip {
            if ip.is_multicast() || ip.is_unspecified() || self.dns.fakeip.is_fake_ip(ip) {
                bail!("refusing direct TCP dial to unroutable/fake IP {ip}");
            }
        }
        let dial_host = if !meta.dst_host.is_empty() {
            meta.dst_host.as_str()
        } else if dst_ip.is_some() {
            ""
        } else {
            meta.effective_host()
        };
        let stream = dial_direct_tcp(
            &self.dns,
            dial_host,
            dst_ip,
            meta.dst_port,
            self.tcp_concurrent,
            Duration::from_secs(8),
        )
        .await?;
        Ok(DialedTcp::simple(Box::new(stream), &self.name))
    }

    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        let is_loopback = !meta.is_fake_ip && meta.dst_ip.map(|ip| ip.is_loopback()).unwrap_or(false);
        let (need_v4, need_v6) = match (meta.is_fake_ip, meta.dst_ip) {
            (false, Some(IpAddr::V4(_))) => (true, false),
            (false, Some(IpAddr::V6(v6))) if v6.to_ipv4_mapped().is_none() => (false, true),
            _ => (true, self.dns.ipv6),
        };
        let sock_v4 = if need_v4 {
            Some(Arc::new(create_udp_socket_for_ip(false, is_loopback)?))
        } else {
            None
        };
        let sock_v6 = if need_v6 {
            if !need_v4 {
                Some(Arc::new(create_udp_socket_for_ip(true, is_loopback)?))
            } else {
                create_udp_socket_for_ip(true, is_loopback).ok().map(Arc::new)
            }
        } else {
            None
        };
        Ok(DialedUdp::simple(
            Arc::new(DirectUdpRelay {
                sock_v4: RwLock::new(sock_v4),
                sock_v6: RwLock::new(sock_v6),
                sock_added: Notify::new(),
                dns: self.dns.clone(),
            }),
            &self.name,
        ))
    }
}

pub struct RejectOutbound {
    name: String,
    history: DelayHistory,
}

impl RejectOutbound {
    pub fn new(name: &str) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_string(),
            history: DelayHistory::default(),
        })
    }
}

#[async_trait]
impl OutboundHandler for RejectOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "Reject"
    }

    fn support_udp(&self) -> bool {
        false
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    async fn dial_tcp(&self, _meta: &Metadata) -> Result<DialedTcp> {
        bail!("connection rejected by REJECT outbound")
    }

    async fn dial_udp(&self, _meta: &Metadata) -> Result<DialedUdp> {
        bail!("UDP rejected by REJECT outbound")
    }
}
