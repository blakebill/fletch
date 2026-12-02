use crate::common::{Metadata, TargetAddr};
use crate::dns::{create_udp_socket_for_ip, DnsResolver};
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
use crate::transport::tcp::dial_ips_tcp;
use crate::tunnel::Tunnel;
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use parking_lot::RwLock;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify};

pub struct DirectOutbound {
    name: String,
    dns: Arc<DnsResolver>,
    tcp_concurrent: bool,
    local_inbound_ports: Option<Arc<RwLock<HashSet<u16>>>>,
    history: DelayHistory,
}

impl DirectOutbound {
    pub fn new(name: &str, dns: Arc<DnsResolver>, tcp_concurrent: bool) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_string(),
            dns,
            tcp_concurrent,
            local_inbound_ports: None,
            history: DelayHistory::default(),
        })
    }

    pub fn with_local_ports(
        name: &str,
        dns: Arc<DnsResolver>,
        tcp_concurrent: bool,
        local_inbound_ports: Arc<RwLock<HashSet<u16>>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_string(),
            dns,
            tcp_concurrent,
            local_inbound_ports: Some(local_inbound_ports),
            history: DelayHistory::default(),
        })
    }

    fn check_not_self_loop(&self, ip: IpAddr, port: u16) -> Result<()> {
        if let Some(ref ports) = self.local_inbound_ports {
            if Tunnel::is_self_loop_ip(&ports.read(), ip, port) {
                bail!("refusing direct self-loop dial to local Fletch address {ip}:{port}");
            }
        }
        Ok(())
    }
}

#[inline]
fn is_transient_udp_err(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::ConnectionReset
        || matches!(err.raw_os_error(), Some(10040) | Some(10054))
}

struct DirectUdpRelay {
    sock_v4_phys: RwLock<Option<Arc<UdpSocket>>>,
    sock_v4_loop: RwLock<Option<Arc<UdpSocket>>>,
    sock_v6_phys: RwLock<Option<Arc<UdpSocket>>>,
    sock_v6_loop: RwLock<Option<Arc<UdpSocket>>>,
    sock_added: Notify,
    recv_scratch: Mutex<[Vec<u8>; 4]>,
    dns: Arc<DnsResolver>,
    local_inbound_ports: Option<Arc<RwLock<HashSet<u16>>>>,
}

impl DirectUdpRelay {
    fn get_or_open(
        slot: &RwLock<Option<Arc<UdpSocket>>>,
        is_v6: bool,
        is_loopback: bool,
        notify: &Notify,
    ) -> Result<Arc<UdpSocket>> {
        if let Some(s) = slot.read().as_ref() {
            return Ok(s.clone());
        }
        let mut guard = slot.write();
        if let Some(s) = guard.as_ref() {
            return Ok(s.clone());
        }
        let s = Arc::new(create_udp_socket_for_ip(is_v6, is_loopback)?);
        *guard = Some(s.clone());
        drop(guard);
        notify.notify_waiters();
        Ok(s)
    }

    fn get_or_open_v4(&self, is_loopback: bool) -> Result<Arc<UdpSocket>> {
        let slot = if is_loopback {
            &self.sock_v4_loop
        } else {
            &self.sock_v4_phys
        };
        Self::get_or_open(slot, false, is_loopback, &self.sock_added)
    }

    fn get_or_open_v6(&self, is_loopback: bool) -> Result<Arc<UdpSocket>> {
        let slot = if is_loopback {
            &self.sock_v6_loop
        } else {
            &self.sock_v6_phys
        };
        Self::get_or_open(slot, true, is_loopback, &self.sock_added)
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
        if let Some(ref ports) = self.local_inbound_ports {
            if Tunnel::is_self_loop_ip(&ports.read(), sa.ip(), sa.port()) {
                bail!("refusing direct UDP self-loop send to local Fletch address {sa}");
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
        let mut scratch = self.recv_scratch.lock().await;
        for b in scratch.iter_mut() {
            if b.len() < buf.len() {
                b.resize(buf.len(), 0);
            }
        }
        let [b0, b1, b2, b3] = &mut *scratch;
        let len = buf.len();

        async fn recv_opt(
            sock: &Option<Arc<UdpSocket>>,
            dst: &mut [u8],
        ) -> std::io::Result<(usize, SocketAddr)> {
            match sock {
                Some(s) => s.recv_from(dst).await,
                None => std::future::pending().await,
            }
        }

        loop {
            let notified = self.sock_added.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let s0 = self.sock_v4_phys.read().clone();
            let s1 = self.sock_v4_loop.read().clone();
            let s2 = self.sock_v6_phys.read().clone();
            let s3 = self.sock_v6_loop.read().clone();
            if s0.is_none() && s1.is_none() && s2.is_none() && s3.is_none() {
                notified.await;
                continue;
            }
            let res = tokio::select! {
                _ = &mut notified => continue,
                r = recv_opt(&s0, &mut b0[..len]) => (0usize, r),
                r = recv_opt(&s1, &mut b1[..len]) => (1usize, r),
                r = recv_opt(&s2, &mut b2[..len]) => (2usize, r),
                r = recv_opt(&s3, &mut b3[..len]) => (3usize, r),
            };
            match res {
                (idx, Ok((n, sa))) => {
                    let src_buf = match idx {
                        0 => &b0[..n],
                        1 => &b1[..n],
                        2 => &b2[..n],
                        _ => &b3[..n],
                    };
                    buf[..n].copy_from_slice(src_buf);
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
        let dial_host = if !meta.dst_host.is_empty() {
            meta.dst_host.as_str()
        } else if dst_ip.is_some() {
            ""
        } else {
            meta.effective_host()
        };
        let ips = if let Some(ip) = dst_ip {
            vec![ip]
        } else if let Ok(ip) = dial_host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
        {
            vec![ip]
        } else {
            self.dns.resolve_direct(dial_host).await?
        };
        let mut safe_ips = Vec::with_capacity(ips.len());
        for ip in ips {
            let ip = match ip {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
                v4 => v4,
            };
            if ip.is_multicast() || ip.is_unspecified() || self.dns.fakeip.is_fake_ip(ip) {
                continue;
            }
            self.check_not_self_loop(ip, meta.dst_port)?;
            safe_ips.push(ip);
        }
        if safe_ips.is_empty() {
            bail!("refusing direct TCP dial: no routable non-fake IP addresses");
        }
        let stream = dial_ips_tcp(
            &safe_ips,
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
            _ => (true, self.dns.is_ipv6()),
        };
        let mut sock_v4_phys = None;
        let mut sock_v4_loop = None;
        let mut sock_v6_phys = None;
        let mut sock_v6_loop = None;

        if need_v4 {
            let s = Arc::new(create_udp_socket_for_ip(false, is_loopback)?);
            if is_loopback {
                sock_v4_loop = Some(s);
            } else {
                sock_v4_phys = Some(s);
            }
        }
        if need_v6 {
            let s_opt = if !need_v4 {
                Some(Arc::new(create_udp_socket_for_ip(true, is_loopback)?))
            } else {
                create_udp_socket_for_ip(true, is_loopback).ok().map(Arc::new)
            };
            if is_loopback {
                sock_v6_loop = s_opt;
            } else {
                sock_v6_phys = s_opt;
            }
        }
        Ok(DialedUdp::simple(
            Arc::new(DirectUdpRelay {
                sock_v4_phys: RwLock::new(sock_v4_phys),
                sock_v4_loop: RwLock::new(sock_v4_loop),
                sock_v6_phys: RwLock::new(sock_v6_phys),
                sock_v6_loop: RwLock::new(sock_v6_loop),
                sock_added: Notify::new(),
                recv_scratch: Mutex::new([Vec::new(), Vec::new(), Vec::new(), Vec::new()]),
                dns: self.dns.clone(),
                local_inbound_ports: self.local_inbound_ports.clone(),
            }),
            &self.name,
        ))
    }
}

/// Typed marker error returned by active `REJECT` outbound on UDP so TUN stacks can immediately
/// inject `ICMP Destination Port Unreachable` (distinct from silent `REJECT-DROP`).
#[derive(Debug, Clone, Copy)]
pub struct UdpRejectedActive;

impl std::fmt::Display for UdpRejectedActive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UDP rejected by REJECT outbound")
    }
}

impl std::error::Error for UdpRejectedActive {}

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
        if self.name.eq_ignore_ascii_case("REJECT-DROP") {
            bail!("UDP silently dropped by REJECT-DROP outbound")
        }
        Err(anyhow::Error::new(UdpRejectedActive))
    }
}
