//! Physical egress configuration, generation tracking, and outbound socket binding.
//!
//! `EgressContext` encapsulates interface selection, Linux `SO_MARK` / `SO_BINDTODEVICE`,
//! TCP keepalive defaults, TUN active flags, and egress generation epochs so each `Tunnel`
//! and `DnsResolver` can carry an explicit `Arc<EgressContext>` instead of reaching into
//! DNS-module globals.
//!
//! - `EgressContext::global()` wraps the process-wide default statics directly (zero
//!   dual-copy drift with legacy callers and Windows `win_route` updates).
//! - `EgressContext::new_isolated()` creates a fully independent per-instance context
//!   for multi-`Tunnel` isolation within the same process, while still observing global
//!   `bump_egress_generation()` network-switch invalidations.

use crate::common::stream as cs;
#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::{anyhow, bail, Result};
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use socket2::{Domain, Protocol, Socket, Type};
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use std::{
    net::{
        IpAddr::{V4, V6},
        Ipv4Addr, Ipv6Addr, SocketAddr,
    },
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::*},
        Arc, OnceLock,
    },
    time::Duration,
};
use tokio::{
    net::{TcpStream, UdpSocket},
    time::timeout,
};

pub static EGRESS_IPV4_IF_INDEX: AtomicU32 = AtomicU32::new(0);
pub static EGRESS_IPV6_IF_INDEX: AtomicU32 = AtomicU32::new(0);
pub static ROUTING_MARK: AtomicU32 = AtomicU32::new(0);
pub static TUN_IPV4_ACTIVE: AtomicBool = AtomicBool::new(false);
pub static TUN_IPV6_ACTIVE: AtomicBool = AtomicBool::new(false);
pub static TUN_AUTO_DETECT_INTERFACE: AtomicBool = AtomicBool::new(true);
pub static LINUX_TUN_ACTIVE: AtomicBool = AtomicBool::new(false);
pub static EGRESS_GENERATION: AtomicU64 = AtomicU64::new(1);
static GLOBAL_NET_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Consistent point-in-time snapshot of co-varying egress socket options and generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressOptionsSnapshot {
    pub routing_mark: u32,
    pub iface: Option<Arc<str>>,
    pub generation: u64,
}

impl EgressOptionsSnapshot {
    #[inline]
    pub fn iface_str(&self) -> &str {
        self.iface.as_deref().unwrap_or("")
    }
}

struct LinuxEgressState {
    mark: u32,
    iface: Option<Arc<str>>,
    gen: u64,
}

struct EgressOptsCell {
    state: ArcSwap<LinuxEgressState>,
    write_mu: Mutex<()>,
}

impl EgressOptsCell {
    fn new(mark: u32, gen: u64) -> Self {
        Self {
            state: ArcSwap::from_pointee(LinuxEgressState {
                mark,
                iface: None,
                gen,
            }),
            write_mu: Mutex::new(()),
        }
    }
}

enum EgressBacking {
    ProcessGlobal(EgressOptsCell),
    Isolated {
        opts: EgressOptsCell,
        ipv4_if_index: AtomicU32,
        ipv6_if_index: AtomicU32,
        tun_ipv4_active: AtomicBool,
        tun_ipv6_active: AtomicBool,
        tun_auto_detect_interface: AtomicBool,
        linux_tun_active: AtomicBool,
        ka_idle: AtomicU64,
        ka_iv: AtomicU64,
    },
}

pub struct EgressContext(EgressBacking);

impl EgressContext {
    pub fn global() -> &'static Arc<Self> {
        static GLOBAL: OnceLock<Arc<EgressContext>> = OnceLock::new();
        GLOBAL.get_or_init(|| {
            Arc::new(Self(EgressBacking::ProcessGlobal(EgressOptsCell::new(
                ROUTING_MARK.load(Acquire),
                EGRESS_GENERATION.load(Acquire),
            ))))
        })
    }

    pub fn new_isolated() -> Arc<Self> {
        Arc::new(Self(EgressBacking::Isolated {
            opts: EgressOptsCell::new(0, 1),
            ipv4_if_index: AtomicU32::new(0),
            ipv6_if_index: AtomicU32::new(0),
            tun_ipv4_active: AtomicBool::new(false),
            tun_ipv6_active: AtomicBool::new(false),
            tun_auto_detect_interface: AtomicBool::new(true),
            linux_tun_active: AtomicBool::new(false),
            ka_idle: AtomicU64::new(15),
            ka_iv: AtomicU64::new(15),
        }))
    }

    #[inline]
    fn opts(&self) -> &EgressOptsCell {
        match &self.0 {
            EgressBacking::ProcessGlobal(opts) => opts,
            EgressBacking::Isolated { opts, .. } => opts,
        }
    }

    #[inline]
    pub fn is_isolated(&self) -> bool {
        matches!(self.0, EgressBacking::Isolated { .. })
    }

    #[inline]
    pub fn snapshot(&self) -> EgressOptionsSnapshot {
        let s = self.opts().state.load();
        let generation = if self.is_isolated() {
            s.gen.wrapping_add(GLOBAL_NET_EPOCH.load(Acquire))
        } else {
            s.gen
        };
        EgressOptionsSnapshot {
            routing_mark: s.mark,
            iface: s.iface.clone(),
            generation,
        }
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        let g = self.opts().state.load().gen;
        if self.is_isolated() {
            g.wrapping_add(GLOBAL_NET_EPOCH.load(Acquire))
        } else {
            g
        }
    }

    pub fn bump_generation(&self) {
        let cell = self.opts();
        let _g = cell.write_mu.lock();
        let cur = cell.state.load();
        let next_gen = cur.gen.wrapping_add(1);
        cell.state.store(Arc::new(LinuxEgressState {
            mark: cur.mark,
            iface: cur.iface.clone(),
            gen: next_gen,
        }));
        if !self.is_isolated() {
            EGRESS_GENERATION.store(next_gen, Release);
            GLOBAL_NET_EPOCH.fetch_add(1, AcqRel);
        }
    }

    #[inline]
    pub fn routing_mark(&self) -> u32 {
        self.opts().state.load().mark
    }

    pub fn current_iface(&self) -> Option<String> {
        self.opts().state.load().iface.as_deref().map(str::to_owned)
    }

    pub fn set_linux_options(&self, mark: u32, iface: &str) {
        let trimmed = iface.trim();
        let cell = self.opts();
        let _g = cell.write_mu.lock();
        let cur = cell.state.load();
        if cur.mark == mark && cur.iface.as_deref().unwrap_or("") == trimmed {
            return;
        }
        let next_iface: Option<Arc<str>> = (!trimmed.is_empty()).then(|| Arc::from(trimmed));
        let next_gen = cur.gen.wrapping_add(1);
        cell.state.store(Arc::new(LinuxEgressState {
            mark,
            iface: next_iface,
            gen: next_gen,
        }));
        if !self.is_isolated() {
            ROUTING_MARK.store(mark, Release);
            EGRESS_GENERATION.store(next_gen, Release);
        }
    }

    #[inline]
    pub fn set_linux_tun_active(&self, active: bool) {
        match &self.0 {
            EgressBacking::ProcessGlobal(_) => LINUX_TUN_ACTIVE.store(active, Relaxed),
            EgressBacking::Isolated {
                linux_tun_active, ..
            } => linux_tun_active.store(active, Relaxed),
        }
    }

    #[inline]
    pub fn linux_tun_active(&self) -> bool {
        match &self.0 {
            EgressBacking::ProcessGlobal(_) => LINUX_TUN_ACTIVE.load(Relaxed),
            EgressBacking::Isolated {
                linux_tun_active, ..
            } => linux_tun_active.load(Relaxed),
        }
    }

    #[inline]
    pub fn set_tcp_keepalive(&self, idle: u64, iv: u64) {
        match &self.0 {
            EgressBacking::ProcessGlobal(_) => cs::set_tcp_keepalive_config(idle, iv),
            EgressBacking::Isolated { ka_idle, ka_iv, .. } => {
                ka_idle.store(idle, Relaxed);
                ka_iv.store(iv, Relaxed);
            }
        }
    }

    #[inline]
    pub fn tcp_keepalive(&self) -> (u64, u64) {
        match &self.0 {
            EgressBacking::ProcessGlobal(_) => cs::tcp_keepalive_config(),
            EgressBacking::Isolated { ka_idle, ka_iv, .. } => {
                (ka_idle.load(Relaxed), ka_iv.load(Relaxed))
            }
        }
    }

    #[inline]
    fn if_indices(&self) -> (u32, u32) {
        match &self.0 {
            EgressBacking::ProcessGlobal(_) => (
                EGRESS_IPV4_IF_INDEX.load(Relaxed),
                EGRESS_IPV6_IF_INDEX.load(Relaxed),
            ),
            EgressBacking::Isolated {
                ipv4_if_index,
                ipv6_if_index,
                ..
            } => (ipv4_if_index.load(Relaxed), ipv6_if_index.load(Relaxed)),
        }
    }

    #[inline]
    fn tun_flags(&self) -> (bool, bool, bool, bool) {
        match &self.0 {
            EgressBacking::ProcessGlobal(_) => (
                TUN_IPV4_ACTIVE.load(Relaxed),
                TUN_IPV6_ACTIVE.load(Relaxed),
                TUN_AUTO_DETECT_INTERFACE.load(Relaxed),
                LINUX_TUN_ACTIVE.load(Relaxed),
            ),
            EgressBacking::Isolated {
                tun_ipv4_active,
                tun_ipv6_active,
                tun_auto_detect_interface,
                linux_tun_active,
                ..
            } => (
                tun_ipv4_active.load(Relaxed),
                tun_ipv6_active.load(Relaxed),
                tun_auto_detect_interface.load(Relaxed),
                linux_tun_active.load(Relaxed),
            ),
        }
    }

    #[inline]
    pub fn is_system_dns_blocked(&self) -> bool {
        let (t4, t6, _, l_tun) = self.tun_flags();
        let (e4, e6) = self.if_indices();
        t4 || t6 || l_tun || e4 != 0 || e6 != 0
    }

    pub fn bind_socket_options_from_snapshot(
        &self,
        sock: &Socket,
        is_v6: bool,
        snap: &EgressOptionsSnapshot,
    ) -> Result<()> {
        #[cfg(windows)]
        {
            let _ = snap;
            use windows_sys::Win32::Networking::WinSock::*;
            let (e4, e6) = self.if_indices();
            let (idx, lvl, uo, mo, val) = if !is_v6 {
                (e4, IPPROTO_IP, IP_UNICAST_IF, IP_MULTICAST_IF, e4.to_be())
            } else {
                (e6, IPPROTO_IPV6, IPV6_UNICAST_IF, IPV6_MULTICAST_IF, e6)
            };
            if idx != 0 {
                let (raw, p) = (
                    sock.as_raw_socket() as usize,
                    &val as *const u32 as *const u8,
                );
                unsafe {
                    setsockopt(raw, lvl, uo, p, 4);
                    setsockopt(raw, lvl, mo, p, 4);
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            let _ = is_v6;
            if snap.routing_mark != 0 {
                sock.set_mark(snap.routing_mark).with_context(|| {
                    format!("set SO_MARK={:#x} on egress socket", snap.routing_mark)
                })?;
            }
            if let Some(dev) = snap.iface.as_deref() {
                sock.bind_device(Some(dev.as_bytes()))
                    .with_context(|| format!("set SO_BINDTODEVICE='{dev}' on egress socket"))?;
            }
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        let _ = (sock, is_v6, snap);
        Ok(())
    }

    pub fn bind_socket_options(&self, sock: &Socket, is_v6: bool) -> Result<()> {
        let snap = self.snapshot();
        self.bind_socket_options_from_snapshot(sock, is_v6, &snap)
    }

    pub fn bind_physical_socket(&self, v6: bool, lo: bool, tcp: bool) -> Result<Socket> {
        if !lo {
            let (t4, t6, auto_detect, _) = self.tun_flags();
            let (e4, e6) = self.if_indices();
            let (tun, eg) = if v6 { (t6, e6) } else { (t4, e4) };
            if tun && eg == 0 && auto_detect {
                bail!("no physical egress while TUN active");
            }
        }
        let (dom, ty, pr) = (
            if v6 { Domain::IPV6 } else { Domain::IPV4 },
            if tcp { Type::STREAM } else { Type::DGRAM },
            if tcp { Protocol::TCP } else { Protocol::UDP },
        );
        let s = Socket::new(dom, ty, Some(pr))?;
        s.set_nonblocking(true)?;
        if tcp {
            let (idle, iv) = self.tcp_keepalive();
            cs::tune_tcp_socket_with_ka(&s, idle, iv);
            if lo {
                let _ = s.set_send_buffer_size(1 << 20);
                let _ = s.set_recv_buffer_size(1 << 20);
            }
        } else {
            cs::tune_udp_socket(&s);
        }
        #[cfg(windows)]
        if !tcp {
            crate::dns::disable_udp_connreset_raw(s.as_raw_socket() as usize);
        }
        if !lo {
            self.bind_socket_options(&s, v6)?;
        }
        let ip = match (v6, lo) {
            (true, true) => V6(Ipv6Addr::LOCALHOST),
            (true, false) => V6(Ipv6Addr::UNSPECIFIED),
            (false, true) => V4(Ipv4Addr::LOCALHOST),
            (false, false) => V4(Ipv4Addr::UNSPECIFIED),
        };
        s.bind(&SocketAddr::new(ip, 0).into())?;
        Ok(s)
    }

    pub async fn dial_physical_tcp(&self, target: SocketAddr, to: Duration) -> Result<TcpStream> {
        let s = self.bind_physical_socket(target.is_ipv6(), target.ip().is_loopback(), true)?;
        let c = timeout(
            to,
            tokio::net::TcpSocket::from_std_stream(s.into()).connect(target),
        )
        .await
        .map_err(|_| anyhow!("TCP connect timeout {target}"))??;
        let _ = c.set_nodelay(true);
        Ok(c)
    }

    pub fn create_std_udp_socket_for_ip(&self, v6: bool, lo: bool) -> Result<std::net::UdpSocket> {
        Ok(self.bind_physical_socket(v6, lo, false)?.into())
    }

    pub fn create_udp_socket_for_ip(&self, v6: bool, lo: bool) -> Result<UdpSocket> {
        Ok(UdpSocket::from_std(
            self.create_std_udp_socket_for_ip(v6, lo)?,
        )?)
    }
}

#[inline]
pub fn current_egress_generation() -> u64 {
    EgressContext::global().generation()
}

#[inline]
pub fn bump_egress_generation() {
    EgressContext::global().bump_generation();
}

pub fn set_linux_egress_options(mark: u32, iface: &str) {
    EgressContext::global().set_linux_options(mark, iface);
}

pub fn current_egress_iface() -> Option<String> {
    EgressContext::global().current_iface()
}

pub fn bind_egress_socket_options(sock: &Socket, is_v6: bool) -> Result<()> {
    EgressContext::global().bind_socket_options(sock, is_v6)
}

pub async fn dial_physical_tcp(target: SocketAddr, to: Duration) -> Result<TcpStream> {
    EgressContext::global().dial_physical_tcp(target, to).await
}

pub fn create_std_udp_socket_for_ip(v6: bool, lo: bool) -> Result<std::net::UdpSocket> {
    EgressContext::global().create_std_udp_socket_for_ip(v6, lo)
}

pub fn create_udp_socket_for_ip(v6: bool, lo: bool) -> Result<UdpSocket> {
    EgressContext::global().create_udp_socket_for_ip(v6, lo)
}
