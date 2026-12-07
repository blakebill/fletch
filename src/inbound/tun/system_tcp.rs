//! Native OS TCP stack redirection ("system" / "mixed" TUN TCP) for Windows Wintun.

use crate::common::{Metadata, Network, TargetAddr};
use crate::inbound::tun::stack::{
    internet_checksum, is_multicast_or_broadcast, is_unroutable_tun_src, DnsHijackMatcher,
};
use crate::tunnel::Tunnel;
use anyhow::{anyhow, Context, Result};
use ipnet::{Ipv4Net, Ipv6Net};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

const NAT_PORT_MIN: u16 = 10_000;
const NAT_PORT_MAX: u16 = 60_000;
const MAX_SYSTEM_TCP_SESSIONS: usize = 16_384;
const CLOSED_GRACE_DURATION: Duration = Duration::from_secs(15);
const RST_GRACE_DURATION: Duration = Duration::from_secs(3);
const UNACCEPTED_TTL: Duration = Duration::from_secs(20);
const MAX_IDLE_TTL: Duration = Duration::from_secs(3600);

pub const SYSTEM_TCP_PROBE_REPLY: &[u8] = b"FLETCH-SYS-OK";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemTcpAction { Inject, Drop, PassThrough }

/// Derives an on-link peer IPv4 address distinct from `net.addr()` (e.g. `198.18.0.1/30` -> `198.18.0.2`).
pub fn derive_nat_v4(net: Ipv4Net) -> Ipv4Addr {
    let (addr, raw) = (net.addr(), u32::from(net.addr()));
    let (p1, m1) = (Ipv4Addr::from(raw.wrapping_add(1)), Ipv4Addr::from(raw.wrapping_sub(1)));
    if net.prefix_len() <= 30 && net.contains(&p1) && p1 != net.broadcast() && p1 != addr { return p1; }
    if net.prefix_len() <= 30 && net.contains(&m1) && m1 != net.network() && m1 != addr { return m1; }
    Ipv4Addr::from(raw ^ 1)
}

/// Derives an on-link peer IPv6 address distinct from `net.addr()`.
pub fn derive_nat_v6(net: Ipv6Net) -> Ipv6Addr {
    let (addr, raw) = (net.addr(), u128::from(net.addr()));
    for cand in [Ipv6Addr::from(raw.wrapping_add(1)), Ipv6Addr::from(raw.wrapping_sub(1))] {
        if net.prefix_len() <= 126 && net.contains(&cand) && cand != addr { return cand; }
    }
    Ipv6Addr::from(raw ^ 1)
}

#[derive(Debug, Clone)]
struct NatSession {
    gen: u64, src: SocketAddr, dst: SocketAddr, created_at: Instant, last_active: Instant,
    accepted: bool, seen_rst: bool, seen_client_fin: bool, seen_server_fin: bool, closed_at: Option<Instant>,
}

impl NatSession {
    fn new(gen: u64, src: SocketAddr, dst: SocketAddr, now: Instant) -> Self {
        Self {
            gen, src, dst, created_at: now, last_active: now, accepted: false,
            seen_rst: false, seen_client_fin: false, seen_server_fin: false, closed_at: None,
        }
    }
    #[inline]
    fn is_closing_or_dead(&self) -> bool {
        self.closed_at.is_some() || self.seen_rst || (self.seen_client_fin && self.seen_server_fin)
    }
    #[inline]
    fn is_expired(&self, now: Instant) -> bool {
        (self.seen_rst && now.saturating_duration_since(self.last_active) > RST_GRACE_DURATION)
            || self.closed_at.is_some_and(|c| now.saturating_duration_since(c) > CLOSED_GRACE_DURATION)
            || (!self.accepted && now.saturating_duration_since(self.created_at) > UNACCEPTED_TTL)
            || now.saturating_duration_since(self.last_active) > MAX_IDLE_TTL
    }
    #[inline]
    fn apply_flags(&mut self, flags: u8, from_client: bool, now: Instant) {
        self.last_active = now;
        if (flags & 0x04) != 0 { self.seen_rst = true; self.closed_at.get_or_insert(now); }
        if (flags & 0x01) != 0 {
            if from_client { self.seen_client_fin = true; } else { self.seen_server_fin = true; }
            if self.seen_client_fin && self.seen_server_fin { self.closed_at.get_or_insert(now); }
        }
    }
}

struct NatInner {
    listen_port: u16, next_port: u16, next_gen: u64,
    by_tuple: HashMap<(SocketAddr, SocketAddr), u16>,
    by_port: HashMap<u16, NatSession>,
}

impl NatInner {
    fn new(listen_port: u16) -> Self {
        Self {
            listen_port, next_port: NAT_PORT_MIN, next_gen: 1,
            by_tuple: HashMap::with_capacity(256), by_port: HashMap::with_capacity(256),
        }
    }
    fn alloc_port(&mut self) -> Option<u16> {
        for _ in 0..=(NAT_PORT_MAX - NAT_PORT_MIN) {
            let cand = self.next_port;
            self.next_port = if cand >= NAT_PORT_MAX { NAT_PORT_MIN } else { cand + 1 };
            if cand != self.listen_port && !self.by_port.contains_key(&cand) { return Some(cand); }
        }
        None
    }
    fn remove_port(&mut self, port: u16) {
        if let Some(s) = self.by_port.remove(&port) {
            if self.by_tuple.get(&(s.src, s.dst)) == Some(&port) { self.by_tuple.remove(&(s.src, s.dst)); }
        }
    }
    fn gc(&mut self, now: Instant) {
        let exp: Vec<u16> = self.by_port.iter().filter(|(_, s)| s.is_expired(now)).map(|(&p, _)| p).collect();
        for p in exp { self.remove_port(p); }
    }
    fn forward_lookup_or_create(&mut self, src: SocketAddr, dst: SocketAddr, flags: u8) -> Option<u16> {
        let (now, is_syn, key) = (Instant::now(), (flags & 0x16) == 0x02, (src, dst));
        if let Some(&old) = self.by_tuple.get(&key) {
            if self.by_port.get(&old).is_none_or(|s| is_syn && s.is_closing_or_dead()) {
                self.by_tuple.remove(&key);
                if let Some(s) = self.by_port.get_mut(&old) { s.closed_at.get_or_insert(now); }
            } else if let Some(s) = self.by_port.get_mut(&old) {
                s.apply_flags(flags, true, now);
                return Some(old);
            }
        }
        if !is_syn { return None; }
        if self.by_port.len() >= MAX_SYSTEM_TCP_SESSIONS {
            self.gc(now);
            if self.by_port.len() >= MAX_SYSTEM_TCP_SESSIONS {
                let victim = self.by_port.iter().filter(|(_, s)| s.is_closing_or_dead() || !s.accepted)
                    .min_by_key(|(_, s)| s.last_active).map(|(&p, _)| p)?;
                self.remove_port(victim);
            }
        }
        let nat_port = self.alloc_port()?;
        let gen = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        self.by_tuple.insert(key, nat_port);
        self.by_port.insert(nat_port, NatSession::new(gen, src, dst, now));
        Some(nat_port)
    }
    fn reverse_lookup(&mut self, nat_port: u16, flags: u8) -> Option<(SocketAddr, SocketAddr)> {
        let s = self.by_port.get_mut(&nat_port)?;
        s.apply_flags(flags, false, Instant::now());
        Some((s.src, s.dst))
    }
    fn lookup_for_accept(&mut self, nat_port: u16) -> Option<(u64, SocketAddr, SocketAddr)> {
        let s = self.by_port.get_mut(&nat_port)?;
        s.accepted = true;
        s.last_active = Instant::now();
        Some((s.gen, s.src, s.dst))
    }
    fn mark_closed(&mut self, nat_port: u16, gen: u64) {
        if let Some(s) = self.by_port.get_mut(&nat_port) {
            if s.gen == gen { s.closed_at.get_or_insert_with(Instant::now); }
        }
    }
}

pub struct SystemTcpNat {
    pub tun_v4: Ipv4Addr,
    pub nat_v4: Ipv4Addr,
    pub listen_v4_port: u16,
    pub tun_v6: Option<Ipv6Addr>,
    pub nat_v6: Option<Ipv6Addr>,
    pub listen_v6_port: Option<u16>,
    hijack: DnsHijackMatcher,
    table_v4: Mutex<NatInner>,
    table_v6: Mutex<NatInner>,
    probe_armed: AtomicBool,
    pub probe_dst_v4: SocketAddrV4,
    probe_fwd_seen: AtomicU32,
    probe_rev_seen: AtomicU32,
    probe_accepted: AtomicU32,
    probe_syn_csum_ok: AtomicBool,
}

impl SystemTcpNat {
    pub fn new(
        tun_v4: Ipv4Addr, nat_v4: Ipv4Addr, listen_v4_port: u16,
        v6: Option<(Ipv6Addr, Ipv6Addr, u16)>, hijack: DnsHijackMatcher,
    ) -> Arc<Self> {
        let (tun_v6, nat_v6, listen_v6_port) = v6.map_or((None, None, None), |(t, n, p)| (Some(t), Some(n), Some(p)));
        Arc::new(Self {
            tun_v4, nat_v4, listen_v4_port, tun_v6, nat_v6, listen_v6_port, hijack,
            table_v4: Mutex::new(NatInner::new(listen_v4_port)),
            table_v6: Mutex::new(NatInner::new(listen_v6_port.unwrap_or(0))),
            probe_armed: AtomicBool::new(false), probe_dst_v4: SocketAddrV4::new(nat_v4, 9),
            probe_fwd_seen: AtomicU32::new(0), probe_rev_seen: AtomicU32::new(0),
            probe_accepted: AtomicU32::new(0), probe_syn_csum_ok: AtomicBool::new(true),
        })
    }

    pub fn set_probe_armed(&self, armed: bool) {
        if armed {
            self.probe_fwd_seen.store(0, Ordering::Relaxed);
            self.probe_rev_seen.store(0, Ordering::Relaxed);
            self.probe_accepted.store(0, Ordering::Relaxed);
            self.probe_syn_csum_ok.store(true, Ordering::Relaxed);
        }
        self.probe_armed.store(armed, Ordering::Release);
    }

    pub fn probe_diag(&self) -> String {
        format!(
            "fwd={}, rev={}, accepted={}, syn_csum_ok={}",
            self.probe_fwd_seen.load(Ordering::Relaxed), self.probe_rev_seen.load(Ordering::Relaxed),
            self.probe_accepted.load(Ordering::Relaxed), self.probe_syn_csum_ok.load(Ordering::Relaxed),
        )
    }

    pub fn is_probe_dst(&self, dst: SocketAddr) -> bool {
        self.probe_armed.load(Ordering::Acquire) && dst == SocketAddr::V4(self.probe_dst_v4)
    }

    pub fn insert_test_session_v4_port(&self, nat_port: u16, src: SocketAddr, dst: SocketAddr) -> u64 {
        let mut inner = self.table_v4.lock();
        let gen = inner.next_gen;
        inner.next_gen = inner.next_gen.wrapping_add(1).max(1);
        inner.by_tuple.insert((src, dst), nat_port);
        inner.by_port.insert(nat_port, NatSession::new(gen, src, dst, Instant::now()));
        gen
    }

    fn table(&self, is_v6: bool) -> &Mutex<NatInner> { if is_v6 { &self.table_v6 } else { &self.table_v4 } }
    pub fn lookup_for_accept(&self, is_v6: bool, nat_port: u16) -> Option<(u64, SocketAddr, SocketAddr)> {
        self.table(is_v6).lock().lookup_for_accept(nat_port)
    }
    pub fn mark_closed(&self, is_v6: bool, nat_port: u16, gen: u64) {
        self.table(is_v6).lock().mark_closed(nat_port, gen);
    }
    pub fn gc(&self) { let now = Instant::now(); self.table_v4.lock().gc(now); self.table_v6.lock().gc(now); }
    pub fn active_session_counts(&self) -> (usize, usize) {
        (self.table_v4.lock().by_port.len(), self.table_v6.lock().by_port.len())
    }

    fn resolve_nat(
        &self, is_v6: bool, src: SocketAddr, dst: SocketAddr, flags: u8,
        tun_ip: IpAddr, nat_ip: IpAddr, listen_port: u16, pkt: &[u8], ihl: usize,
    ) -> Option<(SocketAddr, SocketAddr)> {
        if src.ip() == tun_ip && src.port() == listen_port && dst.ip() == nat_ip {
            let (os, od) = self.table(is_v6).lock().reverse_lookup(dst.port(), flags)?;
            if !is_v6 && self.probe_armed.load(Ordering::Relaxed) && od == SocketAddr::V4(self.probe_dst_v4) {
                self.probe_rev_seen.fetch_add(1, Ordering::Relaxed);
            }
            return Some((od, os));
        }
        if (src.ip() == tun_ip && src.port() == listen_port) || src.ip() == nat_ip
            || (dst.ip() == tun_ip && !self.hijack.matches_tcp(dst))
        { return None; }
        if !is_v6 && self.probe_armed.load(Ordering::Relaxed) && dst == SocketAddr::V4(self.probe_dst_v4) {
            self.probe_fwd_seen.fetch_add(1, Ordering::Relaxed);
            let wire = u16::from_be_bytes([pkt[ihl + 16], pkt[ihl + 17]]);
            if compute_full_tcp_checksum(pkt).is_some_and(|full| wire != full) {
                self.probe_syn_csum_ok.store(false, Ordering::Relaxed);
            }
        }
        let nat_port = self.table(is_v6).lock().forward_lookup_or_create(src, dst, flags)?;
        Some((SocketAddr::new(nat_ip, nat_port), SocketAddr::new(tun_ip, listen_port)))
    }

    pub fn process_packet(&self, pkt: &mut [u8]) -> SystemTcpAction {
        let Some(&first) = pkt.first() else { return SystemTcpAction::PassThrough };
        match first >> 4 {
            4 => {
                if pkt.len() < 40 || pkt[9] != 6 { return SystemTcpAction::PassThrough; }
                let (ihl, total) = (((pkt[0] & 0x0f) as usize) * 4, u16::from_be_bytes([pkt[2], pkt[3]]) as usize);
                if ihl < 20 || total < ihl + 20 || total > pkt.len()
                    || (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3FFF) != 0
                { return SystemTcpAction::Drop; }
                let doff = ((pkt[ihl + 12] >> 4) as usize) * 4;
                if doff < 20 || ihl + doff > total { return SystemTcpAction::Drop; }
                let (sip, dip) = (Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]), Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
                if is_unroutable_tun_src(IpAddr::V4(sip)) || is_multicast_or_broadcast(IpAddr::V4(dip)) || dip.is_loopback() {
                    return SystemTcpAction::Drop;
                }
                let (sp, dp, fl) = (u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]), u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]), pkt[ihl + 13]);
                let Some((SocketAddr::V4(ns), SocketAddr::V4(nd))) = self.resolve_nat(
                    false, SocketAddr::new(IpAddr::V4(sip), sp), SocketAddr::new(IpAddr::V4(dip), dp),
                    fl, IpAddr::V4(self.tun_v4), IpAddr::V4(self.nat_v4), self.listen_v4_port, pkt, ihl,
                ) else { return SystemTcpAction::Drop };
                rewrite_ipv4_tcp_in_place(pkt, ihl, sip, dip, sp, dp, *ns.ip(), *nd.ip(), ns.port(), nd.port());
                SystemTcpAction::Inject
            }
            6 => {
                if pkt.len() < 60 || pkt[6] != 6 { return SystemTcpAction::PassThrough; }
                let (Some(tun_v6), Some(nat_v6), Some(listen_v6)) = (self.tun_v6, self.nat_v6, self.listen_v6_port) else {
                    return SystemTcpAction::PassThrough;
                };
                let (plen, doff) = (u16::from_be_bytes([pkt[4], pkt[5]]) as usize, ((pkt[52] >> 4) as usize) * 4);
                if plen < 20 || 40 + plen > pkt.len() || doff < 20 || doff > plen { return SystemTcpAction::Drop; }
                let sip = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).unwrap());
                let dip = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).unwrap());
                if is_unroutable_tun_src(IpAddr::V6(sip)) || is_multicast_or_broadcast(IpAddr::V6(dip)) || dip.is_loopback() {
                    return SystemTcpAction::Drop;
                }
                let (sp, dp, fl) = (u16::from_be_bytes([pkt[40], pkt[41]]), u16::from_be_bytes([pkt[42], pkt[43]]), pkt[53]);
                let Some((SocketAddr::V6(ns), SocketAddr::V6(nd))) = self.resolve_nat(
                    true, SocketAddr::new(IpAddr::V6(sip), sp), SocketAddr::new(IpAddr::V6(dip), dp),
                    fl, IpAddr::V6(tun_v6), IpAddr::V6(nat_v6), listen_v6, pkt, 40,
                ) else { return SystemTcpAction::Drop };
                rewrite_ipv6_tcp_in_place(pkt, sip, dip, sp, dp, *ns.ip(), *nd.ip(), ns.port(), nd.port());
                SystemTcpAction::Inject
            }
            _ => SystemTcpAction::PassThrough,
        }
    }
}

/// RFC 1624 Eq. 3 incremental one's-complement checksum update over replaced 16-bit header words.
#[inline]
pub fn update_checksum_words(old_csum: u16, old_words: &[u16], new_words: &[u16]) -> u16 {
    let mut sum = !old_csum as u32;
    for (&o, &n) in old_words.iter().zip(new_words.iter()) { sum += (!o as u32) + (n as u32); }
    while (sum >> 16) != 0 { sum = (sum & 0xFFFF) + (sum >> 16); }
    !(sum as u16)
}

#[allow(clippy::too_many_arguments)]
#[inline]
pub fn rewrite_ipv4_tcp_in_place(
    pkt: &mut [u8], ihl: usize, old_src_ip: Ipv4Addr, old_dst_ip: Ipv4Addr,
    old_src_port: u16, old_dst_port: u16, new_src_ip: Ipv4Addr, new_dst_ip: Ipv4Addr,
    new_src_port: u16, new_dst_port: u16,
) {
    let (os, od, ns, nd) = (old_src_ip.octets(), old_dst_ip.octets(), new_src_ip.octets(), new_dst_ip.octets());
    let old_w = [
        u16::from_be_bytes([os[0], os[1]]), u16::from_be_bytes([os[2], os[3]]),
        u16::from_be_bytes([od[0], od[1]]), u16::from_be_bytes([od[2], od[3]]), old_src_port, old_dst_port,
    ];
    let new_w = [
        u16::from_be_bytes([ns[0], ns[1]]), u16::from_be_bytes([ns[2], ns[3]]),
        u16::from_be_bytes([nd[0], nd[1]]), u16::from_be_bytes([nd[2], nd[3]]), new_src_port, new_dst_port,
    ];
    pkt[12..16].copy_from_slice(&ns);
    pkt[16..20].copy_from_slice(&nd);
    pkt[10..12].copy_from_slice(&[0, 0]);
    let ip_ck = internet_checksum(0, &pkt[..ihl]);
    pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());
    pkt[ihl..ihl + 2].copy_from_slice(&new_src_port.to_be_bytes());
    pkt[ihl + 2..ihl + 4].copy_from_slice(&new_dst_port.to_be_bytes());
    let old_tcp = u16::from_be_bytes([pkt[ihl + 16], pkt[ihl + 17]]);
    pkt[ihl + 16..ihl + 18].copy_from_slice(&update_checksum_words(old_tcp, &old_w, &new_w).to_be_bytes());
}

#[allow(clippy::too_many_arguments)]
#[inline]
pub fn rewrite_ipv6_tcp_in_place(
    pkt: &mut [u8], old_src_ip: Ipv6Addr, old_dst_ip: Ipv6Addr, old_src_port: u16, old_dst_port: u16,
    new_src_ip: Ipv6Addr, new_dst_ip: Ipv6Addr, new_src_port: u16, new_dst_port: u16,
) {
    let (os, od, ns, nd) = (old_src_ip.segments(), old_dst_ip.segments(), new_src_ip.segments(), new_dst_ip.segments());
    let old_w = [
        os[0], os[1], os[2], os[3], os[4], os[5], os[6], os[7],
        od[0], od[1], od[2], od[3], od[4], od[5], od[6], od[7], old_src_port, old_dst_port,
    ];
    let new_w = [
        ns[0], ns[1], ns[2], ns[3], ns[4], ns[5], ns[6], ns[7],
        nd[0], nd[1], nd[2], nd[3], nd[4], nd[5], nd[6], nd[7], new_src_port, new_dst_port,
    ];
    pkt[8..24].copy_from_slice(&new_src_ip.octets());
    pkt[24..40].copy_from_slice(&new_dst_ip.octets());
    pkt[40..42].copy_from_slice(&new_src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&new_dst_port.to_be_bytes());
    let old_tcp = u16::from_be_bytes([pkt[56], pkt[57]]);
    pkt[56..58].copy_from_slice(&update_checksum_words(old_tcp, &old_w, &new_w).to_be_bytes());
}

/// Full RFC 1071 TCP checksum computation reusing 64-bit `internet_checksum`.
pub fn compute_full_tcp_checksum(pkt: &[u8]) -> Option<u16> {
    let mut sum: u32 = 0;
    let tcp: &[u8] = match pkt.first()? >> 4 {
        4 if pkt.len() >= 40 && pkt[9] == 6 => {
            let (ihl, total) = (((pkt[0] & 0x0f) as usize) * 4, u16::from_be_bytes([pkt[2], pkt[3]]) as usize);
            if ihl < 20 || total < ihl + 20 || total > pkt.len() { return None; }
            for c in pkt[12..20].chunks_exact(2) { sum += u16::from_be_bytes([c[0], c[1]]) as u32; }
            sum += 6 + (total - ihl) as u32;
            &pkt[ihl..total]
        }
        6 if pkt.len() >= 60 && pkt[6] == 6 => {
            let plen = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            if plen < 20 || 40 + plen > pkt.len() { return None; }
            for c in pkt[8..40].chunks_exact(2) { sum += u16::from_be_bytes([c[0], c[1]]) as u32; }
            sum += ((plen as u32) >> 16) + ((plen as u32) & 0xFFFF) + 6;
            &pkt[40..40 + plen]
        }
        _ => return None,
    };
    Some(internet_checksum((!internet_checksum(sum, &tcp[..16])) as u32, &tcp[18..]))
}

fn bind_system_tcp_listener(addr: SocketAddr) -> Result<TcpListener> {
    let domain = if addr.is_ipv6() { socket2::Domain::IPV6 } else { socket2::Domain::IPV4 };
    let mut last_err = None;
    for attempt in 0..6u32 {
        let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        sock.set_nonblocking(true)?;
        if addr.is_ipv6() { let _ = sock.set_only_v6(true); }
        match sock.bind(&addr.into()) {
            Ok(()) => {
                sock.listen(1024).with_context(|| format!("listen system TCP listener on {addr}"))?;
                return Ok(TcpListener::from_std(sock.into())?);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable && attempt < 5 => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e).with_context(|| format!("bind system TCP listener on {addr}")),
        }
    }
    Err(anyhow!("bind system TCP listener on {addr} failed after retries: {last_err:?}"))
}

struct NatSessionGuard { nat: Arc<SystemTcpNat>, is_v6: bool, nat_port: u16, gen: u64 }
impl Drop for NatSessionGuard {
    fn drop(&mut self) { self.nat.mark_closed(self.is_v6, self.nat_port, self.gen); }
}

pub struct SystemTcpHandle {
    pub nat: Arc<SystemTcpNat>,
    pub enabled: Arc<AtomicBool>,
    cancel: CancellationToken,
}

impl SystemTcpHandle {
    pub fn start(
        tun_v4: Ipv4Addr, nat_v4: Ipv4Addr, v6_addrs: Option<(Ipv6Addr, Ipv6Addr)>,
        hijack: DnsHijackMatcher, tunnel: Arc<Tunnel>, parent_shutdown: CancellationToken,
    ) -> Result<Self> {
        let l4 = bind_system_tcp_listener(SocketAddr::V4(SocketAddrV4::new(tun_v4, 0)))?;
        let p4 = l4.local_addr()?.port();
        let (l6, v6_cfg) = match v6_addrs {
            Some((t6, n6)) => match bind_system_tcp_listener(SocketAddr::V6(SocketAddrV6::new(t6, 0, 0, 0))) {
                Ok(l) => { let p6 = l.local_addr()?.port(); (Some(l), Some((t6, n6, p6))) }
                Err(err) => {
                    crate::klog_warn!("[TUN] System TCP IPv6 listener bind on [{t6}]:0 failed ({err:#}); IPv6 TCP will fall back");
                    (None, None)
                }
            },
            None => (None, None),
        };
        let nat = SystemTcpNat::new(tun_v4, nat_v4, p4, v6_cfg, hijack.clone());
        let (enabled, cancel) = (Arc::new(AtomicBool::new(true)), parent_shutdown.child_token());
        spawn_accept_loop(l4, false, nat.clone(), hijack.clone(), tunnel.clone(), cancel.clone());
        if let Some(l6) = l6 { spawn_accept_loop(l6, true, nat.clone(), hijack, tunnel, cancel.clone()); }
        let (nat_gc, cancel_gc) = (nat.clone(), cancel.clone());
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(10));
            loop { tokio::select! { _ = cancel_gc.cancelled() => break, _ = tick.tick() => nat_gc.gc() } }
        });
        Ok(Self { nat, enabled, cancel })
    }

    pub fn disable_and_stop(&self) {
        self.enabled.store(false, Ordering::Release);
        self.nat.set_probe_armed(false);
        self.cancel.cancel();
    }
}

impl Drop for SystemTcpHandle { fn drop(&mut self) { self.disable_and_stop(); } }

fn spawn_accept_loop(
    listener: TcpListener, is_v6: bool, nat: Arc<SystemTcpNat>,
    hijack: DnsHijackMatcher, tunnel: Arc<Tunnel>, cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let expected_ip = if is_v6 { nat.nat_v6.map(IpAddr::V6) } else { Some(IpAddr::V4(nat.nat_v4)) };
        loop {
            let accepted = tokio::select! { _ = cancel.cancelled() => break, res = listener.accept() => res };
            let Ok((mut stream, peer)) = accepted else {
                if cancel.is_cancelled() { break; }
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            };
            if Some(peer.ip()) != expected_ip { continue; }
            let nat_port = peer.port();
            let Some((gen, orig_src, orig_dst)) = nat.lookup_for_accept(is_v6, nat_port) else { continue };
            crate::common::stream::tune_tcp_stream(&stream);
            let guard = NatSessionGuard { nat: nat.clone(), is_v6, nat_port, gen };
            if nat.is_probe_dst(orig_dst) {
                nat.probe_accepted.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _g = guard;
                    let _ = stream.write_all(SYSTEM_TCP_PROBE_REPLY).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                });
                continue;
            }
            let (tun_c, cancel_c, is_dns) = (tunnel.clone(), cancel.clone(), hijack.matches_tcp(orig_dst));
            tokio::spawn(async move {
                let _g = guard;
                if is_dns {
                    tokio::select! {
                        _ = cancel_c.cancelled() => {}
                        _ = crate::dns::serve_dns_tcp_stream(stream, tun_c.dns.clone()) => {}
                    }
                } else {
                    let meta = Metadata::from_target(Network::Tcp, "tun", Some(orig_src), TargetAddr::Ip(orig_dst));
                    if let Err(err) = tun_c.handle_inbound_tcp_socket(stream, Vec::new(), meta).await {
                        crate::klog_debug!("[TUN] system TCP relay ended ({orig_dst}): {err:#}");
                    }
                }
            });
        }
    });
}

pub async fn run_system_tcp_self_probe(nat: &SystemTcpNat, total_budget: Duration) -> Result<()> {
    nat.set_probe_armed(true);
    tokio::time::sleep(Duration::from_millis(60)).await;
    let (deadline, mut last_err, mut ok) = (Instant::now() + total_budget, String::from("timed out"), false);
    for attempt in 0..4u32 {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() { break; }
        let res = tokio::time::timeout(rem.min(Duration::from_millis(400)), async {
            let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
            sock.set_nonblocking(true)?;
            let _ = sock.set_tcp_nodelay(true);
            sock.bind(&SocketAddr::V4(SocketAddrV4::new(nat.tun_v4, 0)).into())?;
            let mut stream: TcpStream = tokio::net::TcpSocket::from_std_stream(sock.into())
                .connect(SocketAddr::V4(nat.probe_dst_v4)).await?;
            let mut buf = [0u8; 32];
            let n = stream.read(&mut buf).await?;
            if &buf[..n] != SYSTEM_TCP_PROBE_REPLY { return Err(anyhow!("unexpected system TCP probe payload ({n} bytes)")); }
            Ok::<(), anyhow::Error>(())
        }).await;
        match res {
            Ok(Ok(())) => { ok = true; break; }
            Ok(Err(e)) => last_err = format!("attempt {} failed: {e}", attempt + 1),
            Err(_) => last_err = format!("attempt {} timed out", attempt + 1),
        }
        if attempt < 3 && Instant::now() < deadline { tokio::time::sleep(Duration::from_millis(60)).await; }
    }
    let diag = nat.probe_diag();
    nat.set_probe_armed(false);
    if ok { Ok(()) } else { Err(anyhow!("{last_err} ({diag})")) }
}
