//! Native OS TCP stack redirection ("system" / "mixed" TUN TCP) for Windows Wintun.
//!
//! Instead of running a userspace TCP state machine (`smoltcp`) with large fixed per-connection
//! RX/TX buffers, incoming TCP packets from Wintun are NAT-rewritten in place in O(1) time
//! (using RFC 1624 incremental TCP checksum updates) and re-injected into Wintun so the Windows
//! kernel TCP/IP stack (`tcpip.sys`) terminates the connection on a local `TcpListener` bound
//! to the Wintun interface address (e.g. `198.18.0.1:<ephemeral>`).
//!
//! Benefits:
//! - Multi-core native Windows TCP (CUBIC/SACK/MB-scale auto-tuning windows).
//! - Zero userspace TCP socket ring buffers -> dramatically lower RSS at 100+ live connections.
//! - Zero per-packet heap allocation or async channel hops on the Wintun reader thread.

use crate::common::{Metadata, Network, TargetAddr};
use crate::inbound::tun::stack::{
    handle_tcp_dns_hijack, is_multicast_or_broadcast, is_unroutable_tun_src, DnsHijackMatcher,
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

/// Magic payload written by the local listener when handling the startup self-probe connection.
pub const SYSTEM_TCP_PROBE_REPLY: &[u8] = b"FLETCH-SYS-OK";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemTcpAction {
    /// Packet was a TCP packet and has been rewritten in place; re-inject directly into Wintun.
    Inject,
    /// Packet was a TCP packet that should be dropped (stray non-SYN, multicast, self-IP, fragmented).
    Drop,
    /// Not a TCP packet (e.g. UDP/ICMP) or IP family not handled by this NAT; pass to UDP/fallback stack.
    PassThrough,
}

/// Derives an on-link peer IPv4 address for NAT source rewriting that is distinct from the
/// Wintun adapter's own local IP (e.g. `198.18.0.1/30` -> `198.18.0.2`).
pub fn derive_nat_v4(net: Ipv4Net) -> Ipv4Addr {
    let addr = net.addr();
    let raw = u32::from(addr);
    let plus1 = Ipv4Addr::from(raw.wrapping_add(1));
    if net.prefix_len() <= 30 && net.contains(&plus1) && plus1 != net.broadcast() && plus1 != addr {
        return plus1;
    }
    let minus1 = Ipv4Addr::from(raw.wrapping_sub(1));
    if net.prefix_len() <= 30 && net.contains(&minus1) && minus1 != net.network() && minus1 != addr {
        return minus1;
    }
    Ipv4Addr::from(raw ^ 1)
}

/// Derives an on-link peer IPv6 address for NAT source rewriting distinct from `net.addr()`
/// (e.g. `fdfe:dcba:9876::1/126` -> `fdfe:dcba:9876::2`).
pub fn derive_nat_v6(net: Ipv6Net) -> Ipv6Addr {
    let addr = net.addr();
    let raw = u128::from(addr);
    let plus1 = Ipv6Addr::from(raw.wrapping_add(1));
    if net.prefix_len() <= 126 && net.contains(&plus1) && plus1 != addr {
        return plus1;
    }
    let minus1 = Ipv6Addr::from(raw.wrapping_sub(1));
    if net.prefix_len() <= 126 && net.contains(&minus1) && minus1 != addr {
        return minus1;
    }
    Ipv6Addr::from(raw ^ 1)
}

#[derive(Debug, Clone)]
struct NatSession {
    gen: u64,
    src: SocketAddr,
    dst: SocketAddr,
    created_at: Instant,
    last_active: Instant,
    accepted: bool,
    seen_rst: bool,
    seen_client_fin: bool,
    seen_server_fin: bool,
    closed_at: Option<Instant>,
}

impl NatSession {
    #[inline]
    fn is_closing_or_dead(&self) -> bool {
        self.closed_at.is_some()
            || self.seen_rst
            || (self.seen_client_fin && self.seen_server_fin)
    }

    #[inline]
    fn is_expired(&self, now: Instant) -> bool {
        if self.seen_rst && now.saturating_duration_since(self.last_active) > RST_GRACE_DURATION {
            return true;
        }
        if let Some(closed) = self.closed_at {
            if now.saturating_duration_since(closed) > CLOSED_GRACE_DURATION {
                return true;
            }
        }
        if !self.accepted && now.saturating_duration_since(self.created_at) > UNACCEPTED_TTL {
            return true;
        }
        now.saturating_duration_since(self.last_active) > MAX_IDLE_TTL
    }
}

struct NatInner {
    listen_port: u16,
    next_port: u16,
    next_gen: u64,
    by_tuple: HashMap<(SocketAddr, SocketAddr), u16>,
    by_port: HashMap<u16, NatSession>,
}

impl NatInner {
    fn new(listen_port: u16) -> Self {
        Self {
            listen_port,
            next_port: NAT_PORT_MIN,
            next_gen: 1,
            by_tuple: HashMap::with_capacity(256),
            by_port: HashMap::with_capacity(256),
        }
    }

    fn alloc_port(&mut self) -> Option<u16> {
        let span = (NAT_PORT_MAX - NAT_PORT_MIN + 1) as usize;
        for _ in 0..span {
            let cand = self.next_port;
            self.next_port = if cand >= NAT_PORT_MAX {
                NAT_PORT_MIN
            } else {
                cand + 1
            };
            if cand != self.listen_port && !self.by_port.contains_key(&cand) {
                return Some(cand);
            }
        }
        None
    }

    fn gc(&mut self, now: Instant) {
        let mut to_remove = Vec::new();
        for (&port, sess) in &self.by_port {
            if sess.is_expired(now) {
                to_remove.push(port);
            }
        }
        for port in to_remove {
            if let Some(sess) = self.by_port.remove(&port) {
                if self.by_tuple.get(&(sess.src, sess.dst)) == Some(&port) {
                    self.by_tuple.remove(&(sess.src, sess.dst));
                }
            }
        }
    }

    fn forward_lookup_or_create(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        tcp_flags: u8,
    ) -> Option<u16> {
        let now = Instant::now();
        let syn = (tcp_flags & 0x02) != 0;
        let ack = (tcp_flags & 0x10) != 0;
        let fin = (tcp_flags & 0x01) != 0;
        let rst = (tcp_flags & 0x04) != 0;
        let is_syn_only = syn && !ack && !rst;
        let key = (src, dst);

        if let Some(&old_port) = self.by_tuple.get(&key) {
            let replace_dead = self
                .by_port
                .get(&old_port)
                .map(|s| is_syn_only && s.is_closing_or_dead())
                .unwrap_or(true);

            if replace_dead {
                self.by_tuple.remove(&key);
                // Keep `old_port` in `by_port` until `CLOSED_GRACE_DURATION` GC expires it so any
                // in-flight FIN-ACK/RST from Windows `tcpip.sys` on the closing old socket is still
                // reverse-NAT'd cleanly and `old_port` is not immediately recycled.
                if let Some(old_sess) = self.by_port.get_mut(&old_port) {
                    old_sess.closed_at.get_or_insert(now);
                }
            } else if let Some(sess) = self.by_port.get_mut(&old_port) {
                sess.last_active = now;
                if rst {
                    sess.seen_rst = true;
                    sess.closed_at.get_or_insert(now);
                }
                if fin {
                    sess.seen_client_fin = true;
                    if sess.seen_server_fin {
                        sess.closed_at.get_or_insert(now);
                    }
                }
                return Some(old_port);
            }
        }

        if !is_syn_only {
            return None;
        }

        if self.by_port.len() >= MAX_SYSTEM_TCP_SESSIONS {
            self.gc(now);
            if self.by_port.len() >= MAX_SYSTEM_TCP_SESSIONS {
                // Evict oldest closing/unaccepted session if still at capacity
                let victim = self
                    .by_port
                    .iter()
                    .filter(|(_, s)| s.is_closing_or_dead() || !s.accepted)
                    .min_by_key(|(_, s)| s.last_active)
                    .map(|(&p, _)| p);
                if let Some(p) = victim {
                    if let Some(old) = self.by_port.remove(&p) {
                        if self.by_tuple.get(&(old.src, old.dst)) == Some(&p) {
                            self.by_tuple.remove(&(old.src, old.dst));
                        }
                    }
                } else {
                    return None;
                }
            }
        }

        let nat_port = self.alloc_port()?;
        let gen = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        self.by_tuple.insert(key, nat_port);
        self.by_port.insert(
            nat_port,
            NatSession {
                gen,
                src,
                dst,
                created_at: now,
                last_active: now,
                accepted: false,
                seen_rst: false,
                seen_client_fin: false,
                seen_server_fin: false,
                closed_at: None,
            },
        );
        Some(nat_port)
    }

    fn reverse_lookup(&mut self, nat_port: u16, tcp_flags: u8) -> Option<(SocketAddr, SocketAddr)> {
        let now = Instant::now();
        let fin = (tcp_flags & 0x01) != 0;
        let rst = (tcp_flags & 0x04) != 0;
        let sess = self.by_port.get_mut(&nat_port)?;
        sess.last_active = now;
        if rst {
            sess.seen_rst = true;
            sess.closed_at.get_or_insert(now);
        }
        if fin {
            sess.seen_server_fin = true;
            if sess.seen_client_fin {
                sess.closed_at.get_or_insert(now);
            }
        }
        Some((sess.src, sess.dst))
    }

    fn lookup_for_accept(&mut self, nat_port: u16) -> Option<(u64, SocketAddr, SocketAddr)> {
        let sess = self.by_port.get_mut(&nat_port)?;
        sess.accepted = true;
        sess.last_active = Instant::now();
        Some((sess.gen, sess.src, sess.dst))
    }

    fn mark_closed(&mut self, nat_port: u16, gen: u64) {
        if let Some(sess) = self.by_port.get_mut(&nat_port) {
            if sess.gen == gen {
                sess.closed_at.get_or_insert_with(Instant::now);
            }
        }
    }
}

/// Thread-safe bidirectional IPv4/IPv6 TCP NAT table shared between the Wintun packet loop
/// and the OS `TcpListener` accept tasks.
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
        tun_v4: Ipv4Addr,
        nat_v4: Ipv4Addr,
        listen_v4_port: u16,
        v6: Option<(Ipv6Addr, Ipv6Addr, u16)>,
        hijack: DnsHijackMatcher,
    ) -> Arc<Self> {
        let (tun_v6, nat_v6, listen_v6_port) = match v6 {
            Some((t6, n6, p6)) => (Some(t6), Some(n6), Some(p6)),
            None => (None, None, None),
        };
        Arc::new(Self {
            tun_v4,
            nat_v4,
            listen_v4_port,
            tun_v6,
            nat_v6,
            listen_v6_port,
            hijack,
            table_v4: Mutex::new(NatInner::new(listen_v4_port)),
            table_v6: Mutex::new(NatInner::new(listen_v6_port.unwrap_or(0))),
            probe_armed: AtomicBool::new(false),
            probe_dst_v4: SocketAddrV4::new(nat_v4, 9),
            probe_fwd_seen: AtomicU32::new(0),
            probe_rev_seen: AtomicU32::new(0),
            probe_accepted: AtomicU32::new(0),
            probe_syn_csum_ok: AtomicBool::new(true),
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
            self.probe_fwd_seen.load(Ordering::Relaxed),
            self.probe_rev_seen.load(Ordering::Relaxed),
            self.probe_accepted.load(Ordering::Relaxed),
            self.probe_syn_csum_ok.load(Ordering::Relaxed),
        )
    }

    pub fn is_probe_dst(&self, dst: SocketAddr) -> bool {
        self.probe_armed.load(Ordering::Acquire) && dst == SocketAddr::V4(self.probe_dst_v4)
    }

    /// Manually registers a specific `(nat_port -> (src, dst))` NAT mapping for loopback tests.
    pub fn insert_test_session_v4_port(
        &self,
        nat_port: u16,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> u64 {
        let mut inner = self.table_v4.lock();
        let gen = inner.next_gen;
        inner.next_gen = inner.next_gen.wrapping_add(1).max(1);
        let now = Instant::now();
        inner.by_tuple.insert((src, dst), nat_port);
        inner.by_port.insert(
            nat_port,
            NatSession {
                gen,
                src,
                dst,
                created_at: now,
                last_active: now,
                accepted: false,
                seen_rst: false,
                seen_client_fin: false,
                seen_server_fin: false,
                closed_at: None,
            },
        );
        gen
    }

    pub fn lookup_for_accept(
        &self,
        is_v6: bool,
        nat_port: u16,
    ) -> Option<(u64, SocketAddr, SocketAddr)> {
        if is_v6 {
            self.table_v6.lock().lookup_for_accept(nat_port)
        } else {
            self.table_v4.lock().lookup_for_accept(nat_port)
        }
    }

    pub fn mark_closed(&self, is_v6: bool, nat_port: u16, gen: u64) {
        if is_v6 {
            self.table_v6.lock().mark_closed(nat_port, gen);
        } else {
            self.table_v4.lock().mark_closed(nat_port, gen);
        }
    }

    pub fn gc(&self) {
        let now = Instant::now();
        self.table_v4.lock().gc(now);
        self.table_v6.lock().gc(now);
    }

    pub fn active_session_counts(&self) -> (usize, usize) {
        (self.table_v4.lock().by_port.len(), self.table_v6.lock().by_port.len())
    }

    /// Inspects a raw L3 IP packet from Wintun. If it is a TCP packet handled by System TCP,
    /// rewrites its IP + TCP headers and checksums **in place** in O(1) time.
    pub fn process_packet(&self, pkt: &mut [u8]) -> SystemTcpAction {
        if pkt.is_empty() {
            return SystemTcpAction::PassThrough;
        }
        match pkt[0] >> 4 {
            4 => self.process_ipv4(pkt),
            6 => self.process_ipv6(pkt),
            _ => SystemTcpAction::PassThrough,
        }
    }

    fn process_ipv4(&self, pkt: &mut [u8]) -> SystemTcpAction {
        if pkt.len() < 40 {
            return SystemTcpAction::PassThrough;
        }
        if pkt[9] != 6 {
            return SystemTcpAction::PassThrough;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl + 20 {
            return SystemTcpAction::Drop;
        }
        let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if total_len < ihl + 20 || total_len > pkt.len() {
            return SystemTcpAction::Drop;
        }
        // Drop fragmented IPv4 TCP packets rather than corrupting ports/checksums
        let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
        if (flags_frag & 0x3FFF) != 0 {
            return SystemTcpAction::Drop;
        }
        let data_off = ((pkt[ihl + 12] >> 4) as usize) * 4;
        if data_off < 20 || ihl + data_off > total_len {
            return SystemTcpAction::Drop;
        }

        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        if is_unroutable_tun_src(IpAddr::V4(src_ip))
            || is_multicast_or_broadcast(IpAddr::V4(dst_ip))
            || dst_ip.is_loopback()
        {
            return SystemTcpAction::Drop;
        }

        let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
        let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
        let tcp_flags = pkt[ihl + 13];

        // Return path: local listener (tun_v4:listen_v4_port) -> nat_v4:nat_port
        if src_ip == self.tun_v4 && src_port == self.listen_v4_port && dst_ip == self.nat_v4 {
            let Some((orig_src, orig_dst)) =
                self.table_v4.lock().reverse_lookup(dst_port, tcp_flags)
            else {
                return SystemTcpAction::Drop;
            };
            let (SocketAddr::V4(orig_src4), SocketAddr::V4(orig_dst4)) = (orig_src, orig_dst)
            else {
                return SystemTcpAction::Drop;
            };
            if self.probe_armed.load(Ordering::Relaxed) && orig_dst4 == self.probe_dst_v4 {
                self.probe_rev_seen.fetch_add(1, Ordering::Relaxed);
            }
            rewrite_ipv4_tcp_in_place(
                pkt,
                ihl,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                *orig_dst4.ip(),
                *orig_src4.ip(),
                orig_dst4.port(),
                orig_src4.port(),
            );
            return SystemTcpAction::Inject;
        }

        // Guard against stray packets sourcing from listener port, NAT peer IP, or destined to TUN self IP
        if (src_ip == self.tun_v4 && src_port == self.listen_v4_port) || src_ip == self.nat_v4 {
            return SystemTcpAction::Drop;
        }
        let orig_src = SocketAddr::V4(SocketAddrV4::new(src_ip, src_port));
        let orig_dst = SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port));
        if dst_ip == self.tun_v4 && !self.hijack.matches_tcp(orig_dst) {
            return SystemTcpAction::Drop;
        }

        // Forward path: App (orig_src -> orig_dst) => (nat_v4:nat_port -> tun_v4:listen_v4_port)
        if self.probe_armed.load(Ordering::Relaxed) && orig_dst == SocketAddr::V4(self.probe_dst_v4) {
            self.probe_fwd_seen.fetch_add(1, Ordering::Relaxed);
            let wire_csum = u16::from_be_bytes([pkt[ihl + 16], pkt[ihl + 17]]);
            if let Some(full) = compute_full_tcp_checksum(pkt) {
                if wire_csum != full {
                    self.probe_syn_csum_ok.store(false, Ordering::Relaxed);
                }
            }
        }
        let Some(nat_port) =
            self.table_v4
                .lock()
                .forward_lookup_or_create(orig_src, orig_dst, tcp_flags)
        else {
            return SystemTcpAction::Drop;
        };

        rewrite_ipv4_tcp_in_place(
            pkt,
            ihl,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            self.nat_v4,
            self.tun_v4,
            nat_port,
            self.listen_v4_port,
        );
        SystemTcpAction::Inject
    }

    fn process_ipv6(&self, pkt: &mut [u8]) -> SystemTcpAction {
        if pkt.len() < 60 {
            return SystemTcpAction::PassThrough;
        }
        if pkt[6] != 6 {
            return SystemTcpAction::PassThrough;
        }
        let (Some(tun_v6), Some(nat_v6), Some(listen_v6_port)) =
            (self.tun_v6, self.nat_v6, self.listen_v6_port)
        else {
            return SystemTcpAction::PassThrough;
        };

        let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        if payload_len < 20 || 40 + payload_len > pkt.len() {
            return SystemTcpAction::Drop;
        }
        let data_off = ((pkt[52] >> 4) as usize) * 4;
        if data_off < 20 || data_off > payload_len {
            return SystemTcpAction::Drop;
        }

        let mut src_bytes = [0u8; 16];
        let mut dst_bytes = [0u8; 16];
        src_bytes.copy_from_slice(&pkt[8..24]);
        dst_bytes.copy_from_slice(&pkt[24..40]);
        let src_ip = Ipv6Addr::from(src_bytes);
        let dst_ip = Ipv6Addr::from(dst_bytes);
        if is_unroutable_tun_src(IpAddr::V6(src_ip))
            || is_multicast_or_broadcast(IpAddr::V6(dst_ip))
            || dst_ip.is_loopback()
        {
            return SystemTcpAction::Drop;
        }

        let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
        let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
        let tcp_flags = pkt[53];

        // Return path: local listener (tun_v6:listen_v6_port) -> nat_v6:nat_port
        if src_ip == tun_v6 && src_port == listen_v6_port && dst_ip == nat_v6 {
            let Some((orig_src, orig_dst)) =
                self.table_v6.lock().reverse_lookup(dst_port, tcp_flags)
            else {
                return SystemTcpAction::Drop;
            };
            let (SocketAddr::V6(orig_src6), SocketAddr::V6(orig_dst6)) = (orig_src, orig_dst)
            else {
                return SystemTcpAction::Drop;
            };
            rewrite_ipv6_tcp_in_place(
                pkt,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                *orig_dst6.ip(),
                *orig_src6.ip(),
                orig_dst6.port(),
                orig_src6.port(),
            );
            return SystemTcpAction::Inject;
        }

        if (src_ip == tun_v6 && src_port == listen_v6_port) || src_ip == nat_v6 {
            return SystemTcpAction::Drop;
        }
        let orig_src = SocketAddr::V6(SocketAddrV6::new(src_ip, src_port, 0, 0));
        let orig_dst = SocketAddr::V6(SocketAddrV6::new(dst_ip, dst_port, 0, 0));
        if dst_ip == tun_v6 && !self.hijack.matches_tcp(orig_dst) {
            return SystemTcpAction::Drop;
        }

        let Some(nat_port) =
            self.table_v6
                .lock()
                .forward_lookup_or_create(orig_src, orig_dst, tcp_flags)
        else {
            return SystemTcpAction::Drop;
        };

        rewrite_ipv6_tcp_in_place(
            pkt,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            nat_v6,
            tun_v6,
            nat_port,
            listen_v6_port,
        );
        SystemTcpAction::Inject
    }
}

/// RFC 1624 Equation 3 incremental one's-complement checksum update over a slice of replaced
/// 16-bit big-endian header words (`O(1)` independent of TCP payload length).
#[inline]
pub fn update_checksum_words(old_csum: u16, old_words: &[u16], new_words: &[u16]) -> u16 {
    debug_assert_eq!(old_words.len(), new_words.len());
    let mut sum: u32 = !old_csum as u32;
    for (&o, &n) in old_words.iter().zip(new_words.iter()) {
        sum += (!o as u32) + (n as u32);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[inline]
fn recompute_ipv4_hdr_checksum(hdr: &mut [u8]) {
    hdr[10] = 0;
    hdr[11] = 0;
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < hdr.len() {
        sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let csum = !(sum as u16);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());
}

#[allow(clippy::too_many_arguments)]
#[inline]
pub fn rewrite_ipv4_tcp_in_place(
    pkt: &mut [u8],
    ihl: usize,
    old_src_ip: Ipv4Addr,
    old_dst_ip: Ipv4Addr,
    old_src_port: u16,
    old_dst_port: u16,
    new_src_ip: Ipv4Addr,
    new_dst_ip: Ipv4Addr,
    new_src_port: u16,
    new_dst_port: u16,
) {
    let os = old_src_ip.octets();
    let od = old_dst_ip.octets();
    let ns = new_src_ip.octets();
    let nd = new_dst_ip.octets();

    let old_words = [
        u16::from_be_bytes([os[0], os[1]]),
        u16::from_be_bytes([os[2], os[3]]),
        u16::from_be_bytes([od[0], od[1]]),
        u16::from_be_bytes([od[2], od[3]]),
        old_src_port,
        old_dst_port,
    ];
    let new_words = [
        u16::from_be_bytes([ns[0], ns[1]]),
        u16::from_be_bytes([ns[2], ns[3]]),
        u16::from_be_bytes([nd[0], nd[1]]),
        u16::from_be_bytes([nd[2], nd[3]]),
        new_src_port,
        new_dst_port,
    ];

    pkt[12..16].copy_from_slice(&ns);
    pkt[16..20].copy_from_slice(&nd);
    recompute_ipv4_hdr_checksum(&mut pkt[..ihl]);

    pkt[ihl..ihl + 2].copy_from_slice(&new_src_port.to_be_bytes());
    pkt[ihl + 2..ihl + 4].copy_from_slice(&new_dst_port.to_be_bytes());

    let old_tcp_csum = u16::from_be_bytes([pkt[ihl + 16], pkt[ihl + 17]]);
    let new_tcp_csum = update_checksum_words(old_tcp_csum, &old_words, &new_words);
    pkt[ihl + 16..ihl + 18].copy_from_slice(&new_tcp_csum.to_be_bytes());
}

#[allow(clippy::too_many_arguments)]
#[inline]
pub fn rewrite_ipv6_tcp_in_place(
    pkt: &mut [u8],
    old_src_ip: Ipv6Addr,
    old_dst_ip: Ipv6Addr,
    old_src_port: u16,
    old_dst_port: u16,
    new_src_ip: Ipv6Addr,
    new_dst_ip: Ipv6Addr,
    new_src_port: u16,
    new_dst_port: u16,
) {
    let os = old_src_ip.segments();
    let od = old_dst_ip.segments();
    let ns = new_src_ip.segments();
    let nd = new_dst_ip.segments();

    let old_words = [
        os[0], os[1], os[2], os[3], os[4], os[5], os[6], os[7],
        od[0], od[1], od[2], od[3], od[4], od[5], od[6], od[7],
        old_src_port,
        old_dst_port,
    ];
    let new_words = [
        ns[0], ns[1], ns[2], ns[3], ns[4], ns[5], ns[6], ns[7],
        nd[0], nd[1], nd[2], nd[3], nd[4], nd[5], nd[6], nd[7],
        new_src_port,
        new_dst_port,
    ];

    pkt[8..24].copy_from_slice(&new_src_ip.octets());
    pkt[24..40].copy_from_slice(&new_dst_ip.octets());
    pkt[40..42].copy_from_slice(&new_src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&new_dst_port.to_be_bytes());

    let old_tcp_csum = u16::from_be_bytes([pkt[56], pkt[57]]);
    let new_tcp_csum = update_checksum_words(old_tcp_csum, &old_words, &new_words);
    pkt[56..58].copy_from_slice(&new_tcp_csum.to_be_bytes());
}

/// Full RFC 1071 TCP checksum computation (for verification and tests).
pub fn compute_full_tcp_checksum(pkt: &[u8]) -> Option<u16> {
    if pkt.is_empty() {
        return None;
    }
    let mut sum: u32 = 0;
    let tcp_slice: &[u8] = match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 40 || pkt[9] != 6 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if ihl < 20 || total_len < ihl + 20 || total_len > pkt.len() {
                return None;
            }
            let tcp_len = (total_len - ihl) as u16;
            sum += u16::from_be_bytes([pkt[12], pkt[13]]) as u32;
            sum += u16::from_be_bytes([pkt[14], pkt[15]]) as u32;
            sum += u16::from_be_bytes([pkt[16], pkt[17]]) as u32;
            sum += u16::from_be_bytes([pkt[18], pkt[19]]) as u32;
            sum += 6u32;
            sum += tcp_len as u32;
            &pkt[ihl..total_len]
        }
        6 => {
            if pkt.len() < 60 || pkt[6] != 6 {
                return None;
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            if payload_len < 20 || 40 + payload_len > pkt.len() {
                return None;
            }
            for chunk in pkt[8..40].chunks_exact(2) {
                sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            }
            let len_u32 = payload_len as u32;
            sum += (len_u32 >> 16) & 0xFFFF;
            sum += len_u32 & 0xFFFF;
            sum += 6u32;
            &pkt[40..40 + payload_len]
        }
        _ => return None,
    };

    let mut i = 0;
    while i + 1 < tcp_slice.len() {
        let word = if i == 16 {
            0u16
        } else {
            u16::from_be_bytes([tcp_slice[i], tcp_slice[i + 1]])
        };
        sum += word as u32;
        i += 2;
    }
    if i < tcp_slice.len() {
        sum += (tcp_slice[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    Some(!(sum as u16))
}

fn bind_system_tcp_listener(addr: SocketAddr) -> Result<TcpListener> {
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let mut last_err = None;
    for attempt in 0..6u32 {
        let sock =
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        sock.set_nonblocking(true)?;
        if addr.is_ipv6() {
            let _ = sock.set_only_v6(true);
        }
        match sock.bind(&addr.into()) {
            Ok(()) => {
                sock.listen(1024)
                    .with_context(|| format!("listen system TCP listener on {addr}"))?;
                let std_listener: std::net::TcpListener = sock.into();
                return Ok(TcpListener::from_std(std_listener)?);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable && attempt < 5 => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                return Err(e).with_context(|| format!("bind system TCP listener on {addr}"));
            }
        }
    }
    Err(anyhow!(
        "bind system TCP listener on {addr} failed after retries: {:?}",
        last_err
    ))
}

struct NatSessionGuard {
    nat: Arc<SystemTcpNat>,
    is_v6: bool,
    nat_port: u16,
    gen: u64,
}

impl Drop for NatSessionGuard {
    fn drop(&mut self) {
        self.nat.mark_closed(self.is_v6, self.nat_port, self.gen);
    }
}

/// Active handle owning the OS `TcpListener` tasks and NAT GC loop for System TCP mode.
pub struct SystemTcpHandle {
    pub nat: Arc<SystemTcpNat>,
    pub enabled: Arc<AtomicBool>,
    cancel: CancellationToken,
}

impl SystemTcpHandle {
    /// Starts local OS TCP listener(s) bound to `tun_v4:0` (and optional `tun_v6:0`) with
    /// native multi-core accept loops and periodic NAT GC.
    pub fn start(
        tun_v4: Ipv4Addr,
        nat_v4: Ipv4Addr,
        v6_addrs: Option<(Ipv6Addr, Ipv6Addr)>,
        hijack: DnsHijackMatcher,
        tunnel: Arc<Tunnel>,
        parent_shutdown: CancellationToken,
    ) -> Result<Self> {
        let listener_v4 = bind_system_tcp_listener(SocketAddr::V4(SocketAddrV4::new(tun_v4, 0)))?;
        let listen_v4_port = listener_v4.local_addr()?.port();

        let (listener_v6, v6_cfg) = if let Some((t6, n6)) = v6_addrs {
            match bind_system_tcp_listener(SocketAddr::V6(SocketAddrV6::new(t6, 0, 0, 0))) {
                Ok(l6) => {
                    let p6 = l6.local_addr()?.port();
                    (Some(l6), Some((t6, n6, p6)))
                }
                Err(err) => {
                    crate::klog_warn!(
                        "[TUN] System TCP IPv6 listener bind on [{t6}]:0 failed ({err:#}); IPv6 TCP will fall back"
                    );
                    (None, None)
                }
            }
        } else {
            (None, None)
        };

        let nat = SystemTcpNat::new(tun_v4, nat_v4, listen_v4_port, v6_cfg, hijack.clone());
        let enabled = Arc::new(AtomicBool::new(true));
        let cancel = parent_shutdown.child_token();

        // Spawn IPv4 accept loop
        spawn_accept_loop(
            listener_v4,
            false,
            nat.clone(),
            hijack.clone(),
            tunnel.clone(),
            cancel.clone(),
        );

        // Spawn optional IPv6 accept loop
        if let Some(l6) = listener_v6 {
            spawn_accept_loop(l6, true, nat.clone(), hijack, tunnel, cancel.clone());
        }

        // Spawn periodic NAT table GC (10s)
        let nat_gc = nat.clone();
        let cancel_gc = cancel.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(10));
            loop {
                tokio::select! {
                    _ = cancel_gc.cancelled() => break,
                    _ = tick.tick() => {
                        nat_gc.gc();
                    }
                }
            }
        });

        Ok(Self {
            nat,
            enabled,
            cancel,
        })
    }

    pub fn disable_and_stop(&self) {
        self.enabled.store(false, Ordering::Release);
        self.nat.set_probe_armed(false);
        self.cancel.cancel();
    }
}

impl Drop for SystemTcpHandle {
    fn drop(&mut self) {
        self.disable_and_stop();
    }
}

fn spawn_accept_loop(
    listener: TcpListener,
    is_v6: bool,
    nat: Arc<SystemTcpNat>,
    hijack: DnsHijackMatcher,
    tunnel: Arc<Tunnel>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, peer)) = accepted else {
                if cancel.is_cancelled() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            };
            let expected_peer_ip = if is_v6 {
                nat.nat_v6.map(IpAddr::V6)
            } else {
                Some(IpAddr::V4(nat.nat_v4))
            };
            if Some(peer.ip()) != expected_peer_ip {
                drop(stream);
                continue;
            }
            let nat_port = peer.port();
            let Some((gen, orig_src, orig_dst)) = nat.lookup_for_accept(is_v6, nat_port) else {
                drop(stream);
                continue;
            };
            crate::common::stream::tune_tcp_stream(&stream);

            // Handle live startup self-probe cleanly without entering Tunnel routing
            if nat.is_probe_dst(orig_dst) {
                nat.probe_accepted.fetch_add(1, Ordering::Relaxed);
                let nat_c = nat.clone();
                tokio::spawn(async move {
                    let _guard = NatSessionGuard {
                        nat: nat_c,
                        is_v6,
                        nat_port,
                        gen,
                    };
                    let _ = stream.write_all(SYSTEM_TCP_PROBE_REPLY).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                });
                continue;
            }

            let nat_c = nat.clone();
            let tun_c = tunnel.clone();
            let cancel_c = cancel.clone();
            let is_tcp_dns = hijack.matches_tcp(orig_dst);
            tokio::spawn(async move {
                let _guard = NatSessionGuard {
                    nat: nat_c,
                    is_v6,
                    nat_port,
                    gen,
                };
                if is_tcp_dns {
                    let _ = handle_tcp_dns_hijack(stream, tun_c, cancel_c).await;
                } else {
                    let meta = Metadata::from_target(
                        Network::Tcp,
                        "tun",
                        Some(orig_src),
                        TargetAddr::Ip(orig_dst),
                    );
                    if let Err(err) = tun_c.handle_tcp_stream(Box::new(stream), meta).await {
                        crate::klog_debug!("[TUN] system TCP relay ended ({orig_dst}): {err:#}");
                    }
                }
            });
        }
    });
}

/// Executes an end-to-end live TCP handshake & data check through the active Wintun interface,
/// NAT rewriter, Windows `tcpip.sys`, Firewall, and WFP filters.
///
/// Allows brief NDIS media-connect bring-up and retries across multiple short attempts (avoiding
/// Windows' 1000ms initial SYN RTO trap), succeeding in ~50ms on healthy hosts and reporting exact
/// hop diagnostics on timeout if a third-party AV/WFP filter silently drops NAT'd SYN packets.
pub async fn run_system_tcp_self_probe(
    nat: &SystemTcpNat,
    total_budget: Duration,
) -> Result<()> {
    nat.set_probe_armed(true);
    // Give Windows NDIS a brief moment after WintunStartSession to mark MediaConnectStateConnected.
    tokio::time::sleep(Duration::from_millis(60)).await;

    let deadline = Instant::now() + total_budget;
    let mut last_err = String::from("timed out");
    let mut succeeded = false;

    for attempt in 0..4u32 {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let attempt_timeout = rem.min(Duration::from_millis(400));
        let res = tokio::time::timeout(attempt_timeout, async {
            let sock = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )?;
            sock.set_nonblocking(true)?;
            let _ = sock.set_nodelay(true);
            // Bind strictly to `tun_v4` (NOT physical egress IF) so Windows routes `tun_v4 -> nat_v4:9`
            // directly through Wintun!
            let local_bind = SocketAddr::V4(SocketAddrV4::new(nat.tun_v4, 0));
            sock.bind(&local_bind.into())?;
            let tokio_sock = tokio::net::TcpSocket::from_std_stream(sock.into());
            let mut stream: TcpStream = tokio_sock
                .connect(SocketAddr::V4(nat.probe_dst_v4))
                .await?;
            let mut buf = [0u8; 32];
            let n = stream.read(&mut buf).await?;
            if &buf[..n] != SYSTEM_TCP_PROBE_REPLY {
                return Err(anyhow!(
                    "unexpected system TCP probe payload ({n} bytes)"
                ));
            }
            Ok::<(), anyhow::Error>(())
        })
        .await;

        match res {
            Ok(Ok(())) => {
                succeeded = true;
                break;
            }
            Ok(Err(e)) => {
                last_err = format!("attempt {} failed: {e}", attempt + 1);
            }
            Err(_) => {
                last_err = format!("attempt {} timed out", attempt + 1);
            }
        }
        if attempt < 3 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    }

    let diag = nat.probe_diag();
    nat.set_probe_armed(false);

    if succeeded {
        Ok(())
    } else {
        Err(anyhow!("{last_err} ({diag})"))
    }
}
