//! Native OS TCP stack redirection ("system" TUN TCP) for Windows Wintun.
use {
    crate::{
        common::{stream::tune_tcp_stream, FastMap, Metadata, Network, TargetAddr},
        dns::serve_dns_tcp_stream,
        inbound::tun::stack::{
            be16, internet_checksum, ip4, ip6, is_multicast_or_broadcast, is_unroutable_tun_src,
            ms, parse_ip_packet, parse_tcp_l4, pseudo_sum, put16, secs, skip_ipv6_ext_headers,
            DnsHijackMatcher,
        },
        klog_debug, klog_warn,
        tunnel::Tunnel,
    },
    anyhow::{anyhow, Context, Result},
    ipnet::{Ipv4Net, Ipv6Net},
    parking_lot::Mutex,
    socket2::{Domain, Protocol, Socket, Type},
    std::{
        io::ErrorKind::AddrNotAvailable,
        net::{
            IpAddr::{self, V4, V6},
            Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4,
        },
        sync::{
            atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::*},
            Arc,
        },
        thread::sleep as tsleep,
        time::{Duration, Instant},
    },
    tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        spawn,
        time::{interval, sleep, timeout},
    },
    tokio_util::sync::CancellationToken,
};
const NAT_PORT_MIN: u16 = 10_000;
const NAT_PORT_MAX: u16 = 60_000;
const MAX_SESSIONS: usize = 16_384;
const LOOPBACK_SOCK_BUF: usize = 1024 * 1024;
pub const SYSTEM_TCP_PROBE_REPLY: &[u8] = b"FLETCH-SYS-OK";
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemTcpAction {
    Inject,
    Drop,
    PassThrough,
}
pub fn derive_nat_v4(net: Ipv4Net) -> Ipv4Addr {
    let (a, raw) = (net.addr(), u32::from(net.addr()));
    let (p1, m1) = (
        Ipv4Addr::from(raw.wrapping_add(1)),
        Ipv4Addr::from(raw.wrapping_sub(1)),
    );
    if net.prefix_len() <= 30 && net.contains(&p1) && p1 != net.broadcast() && p1 != a {
        return p1;
    }
    if net.prefix_len() <= 30 && net.contains(&m1) && m1 != net.network() && m1 != a {
        return m1;
    }
    Ipv4Addr::from(raw ^ 1)
}
pub fn derive_nat_v6(net: Ipv6Net) -> Ipv6Addr {
    let (a, raw) = (net.addr(), u128::from(net.addr()));
    for c in [
        Ipv6Addr::from(raw.wrapping_add(1)),
        Ipv6Addr::from(raw.wrapping_sub(1)),
    ] {
        if net.prefix_len() <= 126 && net.contains(&c) && c != a {
            return c;
        }
    }
    Ipv6Addr::from(raw ^ 1)
}
#[derive(Debug, Clone)]
struct NatSession {
    gen: u64,
    src: SocketAddr,
    dst: SocketAddr,
    created: u32,
    active: u32,
    accepted: bool,
    rst: bool,
    cli_fin: bool,
    srv_fin: bool,
    closed_at: u32,
}
impl NatSession {
    fn new(gen: u64, src: SocketAddr, dst: SocketAddr, now: u32) -> Self {
        Self {
            gen,
            src,
            dst,
            created: now,
            active: now,
            accepted: false,
            rst: false,
            cli_fin: false,
            srv_fin: false,
            closed_at: 0,
        }
    }
    #[inline]
    fn closing(&self) -> bool {
        self.closed_at != 0 || self.rst || (self.cli_fin && self.srv_fin)
    }
    #[inline]
    fn expired(&self, now: u32) -> bool {
        (self.rst && now.saturating_sub(self.active) > 3)
            || (self.closed_at != 0 && now.saturating_sub(self.closed_at) > 15)
            || (!self.accepted && now.saturating_sub(self.created) > 20)
            || now.saturating_sub(self.active) > 3600
    }
    #[inline]
    fn apply_flags(&mut self, flags: u8, from_cli: bool, now: u32) {
        self.active = now;
        if (flags & 0x04) != 0 {
            self.rst = true;
            if self.closed_at == 0 {
                self.closed_at = now;
            }
        }
        if (flags & 0x01) != 0 {
            if from_cli {
                self.cli_fin = true;
            } else {
                self.srv_fin = true;
            }
            if self.cli_fin && self.srv_fin && self.closed_at == 0 {
                self.closed_at = now;
            }
        }
    }
}
struct NatInner {
    lport: u16,
    next_port: u16,
    next_gen: u64,
    by_tuple: FastMap<(SocketAddr, SocketAddr), u16>,
    by_port: FastMap<u16, NatSession>,
}
impl NatInner {
    fn new(lport: u16) -> Self {
        Self {
            lport,
            next_port: NAT_PORT_MIN,
            next_gen: 1,
            by_tuple: FastMap::default(),
            by_port: FastMap::default(),
        }
    }
    fn alloc_port(&mut self) -> Option<u16> {
        for _ in 0..=(NAT_PORT_MAX - NAT_PORT_MIN) {
            let p = self.next_port;
            self.next_port = if p >= NAT_PORT_MAX {
                NAT_PORT_MIN
            } else {
                p + 1
            };
            if p != self.lport && !self.by_port.contains_key(&p) {
                return Some(p);
            }
        }
        None
    }
    fn remove_port(&mut self, p: u16) {
        if let Some(s) = self.by_port.remove(&p) {
            if self.by_tuple.get(&(s.src, s.dst)) == Some(&p) {
                self.by_tuple.remove(&(s.src, s.dst));
            }
        }
    }
    fn gc(&mut self, now: u32) {
        let exp: Vec<u16> = self
            .by_port
            .iter()
            .filter(|(_, s)| s.expired(now))
            .map(|(&p, _)| p)
            .collect();
        for p in exp {
            self.remove_port(p);
        }
    }
    fn forward(&mut self, src: SocketAddr, dst: SocketAddr, flags: u8, now: u32) -> Option<u16> {
        let (is_syn, key) = ((flags & 0x17) == 0x02, (src, dst));
        if let Some(&old) = self.by_tuple.get(&key) {
            match self.by_port.get_mut(&old) {
                Some(s) if !(is_syn && s.closing()) => {
                    s.apply_flags(flags, true, now);
                    return Some(old);
                }
                Some(s) => {
                    if s.closed_at == 0 {
                        s.closed_at = now;
                    }
                    self.by_tuple.remove(&key);
                }
                None => {
                    self.by_tuple.remove(&key);
                }
            }
        }
        if !is_syn {
            return None;
        }
        if self.by_port.len() >= MAX_SESSIONS {
            self.gc(now);
            if self.by_port.len() >= MAX_SESSIONS {
                let v = self
                    .by_port
                    .iter()
                    .filter(|(_, s)| s.closing() || !s.accepted)
                    .min_by_key(|(_, s)| s.active)
                    .map(|(&p, _)| p)?;
                self.remove_port(v);
            }
        }
        let (port, gen) = (self.alloc_port()?, self.next_gen);
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        self.by_tuple.insert(key, port);
        self.by_port
            .insert(port, NatSession::new(gen, src, dst, now));
        Some(port)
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
    bc_v4: AtomicU64,
    epoch: Instant,
    cached_sec: AtomicU32,
    pkt_ticks: AtomicU32,
    t4: Mutex<NatInner>,
    t6: Mutex<NatInner>,
    probe_armed: AtomicBool,
    pub probe_dst_v4: SocketAddrV4,
    probe_cnt: [AtomicU32; 3],
    probe_csum_ok: AtomicBool,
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
            Some((t, n, p)) => (Some(t), Some(n), Some(p)),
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
            bc_v4: AtomicU64::new(0),
            epoch: Instant::now(),
            cached_sec: AtomicU32::new(1),
            pkt_ticks: AtomicU32::new(0),
            t4: Mutex::new(NatInner::new(listen_v4_port)),
            t6: Mutex::new(NatInner::new(listen_v6_port.unwrap_or(0))),
            probe_armed: AtomicBool::new(false),
            probe_dst_v4: SocketAddrV4::new(nat_v4, 9),
            probe_cnt: [AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0)],
            probe_csum_ok: AtomicBool::new(true),
        })
    }
    #[inline]
    fn refresh_now_s(&self) -> u32 {
        let s = (self.epoch.elapsed().as_secs().min(u32::MAX as u64 - 1) as u32) + 1;
        self.cached_sec.store(s, Relaxed);
        s
    }
    #[inline]
    fn fast_now_s(&self, flags: u8) -> u32 {
        if (flags & 0x07) != 0 || (self.pkt_ticks.fetch_add(1, Relaxed) & 1023) == 0 {
            self.refresh_now_s()
        } else {
            self.cached_sec.load(Relaxed)
        }
    }
    pub fn set_broadcast_v4(&self, bc: Option<Ipv4Addr>) {
        let v = bc.map_or(0, |ip| (1u64 << 32) | u32::from(ip) as u64);
        self.bc_v4.store(v, Relaxed);
    }
    pub fn set_probe_armed(&self, armed: bool) {
        if armed {
            for c in &self.probe_cnt {
                c.store(0, Relaxed);
            }
            self.probe_csum_ok.store(true, Relaxed);
        }
        self.probe_armed.store(armed, Release);
    }
    pub fn probe_diag(&self) -> String {
        let [f, r, a] = &self.probe_cnt;
        format!(
            "fwd={}, rev={}, accepted={}, syn_csum_ok={}",
            f.load(Relaxed),
            r.load(Relaxed),
            a.load(Relaxed),
            self.probe_csum_ok.load(Relaxed)
        )
    }
    pub fn is_probe_dst(&self, dst: SocketAddr) -> bool {
        self.probe_armed.load(Acquire) && dst == SocketAddr::V4(self.probe_dst_v4)
    }
    pub fn insert_test_session_v4_port(&self, port: u16, src: SocketAddr, dst: SocketAddr) -> u64 {
        let now = self.refresh_now_s();
        let mut t = self.t4.lock();
        let gen = t.next_gen;
        t.next_gen = t.next_gen.wrapping_add(1).max(1);
        t.by_tuple.insert((src, dst), port);
        t.by_port.insert(port, NatSession::new(gen, src, dst, now));
        gen
    }
    fn table(&self, is_v6: bool) -> &Mutex<NatInner> {
        if is_v6 {
            &self.t6
        } else {
            &self.t4
        }
    }
    pub fn lookup_for_accept(
        &self,
        is_v6: bool,
        port: u16,
    ) -> Option<(u64, SocketAddr, SocketAddr)> {
        let now = self.refresh_now_s();
        let mut t = self.table(is_v6).lock();
        let s = t.by_port.get_mut(&port)?;
        s.accepted = true;
        s.active = now;
        Some((s.gen, s.src, s.dst))
    }
    pub fn mark_closed(&self, is_v6: bool, port: u16, gen: u64) {
        let now = self.refresh_now_s();
        if let Some(s) = self.table(is_v6).lock().by_port.get_mut(&port) {
            if s.gen == gen && s.closed_at == 0 {
                s.closed_at = now;
            }
        }
    }
    pub fn gc(&self) {
        let now = self.refresh_now_s();
        self.t4.lock().gc(now);
        self.t6.lock().gc(now);
    }
    fn resolve_nat(
        &self,
        is_v6: bool,
        src: SocketAddr,
        dst: SocketAddr,
        flags: u8,
        tun_ip: IpAddr,
        nat_ip: IpAddr,
        lport: u16,
        pkt: &[u8],
        ihl: usize,
    ) -> Option<(SocketAddr, SocketAddr)> {
        let probe = !is_v6 && self.probe_armed.load(Relaxed);
        let pdst = SocketAddr::V4(self.probe_dst_v4);
        let now = self.fast_now_s(flags);
        if src.ip() == tun_ip && src.port() == lport && dst.ip() == nat_ip {
            let mut t = self.table(is_v6).lock();
            let s = t.by_port.get_mut(&dst.port())?;
            s.apply_flags(flags, false, now);
            let (os, od) = (s.src, s.dst);
            if probe && od == pdst {
                self.probe_cnt[1].fetch_add(1, Relaxed);
            }
            return Some((od, os));
        }
        if (src.ip() == tun_ip && src.port() == lport)
            || src.ip() == nat_ip
            || ((dst.ip() == tun_ip || dst.ip() == nat_ip)
                && !self.hijack.matches_tcp(dst)
                && !(probe && dst == pdst))
        {
            return None;
        }
        if probe && dst == pdst {
            self.probe_cnt[0].fetch_add(1, Relaxed);
            if compute_full_tcp_checksum(pkt).is_some_and(|f| be16(pkt, ihl + 16) != f) {
                self.probe_csum_ok.store(false, Relaxed);
            }
        }
        let port = self.table(is_v6).lock().forward(src, dst, flags, now)?;
        Some(((nat_ip, port).into(), (tun_ip, lport).into()))
    }
    pub fn process_packet(&self, pkt: &mut [u8]) -> SystemTcpAction {
        use SystemTcpAction::{Drop, Inject, PassThrough};
        let Some(&first) = pkt.first() else {
            return PassThrough;
        };
        let (is_v6, ihl, total, sip, dip, tun_ip, nat_ip, lport) = match first >> 4 {
            4 => {
                if pkt.len() < 40 || pkt[9] != 6 {
                    return PassThrough;
                }
                let (ihl, tot) = (((pkt[0] & 0xf) as usize) * 4, be16(pkt, 2) as usize);
                if ihl < 20 || tot < ihl + 20 || tot > pkt.len() || (be16(pkt, 6) & 0x3FFF) != 0 {
                    return Drop;
                }
                let dip4 = ip4(pkt, 16);
                let raw_bc = self.bc_v4.load(Relaxed);
                if (raw_bc >> 32) != 0 && dip4 == Ipv4Addr::from(raw_bc as u32) {
                    return Drop;
                }
                (
                    false,
                    ihl,
                    tot,
                    V4(ip4(pkt, 12)),
                    V4(dip4),
                    V4(self.tun_v4),
                    V4(self.nat_v4),
                    self.listen_v4_port,
                )
            }
            6 => {
                if pkt.len() < 60 {
                    return PassThrough;
                }
                let plen = be16(pkt, 4) as usize;
                let tot = 40 + plen;
                if tot > pkt.len() {
                    return if pkt[6] == 6 { Drop } else { PassThrough };
                }
                let (nh, l4_off) = if !matches!(pkt[6], 0 | 43 | 44 | 51 | 60) {
                    (pkt[6], 40)
                } else {
                    match skip_ipv6_ext_headers(pkt, tot) {
                        Some(v) => v,
                        None => return PassThrough,
                    }
                };
                if nh != 6 {
                    return PassThrough;
                }
                let (Some(t6), Some(n6), Some(l6)) =
                    (self.tun_v6, self.nat_v6, self.listen_v6_port)
                else {
                    return PassThrough;
                };
                if tot < l4_off + 20 {
                    return Drop;
                }
                (
                    true,
                    l4_off,
                    tot,
                    V6(ip6(pkt, 8)),
                    V6(ip6(pkt, 24)),
                    V6(t6),
                    V6(n6),
                    l6,
                )
            }
            _ => return PassThrough,
        };
        let Some((sp, dp, fl)) = parse_tcp_l4(&pkt[ihl..total]) else {
            return Drop;
        };
        if is_unroutable_tun_src(sip) || is_multicast_or_broadcast(dip) || dip.is_loopback() {
            return Drop;
        }
        let (src, dst) = ((sip, sp).into(), (dip, dp).into());
        let Some((ns, nd)) = self.resolve_nat(is_v6, src, dst, fl, tun_ip, nat_ip, lport, pkt, ihl)
        else {
            return Drop;
        };
        match (sip, dip, ns, nd) {
            (V4(si), V4(di), SocketAddr::V4(s), SocketAddr::V4(d)) => rewrite_ipv4_tcp_in_place(
                pkt,
                ihl,
                si,
                di,
                sp,
                dp,
                *s.ip(),
                *d.ip(),
                s.port(),
                d.port(),
            ),
            (V6(si), V6(di), SocketAddr::V6(s), SocketAddr::V6(d)) => rewrite_ipv6_tcp_in_place_at(
                pkt,
                ihl,
                si,
                di,
                sp,
                dp,
                *s.ip(),
                *d.ip(),
                s.port(),
                d.port(),
            ),
            _ => return Drop,
        }
        Inject
    }
}

#[inline]
pub fn update_checksum_words(old_csum: u16, old_w: &[u16], new_w: &[u16]) -> u16 {
    let mut sum = !old_csum as u32;
    for (&o, &n) in old_w.iter().zip(new_w.iter()) {
        sum += (!o as u32) + (n as u32);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn rewrite_ipv4_tcp_in_place(
    pkt: &mut [u8],
    ihl: usize,
    os: Ipv4Addr,
    od: Ipv4Addr,
    osp: u16,
    odp: u16,
    ns: Ipv4Addr,
    nd: Ipv4Addr,
    nsp: u16,
    ndp: u16,
) {
    let (osu, odu, nsu, ndu) = (u32::from(os), u32::from(od), u32::from(ns), u32::from(nd));
    let ow = [
        (osu >> 16) as u16,
        osu as u16,
        (odu >> 16) as u16,
        odu as u16,
        osp,
        odp,
    ];
    let nw = [
        (nsu >> 16) as u16,
        nsu as u16,
        (ndu >> 16) as u16,
        ndu as u16,
        nsp,
        ndp,
    ];
    pkt[12..16].copy_from_slice(&ns.octets());
    pkt[16..20].copy_from_slice(&nd.octets());
    put16(
        pkt,
        10,
        update_checksum_words(be16(pkt, 10), &ow[..4], &nw[..4]),
    );
    put16(pkt, ihl, nsp);
    put16(pkt, ihl + 2, ndp);
    put16(
        pkt,
        ihl + 16,
        update_checksum_words(be16(pkt, ihl + 16), &ow, &nw),
    );
}
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn rewrite_ipv6_tcp_in_place_at(
    pkt: &mut [u8],
    l4_off: usize,
    os: Ipv6Addr,
    od: Ipv6Addr,
    osp: u16,
    odp: u16,
    ns: Ipv6Addr,
    nd: Ipv6Addr,
    nsp: u16,
    ndp: u16,
) {
    pkt[8..24].copy_from_slice(&ns.octets());
    pkt[24..40].copy_from_slice(&nd.octets());
    put16(pkt, l4_off, nsp);
    put16(pkt, l4_off + 2, ndp);
    let mut sum = !be16(pkt, l4_off + 16) as u32;
    for (&o, &n) in os.segments().iter().zip(ns.segments().iter()) {
        sum += (!o as u32) + (n as u32);
    }
    for (&o, &n) in od.segments().iter().zip(nd.segments().iter()) {
        sum += (!o as u32) + (n as u32);
    }
    sum += (!osp as u32) + (nsp as u32) + (!odp as u32) + (ndp as u32);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    put16(pkt, l4_off + 16, !(sum as u16));
}
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn rewrite_ipv6_tcp_in_place(
    pkt: &mut [u8],
    os: Ipv6Addr,
    od: Ipv6Addr,
    osp: u16,
    odp: u16,
    ns: Ipv6Addr,
    nd: Ipv6Addr,
    nsp: u16,
    ndp: u16,
) {
    rewrite_ipv6_tcp_in_place_at(pkt, 40, os, od, osp, odp, ns, nd, nsp, ndp);
}
pub fn compute_full_tcp_checksum(pkt: &[u8]) -> Option<u16> {
    let p = parse_ip_packet(pkt)?;
    if p.proto != 6 || p.payload.len() < 20 {
        return None;
    }
    let sum = pseudo_sum(p.src_ip, p.dst_ip, 6, p.payload.len());
    Some(internet_checksum(
        (!internet_checksum(sum, &p.payload[..16])) as u32,
        &p.payload[18..],
    ))
}
fn bind_system_tcp_listener(addr: SocketAddr) -> Result<TcpListener> {
    let (dom, mut last_err) = (
        if addr.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        },
        None,
    );
    for attempt in 0..6u32 {
        let sock = Socket::new(dom, Type::STREAM, Some(Protocol::TCP))?;
        sock.set_nonblocking(true)?;
        if addr.is_ipv6() {
            let _ = sock.set_only_v6(true);
        }
        let _ = sock.set_send_buffer_size(LOOPBACK_SOCK_BUF);
        let _ = sock.set_recv_buffer_size(LOOPBACK_SOCK_BUF);
        match sock.bind(&addr.into()) {
            Ok(()) => {
                sock.listen(1024)
                    .with_context(|| format!("listen {addr}"))?;
                return Ok(TcpListener::from_std(sock.into())?);
            }
            Err(e) if e.kind() == AddrNotAvailable && attempt < 5 => {
                last_err = Some(e);
                tsleep(ms(50));
            }
            Err(e) => return Err(e).with_context(|| format!("bind {addr}")),
        }
    }
    Err(anyhow!("bind {addr} failed: {last_err:?}"))
}
struct NatGuard {
    nat: Arc<SystemTcpNat>,
    is_v6: bool,
    port: u16,
    gen: u64,
}
impl Drop for NatGuard {
    fn drop(&mut self) {
        self.nat.mark_closed(self.is_v6, self.port, self.gen);
    }
}
pub struct SystemTcpHandle {
    pub nat: Arc<SystemTcpNat>,
    pub enabled: Arc<AtomicBool>,
    cancel: CancellationToken,
}
impl SystemTcpHandle {
    pub fn start(
        tun_v4: Ipv4Addr,
        nat_v4: Ipv4Addr,
        v6_addrs: Option<(Ipv6Addr, Ipv6Addr)>,
        hijack: DnsHijackMatcher,
        tunnel: Arc<Tunnel>,
        parent_sd: CancellationToken,
    ) -> Result<Self> {
        let l4 = bind_system_tcp_listener((tun_v4, 0).into())?;
        let p4 = l4.local_addr()?.port();
        let (l6, v6_cfg) = match v6_addrs {
            Some((t6, n6)) => match bind_system_tcp_listener((t6, 0).into()) {
                Ok(l) => {
                    let p6 = l.local_addr()?.port();
                    (Some(l), Some((t6, n6, p6)))
                }
                Err(e) => {
                    klog_warn!("[TUN] SysTCP v6 [{t6}]:0 failed ({e:#})");
                    (None, None)
                }
            },
            None => (None, None),
        };
        let nat = SystemTcpNat::new(tun_v4, nat_v4, p4, v6_cfg, hijack.clone());
        let (enabled, cancel) = (Arc::new(AtomicBool::new(true)), parent_sd.child_token());
        spawn_accept_loop(
            l4,
            false,
            nat.clone(),
            hijack.clone(),
            tunnel.clone(),
            cancel.clone(),
        );
        if let Some(l6) = l6 {
            spawn_accept_loop(l6, true, nat.clone(), hijack, tunnel, cancel.clone());
        }
        let (ng, cg) = (nat.clone(), cancel.clone());
        spawn(async move {
            let mut tick = interval(secs(10));
            loop {
                tokio::select! { _ = cg.cancelled() => break, _ = tick.tick() => ng.gc() }
            }
        });
        Ok(Self {
            nat,
            enabled,
            cancel,
        })
    }
    pub fn disable_and_stop(&self) {
        self.enabled.store(false, Release);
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
    ln: TcpListener,
    is_v6: bool,
    nat: Arc<SystemTcpNat>,
    hijack: DnsHijackMatcher,
    tunnel: Arc<Tunnel>,
    cancel: CancellationToken,
) {
    spawn(async move {
        let exp = if is_v6 {
            nat.nat_v6.map(V6)
        } else {
            Some(V4(nat.nat_v4))
        };
        loop {
            let r = tokio::select! { _ = cancel.cancelled() => break, r = ln.accept() => r };
            let Ok((mut s, peer)) = r else {
                if cancel.is_cancelled() {
                    break;
                }
                sleep(ms(5)).await;
                continue;
            };
            if Some(peer.ip()) != exp {
                continue;
            }
            let Some((gen, src, dst)) = nat.lookup_for_accept(is_v6, peer.port()) else {
                continue;
            };
            tune_tcp_stream(&s);
            let guard = NatGuard {
                nat: nat.clone(),
                is_v6,
                port: peer.port(),
                gen,
            };
            if nat.is_probe_dst(dst) {
                nat.probe_cnt[2].fetch_add(1, Relaxed);
                spawn(async move {
                    let _g = guard;
                    let _ = s.write_all(SYSTEM_TCP_PROBE_REPLY).await;
                    let _ = s.flush().await;
                    let _ = s.shutdown().await;
                });
                continue;
            }
            let (t, c, dns) = (tunnel.clone(), cancel.clone(), hijack.matches_tcp(dst));
            spawn(async move {
                let _g = guard;
                if dns {
                    tokio::select! { _ = c.cancelled() => {}
                    _ = serve_dns_tcp_stream(s, t.dns.clone()) => {} }
                } else {
                    let m =
                        Metadata::from_target(Network::Tcp, "tun", Some(src), TargetAddr::Ip(dst));
                    tokio::select! {
                        _ = c.cancelled() => {}
                        res = t.handle_inbound_tcp_socket(s, Vec::new(), m) => {
                            if let Err(e) = res {
                                klog_debug!("[TUN] system TCP ended ({dst}): {e:#}");
                            }
                        }
                    }
                }
            });
        }
    });
}
pub async fn run_system_tcp_self_probe(nat: &SystemTcpNat, budget: Duration) -> Result<()> {
    nat.set_probe_armed(true);
    sleep(ms(60)).await;
    let (dl, mut last_err, mut ok) = (Instant::now() + budget, String::from("timed out"), false);
    for i in 0..4u32 {
        let rem = dl.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let res = timeout(rem.min(ms(400)), async {
            let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
            sock.set_nonblocking(true)?;
            let _ = sock.set_tcp_nodelay(true);
            sock.bind(&SocketAddr::from((nat.tun_v4, 0)).into())?;
            let mut s: TcpStream = tokio::net::TcpSocket::from_std_stream(sock.into())
                .connect(SocketAddr::V4(nat.probe_dst_v4))
                .await?;
            let mut b = [0u8; 32];
            let n = s.read(&mut b).await?;
            if &b[..n] != SYSTEM_TCP_PROBE_REPLY {
                return Err(anyhow!("unexpected probe ({n}B)"));
            }
            Ok::<(), anyhow::Error>(())
        })
        .await;
        match res {
            Ok(Ok(())) => {
                ok = true;
                break;
            }
            Ok(Err(e)) => last_err = format!("attempt {} failed: {e}", i + 1),
            Err(_) => last_err = format!("attempt {} timed out", i + 1),
        }
        if i < 3 && Instant::now() < dl {
            sleep(ms(60)).await;
        }
    }
    let diag = nat.probe_diag();
    nat.set_probe_armed(false);
    if ok {
        Ok(())
    } else {
        Err(anyhow!("{last_err} ({diag})"))
    }
}
