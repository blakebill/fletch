use {
    crate::{
        common::{
            stream::{tune_tcp_stream, AbortOnDropTcpStream, BoxedStream, PrefixedStream},
            Metadata,
            Network::{Tcp, Udp},
            TargetAddr::{self, Domain, Ip},
        },
        klog_debug, klog_warn,
        log_store::LogLevel::Info,
        tunnel::{ActiveConnection, Tunnel},
    },
    anyhow::{anyhow, bail, Context, Result},
    bytes::{BufMut, BytesMut},
    parking_lot::RwLock,
    socket2::{Domain as S2Dom, Protocol, Socket, Type},
    std::{
        collections::{hash_map::Entry, HashMap},
        future::Future,
        io,
        net::{
            IpAddr::{self, V4, V6},
            Ipv4Addr, Ipv6Addr, SocketAddr,
        },
        sync::{
            atomic::{AtomicBool, Ordering::*},
            Arc,
        },
        time::Duration,
    },
    tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream, UdpSocket},
        spawn,
        sync::Notify,
        time::{sleep, timeout},
    },
    tokio_util::sync::CancellationToken,
};
const HS_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_UDP_RELAYS: usize = 16;
#[inline]
fn canon_ip(ip: IpAddr) -> IpAddr {
    match ip {
        V6(v) => v.to_ipv4_mapped().map(V4).unwrap_or(ip),
        v4 => v4,
    }
}
#[inline]
fn eq_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}
#[inline]
fn transient_udp(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::ConnectionReset || matches!(e.raw_os_error(), Some(10040 | 10054))
}
#[inline]
fn tcp_meta(p: &'static str, peer: SocketAddr, t: TargetAddr) -> Metadata {
    Metadata::from_target(Tcp, p, Some(peer), t)
}
#[inline]
fn s5_rep(c: u8) -> [u8; 10] {
    [5, c, 0, 1, 0, 0, 0, 0, 0, 0]
}
#[inline]
fn e_if(f: bool, e: anyhow::Error) -> Result<()> {
    if f {
        Err(e)
    } else {
        Ok(())
    }
}
#[inline]
fn hp(s: &str) -> Result<TargetAddr> {
    TargetAddr::parse_host_port(s)
}

pub fn resolve_inbound_bind_ips(
    allow_lan: bool,
    bind_addr: &str,
    ipv6: bool,
) -> Vec<(IpAddr, bool)> {
    let dual = |a, b| {
        if ipv6 {
            vec![(V4(a), true), (V6(b), false)]
        } else {
            vec![(V4(a), true)]
        }
    };
    if !allow_lan {
        return dual(Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST);
    }
    let t = bind_addr.trim();
    let bare = t
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(t);
    if bare.is_empty() || bare == "*" {
        return dual(Ipv4Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED);
    }
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return vec![(ip, true)];
    }
    klog_warn!("[inbound] Invalid bind-address '{bind_addr}'; wildcard");
    dual(Ipv4Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED)
}

async fn run_hs<F: Future<Output = Result<T>>, T>(
    sd: &CancellationToken,
    fut: F,
) -> Result<Option<T>> {
    tokio::select! { _ = sd.cancelled() => Ok(None),
    r = timeout(HS_TIMEOUT, fut) => match r { Ok(inner) => inner.map(Some),
        Err(_) => bail!("inbound handshake timeout ({}s)", HS_TIMEOUT.as_secs()) } }
}

pub async fn start_mixed_listener(
    bind: SocketAddr,
    tun: Arc<Tunnel>,
    sd: CancellationToken,
) -> Result<SocketAddr> {
    let dom = if bind.is_ipv6() {
        S2Dom::IPV6
    } else {
        S2Dom::IPV4
    };
    let sock =
        Socket::new(dom, Type::STREAM, Some(Protocol::TCP)).with_context(|| format!("m {bind}"))?;
    if bind.is_ipv6() {
        let _ = sock.set_only_v6(true);
    }
    #[cfg(not(windows))]
    let _ = sock.set_reuse_address(true);
    sock.set_nonblocking(true)?;
    sock.bind(&bind.into())
        .with_context(|| format!("bind {bind}"))?;
    sock.listen(1024)
        .with_context(|| format!("listen {bind}"))?;
    let ln = TcpListener::from_std(sock.into()).with_context(|| format!("adopt {bind}"))?;
    let local = ln.local_addr()?;
    crate::flog_event!(
        Info,
        "inbound",
        "mixed_ready",
        "Mixed proxy listening at {local}"
    );
    spawn(async move {
        loop {
            let res = tokio::select! { _ = sd.cancelled() => break, r = ln.accept() => r };
            let Ok((s, peer)) = res else {
                klog_warn!("mixed accept: {}", res.unwrap_err());
                sleep(Duration::from_millis(50)).await;
                continue;
            };
            tune_tcp_stream(&s);
            let (t, c) = (tun.clone(), sd.clone());
            spawn(async move {
                if let Err(e) = handle_client(s, peer, t, c).await {
                    klog_debug!("mixed client {peer} closed: {e:#}");
                }
            });
        }
    });
    Ok(local)
}

async fn handle_client(
    mut s: TcpStream,
    peer: SocketAddr,
    tun: Arc<Tunnel>,
    sd: CancellationToken,
) -> Result<()> {
    let mut b = [0u8; 512];
    let Some(n) = run_hs(&sd, async { Ok(s.read(&mut b).await?) }).await? else {
        return Ok(());
    };
    match (n, b[0]) {
        (0, _) => Ok(()),
        (_, 0x05) => handle_socks5(s, &b[..n], peer, tun, sd).await,
        (_, 0x04) => {
            let (w, ab) = AbortOnDropTcpStream::pair(s);
            let cli: BoxedStream = if n > 1 {
                Box::new(PrefixedStream::new(b[1..n].to_vec(), w))
            } else {
                Box::new(w)
            };
            handle_socks4(cli, peer, tun, sd, ab).await
        }
        _ => handle_http(s, &b[..n], peer, tun, sd).await,
    }
}

async fn read_cstr(s: &mut BoxedStream, max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    loop {
        let b = s.read_u8().await?;
        if b == 0 {
            return Ok(out);
        }
        if out.len() >= max {
            bail!("SOCKS4 string > {max}B");
        }
        out.push(b);
    }
}
async fn handle_socks4(
    mut s: BoxedStream,
    peer: SocketAddr,
    tun: Arc<Tunnel>,
    sd: CancellationToken,
    ab: Arc<AtomicBool>,
) -> Result<()> {
    let Some(tgt) = run_hs(&sd, async {
        let (cmd, port, mut ip) = (s.read_u8().await?, s.read_u16().await?, [0u8; 4]);
        s.read_exact(&mut ip).await?;
        let _ = read_cstr(&mut s, 512).await?;
        let tgt = if ip[..3] == [0, 0, 0] && ip[3] != 0 {
            let h = String::from_utf8(read_cstr(&mut s, 512).await?)?;
            if h.trim().is_empty() {
                bail!("empty SOCKS4a domain");
            }
            Domain(h, port)
        } else {
            Ip((V4(Ipv4Addr::from(ip)), port).into())
        };
        if cmd != 1 || port == 0 {
            let _ = s.write_all(&[0, 0x5b, 0, 0, 0, 0, 0, 0]).await;
            bail!("bad SOCKS4 (cmd={cmd}, port={port})");
        }
        s.write_all(&[0, 0x5a, 0, 0, 0, 0, 0, 0]).await?;
        Ok(tgt)
    })
    .await?
    else {
        return Ok(());
    };
    tun.handle_tcp_stream_with_abort(s, tcp_meta("Socks4", peer, tgt), Some(&ab))
        .await
}

async fn read_need(s: &mut TcpStream, b: &mut [u8], len: &mut usize, need: usize) -> Result<()> {
    while *len < need {
        let n = s.read(&mut b[*len..]).await?;
        if n == 0 {
            bail!("EOF in SOCKS5");
        }
        *len += n;
    }
    Ok(())
}
async fn s5_fail(s: &mut TcpStream, rep: &[u8], m: &str) -> anyhow::Error {
    let _ = s.write_all(rep).await;
    anyhow!("{m}")
}
async fn handle_socks5(
    mut s: TcpStream,
    init: &[u8],
    peer: SocketAddr,
    tun: Arc<Tunnel>,
    sd: CancellationToken,
) -> Result<()> {
    let (mut b, mut len) = ([0u8; 512], init.len());
    b[..len].copy_from_slice(init);
    let Some((cmd, tgt, rlen, udp)) = run_hs(&sd, async {
        read_need(&mut s, &mut b, &mut len, 2).await?;
        let glen = 2 + b[1] as usize;
        read_need(&mut s, &mut b, &mut len, glen).await?;
        if b[1] == 0 || !b[2..glen].contains(&0) {
            return Err(s5_fail(&mut s, &[5, 0xFF], "SOCKS5 no No-Auth").await);
        }
        s.write_all(&[5, 0]).await?;
        if len > glen {
            b.copy_within(glen..len, 0);
            len -= glen;
        } else {
            len = 0;
        }
        read_need(&mut s, &mut b, &mut len, 4).await?;
        if b[0] != 5 {
            bail!("bad SOCKS5 ver");
        }
        let rlen = match b[3] {
            1 => 10,
            4 => 22,
            3 => {
                read_need(&mut s, &mut b, &mut len, 5).await?;
                7 + b[4] as usize
            }
            x => bail!("bad SOCKS5 atyp 0x{x:02x}"),
        };
        read_need(&mut s, &mut b, &mut len, rlen).await?;
        let (tgt, _) = TargetAddr::parse_socks5_slice(&b[3..rlen])?;
        match b[1] {
            1 if tgt.port() == 0 => Err(s5_fail(&mut s, &s5_rep(1), "SOCKS5 port 0").await),
            1 => {
                s.write_all(&s5_rep(0)).await?;
                Ok((1, tgt, rlen, None))
            }
            3 => {
                let udp = Arc::new(UdpSocket::bind((s.local_addr()?.ip(), 0)).await?);
                #[cfg(windows)]
                {
                    use std::os::windows::io::AsRawSocket;
                    crate::dns::disable_udp_connreset_raw(udp.as_raw_socket() as usize);
                }
                let mut r = BytesMut::with_capacity(32);
                r.put_slice(&[5, 0, 0]);
                Ip(udp.local_addr()?).write_socks5(&mut r)?;
                s.write_all(&r).await?;
                Ok((3, tgt, rlen, Some(udp)))
            }
            x => Err(s5_fail(&mut s, &s5_rep(7), &format!("cmd 0x{x:02x}")).await),
        }
    })
    .await?
    else {
        return Ok(());
    };
    if cmd == 1 {
        let left = if len > rlen {
            b[rlen..len].to_vec()
        } else {
            Vec::new()
        };
        tun.handle_inbound_tcp_socket(s, left, tcp_meta("Socks5", peer, tgt))
            .await
    } else {
        handle_socks5_udp(s, udp.unwrap(), peer, tun, sd).await
    }
}

#[derive(Default)]
struct FakeRev {
    host: HashMap<String, IpAddr>,
    ip: HashMap<IpAddr, IpAddr>,
    port: HashMap<u16, Option<IpAddr>>,
}
impl FakeRev {
    fn record(&mut self, m: &Metadata, fip: IpAddr) {
        if !m.dst_host.is_empty() {
            self.host.insert(m.dst_host.to_ascii_lowercase(), fip);
        }
        if let Some(rip) = m.dst_ip {
            self.ip.insert(canon_ip(rip), fip);
        }
        match self.port.entry(m.dst_port) {
            Entry::Vacant(v) => {
                v.insert(Some(fip));
            }
            Entry::Occupied(mut o) if *o.get() != Some(fip) => {
                o.insert(None);
            }
            _ => {}
        }
    }
    fn rewrite(&self, src: TargetAddr) -> TargetAddr {
        match src {
            Domain(h, p) => match self.host.get(&h.to_ascii_lowercase()) {
                Some(&f) => Ip((f, p).into()),
                None => Domain(h, p),
            },
            Ip(sa) => self
                .ip
                .get(&canon_ip(sa.ip()))
                .copied()
                .or_else(|| self.port.get(&sa.port()).and_then(|&x| x))
                .map_or(Ip(sa), |f| Ip((f, sa.port()).into())),
        }
    }
}

type RelaySlot = (
    Arc<dyn crate::proxy::PacketRelay>,
    Arc<ActiveConnection>,
    Arc<AtomicBool>,
);
struct UdpAssoc {
    tcp: SocketAddr,
    udp: Arc<UdpSocket>,
    tun: Arc<Tunnel>,
    fake: Arc<RwLock<FakeRev>>,
    sweep: Arc<Notify>,
    cancel: CancellationToken,
    relays: HashMap<String, RelaySlot>,
    r2c: Vec<tokio::task::JoinHandle<()>>,
}
impl UdpAssoc {
    fn sweep_dead(&mut self) {
        let conns = &self.tun.connections;
        self.relays.retain(|_, (_, act, dead)| {
            let ok = !dead.load(Acquire) && !act.stats.cancel.is_cancelled();
            if !ok {
                conns.unregister(act.id);
            }
            ok
        });
        self.r2c.retain(|t| !t.is_finished());
    }
    fn teardown(&mut self) {
        self.cancel.cancel();
        for t in self.r2c.drain(..) {
            t.abort();
        }
        for (_, (_, a, _)) in self.relays.drain() {
            self.tun.connections.unregister(a.id);
        }
    }
    async fn dispatch(
        &mut self,
        cli: SocketAddr,
        raw: TargetAddr,
        data: &[u8],
        first: bool,
    ) -> Result<()> {
        let mut meta = Metadata::from_target(
            Udp,
            "Socks5",
            Some(SocketAddr::new(self.tcp.ip(), cli.port())),
            raw.clone(),
        );
        if let Err(e) = self.tun.prepare_udp_meta(&mut meta, Some(data)) {
            return e_if(first, e);
        }
        let (ob, rt, rp) = self.tun.resolve_route(&mut meta).await;
        let name = ob.name().to_string();
        if eq_ci(&name, "REJECT") || eq_ci(&name, "REJECT-DROP") {
            return e_if(first, anyhow!("UDP rejected by {name}"));
        }
        let f_orig = meta
            .is_fake_ip
            .then(|| match &raw {
                Ip(sa) => Some(sa.ip()),
                Domain(h, _) => h.parse().ok(),
            })
            .flatten();
        if let Some(fip) = f_orig {
            self.fake.write().record(&meta, fip);
        }
        self.sweep_dead();
        let (relay, act) = if let Some((r, a, _)) = self.relays.get(&name) {
            (r.clone(), a.clone())
        } else {
            if self.relays.len() >= MAX_UDP_RELAYS {
                return Ok(());
            }
            let d = match ob.dial_udp(&meta).await {
                Ok(d) => d,
                Err(e) => return e_if(first, e),
            };
            let act = self.tun.connections.register(&meta, rt, rp, d.chain);
            let (relay, dead) = (d.conn, Arc::new(AtomicBool::new(false)));
            self.relays
                .insert(name.clone(), (relay.clone(), act.clone(), dead.clone()));
            let (us, rr, ar, tun, fk, ac, sn) = (
                self.udp.clone(),
                relay.clone(),
                act.clone(),
                self.tun.clone(),
                self.fake.clone(),
                self.cancel.clone(),
                self.sweep.clone(),
            );
            self.r2c.push(spawn(async move {
                let mut rb = vec![0u8; 65535];
                loop {
                    let r = tokio::select! { _ = ac.cancelled() => break,
                    _ = ar.stats.cancel.cancelled() => break, r = rr.recv_from(&mut rb) => r };
                    let Ok((n, st)) = r else { break };
                    let mut p = BytesMut::with_capacity(32 + n);
                    p.put_slice(&[0, 0, 0]);
                    if fk.read().rewrite(st).write_socks5(&mut p).is_err() {
                        continue;
                    }
                    p.put_slice(&rb[..n]);
                    if us.send_to(&p, cli).await.is_err() {
                        break;
                    }
                    ar.stats.download.fetch_add(n as u64, Relaxed);
                    tun.connections.traffic.add_download(n as u64);
                }
                dead.store(true, Release);
                sn.notify_one();
            }));
            (relay, act)
        };
        match relay.send_to(data, &meta.target_addr()).await {
            Ok(n) => {
                act.stats.upload.fetch_add(n as u64, Relaxed);
                self.tun.connections.traffic.add_upload(n as u64);
                if let Some(fip) = f_orig.filter(|_| !meta.dst_host.is_empty()) {
                    let ips = self.tun.dns.lookup_cached_ips_any(&meta.dst_host);
                    if !ips.is_empty() {
                        let mut m = self.fake.write();
                        for r in ips {
                            m.ip.insert(canon_ip(r), fip);
                        }
                    }
                }
            }
            Err(_) => {
                if let Some((_, a, d)) = self.relays.remove(&name) {
                    d.store(true, Release);
                    a.stats.cancel.cancel();
                }
                self.tun.connections.unregister(act.id);
            }
        }
        Ok(())
    }
}

async fn handle_socks5_udp(
    mut ctrl: TcpStream,
    udp: Arc<UdpSocket>,
    tcp: SocketAddr,
    tun: Arc<Tunnel>,
    sd: CancellationToken,
) -> Result<()> {
    let (mut buf, mut cb, exp) = (vec![0u8; 65535], [0u8; 64], canon_ip(tcp.ip()));
    let (mut peer_lock, mut ret): (Option<SocketAddr>, Result<()>) = (None, Ok(()));
    let mut st = UdpAssoc {
        tcp,
        udp: udp.clone(),
        tun,
        fake: Arc::new(RwLock::new(FakeRev::default())),
        sweep: Arc::new(Notify::new()),
        cancel: CancellationToken::new(),
        relays: HashMap::new(),
        r2c: Vec::new(),
    };
    loop {
        tokio::select! {
        _ = sd.cancelled() => break, _ = st.sweep.notified() => st.sweep_dead(),
        c = ctrl.read(&mut cb) => if matches!(c, Ok(0) | Err(_)) { break; },
        r = udp.recv_from(&mut buf) => match r {
            Ok((n, src)) if n >= 4 && buf[2] == 0
                && peer_lock.map_or_else(|| canon_ip(src.ip()) == exp, |p| src == p) =>
            { let Ok((t, o)) = TargetAddr::parse_socks5_slice(&buf[3..n]) else { continue };
                if t.port() == 0 { continue; }
                let first = peer_lock.replace(src).is_none();
                if let Err(e) = st.dispatch(src, t, &buf[3 + o..n], first).await {
                    if first { ret = Err(e); break; } } }
            Ok(_) => {} Err(e) if transient_udp(&e) => {}
            Err(e) => { if peer_lock.is_none() { ret = Err(e.into()); } break; } } }
    }
    st.teardown();
    ret
}

async fn handle_http(
    mut s: TcpStream,
    init: &[u8],
    peer: SocketAddr,
    tun: Arc<Tunnel>,
    sd: CancellationToken,
) -> Result<()> {
    let Some((raw, end)) = run_hs(&sd, async {
        let (mut b, mut tmp, mut scan) = (init.to_vec(), [0u8; 1024], 0usize);
        loop {
            if let Some(p) = b[scan..].windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok((b, scan + p + 4));
            }
            if b.len() >= 32 * 1024 {
                bail!("HTTP header > 32KiB");
            }
            scan = b.len().saturating_sub(3);
            let n = s.read(&mut tmp).await?;
            if n == 0 {
                bail!("incomplete HTTP headers");
            }
            b.extend_from_slice(&tmp[..n]);
        }
    })
    .await?
    else {
        return Ok(());
    };
    let (head, left) = (std::str::from_utf8(&raw[..end])?, raw[end..].to_vec());
    let lines: Vec<&str> = head
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let mut p = lines.first().copied().unwrap_or("").split_whitespace();
    let (Some(m), Some(uri), Some(ver), None) = (p.next(), p.next(), p.next(), p.next()) else {
        bail!("bad HTTP request line");
    };
    if !ver.starts_with("HTTP/") {
        bail!("bad HTTP ver '{ver}'");
    }
    if eq_ci(m, "CONNECT") {
        let tgt = hp(uri)?;
        if tgt.port() == 0 {
            bail!("HTTP CONNECT port 0");
        }
        let Some(()) = run_hs(&sd, async {
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            Ok(())
        })
        .await?
        else {
            return Ok(());
        };
        return tun
            .handle_inbound_tcp_socket(s, left, tcp_meta("HTTP", peer, tgt))
            .await;
    }
    let hdrs = &lines[1..];
    let is_abs = !uri.starts_with('/')
        && uri.split_once("://").is_some_and(|(sc, _)| {
            !sc.is_empty()
                && sc.bytes().enumerate().all(|(i, b)| {
                    if i == 0 {
                        b.is_ascii_alphabetic()
                    } else {
                        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
                    }
                })
        });
    let (tgt, path, host_hdr) = if is_abs {
        let u = url::Url::parse(uri).with_context(|| format!("bad HTTP URI '{uri}'"))?;
        if !eq_ci(u.scheme(), "http") {
            let _ = s
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            let _ = s.shutdown().await;
            bail!("unsupported scheme '{}'", u.scheme());
        }
        let rh = u
            .host_str()
            .ok_or_else(|| anyhow!("HTTP URI missing host"))?
            .to_string();
        let bare = rh.trim_start_matches('[').trim_end_matches(']').to_string();
        if bare.is_empty() {
            bail!("HTTP URI empty host");
        }
        let port = u.port().unwrap_or(80);
        let mut path = if u.path().is_empty() {
            "/".into()
        } else {
            u.path().to_string()
        };
        if let Some(q) = u.query() {
            path.push('?');
            path.push_str(q);
        }
        let t = bare
            .parse::<IpAddr>()
            .map(|ip| Ip((ip, port).into()))
            .unwrap_or_else(|_| Domain(bare, port));
        (
            t,
            path,
            if port == 80 {
                rh
            } else {
                format!("{rh}:{port}")
            },
        )
    } else {
        let h = hdrs
            .iter()
            .copied()
            .take_while(|l| !l.is_empty())
            .find_map(|l| {
                l.split_once(':')
                    .filter(|(k, _)| eq_ci(k.trim(), "host"))
                    .map(|(_, v)| v.trim().to_string())
            })
            .filter(|h| !h.is_empty())
            .ok_or_else(|| anyhow!("HTTP missing Host"))?;
        let t = if let Some(r) = h.strip_prefix('[') {
            let i = r.find(']').ok_or_else(|| anyhow!("bad IPv6 Host '{h}'"))?;
            match &r[i + 1..] {
                "" => hp(&format!("{h}:80"))?,
                x if x.starts_with(':') => hp(&h)?,
                _ => bail!("bad IPv6 Host '{h}'"),
            }
        } else if h.contains(':') {
            hp(&h)?
        } else {
            hp(&format!("{h}:80"))?
        };
        (t, uri.to_string(), h)
    };
    if tgt.port() == 0 {
        bail!("HTTP port 0");
    }
    let (mut out, mut saw_host) = (format!("{m} {path} {ver}\r\n").into_bytes(), false);
    for &l in hdrs.iter().take_while(|l| !l.is_empty()) {
        if let Some((k, _)) = l.split_once(':') {
            let kl = k.trim();
            if eq_ci(kl, "proxy-connection")
                || eq_ci(kl, "proxy-authorization")
                || eq_ci(kl, "connection")
            {
                continue;
            }
            if eq_ci(kl, "host") {
                if is_abs {
                    continue;
                }
                saw_host = true;
            }
        }
        out.extend_from_slice(l.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if is_abs || !saw_host {
        out.extend_from_slice(format!("Host: {host_hdr}\r\n").as_bytes());
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(&left);
    tun.handle_inbound_tcp_socket(s, out, tcp_meta("HTTP", peer, tgt))
        .await
}
