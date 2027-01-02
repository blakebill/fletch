use {
    super::{
        canon_ip, FakeRev, FastDispatchOutcome, PreRoutedUdp, UdpRelayPool, UdpRelayPoolHandle,
    },
    crate::{
        common::{
            stream::{tune_tcp_stream, AbortOnDropTcpStream, BoxedStream, PrefixedStream},
            Metadata,
            Network::{Tcp, Udp},
            TargetAddr::{self, Domain, Ip},
        },
        klog_debug, klog_warn,
        log_store::LogLevel::Info,
        transport::tls::accept_tls,
        tunnel::{ProxyHandshake, Tunnel},
    },
    anyhow::{anyhow, bail, Context, Result},
    base64::{engine::general_purpose as b64, Engine},
    bytes::{BufMut, BytesMut},
    parking_lot::RwLock,
    socket2::{Domain as S2Dom, Protocol, Socket, Type},
    std::{
        future::Future,
        net::{
            IpAddr::{self, V4, V6},
            Ipv4Addr, Ipv6Addr, SocketAddr,
        },
        sync::{atomic::AtomicBool, Arc},
        time::Duration,
    },
    tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream, UdpSocket},
        spawn,
        sync::{Mutex, Notify, Semaphore},
        time::{sleep, timeout},
    },
    tokio_util::sync::CancellationToken,
};
const HS_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_MIXED_TCP_CONNS: usize = 4096;
#[inline]
fn eq_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}
use crate::common::is_transient_udp_err as transient_udp;
#[derive(Clone)]
pub struct MixedListenerOptions {
    pub inbound_name: String,
    pub inbound_port: u16,
    pub special_proxy: Option<String>,
    pub allow_http: bool,
    pub allow_socks: bool,
    pub allow_udp: bool,
    pub block_private_egress: bool,
    pub users: Arc<Vec<(String, String)>>,
    pub tls: Option<Arc<rustls::ServerConfig>>,
}
impl Default for MixedListenerOptions {
    fn default() -> Self {
        Self {
            inbound_name: String::new(),
            inbound_port: 0,
            special_proxy: None,
            allow_http: true,
            allow_socks: true,
            allow_udp: true,
            block_private_egress: false,
            users: Arc::new(Vec::new()),
            tls: None,
        }
    }
}
impl MixedListenerOptions {
    fn verify_user(&self, user: &str, pass: &str) -> Option<String> {
        if self.users.is_empty() {
            return None;
        }
        self.users
            .iter()
            .find(|(u, p)| u == user && p == pass)
            .map(|(u, _)| u.clone())
    }
    fn make_meta(
        &self,
        net: crate::common::Network,
        proto: &'static str,
        peer: SocketAddr,
        user: Option<String>,
        t: TargetAddr,
    ) -> Metadata {
        let mut m = Metadata::from_target(net, proto, Some(peer), t);
        m.inbound_name = self.inbound_name.clone();
        m.inbound_port = self.inbound_port;
        m.inbound_user = user;
        m.special_proxy = self.special_proxy.clone();
        m.block_private_egress = self.block_private_egress;
        m
    }
}
use crate::common::socks5_reply_bytes as s5_rep;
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

pub fn try_resolve_inbound_bind_ips(
    allow_lan: bool,
    bind_addr: &str,
    ipv6: bool,
) -> Result<Vec<(IpAddr, bool)>> {
    let dual = |a, b| {
        if ipv6 {
            vec![(V4(a), true), (V6(b), false)]
        } else {
            vec![(V4(a), true)]
        }
    };
    if !allow_lan {
        return Ok(dual(Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST));
    }
    match crate::config::parse_bind_ip_address(bind_addr)? {
        None => Ok(dual(Ipv4Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED)),
        Some(ip) => Ok(vec![(ip, true)]),
    }
}

pub fn resolve_inbound_bind_ips(
    allow_lan: bool,
    bind_addr: &str,
    ipv6: bool,
) -> Vec<(IpAddr, bool)> {
    try_resolve_inbound_bind_ips(allow_lan, bind_addr, ipv6).unwrap_or_else(|e| {
        klog_warn!("[inbound] {e}; falling back to localhost");
        if ipv6 {
            vec![
                (V4(Ipv4Addr::LOCALHOST), true),
                (V6(Ipv6Addr::LOCALHOST), false),
            ]
        } else {
            vec![(V4(Ipv4Addr::LOCALHOST), true)]
        }
    })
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
    start_mixed_listener_with_opts(bind, MixedListenerOptions::default(), tun, sd).await
}

pub async fn start_mixed_listener_with_opts(
    bind: SocketAddr,
    mut opts: MixedListenerOptions,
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
    if opts.inbound_port == 0 {
        opts.inbound_port = local.port();
    }
    let opts = Arc::new(opts);
    crate::flog_event!(
        Info,
        "inbound",
        "mixed_ready",
        "Mixed proxy listening at {local}"
    );
    let sem = Arc::new(Semaphore::new(MAX_MIXED_TCP_CONNS));
    spawn(async move {
        loop {
            let res = tokio::select! { _ = sd.cancelled() => break, r = ln.accept() => r };
            let Ok((s, peer)) = res else {
                klog_warn!("mixed accept: {}", res.unwrap_err());
                sleep(Duration::from_millis(50)).await;
                continue;
            };
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                klog_debug!("mixed connection cap reached, dropping {peer}");
                continue;
            };
            tune_tcp_stream(&s);
            let (t, c, o) = (tun.clone(), sd.clone(), opts.clone());
            spawn(async move {
                let _permit = permit;
                if let Err(e) = handle_client(s, peer, o, t, c).await {
                    klog_debug!("mixed client {peer} closed: {e:#}");
                }
            });
        }
    });
    Ok(local)
}

async fn handle_client(
    s: TcpStream,
    peer: SocketAddr,
    opts: Arc<MixedListenerOptions>,
    tun: Arc<Tunnel>,
    sd: CancellationToken,
) -> Result<()> {
    let local_ip = s.local_addr()?.ip();
    if let Some(tls_cfg) = opts.tls.clone() {
        let Some(tls) = run_hs(&sd, accept_tls(s, tls_cfg, HS_TIMEOUT)).await? else {
            return Ok(());
        };
        return handle_boxed_client(Box::new(tls), local_ip, peer, opts, tun, sd, None).await;
    }
    let (w, ab) = AbortOnDropTcpStream::pair(s);
    handle_boxed_client(Box::new(w), local_ip, peer, opts, tun, sd, Some(ab)).await
}

async fn handle_boxed_client(
    mut s: BoxedStream,
    local_ip: IpAddr,
    peer: SocketAddr,
    opts: Arc<MixedListenerOptions>,
    tun: Arc<Tunnel>,
    sd: CancellationToken,
    ab: Option<Arc<AtomicBool>>,
) -> Result<()> {
    let mut b = [0u8; 512];
    let Some(n) = run_hs(&sd, async { Ok(s.read(&mut b).await?) }).await? else {
        return Ok(());
    };
    match (n, b[0]) {
        (0, _) => Ok(()),
        (_, 0x05) if opts.allow_socks => {
            handle_socks5(s, &b[..n], local_ip, peer, opts, tun, sd, ab).await
        }
        (_, 0x04) if opts.allow_socks && opts.users.is_empty() => {
            let cli: BoxedStream = if n > 1 {
                Box::new(PrefixedStream::new(b[1..n].to_vec(), s))
            } else {
                s
            };
            handle_socks4(cli, peer, opts, tun, sd, ab).await
        }
        (_, 0x04) | (_, 0x05) => bail!("SOCKS disabled or requires auth on listener"),
        _ if opts.allow_http => handle_http(s, &b[..n], peer, opts, tun, sd, ab).await,
        _ => bail!("HTTP disabled on listener"),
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
    opts: Arc<MixedListenerOptions>,
    tun: Arc<Tunnel>,
    sd: CancellationToken,
    ab: Option<Arc<AtomicBool>>,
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
        Ok(tgt)
    })
    .await?
    else {
        return Ok(());
    };
    tun.handle_proxy_tcp_stream(
        s,
        Vec::new(),
        opts.make_meta(Tcp, "Socks4", peer, None, tgt),
        ProxyHandshake::Socks4,
        ab.as_deref(),
        &sd,
    )
    .await
}

async fn read_need(s: &mut BoxedStream, b: &mut [u8], len: &mut usize, need: usize) -> Result<()> {
    while *len < need {
        let n = s.read(&mut b[*len..]).await?;
        if n == 0 {
            bail!("EOF in SOCKS5");
        }
        *len += n;
    }
    Ok(())
}
async fn s5_fail(s: &mut BoxedStream, rep: &[u8], m: &str) -> anyhow::Error {
    let _ = s.write_all(rep).await;
    let _ = s.flush().await;
    anyhow!("{m}")
}
#[allow(clippy::too_many_arguments)]
async fn handle_socks5(
    mut s: BoxedStream,
    init: &[u8],
    local_ip: IpAddr,
    peer: SocketAddr,
    opts: Arc<MixedListenerOptions>,
    tun: Arc<Tunnel>,
    sd: CancellationToken,
    ab: Option<Arc<AtomicBool>>,
) -> Result<()> {
    let (mut b, mut len) = ([0u8; 600], init.len());
    b[..len].copy_from_slice(init);
    let Some((cmd, tgt, rlen, udp, user)) = run_hs(&sd, async {
        read_need(&mut s, &mut b, &mut len, 2).await?;
        let glen = 2 + b[1] as usize;
        read_need(&mut s, &mut b, &mut len, glen).await?;
        let need_auth = !opts.users.is_empty();
        let chosen = if need_auth {
            if b[1] == 0 || !b[2..glen].contains(&2) {
                return Err(s5_fail(&mut s, &[5, 0xFF], "SOCKS5 requires user/pass auth").await);
            }
            2u8
        } else {
            if b[1] == 0 || !b[2..glen].contains(&0) {
                return Err(s5_fail(&mut s, &[5, 0xFF], "SOCKS5 no No-Auth").await);
            }
            0u8
        };
        s.write_all(&[5, chosen]).await?;
        s.flush().await?;
        if len > glen {
            b.copy_within(glen..len, 0);
            len -= glen;
        } else {
            len = 0;
        }
        let user = if chosen == 2 {
            read_need(&mut s, &mut b, &mut len, 2).await?;
            if b[0] != 1 {
                return Err(s5_fail(&mut s, &[1, 1], "bad SOCKS5 auth ver").await);
            }
            let ulen = b[1] as usize;
            read_need(&mut s, &mut b, &mut len, 2 + ulen + 1).await?;
            let plen = b[2 + ulen] as usize;
            let alen = 3 + ulen + plen;
            read_need(&mut s, &mut b, &mut len, alen).await?;
            let uname = std::str::from_utf8(&b[2..2 + ulen]).unwrap_or("");
            let upass = std::str::from_utf8(&b[3 + ulen..alen]).unwrap_or("");
            let Some(authed) = opts.verify_user(uname, upass) else {
                return Err(s5_fail(&mut s, &[1, 1], "SOCKS5 auth failed").await);
            };
            s.write_all(&[1, 0]).await?;
            s.flush().await?;
            if len > alen {
                b.copy_within(alen..len, 0);
                len -= alen;
            } else {
                len = 0;
            }
            Some(authed)
        } else {
            None
        };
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
            1 => Ok((1, tgt, rlen, None, user)),
            3 if !opts.allow_udp => Err(s5_fail(&mut s, &s5_rep(7), "SOCKS5 UDP disabled").await),
            3 => {
                let udp = Arc::new(UdpSocket::bind((local_ip, 0)).await?);
                #[cfg(windows)]
                {
                    use std::os::windows::io::AsRawSocket;
                    crate::dns::disable_udp_connreset_raw(udp.as_raw_socket() as usize);
                }
                let mut r = BytesMut::with_capacity(32);
                r.put_slice(&[5, 0, 0]);
                Ip(udp.local_addr()?).write_socks5(&mut r)?;
                s.write_all(&r).await?;
                s.flush().await?;
                Ok((3, tgt, rlen, Some(udp), user))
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
        tun.handle_proxy_tcp_stream(
            s,
            left,
            opts.make_meta(Tcp, "Socks5", peer, user, tgt),
            ProxyHandshake::Socks5,
            ab.as_deref(),
            &sd,
        )
        .await
    } else {
        handle_socks5_udp(s, udp.unwrap(), peer, opts, user, tun, sd).await
    }
}

#[allow(clippy::too_many_arguments)]
async fn socks5_dial_and_send_udp(
    ph: UdpRelayPoolHandle,
    udp: Arc<UdpSocket>,
    fk: Arc<RwLock<FakeRev>>,
    sweep: Arc<Notify>,
    tcp_ip: IpAddr,
    opts: Arc<MixedListenerOptions>,
    user: Option<String>,
    cli: SocketAddr,
    raw: TargetAddr,
    pre_routed: Option<Box<PreRoutedUdp>>,
    payload: Vec<u8>,
) {
    let Some(pre) = ph
        .resolve_pre_routed(pre_routed, &raw, &payload, Some(&fk), true, || {
            opts.make_meta(
                Udp,
                "Socks5",
                SocketAddr::new(tcp_ip, cli.port()),
                user,
                raw.clone(),
            )
        })
        .await
    else {
        return;
    };
    let (us, fk_rx, ret_mode, rx_buf) = (
        udp.clone(),
        fk.clone(),
        pre.ret_mode.clone(),
        Arc::new(Mutex::new(BytesMut::new())),
    );
    let Ok(Some((ob_name, relay, act))) = ph
        .get_or_dial(
            pre.slot_key.clone(),
            pre.ob.clone(),
            pre.rt.clone(),
            pre.rp.clone(),
            pre.route_gen,
            &pre.meta,
            Some(sweep),
            move |st, pkt| {
                let (us, fk_rx, ret_mode, rx_buf) =
                    (us.clone(), fk_rx.clone(), ret_mode.clone(), rx_buf.clone());
                async move {
                    let mut p = rx_buf.lock().await;
                    p.clear();
                    p.reserve(32 + pkt.len());
                    p.put_slice(&[0, 0, 0]);
                    if FakeRev::rewrite_reply_with_lock(&fk_rx, st, &ret_mode)
                        .write_socks5(&mut p)
                        .is_err()
                    {
                        return true;
                    }
                    p.put_slice(&pkt);
                    us.send_to(&p, cli).await.is_ok()
                }
            },
        )
        .await
    else {
        return;
    };
    if ph
        .send_payload(&ob_name, &relay, &act, &pre.meta.target_addr(), &payload)
        .await
        .is_ok()
    {
        ph.record_fake_post_send(&pre, &fk);
    }
}

struct UdpAssoc {
    tcp: SocketAddr,
    udp: Arc<UdpSocket>,
    opts: Arc<MixedListenerOptions>,
    user: Option<String>,
    fake: Arc<RwLock<FakeRev>>,
    sweep: Arc<Notify>,
    pool: UdpRelayPool,
}
impl UdpAssoc {
    fn dispatch(&self, cli: SocketAddr, raw: TargetAddr, data: &[u8], first: bool) -> Result<()> {
        match self.pool.try_dispatch_fast(
            &raw,
            data,
            Some(&self.fake),
            true,
            || {
                self.opts.make_meta(
                    Udp,
                    "Socks5",
                    SocketAddr::new(self.tcp.ip(), cli.port()),
                    self.user.clone(),
                    raw.clone(),
                )
            },
            || {},
        ) {
            FastDispatchOutcome::SentFast(_) | FastDispatchOutcome::EnqueuedWarm => Ok(()),
            FastDispatchOutcome::PrepareErr(e) => e_if(first, e),
            FastDispatchOutcome::Rejected(name) => e_if(first, anyhow!("UDP rejected by {name}")),
            FastDispatchOutcome::NeedDial(pre) => {
                let raw_clone = raw.clone();
                self.pool.run_or_enqueue_slow(
                    raw,
                    data.len(),
                    socks5_dial_and_send_udp(
                        self.pool.handle(),
                        self.udp.clone(),
                        self.fake.clone(),
                        self.sweep.clone(),
                        self.tcp.ip(),
                        self.opts.clone(),
                        self.user.clone(),
                        cli,
                        raw_clone,
                        pre,
                        data.to_vec(),
                    ),
                );
                Ok(())
            }
        }
    }
}

async fn handle_socks5_udp(
    mut ctrl: BoxedStream,
    udp: Arc<UdpSocket>,
    tcp: SocketAddr,
    opts: Arc<MixedListenerOptions>,
    user: Option<String>,
    tun: Arc<Tunnel>,
    sd: CancellationToken,
) -> Result<()> {
    let (mut buf, mut cb, exp) = (vec![0u8; 65535], [0u8; 64], canon_ip(tcp.ip()));
    let (mut peer_lock, mut ret): (Option<SocketAddr>, Result<()>) = (None, Ok(()));
    let st = UdpAssoc {
        tcp,
        udp: udp.clone(),
        opts,
        user,
        fake: Arc::new(RwLock::new(FakeRev::default())),
        sweep: Arc::new(Notify::new()),
        pool: UdpRelayPool::new(tun, sd.child_token()),
    };
    loop {
        tokio::select! {
        _ = sd.cancelled() => break, _ = st.sweep.notified() => st.pool.sweep_dead(),
        c = ctrl.read(&mut cb) => if matches!(c, Ok(0) | Err(_)) { break; },
        r = udp.recv_from(&mut buf) => match r {
            Ok((n, src)) if n >= 4 && buf[2] == 0
                && peer_lock.map_or_else(|| canon_ip(src.ip()) == exp, |p| src == p) =>
            { let Ok((t, o)) = TargetAddr::parse_socks5_slice(&buf[3..n]) else { continue };
                if t.port() == 0 { continue; }
                let first = peer_lock.replace(src).is_none();
                if let Err(e) = st.dispatch(src, t, &buf[3 + o..n], first) {
                    if first { ret = Err(e); break; } } }
            Ok(_) => {} Err(e) if transient_udp(&e) => {}
            Err(e) => { if peer_lock.is_none() { ret = Err(e.into()); } break; } } }
    }
    st.pool.teardown();
    ret
}

fn check_http_proxy_auth(opts: &MixedListenerOptions, hdrs: &[&str]) -> Result<Option<String>> {
    if opts.users.is_empty() {
        return Ok(None);
    }
    let raw = hdrs
        .iter()
        .copied()
        .take_while(|l| !l.is_empty())
        .find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| eq_ci(k.trim(), "proxy-authorization"))
                .map(|(_, v)| v.trim())
        });
    let Some(val) = raw else {
        bail!("missing Proxy-Authorization");
    };
    let Some((scheme, tok)) = val.split_once(' ') else {
        bail!("malformed Proxy-Authorization");
    };
    if !eq_ci(scheme.trim(), "basic") {
        bail!("unsupported Proxy-Authorization scheme");
    }
    let decoded = b64::STANDARD
        .decode(tok.trim())
        .map_err(|_| anyhow!("invalid base64 Proxy-Authorization"))?;
    let creds = std::str::from_utf8(&decoded).map_err(|_| anyhow!("non-utf8 credentials"))?;
    let (u, p) = creds
        .split_once(':')
        .ok_or_else(|| anyhow!("missing colon in credentials"))?;
    opts.verify_user(u, p)
        .map(Some)
        .ok_or_else(|| anyhow!("HTTP proxy auth rejected"))
}

async fn handle_http(
    mut s: BoxedStream,
    init: &[u8],
    peer: SocketAddr,
    opts: Arc<MixedListenerOptions>,
    tun: Arc<Tunnel>,
    sd: CancellationToken,
    ab: Option<Arc<AtomicBool>>,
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
    let hdrs = &lines[1..];
    let user = match check_http_proxy_auth(&opts, hdrs) {
        Ok(u) => u,
        Err(e) => {
            let _ = s
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Fletch\"\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = s.shutdown().await;
            return Err(e);
        }
    };
    if eq_ci(m, "CONNECT") {
        let tgt = hp(uri)?;
        if tgt.port() == 0 {
            bail!("HTTP CONNECT port 0");
        }
        return tun
            .handle_proxy_tcp_stream(
                s,
                left,
                opts.make_meta(Tcp, "HTTP", peer, user, tgt),
                ProxyHandshake::HttpConnect,
                ab.as_deref(),
                &sd,
            )
            .await;
    }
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
    tun.handle_proxy_tcp_stream(
        s,
        out,
        opts.make_meta(Tcp, "HTTP", peer, user, tgt),
        ProxyHandshake::HttpPlain,
        ab.as_deref(),
        &sd,
    )
    .await
}
