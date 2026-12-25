#[derive(Clone, Debug)]
pub struct TproxyListenerOptions {
    pub inbound_name: String,
    pub inbound_port: u16,
    pub special_proxy: Option<String>,
    pub allow_udp: bool,
}

impl Default for TproxyListenerOptions {
    fn default() -> Self {
        Self {
            inbound_name: String::new(),
            inbound_port: 0,
            special_proxy: None,
            allow_udp: true,
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use {
        super::TproxyListenerOptions,
        crate::{
            common::{
                is_transient_udp_err,
                stream::{tune_tcp_stream, tune_udp_socket},
                FastMap, Metadata, Network, TargetAddr,
            },
            dns::bind_egress_socket_options,
            inbound::{
                canon_ip, inbound_mono_ms, mixed::resolve_inbound_bind_ips, FakeRev,
                FastDispatchOutcome, PreRoutedUdp, UdpRelayPool, UdpRelayPoolHandle,
            },
            klog_debug, klog_warn,
            log_store::LogLevel::{Info, Warning},
            tunnel::Tunnel,
        },
        anyhow::{Context, Result},
        parking_lot::RwLock,
        socket2::{Domain, Protocol, SockRef, Socket, Type},
        std::{
            io,
            net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
            os::fd::AsRawFd,
            sync::{
                atomic::{AtomicU64, Ordering::Relaxed},
                Arc,
            },
            time::Duration,
        },
        tokio::{
            io::unix::AsyncFd,
            net::{TcpListener, TcpStream, UdpSocket},
            sync::{Mutex as AsyncMutex, Notify, Semaphore},
            time::{interval, sleep},
        },
        tokio_util::sync::CancellationToken,
    };

    const MAX_TRANSPARENT_TCP_CONNS: usize = 4096;
    const MAX_TPROXY_UDP_SESS: usize = 2048;
    const MAX_REPLY_SOCKS_PER_SESS: usize = 8;
    const LINUX_IP_RECVORIGDSTADDR: libc::c_int = 20;
    const LINUX_IP_ORIGDSTADDR: libc::c_int = 20;
    const LINUX_IPV6_RECVORIGDSTADDR: libc::c_int = 74;
    const LINUX_IPV6_ORIGDSTADDR: libc::c_int = 74;

    fn set_transparent_sockopt(sock: &Socket, is_v6: bool) -> io::Result<()> {
        if is_v6 {
            let _ = sock.set_freebind_v6(true);
            sock.set_ip_transparent_v6(true)?;
        } else {
            let _ = sock.set_freebind_v4(true);
            sock.set_ip_transparent_v4(true)?;
        }
        Ok(())
    }

    fn enable_recv_origdst(sock: &Socket, is_v6: bool) -> io::Result<()> {
        let on: libc::c_int = 1;
        let (lvl, opt) = if is_v6 {
            (libc::SOL_IPV6, LINUX_IPV6_RECVORIGDSTADDR)
        } else {
            (libc::SOL_IP, LINUX_IP_RECVORIGDSTADDR)
        };
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                lvl,
                opt,
                (&on as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn is_self_target(dst: SocketAddr, local: SocketAddr, inbound_port: u16) -> bool {
        if dst == local {
            return true;
        }
        let ip = canon_ip(dst.ip());
        dst.port() == inbound_port && (ip.is_loopback() || ip.is_unspecified())
    }

    fn recover_redir_dst(stream: &TcpStream) -> io::Result<SocketAddr> {
        let sref = SockRef::from(stream);
        let local = stream.local_addr()?;
        let raw = if local.is_ipv6() {
            sref.original_dst_v6().or_else(|_| sref.original_dst_v4())?
        } else {
            sref.original_dst_v4()?
        };
        raw.as_socket()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "non-IP SO_ORIGINAL_DST"))
    }

    fn make_meta(
        net: Network,
        proto: &'static str,
        opts: &TproxyListenerOptions,
        peer: SocketAddr,
        dst: SocketAddr,
    ) -> Metadata {
        let mut m = Metadata::from_target(
            net,
            proto,
            Some(SocketAddr::new(canon_ip(peer.ip()), peer.port())),
            TargetAddr::Ip(SocketAddr::new(canon_ip(dst.ip()), dst.port())),
        );
        m.inbound_name = opts.inbound_name.clone();
        m.inbound_port = opts.inbound_port;
        m.special_proxy = opts.special_proxy.clone();
        m
    }

    fn bind_tcp_socket(bind: SocketAddr, transparent: bool) -> Result<TcpListener> {
        let dom = if bind.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let sock = Socket::new(dom, Type::STREAM, Some(Protocol::TCP))
            .with_context(|| format!("transparent tcp {bind}"))?;
        if bind.is_ipv6() {
            let _ = sock.set_only_v6(true);
        }
        let _ = sock.set_reuse_address(true);
        if transparent {
            set_transparent_sockopt(&sock, bind.is_ipv6())
                .with_context(|| format!("IP_TRANSPARENT tcp {bind}"))?;
        }
        sock.set_nonblocking(true)?;
        sock.bind(&bind.into())
            .with_context(|| format!("bind transparent tcp {bind}"))?;
        sock.listen(1024)
            .with_context(|| format!("listen transparent tcp {bind}"))?;
        TcpListener::from_std(sock.into()).with_context(|| format!("adopt transparent tcp {bind}"))
    }

    pub async fn start_redir_listener(
        bind: SocketAddr,
        mut opts: TproxyListenerOptions,
        tun: Arc<Tunnel>,
        cancel: CancellationToken,
    ) -> Result<SocketAddr> {
        let ln = bind_tcp_socket(bind, false)?;
        let local = ln.local_addr()?;
        if opts.inbound_port == 0 {
            opts.inbound_port = local.port();
        }
        crate::flog_event!(
            Info,
            "inbound",
            "redir_ready",
            "REDIRECT TCP listening at {local}"
        );
        let sem = Arc::new(Semaphore::new(MAX_TRANSPARENT_TCP_CONNS));
        tokio::spawn(async move {
            loop {
                let res = tokio::select! {
                    _ = cancel.cancelled() => break,
                    r = ln.accept() => r,
                };
                let Ok((stream, peer)) = res else {
                    klog_warn!("[redir] accept error: {}", res.unwrap_err());
                    sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    continue;
                };
                tune_tcp_stream(&stream);
                let (t, o) = (tun.clone(), opts.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(orig_dst) = recover_redir_dst(&stream) else {
                        return;
                    };
                    if is_self_target(orig_dst, local, o.inbound_port) {
                        klog_debug!("[redir] dropped self-loop {peer} -> {orig_dst}");
                        return;
                    }
                    let meta = make_meta(Network::Tcp, "redir", &o, peer, orig_dst);
                    if let Err(e) = t.handle_tcp_stream(Box::new(stream), meta).await {
                        klog_debug!("[redir] {peer} -> {orig_dst} closed: {e:#}");
                    }
                });
            }
        });
        Ok(local)
    }

    unsafe fn sockaddr_to_std(ss: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match ss.ss_family as libc::c_int {
            libc::AF_INET => {
                let sin = &*(ss as *const libc::sockaddr_storage as *const libc::sockaddr_in);
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                let port = u16::from_be(sin.sin_port);
                Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            libc::AF_INET6 => {
                let sin6 = &*(ss as *const libc::sockaddr_storage as *const libc::sockaddr_in6);
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                let port = u16::from_be(sin6.sin6_port);
                Some(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    sin6.sin6_flowinfo,
                    sin6.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }

    fn recv_tproxy_udp(
        fd: libc::c_int,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, SocketAddr)> {
        let mut src_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut cmsg_buf = [0u8; 256];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&mut src_storage as *mut libc::sockaddr_storage).cast();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_buf.len() as _;

        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let peer = unsafe { sockaddr_to_std(&src_storage) }
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid tproxy peer"))?;

        let mut orig_dst = None;
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                let lvl = (*cmsg).cmsg_level;
                let ty = (*cmsg).cmsg_type;
                if lvl == libc::SOL_IP && ty == LINUX_IP_ORIGDSTADDR {
                    let sin_ptr = libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in;
                    let sin = std::ptr::read_unaligned(sin_ptr);
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    let port = u16::from_be(sin.sin_port);
                    orig_dst = Some(SocketAddr::V4(SocketAddrV4::new(ip, port)));
                    break;
                }
                if lvl == libc::SOL_IPV6 && ty == LINUX_IPV6_ORIGDSTADDR {
                    let sin6_ptr = libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in6;
                    let sin6 = std::ptr::read_unaligned(sin6_ptr);
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    let port = u16::from_be(sin6.sin6_port);
                    orig_dst = Some(SocketAddr::V6(SocketAddrV6::new(
                        ip,
                        port,
                        sin6.sin6_flowinfo,
                        sin6.sin6_scope_id,
                    )));
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        let dst = orig_dst.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing IP_ORIGDSTADDR cmsg")
        })?;
        Ok((n as usize, peer, dst))
    }

    type ReplySockCache = Arc<AsyncMutex<Vec<(SocketAddr, Arc<UdpSocket>)>>>;

    fn open_transparent_reply_socket(from_sa: SocketAddr) -> io::Result<UdpSocket> {
        let dom = if from_sa.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let sock = Socket::new(dom, Type::DGRAM, Some(Protocol::UDP))?;
        if from_sa.is_ipv6() {
            let _ = sock.set_only_v6(true);
        }
        let _ = sock.set_reuse_address(true);
        let _ = sock.set_reuse_port(true);
        tune_udp_socket(&sock);
        set_transparent_sockopt(&sock, from_sa.is_ipv6())?;
        bind_egress_socket_options(&sock, from_sa.is_ipv6());
        sock.set_nonblocking(true)?;
        sock.bind(&from_sa.into())?;
        UdpSocket::from_std(sock.into())
    }

    async fn send_tproxy_udp_reply(
        cache: &ReplySockCache,
        from_sa: SocketAddr,
        to_peer: SocketAddr,
        payload: &[u8],
    ) -> bool {
        let existing = {
            let g = cache.lock().await;
            g.iter()
                .find(|(a, _)| *a == from_sa)
                .map(|(_, s)| s.clone())
        };
        let sock = if let Some(s) = existing {
            s
        } else {
            let Ok(opened) = open_transparent_reply_socket(from_sa) else {
                return true;
            };
            let arc = Arc::new(opened);
            let mut g = cache.lock().await;
            if let Some((_, s)) = g.iter().find(|(a, _)| *a == from_sa) {
                s.clone()
            } else {
                if g.len() >= MAX_REPLY_SOCKS_PER_SESS {
                    g.remove(0);
                }
                g.push((from_sa, arc.clone()));
                arc
            }
        };
        let _ = sock.send_to(payload, to_peer).await;
        true
    }

    struct TproxyUdpSession {
        pool: UdpRelayPool,
        fake: Arc<RwLock<FakeRev>>,
        last_active_ms: Arc<AtomicU64>,
        last_dst_ip: Arc<RwLock<IpAddr>>,
        replies: ReplySockCache,
    }

    #[allow(clippy::too_many_arguments)]
    async fn tproxy_dial_and_send_udp(
        ph: UdpRelayPoolHandle,
        opts: TproxyListenerOptions,
        peer: SocketAddr,
        orig_dst: SocketAddr,
        data: Vec<u8>,
        pre_routed: Option<Box<PreRoutedUdp>>,
        fk: Arc<RwLock<FakeRev>>,
        active_ms: Arc<AtomicU64>,
        sw: Arc<Notify>,
        fb_ip: Arc<RwLock<IpAddr>>,
        replies: ReplySockCache,
    ) {
        let raw_target = TargetAddr::Ip(orig_dst);
        let Some(pre) = ph
            .resolve_pre_routed(pre_routed, &raw_target, &data, Some(&fk), false, || {
                make_meta(Network::Udp, "tproxy", &opts, peer, orig_dst)
            })
            .await
        else {
            return;
        };
        let (fk_rx, active_rx, fb_rx, ret_mode, rep_rx) = (
            fk.clone(),
            active_ms.clone(),
            fb_ip.clone(),
            pre.ret_mode.clone(),
            replies.clone(),
        );
        let Ok(Some((ob_name, relay, act))) = ph
            .get_or_dial(
                pre.slot_key.clone(),
                pre.ob.clone(),
                pre.rt.clone(),
                pre.rp.clone(),
                pre.route_gen,
                &pre.meta,
                Some(sw),
                move |rsrc, payload| {
                    let (fk, active_ms, fb_ip, ret_mode, replies) = (
                        fk_rx.clone(),
                        active_rx.clone(),
                        fb_rx.clone(),
                        ret_mode.clone(),
                        rep_rx.clone(),
                    );
                    async move {
                        let fb = *fb_ip.read();
                        let Some(from_sa) = FakeRev::resolve_tun_src_with_lock(
                            &fk,
                            rsrc,
                            &ret_mode,
                            peer.is_ipv6(),
                            fb,
                        ) else {
                            return true;
                        };
                        active_ms.store(inbound_mono_ms(), Relaxed);
                        send_tproxy_udp_reply(&replies, from_sa, peer, &payload).await
                    }
                },
            )
            .await
        else {
            return;
        };
        active_ms.store(inbound_mono_ms(), Relaxed);
        if ph
            .send_payload(&ob_name, &relay, &act, &pre.meta.target_addr(), &data)
            .await
            .is_ok()
        {
            ph.record_fake_post_send(&pre, &fk);
        }
    }

    fn spawn_tproxy_udp(
        bind: SocketAddr,
        opts: TproxyListenerOptions,
        tun: Arc<Tunnel>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let dom = if bind.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let sock = Socket::new(dom, Type::DGRAM, Some(Protocol::UDP))
            .with_context(|| format!("tproxy udp {bind}"))?;
        if bind.is_ipv6() {
            let _ = sock.set_only_v6(true);
        }
        let _ = sock.set_reuse_address(true);
        tune_udp_socket(&sock);
        set_transparent_sockopt(&sock, bind.is_ipv6())
            .with_context(|| format!("IP_TRANSPARENT udp {bind}"))?;
        enable_recv_origdst(&sock, bind.is_ipv6())
            .with_context(|| format!("IP_RECVORIGDSTADDR udp {bind}"))?;
        sock.set_nonblocking(true)?;
        sock.bind(&bind.into())
            .with_context(|| format!("bind tproxy udp {bind}"))?;
        let std_udp: std::net::UdpSocket = sock.into();
        let afd = AsyncFd::new(std_udp)?;
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            let mut sessions: FastMap<SocketAddr, TproxyUdpSession> = FastMap::default();
            let sweep = Arc::new(Notify::new());
            let mut gc = interval(Duration::from_secs(10));
            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = sweep.notified() => {
                        for s in sessions.values() {
                            s.pool.sweep_dead();
                        }
                    }
                    _ = gc.tick() => {
                        let now = inbound_mono_ms();
                        sessions.retain(|_, s| {
                            s.pool.sweep_dead();
                            now.saturating_sub(s.last_active_ms.load(Relaxed)) < 60_000
                        });
                    }
                    guard_res = afd.readable() => {
                        let Ok(mut guard) = guard_res else { break; };
                        match guard.try_io(|inner| recv_tproxy_udp(inner.as_raw_fd(), &mut buf)) {
                            Ok(Ok((n, peer, orig_dst))) if n > 0 => {
                                let peer = SocketAddr::new(canon_ip(peer.ip()), peer.port());
                                let orig_dst = SocketAddr::new(canon_ip(orig_dst.ip()), orig_dst.port());
                                if orig_dst.port() == 0 || is_self_target(orig_dst, bind, opts.inbound_port) {
                                    continue;
                                }
                                let now = inbound_mono_ms();
                                if !sessions.contains_key(&peer) {
                                    if sessions.len() >= MAX_TPROXY_UDP_SESS {
                                        sessions.retain(|_, s| {
                                            s.pool.sweep_dead();
                                            now.saturating_sub(s.last_active_ms.load(Relaxed)) < 15_000
                                        });
                                        if sessions.len() >= MAX_TPROXY_UDP_SESS {
                                            if let Some(old) = sessions
                                                .iter()
                                                .min_by_key(|(_, s)| s.last_active_ms.load(Relaxed))
                                                .map(|(k, _)| *k)
                                            {
                                                sessions.remove(&old);
                                            }
                                        }
                                    }
                                    sessions.insert(
                                        peer,
                                        TproxyUdpSession {
                                            pool: UdpRelayPool::new(tun.clone(), cancel.child_token()),
                                            fake: Arc::new(RwLock::new(FakeRev::default())),
                                            last_active_ms: Arc::new(AtomicU64::new(now)),
                                            last_dst_ip: Arc::new(RwLock::new(orig_dst.ip())),
                                            replies: Arc::new(AsyncMutex::new(Vec::new())),
                                        },
                                    );
                                }
                                let sess = sessions.get_mut(&peer).unwrap();
                                sess.last_active_ms.store(now, Relaxed);
                                *sess.last_dst_ip.write() = orig_dst.ip();
                                let payload = &buf[..n];
                                let raw_key = TargetAddr::Ip(orig_dst);
                                let active_ms = sess.last_active_ms.clone();
                                let outcome = sess.pool.try_dispatch_fast(
                                    &raw_key,
                                    payload,
                                    Some(&sess.fake),
                                    false,
                                    || make_meta(Network::Udp, "tproxy", &opts, peer, orig_dst),
                                    move || {
                                        active_ms.store(inbound_mono_ms(), Relaxed);
                                    },
                                );
                                if let FastDispatchOutcome::NeedDial(pre) = outcome {
                                    let data = payload.to_vec();
                                    let pkt_len = data.len();
                                    sess.pool.run_or_enqueue_slow(
                                        raw_key,
                                        pkt_len,
                                        tproxy_dial_and_send_udp(
                                            sess.pool.handle(),
                                            opts.clone(),
                                            peer,
                                            orig_dst,
                                            data,
                                            pre,
                                            sess.fake.clone(),
                                            sess.last_active_ms.clone(),
                                            sweep.clone(),
                                            sess.last_dst_ip.clone(),
                                            sess.replies.clone(),
                                        ),
                                    );
                                }
                            }
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) if is_transient_udp_err(&e) => {}
                            Ok(Err(e)) => {
                                klog_warn!("[tproxy] UDP recvmsg error: {e}");
                                sleep(Duration::from_millis(20)).await;
                            }
                            Err(_would_block) => {}
                        }
                    }
                }
            }
            for s in sessions.values() {
                s.pool.teardown();
            }
        });
        Ok(())
    }

    pub async fn start_tproxy_listener(
        bind: SocketAddr,
        mut opts: TproxyListenerOptions,
        tun: Arc<Tunnel>,
        cancel: CancellationToken,
    ) -> Result<SocketAddr> {
        let ln = bind_tcp_socket(bind, true)?;
        let local = ln.local_addr()?;
        if opts.inbound_port == 0 {
            opts.inbound_port = local.port();
        }
        if opts.allow_udp {
            spawn_tproxy_udp(local, opts.clone(), tun.clone(), cancel.clone())?;
        }
        crate::flog_event!(
            Info,
            "inbound",
            "tproxy_ready",
            "TPROXY TCP{} listening at {local}",
            if opts.allow_udp { "+UDP" } else { "" }
        );
        let sem = Arc::new(Semaphore::new(MAX_TRANSPARENT_TCP_CONNS));
        tokio::spawn(async move {
            loop {
                let res = tokio::select! {
                    _ = cancel.cancelled() => break,
                    r = ln.accept() => r,
                };
                let Ok((stream, peer)) = res else {
                    klog_warn!("[tproxy] accept error: {}", res.unwrap_err());
                    sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    continue;
                };
                tune_tcp_stream(&stream);
                let (t, o) = (tun.clone(), opts.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(orig_dst) = stream.local_addr() else {
                        return;
                    };
                    if is_self_target(orig_dst, local, o.inbound_port) {
                        klog_debug!("[tproxy] dropped self-loop {peer} -> {orig_dst}");
                        return;
                    }
                    let meta = make_meta(Network::Tcp, "tproxy", &o, peer, orig_dst);
                    if let Err(e) = t.handle_tcp_stream(Box::new(stream), meta).await {
                        klog_debug!("[tproxy] {peer} -> {orig_dst} closed: {e:#}");
                    }
                });
            }
        });
        Ok(local)
    }

    pub async fn bind_transparent_listeners(
        t: &Arc<Tunnel>,
        lan: bool,
        addr: &str,
        v6: bool,
        redir_port: u16,
        tproxy_port: u16,
        c: &CancellationToken,
        ph: &str,
    ) -> Result<()> {
        if redir_port == 0 && tproxy_port == 0 {
            return Ok(());
        }
        let ips = resolve_inbound_bind_ips(lan, addr, v6);
        if redir_port > 0 {
            for &(ip, req) in &ips {
                let opts = TproxyListenerOptions {
                    inbound_name: "redir-port".into(),
                    inbound_port: redir_port,
                    special_proxy: None,
                    allow_udp: false,
                };
                if let Err(e) =
                    start_redir_listener((ip, redir_port).into(), opts, t.clone(), c.clone()).await
                {
                    if req {
                        c.cancel();
                        return Err(e);
                    }
                    crate::flog_event!(
                        Warning,
                        "inbound",
                        "ipv6_bind_skipped",
                        "Optional redir {ph} ({ip}:{redir_port}): {e:#}"
                    );
                }
            }
        }
        if tproxy_port > 0 {
            for &(ip, req) in &ips {
                let opts = TproxyListenerOptions {
                    inbound_name: "tproxy-port".into(),
                    inbound_port: tproxy_port,
                    special_proxy: None,
                    allow_udp: true,
                };
                if let Err(e) =
                    start_tproxy_listener((ip, tproxy_port).into(), opts, t.clone(), c.clone())
                        .await
                {
                    if req {
                        c.cancel();
                        return Err(e);
                    }
                    crate::flog_event!(
                        Warning,
                        "inbound",
                        "ipv6_bind_skipped",
                        "Optional tproxy {ph} ({ip}:{tproxy_port}): {e:#}"
                    );
                }
            }
        }
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use {
        super::TproxyListenerOptions,
        crate::tunnel::Tunnel,
        anyhow::{anyhow, Result},
        std::{net::SocketAddr, sync::Arc},
        tokio_util::sync::CancellationToken,
    };

    pub async fn start_redir_listener(
        _bind: SocketAddr,
        _opts: TproxyListenerOptions,
        _tun: Arc<Tunnel>,
        _cancel: CancellationToken,
    ) -> Result<SocketAddr> {
        Err(anyhow!("REDIRECT inbound is only supported on Linux"))
    }

    pub async fn start_tproxy_listener(
        _bind: SocketAddr,
        _opts: TproxyListenerOptions,
        _tun: Arc<Tunnel>,
        _cancel: CancellationToken,
    ) -> Result<SocketAddr> {
        Err(anyhow!("TPROXY inbound is only supported on Linux"))
    }

    pub async fn bind_transparent_listeners(
        _t: &Arc<Tunnel>,
        _lan: bool,
        _addr: &str,
        _v6: bool,
        redir_port: u16,
        tproxy_port: u16,
        _c: &CancellationToken,
        _ph: &str,
    ) -> Result<()> {
        if redir_port == 0 && tproxy_port == 0 {
            return Ok(());
        }
        Err(anyhow!(
            "redir-port/tproxy-port transparent inbound is only supported on Linux"
        ))
    }
}

pub use imp::{bind_transparent_listeners, start_redir_listener, start_tproxy_listener};
