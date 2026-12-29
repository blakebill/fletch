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
            dns::ROUTING_MARK,
            inbound::{
                canon_ip, inbound_mono_ms, mixed::try_resolve_inbound_bind_ips, FakeRev,
                FastDispatchOutcome, PreRoutedUdp, UdpRelayPool, UdpRelayPoolHandle,
            },
            klog_debug, klog_warn,
            log_store::LogLevel::{Info, Warning},
            tunnel::Tunnel,
        },
        anyhow::{Context, Result},
        lru::LruCache,
        parking_lot::{Mutex, RwLock},
        socket2::{Domain, Protocol, SockRef, Socket, Type},
        std::{
            io,
            net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
            num::NonZeroUsize,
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
            sync::{Notify, Semaphore},
            time::{interval, sleep},
        },
        tokio_util::sync::CancellationToken,
    };

    const MAX_TRANSPARENT_TCP_CONNS: usize = 4096;
    const MAX_TPROXY_UDP_SESS: usize = 2048;
    pub const MAX_TPROXY_REPLY_SOCKS: usize = 512;
    pub const TPROXY_REPLY_SOCK_IDLE_TTL_MS: u64 = 30_000;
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

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TransparentMode {
        Redir,
        Tproxy,
    }

    async fn start_transparent_tcp(
        mode: TransparentMode,
        bind: SocketAddr,
        mut opts: TproxyListenerOptions,
        tun: Arc<Tunnel>,
        cancel: CancellationToken,
    ) -> Result<SocketAddr> {
        let is_tproxy = mode == TransparentMode::Tproxy;
        let proto = if is_tproxy { "tproxy" } else { "redir" };
        let ln = bind_tcp_socket(bind, is_tproxy)?;
        let local = ln.local_addr()?;
        if opts.inbound_port == 0 {
            opts.inbound_port = local.port();
        }
        if is_tproxy && opts.allow_udp {
            spawn_tproxy_udp(local, opts.clone(), tun.clone(), cancel.clone())?;
        }
        if is_tproxy {
            crate::flog_event!(
                Info,
                "inbound",
                "tproxy_ready",
                "TPROXY TCP{} listening at {local}",
                if opts.allow_udp { "+UDP" } else { "" }
            );
        } else {
            crate::flog_event!(
                Info,
                "inbound",
                "redir_ready",
                "REDIRECT TCP listening at {local}"
            );
        }
        let sem = Arc::new(Semaphore::new(MAX_TRANSPARENT_TCP_CONNS));
        tokio::spawn(async move {
            loop {
                let res = tokio::select! {
                    _ = cancel.cancelled() => break,
                    r = ln.accept() => r,
                };
                let Ok((stream, peer)) = res else {
                    klog_warn!("[{proto}] accept error: {}", res.unwrap_err());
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
                    let Ok(orig_dst) = (if is_tproxy {
                        stream.local_addr()
                    } else {
                        recover_redir_dst(&stream)
                    }) else {
                        return;
                    };
                    let direct_self = !is_tproxy && stream.local_addr().ok() == Some(orig_dst);
                    if orig_dst.port() == 0
                        || direct_self
                        || is_self_target(orig_dst, local, o.inbound_port)
                    {
                        klog_debug!("[{proto}] dropped self-loop {peer} -> {orig_dst}");
                        return;
                    }
                    let meta = make_meta(Network::Tcp, proto, &o, peer, orig_dst);
                    if let Err(e) = t.handle_tcp_stream(Box::new(stream), meta).await {
                        klog_debug!("[{proto}] {peer} -> {orig_dst} closed: {e:#}");
                    }
                });
            }
        });
        Ok(local)
    }

    pub async fn start_redir_listener(
        bind: SocketAddr,
        opts: TproxyListenerOptions,
        tun: Arc<Tunnel>,
        cancel: CancellationToken,
    ) -> Result<SocketAddr> {
        start_transparent_tcp(TransparentMode::Redir, bind, opts, tun, cancel).await
    }

    pub async fn start_tproxy_listener(
        bind: SocketAddr,
        opts: TproxyListenerOptions,
        tun: Arc<Tunnel>,
        cancel: CancellationToken,
    ) -> Result<SocketAddr> {
        start_transparent_tcp(TransparentMode::Tproxy, bind, opts, tun, cancel).await
    }

    #[inline]
    fn sockaddr_in_to_std(sin: &libc::sockaddr_in) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)),
            u16::from_be(sin.sin_port),
        ))
    }

    #[inline]
    fn sockaddr_in6_to_std(sin6: &libc::sockaddr_in6) -> SocketAddr {
        SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(sin6.sin6_addr.s6_addr),
            u16::from_be(sin6.sin6_port),
            sin6.sin6_flowinfo,
            sin6.sin6_scope_id,
        ))
    }

    unsafe fn sockaddr_to_std(ss: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match ss.ss_family as libc::c_int {
            libc::AF_INET => Some(sockaddr_in_to_std(
                &*(ss as *const libc::sockaddr_storage as *const libc::sockaddr_in),
            )),
            libc::AF_INET6 => Some(sockaddr_in6_to_std(
                &*(ss as *const libc::sockaddr_storage as *const libc::sockaddr_in6),
            )),
            _ => None,
        }
    }

    #[repr(C, align(8))]
    struct AlignedCmsg([u8; 256]);

    fn recv_tproxy_udp(
        fd: libc::c_int,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, SocketAddr)> {
        let mut src_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut cmsg_buf = AlignedCmsg([0u8; 256]);
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&mut src_storage as *mut libc::sockaddr_storage).cast();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_buf.0.len() as _;

        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated tproxy cmsg",
            ));
        }
        let peer = unsafe { sockaddr_to_std(&src_storage) }
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid tproxy peer"))?;

        let mut orig_dst = None;
        unsafe {
            let min_v4 = libc::CMSG_LEN(std::mem::size_of::<libc::sockaddr_in>() as _) as usize;
            let min_v6 = libc::CMSG_LEN(std::mem::size_of::<libc::sockaddr_in6>() as _) as usize;
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                let lvl = (*cmsg).cmsg_level;
                let ty = (*cmsg).cmsg_type;
                let clen = (*cmsg).cmsg_len as usize;
                if lvl == libc::SOL_IP && ty == LINUX_IP_ORIGDSTADDR && clen >= min_v4 {
                    let sin =
                        std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in);
                    orig_dst = Some(sockaddr_in_to_std(&sin));
                    break;
                }
                if lvl == libc::SOL_IPV6 && ty == LINUX_IPV6_ORIGDSTADDR && clen >= min_v6 {
                    let sin6 = std::ptr::read_unaligned(
                        libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in6
                    );
                    orig_dst = Some(sockaddr_in6_to_std(&sin6));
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

    struct CachedReplySock {
        sock: Arc<UdpSocket>,
        last_used_ms: u64,
    }

    pub struct TproxyReplySocketPool {
        cache: Mutex<LruCache<(SocketAddr, u32), CachedReplySock>>,
        idle_ttl_ms: u64,
    }

    impl Default for TproxyReplySocketPool {
        fn default() -> Self {
            Self::new(MAX_TPROXY_REPLY_SOCKS, TPROXY_REPLY_SOCK_IDLE_TTL_MS)
        }
    }

    impl TproxyReplySocketPool {
        pub fn new(capacity: usize, idle_ttl_ms: u64) -> Self {
            let cap = NonZeroUsize::new(capacity.max(1)).expect("non-zero capacity");
            Self {
                cache: Mutex::new(LruCache::new(cap)),
                idle_ttl_ms,
            }
        }

        pub fn len(&self) -> usize {
            self.cache.lock().len()
        }

        pub fn is_empty(&self) -> bool {
            self.cache.lock().is_empty()
        }

        pub fn clear(&self) {
            let drained: Vec<CachedReplySock> = {
                let mut cache = self.cache.lock();
                let mut out = Vec::with_capacity(cache.len());
                while let Some((_, entry)) = cache.pop_lru() {
                    out.push(entry);
                }
                out
            };
            drop(drained);
        }

        fn evict_oldest(&self) -> usize {
            let evicted: Vec<CachedReplySock> = {
                let mut cache = self.cache.lock();
                let len = cache.len();
                if len == 0 {
                    return 0;
                }
                let count = (len / 4).clamp(1, 16);
                let mut out = Vec::with_capacity(count);
                for _ in 0..count {
                    if let Some((_, entry)) = cache.pop_lru() {
                        out.push(entry);
                    } else {
                        break;
                    }
                }
                out
            };
            let n = evicted.len();
            // Drop sockets outside the lock so close(2) never runs under the mutex.
            drop(evicted);
            n
        }

        pub fn sweep(&self, now_ms: u64, current_mark: u32) -> usize {
            let evicted: Vec<CachedReplySock> = {
                let mut cache = self.cache.lock();
                let stale_keys: Vec<(SocketAddr, u32)> = cache
                    .iter()
                    .filter_map(|(&key, entry)| {
                        if key.1 != current_mark
                            || now_ms.saturating_sub(entry.last_used_ms) >= self.idle_ttl_ms
                        {
                            Some(key)
                        } else {
                            None
                        }
                    })
                    .collect();
                let mut out = Vec::with_capacity(stale_keys.len());
                for key in stale_keys {
                    if let Some(entry) = cache.pop(&key) {
                        out.push(entry);
                    }
                }
                out
            };
            let n = evicted.len();
            drop(evicted);
            n
        }

        pub fn get_or_open_with<F>(
            &self,
            from_sa: SocketAddr,
            mark: u32,
            now_ms: u64,
            mut open_fn: F,
        ) -> io::Result<Arc<UdpSocket>>
        where
            F: FnMut(SocketAddr, u32) -> io::Result<std::net::UdpSocket>,
        {
            let key = (from_sa, mark);
            {
                let mut cache = self.cache.lock();
                if let Some(entry) = cache.get_mut(&key) {
                    entry.last_used_ms = now_ms;
                    return Ok(entry.sock.clone());
                }
            }

            // Never hold the pool mutex across socket creation or Reactor registration.
            let std_sock = match open_fn(from_sa, mark) {
                Ok(s) => s,
                Err(e) if is_fd_exhausted(&e) => {
                    if self.evict_oldest() > 0 {
                        open_fn(from_sa, mark)?
                    } else {
                        return Err(e);
                    }
                }
                Err(e) => return Err(e),
            };
            let new_sock = Arc::new(UdpSocket::from_std(std_sock)?);

            let (chosen, displaced) = {
                let mut cache = self.cache.lock();
                if let Some(existing) = cache.get_mut(&key) {
                    existing.last_used_ms = now_ms;
                    (existing.sock.clone(), Some(new_sock))
                } else {
                    let evicted = cache
                        .push(
                            key,
                            CachedReplySock {
                                sock: new_sock.clone(),
                                last_used_ms: now_ms,
                            },
                        )
                        .map(|(_, entry)| entry.sock);
                    (new_sock, evicted)
                }
            };
            // Drop any displaced or evicted socket outside the lock.
            drop(displaced);
            Ok(chosen)
        }
    }

    #[inline]
    fn is_fd_exhausted(err: &io::Error) -> bool {
        matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
    }

    fn open_transparent_reply_socket(
        from_sa: SocketAddr,
        mark: u32,
    ) -> io::Result<std::net::UdpSocket> {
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
        set_transparent_sockopt(&sock, from_sa.is_ipv6())?;
        // Only tag SO_MARK so OUTPUT mangle bypasses replies; never bind WAN SO_BINDTODEVICE on LAN replies.
        if mark != 0 {
            let _ = sock.set_mark(mark);
        }
        sock.set_nonblocking(true)?;
        sock.bind(&from_sa.into())?;
        Ok(sock.into())
    }

    pub async fn send_tproxy_udp_reply_with<F>(
        reply_pool: &TproxyReplySocketPool,
        from_sa: SocketAddr,
        to_peer: SocketAddr,
        payload: &[u8],
        open_fn: F,
    ) -> bool
    where
        F: FnMut(SocketAddr, u32) -> io::Result<std::net::UdpSocket>,
    {
        let mark = ROUTING_MARK.load(Relaxed);
        let Ok(sock) = reply_pool.get_or_open_with(from_sa, mark, inbound_mono_ms(), open_fn)
        else {
            return true;
        };
        if let Err(e) = sock.try_send_to(payload, to_peer) {
            if e.kind() == io::ErrorKind::WouldBlock {
                let _ = sock.send_to(payload, to_peer).await;
            }
        }
        true
    }

    async fn send_tproxy_udp_reply(
        reply_pool: &TproxyReplySocketPool,
        from_sa: SocketAddr,
        to_peer: SocketAddr,
        payload: &[u8],
    ) -> bool {
        send_tproxy_udp_reply_with(
            reply_pool,
            from_sa,
            to_peer,
            payload,
            open_transparent_reply_socket,
        )
        .await
    }

    struct TproxyUdpSession {
        pool: UdpRelayPool,
        fake: Arc<RwLock<FakeRev>>,
        last_active_ms: Arc<AtomicU64>,
        last_dst_ip: Arc<RwLock<IpAddr>>,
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
        reply_pool: Arc<TproxyReplySocketPool>,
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
        let (fk_rx, active_rx, fb_rx, ret_mode, reply_pool_rx) = (
            fk.clone(),
            active_ms.clone(),
            fb_ip.clone(),
            pre.ret_mode.clone(),
            reply_pool,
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
                    let (fk, active_ms, fb_ip, ret_mode, reply_pool) = (
                        fk_rx.clone(),
                        active_rx.clone(),
                        fb_rx.clone(),
                        ret_mode.clone(),
                        reply_pool_rx.clone(),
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
                        send_tproxy_udp_reply(&reply_pool, from_sa, peer, &payload).await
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
        // SAFETY: `std_udp` owns a valid open UDP socket fd and is not closed or replaced while owned by `AsyncFd`.
        let afd = unsafe { AsyncFd::register(std_udp) }?;
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            let mut sessions: FastMap<SocketAddr, TproxyUdpSession> = FastMap::default();
            let reply_pool = Arc::new(TproxyReplySocketPool::default());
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
                        reply_pool.sweep(now, ROUTING_MARK.load(Relaxed));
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
                                            reply_pool.clone(),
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
            reply_pool.clear();
        });
        Ok(())
    }

    pub async fn bind_transparent_listeners(
        t: &Arc<Tunnel>,
        lan: bool,
        addr: &str,
        v6: bool,
        ports: (u16, u16),
        c: &CancellationToken,
        ph: &str,
    ) -> Result<()> {
        let (redir_port, tproxy_port) = ports;
        if redir_port == 0 && tproxy_port == 0 {
            return Ok(());
        }
        let ips = try_resolve_inbound_bind_ips(lan, addr, v6)?;
        let specs = [
            (
                redir_port,
                "redir-port",
                "redir",
                false,
                TransparentMode::Redir,
            ),
            (
                tproxy_port,
                "tproxy-port",
                "tproxy",
                true,
                TransparentMode::Tproxy,
            ),
        ];
        for (port, name, tag, allow_udp, mode) in specs {
            if port == 0 {
                continue;
            }
            for &(ip, req) in &ips {
                let opts = TproxyListenerOptions {
                    inbound_name: name.into(),
                    inbound_port: port,
                    special_proxy: None,
                    allow_udp,
                };
                if let Err(e) =
                    start_transparent_tcp(mode, (ip, port).into(), opts, t.clone(), c.clone()).await
                {
                    if req {
                        c.cancel();
                        return Err(e);
                    }
                    crate::flog_event!(
                        Warning,
                        "inbound",
                        "ipv6_bind_skipped",
                        "Optional {tag} {ph} ({ip}:{port}): {e:#}"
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
        ports: (u16, u16),
        _c: &CancellationToken,
        _ph: &str,
    ) -> Result<()> {
        let (redir_port, tproxy_port) = ports;
        if redir_port == 0 && tproxy_port == 0 {
            return Ok(());
        }
        Err(anyhow!(
            "redir-port/tproxy-port transparent inbound is only supported on Linux"
        ))
    }
}

pub use imp::{bind_transparent_listeners, start_redir_listener, start_tproxy_listener};
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub use imp::{
    send_tproxy_udp_reply_with, TproxyReplySocketPool, MAX_TPROXY_REPLY_SOCKS,
    TPROXY_REPLY_SOCK_IDLE_TTL_MS,
};
