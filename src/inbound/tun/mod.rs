#[cfg(target_os = "linux")]
mod linux_tun;
pub mod stack;
pub mod system_tcp;
pub mod win_route;
pub mod wintun_ffi;
#[cfg(windows)]
use {
    crate::{
        config::normalize_tun_mtu, klog_error, klog_info, klog_warn, log_store::LogLevel::Info,
    },
    ipnet::Ipv6Net,
    stack::{
        classify_tun_packet, is_ip_fragment, run_tcp_shard_batched, run_udp_worker,
        DnsHijackMatcher, IpFragReassembler, PacketPool, TunPacketRoute as R, TunTxSink,
    },
    std::{
        thread,
        time::{Duration, Instant},
    },
    system_tcp::{
        derive_nat_v4, derive_nat_v6, run_system_tcp_self_probe, SystemTcpAction as A,
        SystemTcpHandle, SystemTcpNat,
    },
    tokio::{spawn, sync::mpsc, time::timeout},
    win_route::{delete_system_tcp_firewall_rule, ensure_system_tcp_firewall_rule, TunRouteGuard},
    windows_sys::Win32::{Foundation::HANDLE, System::Threading::WaitForSingleObject},
    wintun_ffi::{ensure_wintun_dll, WintunAdapter, WintunLibrary, WintunSession},
};
use {
    crate::{config::TunConfig, tunnel::Tunnel},
    anyhow::{anyhow, Result},
    ipnet::Ipv4Net,
    std::{
        net::Ipv4Addr,
        path::Path,
        sync::{
            atomic::{AtomicBool, Ordering::*},
            Arc,
        },
    },
    tokio_util::sync::CancellationToken,
};
fn clear_tun(t: &Tunnel) {
    crate::dns::LINUX_TUN_ACTIVE.store(false, Relaxed);
    t.tun_active.store(false, Relaxed);
    t.unregister_tun_interface();
    t.clear_tun_stack_wakers();
}
#[cfg(windows)]
struct WinTun {
    sys: Option<SystemTcpHandle>,
    route: Option<TunRouteGuard>,
    ad: Option<Arc<WintunAdapter>>,
    rx: Option<thread::JoinHandle<()>>,
    workers: Vec<tokio::task::JoinHandle<()>>,
}
pub struct TunHandle {
    #[cfg(windows)]
    win: Option<WinTun>,
    #[cfg(target_os = "linux")]
    linux: Option<linux_tun::LinuxTun>,
    eff_stack: &'static str,
    stop: Arc<AtomicBool>,
    tunnel: Arc<Tunnel>,
}
impl TunHandle {
    pub fn effective_stack(&self) -> &'static str {
        self.eff_stack
    }
    fn mark_stopped(&self) {
        self.stop.store(true, SeqCst);
        clear_tun(&self.tunnel);
    }
    #[cfg_attr(not(any(windows, target_os = "linux")), allow(unused_mut))]
    pub async fn close(mut self) {
        self.mark_stopped();
        #[cfg(target_os = "linux")]
        if let Some(lt) = self.linux.take() {
            lt.close().await;
        }
        #[cfg(windows)]
        if let Some(mut w) = self.win.take() {
            if let Some(s) = w.sys.take() {
                s.disable_and_stop();
            }
            if let Some(rt) = w.rx.take() {
                let j = tokio::task::spawn_blocking(move || {
                    let _ = rt.join();
                });
                let _ = timeout(Duration::from_millis(800), j).await;
            }
            for mut t in w.workers.drain(..) {
                if timeout(Duration::from_millis(400), &mut t).await.is_err() {
                    t.abort();
                    let _ = t.await;
                }
            }
            drop(w.route.take());
            drop(w.ad.take());
        }
    }
}
impl Drop for TunHandle {
    fn drop(&mut self) {
        self.mark_stopped();
        #[cfg(target_os = "linux")]
        if let Some(mut lt) = self.linux.take() {
            lt.cleanup_sync();
        }
        #[cfg(windows)]
        if let Some(mut w) = self.win.take() {
            if let Some(s) = w.sys.take() {
                s.disable_and_stop();
            }
            for t in w.workers.drain(..) {
                t.abort();
            }
            drop(w.route.take());
            let (rt, ad) = (w.rx.take(), w.ad.take());
            let clean = move || {
                if let Some(rt) = rt {
                    let _ = rt.join();
                }
                drop(ad);
            };
            if tokio::runtime::Handle::try_current().is_ok() {
                let _ = thread::Builder::new()
                    .name("fletch-tun-cleanup".into())
                    .spawn(clean);
            } else {
                clean();
            }
        }
    }
}
pub fn derive_tun_dns_ip(v4: Ipv4Net) -> Ipv4Addr {
    let (addr, raw) = (v4.addr(), u32::from(v4.addr()));
    if v4.prefix_len() >= 31 {
        return Ipv4Addr::from(raw ^ 1);
    }
    let (net, bc) = (v4.network(), v4.broadcast());
    for c in [raw.checked_add(1), raw.checked_sub(1)]
        .into_iter()
        .flatten()
        .map(Ipv4Addr::from)
    {
        if c != addr && c != net && c != bc && v4.contains(&c) {
            return c;
        }
    }
    Ipv4Addr::from(raw ^ 1)
}
pub fn should_use_system_tcp(stack: &str) -> bool {
    stack.trim().eq_ignore_ascii_case("system")
}

#[cfg(windows)]
fn spawn_wintun_reader(
    sess: Arc<WintunSession>,
    tcp_txs: Vec<mpsc::Sender<Vec<Vec<u8>>>>,
    udp_tx: mpsc::Sender<Vec<u8>>,
    stop: Arc<AtomicBool>,
    pool: Arc<PacketPool>,
    sys: Option<(Arc<SystemTcpNat>, Arc<AtomicBool>)>,
) -> std::io::Result<thread::JoinHandle<()>> {
    use mpsc::error::TrySendError::{Closed, Full};
    let (shards, wait_u) = (tcp_txs.len(), sess.read_wait_event() as usize);
    thread::Builder::new()
        .name("fletch-wintun-rx".into())
        .spawn(move || {
            const SB: usize = 24;
            let (wh, mut loc) = (wait_u as HANDLE, Vec::with_capacity(128));
            let mut bs = vec![Vec::with_capacity(SB); shards];
            let mut reasm = IpFragReassembler::default();
            let mut last_reasm_sweep = Instant::now();
            let rec = |b: Vec<u8>, l: &mut Vec<Vec<u8>>| {
                if l.len() < 128 && b.capacity() <= 16_384 {
                    l.push(b);
                }
            };
            let flush = |i: usize, bs: &mut [Vec<Vec<u8>>], l: &mut Vec<Vec<u8>>| -> bool {
                if bs[i].is_empty() {
                    return true;
                }
                match tcp_txs[i].try_send(std::mem::replace(&mut bs[i], Vec::with_capacity(SB))) {
                    Ok(()) => true,
                    Err(Full(r)) => {
                        for b in r {
                            rec(b, l);
                        }
                        true
                    }
                    Err(Closed(_)) => false,
                }
            };
            let flush_all = |bs: &mut [Vec<Vec<u8>>], l: &mut Vec<Vec<u8>>| {
                (0..shards).all(|s| flush(s, bs, l))
            };
            while !stop.load(Relaxed) {
                let mut n = 0usize;
                while !stop.load(Relaxed) {
                    if loc.is_empty() {
                        pool.pop_batch(&mut loc, 64);
                    }
                    let mut pkt = loc.pop().unwrap_or_else(|| Vec::with_capacity(2048));
                    match sess.try_receive_into(&mut pkt) {
                        Ok(true) => {
                            n += 1;
                            if is_ip_fragment(&pkt) {
                                match reasm.feed(&pkt) {
                                    Some(full) => {
                                        rec(pkt, &mut loc);
                                        pkt = full;
                                    }
                                    None => {
                                        rec(pkt, &mut loc);
                                        continue;
                                    }
                                }
                            }
                            if let Some((ref nat, ref en)) = sys {
                                if en.load(Acquire) {
                                    match nat.process_packet(&mut pkt) {
                                        A::Inject => {
                                            let _ = sess.send_packet(&pkt);
                                            rec(pkt, &mut loc);
                                            continue;
                                        }
                                        A::Drop => {
                                            rec(pkt, &mut loc);
                                            continue;
                                        }
                                        A::PassThrough => {}
                                    }
                                }
                            }
                            match classify_tun_packet(&pkt, shards) {
                                R::Tcp(s) => {
                                    bs[s].push(pkt);
                                    if bs[s].len() >= SB && !flush(s, &mut bs, &mut loc) {
                                        return;
                                    }
                                }
                                R::Udp => match udp_tx.try_send(pkt) {
                                    Ok(()) => {}
                                    Err(Full(b)) => rec(b, &mut loc),
                                    Err(Closed(_)) => return,
                                },
                                R::Drop => rec(pkt, &mut loc),
                            }
                            if n >= 64 {
                                n = 0;
                                if !flush_all(&mut bs, &mut loc) {
                                    return;
                                }
                            }
                        }
                        Ok(false) => {
                            rec(pkt, &mut loc);
                            if !flush_all(&mut bs, &mut loc) {
                                return;
                            }
                            break;
                        }
                        Err(e) => {
                            klog_error!("[TUN] Wintun reader exited: {e:#}");
                            return;
                        }
                    }
                }
                if last_reasm_sweep.elapsed() >= Duration::from_secs(2) {
                    reasm.sweep_expired();
                    last_reasm_sweep = Instant::now();
                }
                unsafe {
                    let _ = WaitForSingleObject(wh, 50);
                }
            }
        })
}

#[cfg(windows)]
pub async fn start_tun(
    mut cfg: TunConfig,
    enable_v6: bool,
    workdir: &Path,
    tun: Arc<Tunnel>,
    sd: CancellationToken,
) -> Result<TunHandle> {
    let te = |e: anyhow::Error| anyhow!("Start TUN listening error: {e:#}");
    let dev = match cfg.device.trim() {
        "" => "Dart TUN",
        d => d,
    }
    .to_string();
    let v4: Ipv4Net = cfg
        .inet4_address
        .first()
        .map(String::as_str)
        .unwrap_or("198.18.0.1/30")
        .parse()
        .unwrap_or_else(|_| "198.18.0.1/30".parse().unwrap());
    let v6: Option<Ipv6Net> = enable_v6
        .then(|| {
            cfg.inet6_address
                .first()
                .map(String::as_str)
                .unwrap_or("fdfe:dcba:9876::1/126")
                .parse()
                .ok()
        })
        .flatten();
    cfg.inet4_address = vec![v4.to_string()];
    cfg.inet6_address = v6.iter().map(ToString::to_string).collect();
    let (dns_ip, mtu) = (derive_tun_dns_ip(v4), normalize_tun_mtu(cfg.mtu));
    let dll = ensure_wintun_dll(workdir, &tun.dns).await.map_err(te)?;
    let dev_open = dev.clone();
    let ad = Arc::new(
        tokio::task::spawn_blocking(move || {
            WintunLibrary::load(&dll)?.create_or_open_adapter(&dev_open, "Wintun")
        })
        .await
        .map_err(|e| te(anyhow!("Wintun adapter open task failed: {e}")))?
        .map_err(te)?,
    );
    cfg.mtu = mtu;
    tun.tun_mtu.store(mtu, Release);
    tun.config.write().tun.mtu = mtu;
    let dns = if cfg.auto_route {
        std::slice::from_ref(&dns_ip)
    } else {
        &[]
    };
    let route = TunRouteGuard::install_with_journal(
        ad.luid(),
        &dev,
        v4,
        v6,
        mtu,
        cfg.auto_route,
        dns,
        Some(workdir),
    )
    .map_err(te)?;
    struct Rb<'a>(&'a Tunnel, bool);
    impl Drop for Rb<'_> {
        fn drop(&mut self) {
            if self.1 {
                clear_tun(self.0);
            }
        }
    }
    tun.register_tun_interface(ad.luid(), v6.is_some());
    let mut rb = Rb(&tun, true);
    let sess = ad.start_session(0x0040_0000).map_err(te)?;
    let (mut sys, mut fw_ok) = (None, false);
    if should_use_system_tcp(&cfg.stack) {
        let (tv4, nv4, v6a) = (
            v4.addr(),
            derive_nat_v4(v4),
            v6.map(|n| (n.addr(), derive_nat_v6(n))),
        );
        fw_ok = ensure_system_tcp_firewall_rule(tv4, v6.map(|n| n.addr()));
        if fw_ok {
            route.mark_firewall_rule_installed();
        }
        let hj = DnsHijackMatcher::from_tun_config(&cfg, v6.is_some());
        match SystemTcpHandle::start(tv4, nv4, v6a, hj, tun.clone(), sd.clone()).await {
            Ok(h) => {
                h.nat
                    .set_broadcast_v4((v4.prefix_len() <= 30).then(|| v4.broadcast()));
                klog_info!("[TUN] SysTCP {tv4}:{} (nat={nv4})", h.nat.listen_v4_port);
                sys = Some(h);
            }
            Err(e) => {
                klog_warn!("[TUN] System TCP failed ({e:#}); falling back to smoltcp");
                if fw_ok {
                    delete_system_tcp_firewall_rule();
                    route.clear_firewall_rule_installed();
                    fw_ok = false;
                }
            }
        }
    }
    let shards = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(2, 4);
    let (stop, pool) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(PacketPool::new(1024)),
    );
    tun.clear_tun_stack_wakers();
    let (mut workers, mut txs, sink) = (
        Vec::with_capacity(shards + 1),
        Vec::with_capacity(shards),
        TunTxSink::Wintun(sess.clone()),
    );
    for _ in 0..shards {
        let ((tx, rx), (c, t, s, p, k)) = (
            mpsc::channel(256),
            (
                cfg.clone(),
                tun.clone(),
                sink.clone(),
                pool.clone(),
                sd.clone(),
            ),
        );
        txs.push(tx);
        workers.push(spawn(async move {
            run_tcp_shard_batched(c, t, rx, s, p, k).await;
        }));
    }
    let ((utx, urx), (c, t, p, k)) = (
        mpsc::channel(2048),
        (cfg.clone(), tun.clone(), pool.clone(), sd.clone()),
    );
    workers.push(spawn(async move {
        run_udp_worker(c, t, urx, sink, p, k).await;
    }));
    let (sf, sk) = (stop.clone(), sd.clone());
    spawn(async move {
        sk.cancelled().await;
        sf.store(true, SeqCst);
    });
    let rsys = sys.as_ref().map(|h| (h.nat.clone(), h.enabled.clone()));
    let rx =
        spawn_wintun_reader(sess.clone(), txs, utx, stop.clone(), pool, rsys).map_err(|e| {
            stop.store(true, SeqCst);
            if let Some(s) = sys.take() {
                s.disable_and_stop();
            }
            for w in workers.drain(..) {
                w.abort();
            }
            anyhow!("TUN startup failed: spawn reader: {e}")
        })?;
    drop(sess);
    let eff = if let Some(nat) = sys.as_ref().map(|s| s.nat.clone()) {
        match run_system_tcp_self_probe(&nat, Duration::from_millis(1600)).await {
            Ok(()) => {
                klog_info!("[TUN] System TCP probe passed (fw_ok={fw_ok})");
                "system"
            }
            Err(e) => {
                klog_warn!("[TUN] SysTCP probe failed ({e:#}, fw={fw_ok}); smoltcp");
                if let Some(s) = sys.take() {
                    s.disable_and_stop();
                }
                if fw_ok {
                    delete_system_tcp_firewall_rule();
                    route.clear_firewall_rule_installed();
                }
                "smoltcp"
            }
        }
    } else {
        "smoltcp"
    };
    rb.1 = false;
    drop(rb);
    tun.set_tun_stack(eff);
    tun.tun_active.store(true, Relaxed);
    crate::flog_event!(
        Info,
        "tun",
        "tun_ready",
        "Wintun adapter listening: {dev} ({v4}, mtu={mtu}, stack={eff}, shards={shards})"
    );
    Ok(TunHandle {
        win: Some(WinTun {
            sys,
            route: Some(route),
            ad: Some(ad),
            rx: Some(rx),
            workers,
        }),
        eff_stack: eff,
        stop,
        tunnel: tun,
    })
}
#[cfg(target_os = "linux")]
pub async fn start_tun(
    cfg: TunConfig,
    enable_v6: bool,
    _workdir: &Path,
    tun: Arc<Tunnel>,
    sd: CancellationToken,
) -> Result<TunHandle> {
    let (lt, stop) = linux_tun::start_linux_tun(cfg, enable_v6, tun.clone(), sd)
        .await
        .map_err(|e| anyhow!("Start TUN listening error: {e:#}"))?;
    Ok(TunHandle {
        linux: Some(lt),
        eff_stack: "smoltcp",
        stop,
        tunnel: tun,
    })
}
#[cfg(not(any(windows, target_os = "linux")))]
pub async fn start_tun(
    _: TunConfig,
    _: bool,
    _: &Path,
    _: Arc<Tunnel>,
    _: CancellationToken,
) -> Result<TunHandle> {
    Err(anyhow!(
        "Start TUN listening error: TUN is only supported on Windows and Linux"
    ))
}
