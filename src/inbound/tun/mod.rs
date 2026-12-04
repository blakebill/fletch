pub mod stack;
pub mod system_tcp;
pub mod win_route;
pub mod wintun_ffi;

use crate::{config::TunConfig, tunnel::Tunnel};
use anyhow::{anyhow, Result};
use ipnet::Ipv4Net;
#[cfg(windows)] use ipnet::Ipv6Net;
use std::{net::Ipv4Addr, path::Path, sync::{atomic::{AtomicBool, Ordering}, Arc}};
#[cfg(windows)] use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub struct TunHandle {
    #[cfg(windows)] system_tcp: Option<system_tcp::SystemTcpHandle>,
    #[cfg(windows)] route_guard: Option<win_route::TunRouteGuard>,
    #[cfg(windows)] adapter: Option<Arc<wintun_ffi::WintunAdapter>>,
    #[cfg(windows)] reader_thread: Option<std::thread::JoinHandle<()>>,
    #[cfg(windows)] worker_tasks: Vec<tokio::task::JoinHandle<()>>,
    stop_flag: Arc<AtomicBool>,
    tunnel: Arc<Tunnel>,
}

impl TunHandle {
    fn mark_stopped(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.tunnel.tun_active.store(false, Ordering::Relaxed);
        self.tunnel.unregister_tun_interface();
        self.tunnel.clear_tun_stack_wakers();
    }
    pub async fn close(mut self) {
        self.mark_stopped();
        #[cfg(windows)]
        {
            if let Some(sys) = self.system_tcp.take() { sys.disable_and_stop(); }
            if let Some(rt) = self.reader_thread.take() {
                let _ = tokio::time::timeout(std::time::Duration::from_millis(800), tokio::task::spawn_blocking(move || { let _ = rt.join(); })).await;
            }
            for mut wt in self.worker_tasks.drain(..) {
                if tokio::time::timeout(std::time::Duration::from_millis(400), &mut wt).await.is_err() {
                    wt.abort();
                    let _ = wt.await;
                }
            }
            drop(self.route_guard.take());
            drop(self.adapter.take());
        }
    }
}

impl Drop for TunHandle {
    fn drop(&mut self) {
        self.mark_stopped();
        #[cfg(windows)]
        {
            if let Some(sys) = self.system_tcp.take() { sys.disable_and_stop(); }
            for wt in self.worker_tasks.drain(..) { wt.abort(); }
            drop(self.route_guard.take());
            let (rt, adapter) = (self.reader_thread.take(), self.adapter.take());
            let cleanup = move || { if let Some(rt) = rt { let _ = rt.join(); } drop(adapter); };
            if tokio::runtime::Handle::try_current().is_ok() {
                let _ = std::thread::Builder::new().name("fletch-tun-cleanup".into()).spawn(cleanup);
            } else { cleanup(); }
        }
    }
}

pub fn derive_tun_dns_ip(v4_net: Ipv4Net) -> Ipv4Addr {
    let (addr, raw) = (v4_net.addr(), u32::from(v4_net.addr()));
    if v4_net.prefix_len() >= 31 { return Ipv4Addr::from(raw ^ 1); }
    let (net, bcast) = (v4_net.network(), v4_net.broadcast());
    for cand in [raw.checked_add(1), raw.checked_sub(1)].into_iter().flatten().map(Ipv4Addr::from) {
        if cand != addr && cand != net && cand != bcast && v4_net.contains(&cand) { return cand; }
    }
    Ipv4Addr::from(raw ^ 1)
}

pub fn should_use_system_tcp(stack: &str) -> bool { stack.trim().eq_ignore_ascii_case("system") }

#[cfg(windows)]
fn spawn_wintun_reader(
    sess: Arc<wintun_ffi::WintunSession>, tcp_txs: Vec<mpsc::Sender<Vec<Vec<u8>>>>, udp_tx: mpsc::Sender<Vec<u8>>,
    stop: Arc<AtomicBool>, pool: Arc<stack::PacketPool>, sys_tcp: Option<(Arc<system_tcp::SystemTcpNat>, Arc<AtomicBool>)>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    use windows_sys::Win32::System::Threading::WaitForSingleObject;
    let (num_shards, wait_usize) = (tcp_txs.len(), sess.read_wait_event() as usize);
    std::thread::Builder::new().name("fletch-wintun-rx".into()).spawn(move || {
        const SHARD_BATCH: usize = 24;
        const RX_FLUSH: usize = 64;
        const CACHE_MAX: usize = 128;
        let wait_h = wait_usize as windows_sys::Win32::Foundation::HANDLE;
        let mut local: Vec<Vec<u8>> = Vec::with_capacity(CACHE_MAX);
        let mut batches: Vec<Vec<Vec<u8>>> = (0..num_shards).map(|_| Vec::with_capacity(SHARD_BATCH)).collect();
        let rec = |b: Vec<u8>, loc: &mut Vec<Vec<u8>>| if loc.len() < CACHE_MAX && b.capacity() <= 16_384 { loc.push(b); };
        let flush_one = |i: usize, bs: &mut [Vec<Vec<u8>>], loc: &mut Vec<Vec<u8>>| -> bool {
            if bs[i].is_empty() { return true; }
            match tcp_txs[i].try_send(std::mem::replace(&mut bs[i], Vec::with_capacity(SHARD_BATCH))) {
                Ok(()) => true,
                Err(mpsc::error::TrySendError::Full(ret)) => { for b in ret { rec(b, loc); } true }
                Err(mpsc::error::TrySendError::Closed(_)) => false,
            }
        };
        let flush_all = |bs: &mut [Vec<Vec<u8>>], loc: &mut Vec<Vec<u8>>| (0..num_shards).all(|s| flush_one(s, bs, loc));
        while !stop.load(Ordering::Relaxed) {
            let mut since_flush = 0usize;
            while !stop.load(Ordering::Relaxed) {
                if local.is_empty() { pool.pop_batch(&mut local, 64); }
                let mut pkt = local.pop().unwrap_or_else(|| Vec::with_capacity(2048));
                match sess.try_receive_into(&mut pkt) {
                    Ok(true) => {
                        since_flush += 1;
                        if let Some((ref nat, ref en)) = sys_tcp {
                            if en.load(Ordering::Acquire) {
                                match nat.process_packet(&mut pkt) {
                                    system_tcp::SystemTcpAction::Inject => { let _ = sess.send_packet(&pkt); rec(pkt, &mut local); continue; }
                                    system_tcp::SystemTcpAction::Drop => { rec(pkt, &mut local); continue; }
                                    system_tcp::SystemTcpAction::PassThrough => {}
                                }
                            }
                        }
                        match stack::classify_tun_packet(&pkt, num_shards) {
                            stack::TunPacketRoute::Tcp(s) => {
                                batches[s].push(pkt);
                                if batches[s].len() >= SHARD_BATCH && !flush_one(s, &mut batches, &mut local) { return; }
                            }
                            stack::TunPacketRoute::Udp => match udp_tx.try_send(pkt) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(b)) => rec(b, &mut local),
                                Err(mpsc::error::TrySendError::Closed(_)) => return,
                            },
                            stack::TunPacketRoute::Drop => rec(pkt, &mut local),
                        }
                        if since_flush >= RX_FLUSH {
                            since_flush = 0;
                            if !flush_all(&mut batches, &mut local) { return; }
                        }
                    }
                    Ok(false) => { rec(pkt, &mut local); if !flush_all(&mut batches, &mut local) { return; } break; }
                    Err(e) => { crate::klog_error!("[TUN] Wintun reader thread exited unexpectedly: {e:#}"); return; }
                }
            }
            unsafe { let _ = WaitForSingleObject(wait_h, 50); }
        }
    })
}

#[cfg(windows)]
pub async fn start_tun(
    mut tun_cfg: TunConfig, enable_ipv6: bool, workdir: &Path, tunnel: Arc<Tunnel>, shutdown: CancellationToken,
) -> Result<TunHandle> {
    let tun_err = |e: anyhow::Error| anyhow!("Start TUN listening error: {e:#}");
    let device_name = if tun_cfg.device.trim().is_empty() { "Dart TUN".into() } else { tun_cfg.device.trim().to_string() };
    let v4_net: Ipv4Net = tun_cfg.inet4_address.first().map(|s| s.as_str()).unwrap_or("198.18.0.1/30")
        .parse().unwrap_or_else(|_| "198.18.0.1/30".parse().unwrap());
    let v6_net: Option<Ipv6Net> = enable_ipv6.then(|| {
        tun_cfg.inet6_address.first().map(|s| s.as_str()).unwrap_or("fdfe:dcba:9876::1/126").parse().ok()
    }).flatten();
    let dns_ip = derive_tun_dns_ip(v4_net);

    let dll = wintun_ffi::ensure_extracted_wintun_dll(workdir).map_err(tun_err)?;
    let lib = wintun_ffi::WintunLibrary::load(&dll).map_err(tun_err)?;
    let adapter = Arc::new(lib.create_or_open_adapter(&device_name, "Wintun").map_err(tun_err)?);
    let mtu = crate::config::normalize_tun_mtu(tun_cfg.mtu);
    tun_cfg.mtu = mtu;
    tunnel.tun_mtu.store(mtu, Ordering::Release);
    tunnel.config.write().tun.mtu = mtu;
    let route_guard = win_route::TunRouteGuard::install(
        adapter.luid(), &device_name, v4_net, v6_net, mtu, tun_cfg.auto_route, &[dns_ip],
    ).map_err(tun_err)?;

    struct Rollback(Arc<Tunnel>, bool);
    impl Drop for Rollback {
        fn drop(&mut self) {
            if self.1 {
                self.0.tun_active.store(false, Ordering::Relaxed);
                self.0.unregister_tun_interface();
                self.0.clear_tun_stack_wakers();
            }
        }
    }
    tunnel.register_tun_interface(adapter.luid(), v6_net.is_some());
    let mut rollback = Rollback(tunnel.clone(), true);
    let session = adapter.start_session(0x0040_0000).map_err(tun_err)?;

    let (mut system_tcp, mut fw_ok) = (None, false);
    if should_use_system_tcp(&tun_cfg.stack) {
        let (tun_v4, nat_v4) = (v4_net.addr(), system_tcp::derive_nat_v4(v4_net));
        let v6_addrs = v6_net.map(|n6| (n6.addr(), system_tcp::derive_nat_v6(n6)));
        fw_ok = win_route::ensure_system_tcp_firewall_rule(tun_v4, v6_net.map(|n| n.addr()));
        if fw_ok { route_guard.mark_firewall_rule_installed(); }
        let hijack = stack::DnsHijackMatcher::from_config(&tun_cfg.dns_hijack);
        match system_tcp::SystemTcpHandle::start(tun_v4, nat_v4, v6_addrs, hijack, tunnel.clone(), shutdown.clone()) {
            Ok(h) => { crate::klog_info!("[TUN] System TCP listener bound on {tun_v4}:{} (nat={nat_v4})", h.nat.listen_v4_port); system_tcp = Some(h); }
            Err(e) => crate::klog_warn!("[TUN] System TCP listener startup failed ({e:#}); falling back to smoltcp stack"),
        }
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    let num_shards = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).clamp(2, 4);
    let rx_pool = Arc::new(stack::PacketPool::new(1024));
    tunnel.clear_tun_stack_wakers();
    let (mut workers, mut tcp_txs) = (Vec::with_capacity(num_shards + 1), Vec::with_capacity(num_shards));
    for _ in 0..num_shards {
        let (tx, rx) = mpsc::channel::<Vec<Vec<u8>>>(256);
        tcp_txs.push(tx);
        let (c, t, s, p, sd) = (tun_cfg.clone(), tunnel.clone(), stack::TunTxSink::Wintun(session.clone()), rx_pool.clone(), shutdown.clone());
        workers.push(tokio::spawn(async move { stack::run_tcp_shard_batched(c, t, rx, s, p, sd).await; }));
    }
    let (udp_tx, udp_rx) = mpsc::channel::<Vec<u8>>(2048);
    let (c, t, s, p, sd) = (tun_cfg.clone(), tunnel.clone(), stack::TunTxSink::Wintun(session.clone()), rx_pool.clone(), shutdown.clone());
    workers.push(tokio::spawn(async move { stack::run_udp_worker(c, t, udp_rx, s, p, sd).await; }));
    let (sf, sd_s) = (stop_flag.clone(), shutdown.clone());
    tokio::spawn(async move { sd_s.cancelled().await; sf.store(true, Ordering::SeqCst); });

    let reader_sys = system_tcp.as_ref().map(|h| (h.nat.clone(), h.enabled.clone()));
    let reader_thread = spawn_wintun_reader(session.clone(), tcp_txs, udp_tx, stop_flag.clone(), rx_pool, reader_sys)
        .map_err(|e| {
            stop_flag.store(true, Ordering::SeqCst);
            if let Some(sys) = system_tcp.take() { sys.disable_and_stop(); }
            for wt in workers.drain(..) { wt.abort(); }
            anyhow!("TUN startup failed: unable to spawn Wintun reader thread: {e}")
        })?;
    drop(session);

    let effective_stack = if let Some(ref sys) = system_tcp {
        match system_tcp::run_system_tcp_self_probe(&sys.nat, std::time::Duration::from_millis(1600)).await {
            Ok(()) => { crate::klog_info!("[TUN] System TCP live self-probe passed (native Windows kernel TCP + userspace UDP active, fw_rule_ok={fw_ok})"); "system" }
            Err(e) => {
                crate::klog_warn!("[TUN] System TCP live self-probe failed ({e:#}, fw_rule_ok={fw_ok}); automatically falling back to smoltcp stack");
                sys.disable_and_stop(); system_tcp = None; "smoltcp"
            }
        }
    } else { "smoltcp" };

    rollback.1 = false;
    tunnel.set_tun_stack(effective_stack);
    tunnel.tun_active.store(true, Ordering::Relaxed);
    crate::flog_event!(crate::log_store::LogLevel::Info, "tun", "tun_ready", "Wintun adapter listening: {device_name} ({v4_net}, mtu={mtu}, stack={effective_stack}, shards={num_shards})");
    Ok(TunHandle { system_tcp, route_guard: Some(route_guard), adapter: Some(adapter), reader_thread: Some(reader_thread), worker_tasks: workers, stop_flag, tunnel })
}

#[cfg(not(windows))]
pub async fn start_tun(_c: TunConfig, _v6: bool, _w: &Path, _t: Arc<Tunnel>, _sd: CancellationToken) -> Result<TunHandle> {
    Err(anyhow!("Start TUN listening error: Wintun is only supported on Windows"))
}
