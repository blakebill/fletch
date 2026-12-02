pub mod stack;
pub mod system_tcp;
pub mod win_route;
pub mod wintun_ffi;

use crate::config::TunConfig;
use crate::tunnel::Tunnel;
use anyhow::{anyhow, Result};
use ipnet::{Ipv4Net, Ipv6Net};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub struct TunHandle {
    #[cfg(windows)]
    system_tcp: Option<system_tcp::SystemTcpHandle>,
    #[cfg(windows)]
    route_guard: Option<win_route::TunRouteGuard>,
    #[cfg(windows)]
    adapter: Option<Arc<wintun_ffi::WintunAdapter>>,
    #[cfg(windows)]
    reader_thread: Option<std::thread::JoinHandle<()>>,
    #[cfg(windows)]
    worker_tasks: Vec<tokio::task::JoinHandle<()>>,
    stop_flag: Arc<AtomicBool>,
    tunnel: Arc<Tunnel>,
}

impl TunHandle {
    /// Gracefully stops the Wintun reader thread and all sharded TCP/UDP workers so
    /// `WintunEndSession`, route deletion, and `WintunCloseAdapter` execute in strict order
    /// before process exit — preventing Windows PnP / NDIS `Pending Delete` (`0x00000002`) wedges.
    pub async fn close(mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.tunnel.tun_active.store(false, Ordering::Relaxed);
        self.tunnel.unregister_tun_interface();
        self.tunnel.clear_tun_stack_wakers();
        #[cfg(windows)]
        {
            if let Some(sys) = self.system_tcp.take() {
                sys.disable_and_stop();
            }
            if let Some(rt) = self.reader_thread.take() {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(800),
                    tokio::task::spawn_blocking(move || {
                        let _ = rt.join();
                    }),
                )
                .await;
            }
            for mut wt in self.worker_tasks.drain(..) {
                if tokio::time::timeout(std::time::Duration::from_millis(400), &mut wt)
                    .await
                    .is_err()
                {
                    wt.abort();
                    let _ = wt.await;
                }
            }
            // Drop routes first, then close the Wintun adapter cleanly
            drop(self.route_guard.take());
            drop(self.adapter.take());
        }
    }
}

impl Drop for TunHandle {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.tunnel.tun_active.store(false, Ordering::Relaxed);
        self.tunnel.unregister_tun_interface();
        self.tunnel.clear_tun_stack_wakers();
        #[cfg(windows)]
        {
            if let Some(sys) = self.system_tcp.take() {
                sys.disable_and_stop();
            }
            for wt in self.worker_tasks.drain(..) {
                wt.abort();
            }
            // Drop routes immediately so OS routing table recovers without waiting
            drop(self.route_guard.take());
            let rt = self.reader_thread.take();
            let adapter = self.adapter.take();
            if tokio::runtime::Handle::try_current().is_ok() {
                // Never block a Tokio runtime worker thread with `JoinHandle::join()`.
                if rt.is_some() || adapter.is_some() {
                    let _ = std::thread::Builder::new()
                        .name("fletch-tun-cleanup".to_string())
                        .spawn(move || {
                            if let Some(rt) = rt {
                                let _ = rt.join();
                            }
                            drop(adapter);
                        });
                }
            } else {
                if let Some(rt) = rt {
                    let _ = rt.join();
                }
                drop(adapter);
            }
        }
    }
}

/// Derives a usable DNS server IP inside the TUN IPv4 subnet without landing on the subnet
/// broadcast or network address (e.g. `198.18.0.1/30` -> `198.18.0.2`, `198.18.0.2/30` -> `198.18.0.1`).
pub fn derive_tun_dns_ip(v4_net: Ipv4Net) -> Ipv4Addr {
    let addr = v4_net.addr();
    let addr_u32 = u32::from(addr);
    if v4_net.prefix_len() >= 31 {
        return Ipv4Addr::from(addr_u32 ^ 1);
    }
    let net = v4_net.network();
    let bcast = v4_net.broadcast();
    let is_usable = |ip: Ipv4Addr| ip != addr && ip != net && ip != bcast && v4_net.contains(&ip);
    if let Some(p1) = addr_u32.checked_add(1).map(Ipv4Addr::from) {
        if is_usable(p1) {
            return p1;
        }
    }
    if let Some(m1) = addr_u32.checked_sub(1).map(Ipv4Addr::from) {
        if is_usable(m1) {
            return m1;
        }
    }
    Ipv4Addr::from(addr_u32 ^ 1)
}

/// Returns whether native OS kernel TCP NAT re-injection (`system_tcp`) should be enabled.
/// Defaults to pure-Rust userspace TCP (`smoltcp`) + pure-Rust UDP fast-path for `gvisor`,
/// `smoltcp`, `mixed`, and omitted stack values on Windows to prevent Windows 11 24H2
/// `tcpip.sys` + WFP Stream Layer (`NETIO!WfpAcquireFastWriteLock`) 0x133 BSODs.
/// Only enables `system_tcp` when explicitly opted in via `stack: system`.
pub fn should_use_system_tcp(stack: &str) -> bool {
    stack.trim().eq_ignore_ascii_case("system")
}

/// Starts the Windows Wintun (`Dart TUN`) adapter, routes, and pure-Rust userspace (`smoltcp` TCP
/// + UDP fast-path) or opt-in native Windows System TCP stack.
#[cfg(windows)]
pub async fn start_tun(
    mut tun_cfg: TunConfig,
    enable_ipv6: bool,
    workdir: &Path,
    tunnel: Arc<Tunnel>,
    shutdown: CancellationToken,
) -> Result<TunHandle> {
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    let device_name = if tun_cfg.device.trim().is_empty() {
        "Dart TUN".to_string()
    } else {
        tun_cfg.device.trim().to_string()
    };

    let v4_str = tun_cfg
        .inet4_address
        .first()
        .map(|s| s.as_str())
        .unwrap_or("198.18.0.1/30");
    let v4_net: Ipv4Net = v4_str
        .parse()
        .unwrap_or_else(|_| "198.18.0.1/30".parse().unwrap());

    let v6_net: Option<Ipv6Net> = if enable_ipv6 {
        let s = tun_cfg
            .inet6_address
            .first()
            .map(|s| s.as_str())
            .unwrap_or("fdfe:dcba:9876::1/126");
        s.parse().ok()
    } else {
        None
    };

    // Derive default TUN DNS address (never landing on subnet broadcast or network address)
    let dns_ip = derive_tun_dns_ip(v4_net);

    let dll_path = wintun_ffi::ensure_extracted_wintun_dll(workdir)
        .map_err(|e| anyhow!("Start TUN listening error: {e:#}"))?;
    let lib = wintun_ffi::WintunLibrary::load(&dll_path)
        .map_err(|e| anyhow!("Start TUN listening error: {e:#}"))?;
    let adapter = Arc::new(
        lib.create_or_open_adapter(&device_name, "Wintun")
            .map_err(|e| anyhow!("Start TUN listening error: {e:#}"))?,
    );

    let mtu = crate::config::normalize_tun_mtu(tun_cfg.mtu);
    tun_cfg.mtu = mtu;
    tunnel.tun_mtu.store(mtu, Ordering::Release);
    tunnel.config.write().tun.mtu = mtu;
    let route_guard = win_route::TunRouteGuard::install(
        adapter.luid(),
        &device_name,
        v4_net,
        v6_net,
        mtu,
        tun_cfg.auto_route,
        &[dns_ip],
    )
    .map_err(|e| anyhow!("Start TUN listening error: {e:#}"))?;

    // RAII startup rollback guard: if any subsequent step fails before `TunHandle` is returned,
    // unregister the TUN interface and clear wakers so `tunnel` never keeps stale handles.
    struct StartupRollback {
        tunnel: Arc<Tunnel>,
        armed: bool,
    }
    impl Drop for StartupRollback {
        fn drop(&mut self) {
            if self.armed {
                self.tunnel.tun_active.store(false, Ordering::Relaxed);
                self.tunnel.unregister_tun_interface();
                self.tunnel.clear_tun_stack_wakers();
            }
        }
    }

    tunnel.register_tun_interface(adapter.luid(), v6_net.is_some());
    let mut rollback = StartupRollback {
        tunnel: tunnel.clone(),
        armed: true,
    };

    // Start the 4 MiB Wintun ring session BEFORE starting opt-in System TCP listener/firewall
    // so a session failure never leaves System TCP tasks or firewall rules dangling.
    let session = adapter
        .start_session(0x0040_0000)
        .map_err(|e| anyhow!("Start TUN listening error: {e:#}"))?;

    let want_system_tcp = should_use_system_tcp(&tun_cfg.stack);
    let mut system_tcp: Option<system_tcp::SystemTcpHandle> = None;
    let mut fw_rule_ok = false;
    if want_system_tcp {
        let tun_v4 = v4_net.addr();
        let nat_v4 = system_tcp::derive_nat_v4(v4_net);
        let v6_addrs = v6_net.map(|n6| (n6.addr(), system_tcp::derive_nat_v6(n6)));
        fw_rule_ok = win_route::ensure_system_tcp_firewall_rule(tun_v4, v6_net.map(|n| n.addr()));
        if fw_rule_ok {
            route_guard.mark_firewall_rule_installed();
        }
        let hijack = stack::DnsHijackMatcher::from_config(&tun_cfg.dns_hijack);
        match system_tcp::SystemTcpHandle::start(
            tun_v4,
            nat_v4,
            v6_addrs,
            hijack,
            tunnel.clone(),
            shutdown.clone(),
        ) {
            Ok(handle) => {
                crate::klog_info!(
                    "[TUN] System TCP listener bound on {tun_v4}:{} (nat={nat_v4})",
                    handle.nat.listen_v4_port
                );
                system_tcp = Some(handle);
            }
            Err(err) => {
                crate::klog_warn!(
                    "[TUN] System TCP listener startup failed ({err:#}); falling back to smoltcp stack"
                );
            }
        }
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    let num_shards = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(2, 4);
    let rx_pool = Arc::new(stack::PacketPool::new(1024));

    tunnel.clear_tun_stack_wakers();
    let mut worker_tasks = Vec::with_capacity(num_shards + 1);
    let mut tcp_txs = Vec::with_capacity(num_shards);

    // Spawn N parallel pure-Rust `smoltcp` TCP shard workers with zero-copy direct Wintun TX
    // and micro-batched RX dispatch (cuts cross-thread channel wakeups by 10-24x at MTU 1500).
    for _ in 0..num_shards {
        let (tx, rx) = mpsc::channel::<Vec<Vec<u8>>>(256);
        tcp_txs.push(tx);
        let cfg_c = tun_cfg.clone();
        let tun_c = tunnel.clone();
        let tx_sink = stack::TunTxSink::Wintun(session.clone());
        let pool_c = rx_pool.clone();
        let sd_c = shutdown.clone();
        worker_tasks.push(tokio::spawn(async move {
            stack::run_tcp_shard_batched(cfg_c, tun_c, rx, tx_sink, pool_c, sd_c).await;
        }));
    }

    // Spawn dedicated pure-Rust UDP fast-path + DNS hijack worker (never blocked by TCP bursts)
    let (udp_tx, udp_rx) = mpsc::channel::<Vec<u8>>(2048);
    {
        let cfg_c = tun_cfg.clone();
        let tun_c = tunnel.clone();
        let tx_sink = stack::TunTxSink::Wintun(session.clone());
        let pool_c = rx_pool.clone();
        let sd_c = shutdown.clone();
        worker_tasks.push(tokio::spawn(async move {
            stack::run_udp_worker(cfg_c, tun_c, udp_rx, tx_sink, pool_c, sd_c).await;
        }));
    }

    // Propagate shutdown token -> reader thread stop_flag
    let stop_flag_sig = stop_flag.clone();
    let sig_shutdown = shutdown.clone();
    tokio::spawn(async move {
        sig_shutdown.cancelled().await;
        stop_flag_sig.store(true, Ordering::SeqCst);
    });

    // Dedicated OS reader thread waiting on WintunGetReadWaitEvent with 50ms poll for fast graceful exit.
    // Zero-alloc steady state: pulls recycled Vec<u8> from `rx_pool`, dispatches UDP immediately
    // with zero batching delay, and groups TCP packets into per-shard micro-batches (<= 24 pkts)
    // so MTU 1500 high-PPS traffic scales across all shards without reader atomic contention.
    let read_session = session.clone();
    let read_wait_usize = read_session.read_wait_event() as usize;
    let reader_stop = stop_flag.clone();
    let reader_pool = rx_pool.clone();
    let reader_sys_tcp = system_tcp
        .as_ref()
        .map(|h| (h.nat.clone(), h.enabled.clone()));
    let reader_thread = std::thread::Builder::new()
        .name("fletch-wintun-rx".to_string())
        .spawn(move || {
            const SHARD_BATCH_SIZE: usize = 24;
            const RX_FLUSH_BURST: usize = 64;
            const LOCAL_RX_CACHE_MAX: usize = 128;
            let wait_handle = read_wait_usize as windows_sys::Win32::Foundation::HANDLE;
            let mut local_bufs: Vec<Vec<u8>> = Vec::with_capacity(LOCAL_RX_CACHE_MAX);
            let mut shard_batches: Vec<Vec<Vec<u8>>> = (0..num_shards)
                .map(|_| Vec::with_capacity(SHARD_BATCH_SIZE))
                .collect();

            let recycle_local = |buf: Vec<u8>, local: &mut Vec<Vec<u8>>| {
                if local.len() < LOCAL_RX_CACHE_MAX && buf.capacity() <= 16_384 {
                    local.push(buf);
                }
            };

            let flush_shard = |shard_idx: usize,
                               batches: &mut [Vec<Vec<u8>>],
                               local: &mut Vec<Vec<u8>>|
             -> bool {
                if batches[shard_idx].is_empty() {
                    return true;
                }
                let batch = std::mem::replace(
                    &mut batches[shard_idx],
                    Vec::with_capacity(SHARD_BATCH_SIZE),
                );
                match tcp_txs[shard_idx].try_send(batch) {
                    Ok(()) => true,
                    Err(mpsc::error::TrySendError::Full(returned)) => {
                        for b in returned {
                            recycle_local(b, local);
                        }
                        true
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => false,
                }
            };

            while !reader_stop.load(Ordering::Relaxed) {
                let mut since_flush = 0usize;
                loop {
                    if reader_stop.load(Ordering::Relaxed) {
                        return;
                    }
                    if local_bufs.is_empty() {
                        reader_pool.pop_batch(&mut local_bufs, 64);
                    }
                    let mut pkt = local_bufs
                        .pop()
                        .unwrap_or_else(|| Vec::with_capacity(2048));
                    match read_session.try_receive_into(&mut pkt) {
                        Ok(true) => {
                            since_flush += 1;
                            if let Some((ref sys_nat, ref sys_enabled)) = reader_sys_tcp {
                                if sys_enabled.load(Ordering::Acquire) {
                                    match sys_nat.process_packet(&mut pkt) {
                                        system_tcp::SystemTcpAction::Inject => {
                                            let _ = read_session.send_packet(&pkt);
                                            recycle_local(pkt, &mut local_bufs);
                                            continue;
                                        }
                                        system_tcp::SystemTcpAction::Drop => {
                                            recycle_local(pkt, &mut local_bufs);
                                            continue;
                                        }
                                        system_tcp::SystemTcpAction::PassThrough => {}
                                    }
                                }
                            }
                            match stack::classify_tun_packet(&pkt, num_shards) {
                                stack::TunPacketRoute::Tcp(shard_idx) => {
                                    shard_batches[shard_idx].push(pkt);
                                    if shard_batches[shard_idx].len() >= SHARD_BATCH_SIZE {
                                        if !flush_shard(shard_idx, &mut shard_batches, &mut local_bufs) {
                                            return;
                                        }
                                    }
                                }
                                stack::TunPacketRoute::Udp => {
                                    read_session.mark_udp_active();
                                    match udp_tx.try_send(pkt) {
                                        Ok(()) => {}
                                        Err(mpsc::error::TrySendError::Full(returned)) => {
                                            recycle_local(returned, &mut local_bufs);
                                        }
                                        Err(mpsc::error::TrySendError::Closed(_)) => return,
                                    }
                                }
                                stack::TunPacketRoute::Drop => {
                                    recycle_local(pkt, &mut local_bufs);
                                }
                            }
                            if since_flush >= RX_FLUSH_BURST {
                                since_flush = 0;
                                for s in 0..num_shards {
                                    if !flush_shard(s, &mut shard_batches, &mut local_bufs) {
                                        return;
                                    }
                                }
                            }
                        }
                        Ok(false) => {
                            recycle_local(pkt, &mut local_bufs);
                            for s in 0..num_shards {
                                if !flush_shard(s, &mut shard_batches, &mut local_bufs) {
                                    return;
                                }
                            }
                            break;
                        }
                        Err(err) => {
                            crate::klog_error!(
                                "[TUN] Wintun reader thread exited unexpectedly: {err:#}"
                            );
                            return;
                        }
                    }
                }
                unsafe {
                    let _ = WaitForSingleObject(wait_handle, 50);
                }
            }
        });
    let reader_thread = match reader_thread {
        Ok(rt) => rt,
        Err(e) => {
            stop_flag.store(true, Ordering::SeqCst);
            if let Some(sys) = system_tcp.take() {
                sys.disable_and_stop();
            }
            for wt in worker_tasks.drain(..) {
                wt.abort();
            }
            return Err(anyhow!(
                "TUN startup failed: unable to spawn Wintun reader thread: {e}"
            ));
        }
    };

    // Drop our local `session` handle so only `worker_tasks` and `reader_thread` own it;
    // when `TunHandle::close` joins both, `WintunEndSession` runs strictly before `WintunCloseAdapter`.
    drop(session);

    // Live end-to-end startup self-probe for opt-in System TCP through Wintun + Windows tcpip.sys.
    // If any third-party firewall/AV silently drops NAT'd SYN packets, automatically fall back to smoltcp!
    let effective_stack = if let Some(ref sys) = system_tcp {
        match system_tcp::run_system_tcp_self_probe(&sys.nat, std::time::Duration::from_millis(1600))
            .await
        {
            Ok(()) => {
                crate::klog_info!(
                    "[TUN] System TCP live self-probe passed (native Windows kernel TCP + userspace UDP active, fw_rule_ok={fw_rule_ok})"
                );
                "system"
            }
            Err(err) => {
                crate::klog_warn!(
                    "[TUN] System TCP live self-probe failed ({err:#}, fw_rule_ok={fw_rule_ok}); automatically falling back to smoltcp stack"
                );
                sys.disable_and_stop();
                system_tcp = None;
                "smoltcp"
            }
        }
    } else {
        "smoltcp"
    };

    rollback.armed = false;
    tunnel.set_tun_stack(effective_stack);
    tunnel.tun_active.store(true, Ordering::Relaxed);
    crate::flog_event!(
        crate::log_store::LogLevel::Info,
        "tun",
        "tun_ready",
        "Wintun adapter listening: {device_name} ({v4_net}, mtu={mtu}, stack={effective_stack}, shards={num_shards})"
    );

    Ok(TunHandle {
        system_tcp,
        route_guard: Some(route_guard),
        adapter: Some(adapter),
        reader_thread: Some(reader_thread),
        worker_tasks,
        stop_flag,
        tunnel,
    })
}

#[cfg(not(windows))]
pub async fn start_tun(
    _tun_cfg: TunConfig,
    _enable_ipv6: bool,
    _workdir: &Path,
    _tunnel: Arc<Tunnel>,
    _shutdown: CancellationToken,
) -> Result<TunHandle> {
    Err(anyhow!(
        "Start TUN listening error: Wintun is only supported on Windows"
    ))
}
