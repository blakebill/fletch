pub mod stack;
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
    route_guard: Option<win_route::TunRouteGuard>,
    #[cfg(windows)]
    adapter: Option<Arc<wintun_ffi::WintunAdapter>>,
    #[cfg(windows)]
    reader_thread: Option<std::thread::JoinHandle<()>>,
    #[cfg(windows)]
    writer_task: Option<tokio::task::JoinHandle<()>>,
    stop_flag: Arc<AtomicBool>,
    tunnel: Arc<Tunnel>,
}

impl TunHandle {
    /// Gracefully stops the Wintun reader/writer loops so `WintunEndSession`, route deletion,
    /// and `WintunCloseAdapter` execute in strict order before process exit — preventing
    /// Windows PnP / NDIS `Pending Delete` (`0x00000002`) devnode wedges.
    pub async fn close(mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.tunnel.tun_active.store(false, Ordering::Relaxed);
        self.tunnel.unregister_tun_interface();
        #[cfg(windows)]
        {
            if let Some(mut wt) = self.writer_task.take() {
                if tokio::time::timeout(std::time::Duration::from_millis(500), &mut wt)
                    .await
                    .is_err()
                {
                    wt.abort();
                    let _ = wt.await;
                }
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
        #[cfg(windows)]
        {
            if let Some(wt) = self.writer_task.take() {
                wt.abort();
            }
            if let Some(rt) = self.reader_thread.take() {
                let _ = rt.join();
            }
            drop(self.route_guard.take());
            drop(self.adapter.take());
        }
    }
}

/// Starts the Windows Wintun (`Dart TUN`) adapter, routes, and pure-Rust `smoltcp` L3 stack.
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

    // Derive default TUN DNS address (gateway + 1, e.g. 198.18.0.2)
    let dns_ip = Ipv4Addr::from(u32::from(v4_net.addr()).saturating_add(1));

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
    tunnel.register_tun_interface(adapter.luid(), v6_net.is_some());

    // 4 MiB Wintun ring buffer
    let session = adapter
        .start_session(0x0040_0000)
        .map_err(|e| anyhow!("Start TUN listening error: {e:#}"))?;

    let stop_flag = Arc::new(AtomicBool::new(false));
    let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(4096);
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(4096);

    // Spawn pure-Rust smoltcp + UDP fast-path stack task
    let stack_shutdown = shutdown.clone();
    let stack_tunnel = tunnel.clone();
    tokio::spawn(async move {
        stack::run_tun_stack(tun_cfg, stack_tunnel, inbound_rx, outbound_tx, stack_shutdown).await;
    });

    // Spawn Wintun packet writer task with burst batching
    let write_session = session.clone();
    let write_shutdown = shutdown.clone();
    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = write_shutdown.cancelled() => break,
                pkt = outbound_rx.recv() => {
                    let Some(data) = pkt else { break; };
                    let _ = write_session.send_packet(&data);
                    for _ in 0..256 {
                        match outbound_rx.try_recv() {
                            Ok(more) => {
                                let _ = write_session.send_packet(&more);
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        }
    });

    // Propagate shutdown token -> reader thread stop_flag
    let stop_flag_sig = stop_flag.clone();
    let sig_shutdown = shutdown.clone();
    tokio::spawn(async move {
        sig_shutdown.cancelled().await;
        stop_flag_sig.store(true, Ordering::SeqCst);
    });

    // Dedicated OS reader thread waiting on WintunGetReadWaitEvent with 50ms poll for fast graceful exit
    let read_session = session.clone();
    let read_wait_usize = read_session.read_wait_event() as usize;
    let reader_stop = stop_flag.clone();
    let reader_thread = std::thread::Builder::new()
        .name("fletch-wintun-rx".to_string())
        .spawn(move || {
            let wait_handle = read_wait_usize as windows_sys::Win32::Foundation::HANDLE;
            while !reader_stop.load(Ordering::Relaxed) {
                loop {
                    if reader_stop.load(Ordering::Relaxed) {
                        return;
                    }
                    match read_session.try_receive() {
                        Ok(Some(pkt)) => {
                            if inbound_tx.blocking_send(pkt).is_err() {
                                return;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => return,
                    }
                }
                unsafe {
                    let _ = WaitForSingleObject(wait_handle, 50);
                }
            }
        })
        .map_err(|e| anyhow!("TUN startup failed: unable to spawn Wintun reader thread: {e}"))?;

    // Drop our local `session` handle so only `writer_task` and `reader_thread` own it;
    // when `TunHandle::close` joins both, `WintunEndSession` runs strictly before `WintunCloseAdapter`.
    drop(session);

    tunnel.tun_active.store(true, Ordering::Relaxed);
    crate::flog_event!(
        crate::log_store::LogLevel::Info,
        "tun",
        "tun_ready",
        "Wintun adapter listening: {device_name} ({v4_net}, mtu={mtu})"
    );

    Ok(TunHandle {
        route_guard: Some(route_guard),
        adapter: Some(adapter),
        reader_thread: Some(reader_thread),
        writer_task: Some(writer_task),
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
