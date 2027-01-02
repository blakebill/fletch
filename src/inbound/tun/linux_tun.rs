use {
    super::{
        linux_route::{IpCmdRunner, LinuxAutoRouteGuard, SystemIpRunner},
        spawn_tun_data_workers,
        stack::{PacketPool, TunTxSink, MAX_POOLED_CAP, RX_FLUSH},
        TunRxBatcher,
    },
    crate::{
        config::{normalize_tun_mtu, TunConfig},
        dns::LINUX_TUN_ACTIVE,
        klog_error, klog_warn,
        log_store::LogLevel::Info,
        tunnel::Tunnel,
    },
    anyhow::{anyhow, Context, Result},
    ipnet::{Ipv4Net, Ipv6Net},
    std::{
        fs::File,
        io,
        os::fd::{AsRawFd, FromRawFd},
        sync::{
            atomic::{AtomicBool, Ordering::*},
            Arc,
        },
        time::Duration,
    },
    tokio::{io::unix::AsyncFd, spawn, sync::mpsc, task::JoinHandle, time::timeout},
    tokio_util::sync::CancellationToken,
};

const LINUX_IFF_TUN: libc::c_short = 0x0001;
const LINUX_IFF_NO_PI: libc::c_short = 0x1000;
const LINUX_TUNSETIFF: u64 = 0x4004_54ca;

pub(super) struct LinuxTun {
    route_guard: Option<LinuxAutoRouteGuard>,
    workers: Vec<JoinHandle<()>>,
}

impl LinuxTun {
    pub(super) async fn close(mut self) {
        for mut w in self.workers.drain(..) {
            if timeout(Duration::from_millis(400), &mut w).await.is_err() {
                w.abort();
                let _ = w.await;
            }
        }
        self.cleanup_routes();
    }

    pub(super) fn cleanup_sync(&mut self) {
        for w in self.workers.drain(..) {
            w.abort();
        }
        self.cleanup_routes();
    }

    fn cleanup_routes(&mut self) {
        if let Some(mut guard) = self.route_guard.take() {
            guard.cleanup_with(&SystemIpRunner);
        }
    }
}

fn open_tun_device(name: &str) -> Result<(File, String)> {
    let path = b"/dev/net/tun\0";
    let fd = unsafe {
        libc::open(
            path.as_ptr().cast(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("open /dev/net/tun");
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    let nb = name.as_bytes();
    let copy_len = nb.len().min(libc::IFNAMSIZ - 1);
    for i in 0..copy_len {
        ifr.ifr_name[i] = nb[i] as libc::c_char;
    }
    ifr.ifr_ifru.ifru_flags = LINUX_IFF_TUN | LINUX_IFF_NO_PI;
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), LINUX_TUNSETIFF as _, &mut ifr) };
    if rc < 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("TUNSETIFF '{name}'"));
    }
    let actual_len = ifr
        .ifr_name
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(ifr.ifr_name.len());
    let actual_bytes: Vec<u8> = ifr.ifr_name[..actual_len]
        .iter()
        .map(|&c| c as u8)
        .collect();
    let actual_name = String::from_utf8(actual_bytes).unwrap_or_else(|_| name.to_string());
    Ok((file, actual_name))
}

fn normalize_linux_dev(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty()
        || t.eq_ignore_ascii_case("Dart TUN")
        || t.len() >= libc::IFNAMSIZ
        || t.chars().any(char::is_whitespace)
    {
        "fletch0".into()
    } else {
        t.into()
    }
}

pub fn read_fd_uninit(fd: libc::c_int, pkt: &mut Vec<u8>, cap: usize) -> io::Result<usize> {
    pkt.clear();
    pkt.reserve(cap);
    let spare = pkt.spare_capacity_mut();
    let read_len = cap.min(spare.len());
    let rc = unsafe { libc::read(fd, spare.as_mut_ptr().cast(), read_len) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = rc as usize;
    if n > 0 {
        if n > read_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("libc::read returned {n} bytes exceeding buffer capacity {read_len}"),
            ));
        }
        // SAFETY: `libc::read` initialized `0..n` bytes at `pkt.spare_capacity_mut()`
        // starting at index 0 (`pkt.len() == 0`), and `n <= read_len <= spare.len()`.
        unsafe {
            pkt.set_len(n);
        }
    }
    Ok(n)
}

pub async fn run_linux_tun_writer(
    fd_w: Arc<AsyncFd<File>>,
    mut tx_rx: mpsc::Receiver<Vec<u8>>,
    pool: Arc<PacketPool>,
    stop_w: Arc<AtomicBool>,
    sd_w: CancellationToken,
) {
    let mut rec: Vec<Vec<u8>> = Vec::with_capacity(64);
    while !stop_w.load(Relaxed) {
        if !rec.is_empty() && tx_rx.is_empty() {
            pool.push_batch(&mut rec);
        }
        let pkt = tokio::select! {
            biased;
            _ = sd_w.cancelled() => break,
            p = tx_rx.recv() => match p {
                Some(p) => p,
                None => break,
            }
        };
        let mut writable_err = false;
        loop {
            let Ok(mut g) = fd_w.writable().await else {
                writable_err = true;
                break;
            };
            match g.try_io(|inner| {
                let rc = unsafe { libc::write(inner.as_raw_fd(), pkt.as_ptr().cast(), pkt.len()) };
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(rc as usize)
                }
            }) {
                Ok(Ok(_)) => break,
                Ok(Err(_)) => break,
                Err(_would_block) => continue,
            }
        }
        if pkt.capacity() <= MAX_POOLED_CAP {
            rec.push(pkt);
            if rec.len() >= RX_FLUSH {
                pool.push_batch(&mut rec);
            }
        }
        if writable_err {
            break;
        }
    }
    pool.push_batch(&mut rec);
}

pub(super) async fn start_linux_tun(
    mut cfg: TunConfig,
    enable_v6: bool,
    routing_mark: u32,
    tun: Arc<Tunnel>,
    sd: CancellationToken,
) -> Result<(LinuxTun, Arc<AtomicBool>)> {
    let req_dev = normalize_linux_dev(&cfg.device);
    let v4: Ipv4Net = cfg
        .inet4_address
        .first()
        .map(String::as_str)
        .unwrap_or("198.19.0.1/30")
        .parse()
        .unwrap_or_else(|_| "198.19.0.1/30".parse().unwrap());
    let v6: Option<Ipv6Net> = if enable_v6 {
        let raw = cfg
            .inet6_address
            .first()
            .map(String::as_str)
            .unwrap_or("fdfe:dcba:9876::1/126");
        Some(
            raw.parse::<Ipv6Net>()
                .with_context(|| format!("invalid Linux TUN inet6-address '{raw}'"))?,
        )
    } else {
        None
    };
    let mtu = normalize_tun_mtu(cfg.mtu);
    let (file, dev) = open_tun_device(&req_dev)?;

    let mtu_s = mtu.to_string();
    let v4_s = v4.to_string();
    let mut route_guard = LinuxAutoRouteGuard::new(dev.clone());
    SystemIpRunner.run(&["link", "set", "dev", &dev, "mtu", &mtu_s, "up"])?;
    // BusyBox ip addr often lacks `replace`; flush + add is idempotent on both BusyBox and iproute2.
    let _ = SystemIpRunner.run_ok(&["-4", "addr", "flush", "dev", &dev]);
    SystemIpRunner.run(&["-4", "addr", "add", &v4_s, "dev", &dev])?;
    if let Some(n6) = v6 {
        let v6_s = n6.to_string();
        let _ = SystemIpRunner.run_ok(&["-6", "addr", "flush", "dev", &dev]);
        SystemIpRunner
            .run(&["-6", "addr", "add", &v6_s, "dev", &dev])
            .with_context(|| format!("configure IPv6 address {v6_s} on Linux TUN {dev}"))?;
    }

    if cfg.auto_route {
        if routing_mark > 0 {
            let mark_s = routing_mark.to_string();
            route_guard.install_family("-4", &mark_s, &SystemIpRunner)?;
            if v6.is_some() {
                route_guard
                    .install_family("-6", &mark_s, &SystemIpRunner)
                    .with_context(|| format!("install Linux IPv6 auto-route on {dev}"))?;
            }
        } else {
            klog_warn!(
                "[TUN] auto-route requested on Linux without routing-mark; skipping default route to avoid loops"
            );
        }
    }

    cfg.device = dev.clone();
    cfg.mtu = mtu;
    cfg.inet4_address = vec![v4_s];
    cfg.inet6_address = v6.iter().map(ToString::to_string).collect();
    tun.tun_mtu.store(mtu, Release);
    tun.config.write().tun.mtu = mtu;

    // SAFETY: `file` owns a valid open `/dev/net/tun` fd and is not closed or replaced while owned by `AsyncFd`.
    let afd = Arc::new(
        unsafe { AsyncFd::register(file) }.map_err(|e| anyhow!("AsyncFd /dev/net/tun: {e}"))?,
    );
    let stop = Arc::new(AtomicBool::new(false));
    let pool = Arc::new(PacketPool::new(2048));
    let (tx_out, tx_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (shards, mut workers, tcp_txs, utx) =
        spawn_tun_data_workers(&cfg, &tun, TunTxSink::Channel(tx_out), &pool, &sd);

    // Writer task: drains TunTxSink::Channel packets into /dev/net/tun
    {
        let (fd_w, sd_w, stop_w, pool_w) = (afd.clone(), sd.clone(), stop.clone(), pool.clone());
        workers.push(spawn(async move {
            run_linux_tun_writer(fd_w, tx_rx, pool_w, stop_w, sd_w).await;
        }));
    }

    // Reader task: reads raw IP packets from /dev/net/tun and dispatches to shards
    {
        let (fd_r, sd_r, stop_r, tun_r) = (afd, sd.clone(), stop.clone(), tun.clone());
        let mut rx = TunRxBatcher::new(pool, tcp_txs, utx);
        workers.push(spawn(async move {
            while !stop_r.load(Relaxed) {
                let guard_res = tokio::select! {
                    biased;
                    _ = sd_r.cancelled() => break,
                    r = fd_r.readable() => r,
                };
                let Ok(mut g) = guard_res else {
                    break;
                };
                let cap = (tun_r.tun_mtu.load(Relaxed) as usize + 64).clamp(2048, 65535);
                loop {
                    let mut pkt = rx.take_buf(cap);
                    match g.try_io(|inner| read_fd_uninit(inner.as_raw_fd(), &mut pkt, cap)) {
                        Ok(Ok(0)) => {
                            rx.recycle(pkt);
                            break;
                        }
                        Ok(Ok(_)) => {
                            let Some(pkt) = rx.reassemble(pkt) else {
                                continue;
                            };
                            if !rx.dispatch(pkt) {
                                return;
                            }
                        }
                        Ok(Err(e)) => {
                            rx.recycle(pkt);
                            klog_error!("[TUN] Linux /dev/net/tun read exited: {e}");
                            return;
                        }
                        Err(_would_block) => {
                            rx.recycle(pkt);
                            if !rx.flush_all() {
                                return;
                            }
                            break;
                        }
                    }
                }
                rx.maybe_sweep();
            }
        }));
    }

    tun.register_linux_tun_device(&dev);
    LINUX_TUN_ACTIVE.store(true, Relaxed);
    tun.set_tun_stack("smoltcp");
    tun.tun_active.store(true, Relaxed);
    crate::flog_event!(
        Info,
        "tun",
        "tun_ready",
        "Linux TUN listening: {dev} ({v4}, mtu={mtu}, stack=smoltcp, shards={shards})"
    );
    Ok((
        LinuxTun {
            route_guard: Some(route_guard),
            workers,
        },
        stop,
    ))
}
