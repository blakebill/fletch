use {
    super::stack::{
        classify_tun_packet, is_ip_fragment, run_tcp_shard_batched, run_udp_worker,
        IpFragReassembler, PacketPool, TunPacketRoute as R, TunTxSink,
    },
    crate::{
        config::{normalize_tun_mtu, TunConfig},
        dns::{LINUX_TUN_ACTIVE, ROUTING_MARK},
        klog_error, klog_warn,
        log_store::LogLevel::Info,
        tunnel::Tunnel,
    },
    anyhow::{anyhow, bail, Context, Result},
    ipnet::{Ipv4Net, Ipv6Net},
    std::{
        fs::File,
        io,
        os::fd::{AsRawFd, FromRawFd},
        process::Command,
        sync::{
            atomic::{AtomicBool, Ordering::*},
            Arc,
        },
        time::{Duration, Instant},
    },
    tokio::{io::unix::AsyncFd, spawn, sync::mpsc, task::JoinHandle, time::timeout},
    tokio_util::sync::CancellationToken,
};

const LINUX_IFF_TUN: libc::c_short = 0x0001;
const LINUX_IFF_NO_PI: libc::c_short = 0x1000;
const LINUX_TUNSETIFF: u64 = 0x4004_54ca;
const LINUX_AUTO_ROUTE_TABLE: &str = "2022";
const LINUX_AUTO_ROUTE_MAIN_PREF: &str = "8999";
const LINUX_AUTO_ROUTE_PREF: &str = "9000";

fn del_ip_rule_pref(fam: &str, pref: &str) {
    while Command::new("ip")
        .args([fam, "rule", "del", "pref", pref])
        .status()
        .is_ok_and(|s| s.success())
    {}
}

fn cleanup_linux_routes(dev: &str, had_auto_route: bool, has_v6: bool) {
    if had_auto_route {
        del_ip_rule_pref("-4", LINUX_AUTO_ROUTE_MAIN_PREF);
        del_ip_rule_pref("-4", LINUX_AUTO_ROUTE_PREF);
        let _ = Command::new("ip")
            .args(["-4", "route", "flush", "table", LINUX_AUTO_ROUTE_TABLE])
            .status();
        if has_v6 {
            del_ip_rule_pref("-6", LINUX_AUTO_ROUTE_MAIN_PREF);
            del_ip_rule_pref("-6", LINUX_AUTO_ROUTE_PREF);
            let _ = Command::new("ip")
                .args(["-6", "route", "flush", "table", LINUX_AUTO_ROUTE_TABLE])
                .status();
        }
    }
    let _ = Command::new("ip")
        .args(["link", "set", "dev", dev, "down"])
        .status();
}

struct LinuxTunRollback<'a> {
    dev: &'a str,
    auto_route: bool,
    has_v6: bool,
    active: bool,
}

impl Drop for LinuxTunRollback<'_> {
    fn drop(&mut self) {
        if self.active {
            cleanup_linux_routes(self.dev, self.auto_route, self.has_v6);
        }
    }
}

pub(super) struct LinuxTun {
    dev: String,
    auto_route_mark: Option<u32>,
    has_v6: bool,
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
        let had = self.auto_route_mark.take().is_some();
        cleanup_linux_routes(&self.dev, had, self.has_v6);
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

fn run_ip(args: &[&str]) -> Result<()> {
    let out = Command::new("ip")
        .args(args)
        .output()
        .with_context(|| format!("failed to execute `ip {}`", args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("`ip {}` failed: {}", args.join(" "), stderr.trim());
    }
    Ok(())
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

pub(super) async fn start_linux_tun(
    mut cfg: TunConfig,
    enable_v6: bool,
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
    let mtu = normalize_tun_mtu(cfg.mtu);
    let (file, dev) = open_tun_device(&req_dev)?;

    let mtu_s = mtu.to_string();
    let v4_s = v4.to_string();
    let mut rb = LinuxTunRollback {
        dev: &dev,
        auto_route: false,
        has_v6: v6.is_some(),
        active: true,
    };
    run_ip(&["link", "set", "dev", &dev, "mtu", &mtu_s, "up"])?;
    // BusyBox ip addr often lacks `replace`; flush + add is idempotent on both BusyBox and iproute2.
    let _ = Command::new("ip")
        .args(["-4", "addr", "flush", "dev", &dev])
        .status();
    run_ip(&["-4", "addr", "add", &v4_s, "dev", &dev])?;
    if let Some(n6) = v6 {
        let v6_s = n6.to_string();
        let _ = Command::new("ip")
            .args(["-6", "addr", "flush", "dev", &dev])
            .status();
        if let Err(e) = run_ip(&["-6", "addr", "add", &v6_s, "dev", &dev]) {
            klog_warn!("[TUN] Linux IPv6 address setup skipped on {dev}: {e:#}");
        }
    }

    let mut auto_route_mark = None;
    if cfg.auto_route {
        let mark = ROUTING_MARK.load(Relaxed);
        if mark > 0 {
            let mark_s = mark.to_string();
            rb.auto_route = true;
            del_ip_rule_pref("-4", LINUX_AUTO_ROUTE_MAIN_PREF);
            del_ip_rule_pref("-4", LINUX_AUTO_ROUTE_PREF);
            run_ip(&[
                "-4",
                "route",
                "replace",
                "default",
                "dev",
                &dev,
                "table",
                LINUX_AUTO_ROUTE_TABLE,
            ])?;
            let _ = run_ip(&[
                "-4",
                "rule",
                "add",
                "table",
                "main",
                "suppress_prefixlength",
                "0",
                "pref",
                LINUX_AUTO_ROUTE_MAIN_PREF,
            ]);
            run_ip(&[
                "-4",
                "rule",
                "add",
                "not",
                "fwmark",
                &mark_s,
                "table",
                LINUX_AUTO_ROUTE_TABLE,
                "pref",
                LINUX_AUTO_ROUTE_PREF,
            ])?;
            if v6.is_some() {
                del_ip_rule_pref("-6", LINUX_AUTO_ROUTE_MAIN_PREF);
                del_ip_rule_pref("-6", LINUX_AUTO_ROUTE_PREF);
                let _ = run_ip(&[
                    "-6",
                    "route",
                    "replace",
                    "default",
                    "dev",
                    &dev,
                    "table",
                    LINUX_AUTO_ROUTE_TABLE,
                ]);
                let _ = run_ip(&[
                    "-6",
                    "rule",
                    "add",
                    "table",
                    "main",
                    "suppress_prefixlength",
                    "0",
                    "pref",
                    LINUX_AUTO_ROUTE_MAIN_PREF,
                ]);
                let _ = run_ip(&[
                    "-6",
                    "rule",
                    "add",
                    "not",
                    "fwmark",
                    &mark_s,
                    "table",
                    LINUX_AUTO_ROUTE_TABLE,
                    "pref",
                    LINUX_AUTO_ROUTE_PREF,
                ]);
            }
            auto_route_mark = Some(mark);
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
    tun.clear_tun_stack_wakers();

    let afd = Arc::new(AsyncFd::new(file).map_err(|e| anyhow!("AsyncFd /dev/net/tun: {e}"))?);
    let shards = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(2, 4);
    let stop = Arc::new(AtomicBool::new(false));
    let pool = Arc::new(PacketPool::new(1024));
    let (tx_out, mut tx_rx) = mpsc::channel::<Vec<u8>>(1024);
    let sink = TunTxSink::Channel(tx_out);

    let mut workers = Vec::with_capacity(shards + 3);
    let mut tcp_txs = Vec::with_capacity(shards);
    for _ in 0..shards {
        let (tx, rx) = mpsc::channel(256);
        tcp_txs.push(tx);
        let (c, t, s, p, k) = (
            cfg.clone(),
            tun.clone(),
            sink.clone(),
            pool.clone(),
            sd.clone(),
        );
        workers.push(spawn(async move {
            run_tcp_shard_batched(c, t, rx, s, p, k).await;
        }));
    }
    let (utx, urx) = mpsc::channel(2048);
    {
        let (c, t, s, p, k) = (
            cfg.clone(),
            tun.clone(),
            sink.clone(),
            pool.clone(),
            sd.clone(),
        );
        workers.push(spawn(async move {
            run_udp_worker(c, t, urx, s, p, k).await;
        }));
    }

    // Writer task: drains TunTxSink::Channel packets into /dev/net/tun
    {
        let (fd_w, sd_w, stop_w) = (afd.clone(), sd.clone(), stop.clone());
        workers.push(spawn(async move {
            while !stop_w.load(Relaxed) {
                let pkt = tokio::select! {
                    biased;
                    _ = sd_w.cancelled() => break,
                    p = tx_rx.recv() => match p {
                        Some(p) => p,
                        None => break,
                    }
                };
                loop {
                    let Ok(mut g) = fd_w.writable().await else {
                        return;
                    };
                    match g.try_io(|inner| {
                        let rc = unsafe {
                            libc::write(inner.as_raw_fd(), pkt.as_ptr().cast(), pkt.len())
                        };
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
            }
        }));
    }

    // Reader task: reads raw IP packets from /dev/net/tun and dispatches to shards
    {
        let (fd_r, sd_r, stop_r, pool_r, tun_r) =
            (afd, sd.clone(), stop.clone(), pool, tun.clone());
        workers.push(spawn(async move {
            const SB: usize = 24;
            let mut loc = Vec::with_capacity(128);
            let mut bs = vec![Vec::with_capacity(SB); shards];
            let mut reasm = IpFragReassembler::default();
            let mut last_sweep = Instant::now();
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
                    Err(mpsc::error::TrySendError::Full(r)) => {
                        for b in r {
                            rec(b, l);
                        }
                        true
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => false,
                }
            };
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
                let mut n_batch = 0usize;
                loop {
                    if loc.is_empty() {
                        pool_r.pop_batch(&mut loc, 64);
                    }
                    let mut pkt = loc.pop().unwrap_or_else(|| Vec::with_capacity(cap));
                    pkt.resize(cap, 0);
                    match g.try_io(|inner| {
                        let rc = unsafe {
                            libc::read(inner.as_raw_fd(), pkt.as_mut_ptr().cast(), pkt.len())
                        };
                        if rc < 0 {
                            Err(io::Error::last_os_error())
                        } else {
                            Ok(rc as usize)
                        }
                    }) {
                        Ok(Ok(0)) => {
                            rec(pkt, &mut loc);
                            break;
                        }
                        Ok(Ok(n)) => {
                            pkt.truncate(n);
                            n_batch += 1;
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
                            match classify_tun_packet(&pkt, shards) {
                                R::Tcp(s) => {
                                    bs[s].push(pkt);
                                    if bs[s].len() >= SB && !flush(s, &mut bs, &mut loc) {
                                        return;
                                    }
                                }
                                R::Udp => match utx.try_send(pkt) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(b)) => rec(b, &mut loc),
                                    Err(mpsc::error::TrySendError::Closed(_)) => return,
                                },
                                R::Drop => rec(pkt, &mut loc),
                            }
                            if n_batch >= 64 {
                                n_batch = 0;
                                if !(0..shards).all(|s| flush(s, &mut bs, &mut loc)) {
                                    return;
                                }
                            }
                        }
                        Ok(Err(e)) => {
                            rec(pkt, &mut loc);
                            klog_error!("[TUN] Linux /dev/net/tun read exited: {e}");
                            return;
                        }
                        Err(_would_block) => {
                            rec(pkt, &mut loc);
                            if !(0..shards).all(|s| flush(s, &mut bs, &mut loc)) {
                                return;
                            }
                            break;
                        }
                    }
                }
                if last_sweep.elapsed() >= Duration::from_secs(2) {
                    reasm.sweep_expired();
                    last_sweep = Instant::now();
                }
            }
        }));
    }

    rb.active = false;
    drop(rb);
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
            dev,
            auto_route_mark,
            has_v6: v6.is_some(),
            workers,
        },
        stop,
    ))
}
