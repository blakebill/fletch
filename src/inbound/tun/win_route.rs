pub fn parse_reg_nameserver_output(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((_, rest)) = line.split_once("REG_SZ") else {
            continue;
        };
        for tok in rest.split([',', ' ', '\t', ';']) {
            let t = tok.trim();
            if !t.is_empty() {
                out.push(t.to_string());
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunRouteEntry {
    pub prefix: std::net::IpAddr,
    pub prefix_len: u8,
    pub metric: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunRoutePlan {
    pub interface_metric: Option<u32>,
    pub v4_routes: Vec<TunRouteEntry>,
    pub v6_routes: Vec<TunRouteEntry>,
    pub detect_egress: bool,
    pub start_watcher: bool,
    pub warn_no_auto_detect_with_auto_route: bool,
}

pub fn plan_win_tun_routes(
    auto_route: bool,
    strict_route: bool,
    auto_detect_interface: bool,
    has_v6: bool,
) -> TunRoutePlan {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let (interface_metric, v4_routes, v6_routes) = if !auto_route {
        (None, Vec::new(), Vec::new())
    } else if strict_route {
        let v4 = vec![
            TunRouteEntry {
                prefix: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix_len: 1,
                metric: 0,
            },
            TunRouteEntry {
                prefix: IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)),
                prefix_len: 1,
                metric: 0,
            },
        ];
        let v6 = if has_v6 {
            vec![
                TunRouteEntry {
                    prefix: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    prefix_len: 1,
                    metric: 0,
                },
                TunRouteEntry {
                    prefix: IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)),
                    prefix_len: 1,
                    metric: 0,
                },
            ]
        } else {
            Vec::new()
        };
        (Some(5), v4, v6)
    } else {
        let v4 = vec![TunRouteEntry {
            prefix: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix_len: 0,
            metric: 0,
        }];
        let v6 = if has_v6 {
            vec![TunRouteEntry {
                prefix: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                prefix_len: 0,
                metric: 0,
            }]
        } else {
            Vec::new()
        };
        (Some(5), v4, v6)
    };
    TunRoutePlan {
        interface_metric,
        v4_routes,
        v6_routes,
        detect_egress: auto_detect_interface,
        start_watcher: auto_detect_interface,
        warn_no_auto_detect_with_auto_route: auto_route && !auto_detect_interface,
    }
}

#[doc(hidden)]
pub fn score_physical_gateway_row(
    if_type: u32,
    has_next_hop: bool,
    iface_metric: u32,
    route_metric: u32,
) -> Option<u64> {
    if matches!(if_type, 24 | 53 | 131) || (!has_next_hop && if_type != 23) {
        return None;
    }
    Some(if has_next_hop { 0 } else { 100_000 } + iface_metric as u64 + route_metric as u64)
}

#[doc(hidden)]
pub fn score_best_if_row(
    prefix_len: u8,
    has_next_hop: bool,
    iface_metric: u32,
    route_metric: u32,
) -> u64 {
    let gw_penalty = if has_next_hop { 0 } else { 1_000_000 };
    let prefix_penalty = if prefix_len == 0 { 0 } else { 500_000 };
    gw_penalty + prefix_penalty + iface_metric as u64 + route_metric as u64
}

#[doc(hidden)]
pub fn update_best_if(best_if: &mut u32, best_sc: &mut u64, if_index: u32, score: u64) {
    if score < *best_sc {
        (*best_sc, *best_if) = (score, if_index);
    }
}

#[cfg(windows)]
mod imp {
    use {
        super::{
            parse_reg_nameserver_output, plan_win_tun_routes, score_best_if_row,
            score_physical_gateway_row, update_best_if, TunRouteEntry,
        },
        crate::{
            common::write_bytes_atomic,
            dns::resolver::{
                bump_egress_generation, EGRESS_IPV4_IF_INDEX as E4, EGRESS_IPV6_IF_INDEX as E6,
                TUN_AUTO_DETECT_INTERFACE as AUTO_DETECT, TUN_IPV4_ACTIVE as T4,
                TUN_IPV6_ACTIVE as T6,
            },
            klog_info, klog_warn,
        },
        anyhow::{bail, Result},
        core::ffi::c_void,
        ipnet::{Ipv4Net, Ipv6Net},
        parking_lot::Mutex,
        serde::{Deserialize, Serialize},
        std::{
            mem::zeroed,
            net::{
                IpAddr::{self, V4, V6},
                Ipv4Addr, Ipv6Addr,
            },
            os::windows::process::CommandExt,
            path::{Path, PathBuf},
            process::Command,
            ptr::{addr_of, null, null_mut},
            slice::from_raw_parts,
            sync::atomic::{AtomicBool, AtomicU64, Ordering::*},
        },
        windows_sys::{
            core::GUID,
            Win32::{
                Foundation::{
                    CloseHandle, GetLastError, ERROR_ACCESS_DENIED,
                    ERROR_OBJECT_ALREADY_EXISTS as E_EXIST, HANDLE, NO_ERROR,
                },
                NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
                Networking::WinSock::*,
                System::Threading::{
                    GetExitCodeProcess, OpenProcess, QueryFullProcessImageNameW,
                    PROCESS_QUERY_LIMITED_INFORMATION,
                },
            },
        },
    };
    const NO_WIN: u32 = 0x0800_0000;
    const FW_RULE: &str = "FletchTunSystemTcp";
    const JOURNAL_FILE: &str = "tun-route-journal.json";
    const STILL_ACTIVE: u32 = 259;
    static ACTIVE_LUID: AtomicU64 = AtomicU64::new(0);
    #[derive(Debug, Clone, Serialize, Deserialize, Default)]
    struct TunOwnershipJournal {
        pid: u32,
        luid: u64,
        if_target: String,
        created_v4: Option<(Ipv4Addr, u8)>,
        created_v6: Option<(Ipv6Addr, u8)>,
        split_v4: bool,
        split_v6: bool,
        prev_dns_v4: Vec<Ipv4Addr>,
        prev_dns_v6: Vec<Ipv6Addr>,
        dns_v4_touched: bool,
        dns_v6_touched: bool,
        firewall_rule: bool,
    }
    fn netsh(a: &[&str]) -> std::io::Result<std::process::Output> {
        Command::new("netsh")
            .creation_flags(NO_WIN)
            .args(a)
            .output()
    }
    fn reg_query(key: &str, value: &str) -> Option<String> {
        let out = Command::new("reg")
            .creation_flags(NO_WIN)
            .args(["query", key, "/v", value])
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }
    fn format_guid(g: &GUID) -> String {
        format!(
            "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
            g.data1,
            g.data2,
            g.data3,
            g.data4[0],
            g.data4[1],
            g.data4[2],
            g.data4[3],
            g.data4[4],
            g.data4[5],
            g.data4[6],
            g.data4[7],
        )
    }
    fn query_prev_static_dns<T: std::str::FromStr + PartialEq>(
        luid: &NET_LUID_LH,
        ipv6: bool,
        ignore: Option<&T>,
    ) -> Vec<T> {
        let mut g: GUID = unsafe { zeroed() };
        if unsafe { ConvertInterfaceLuidToGuid(luid, &mut g) } != NO_ERROR {
            return Vec::new();
        }
        let svc = if ipv6 { "Tcpip6" } else { "Tcpip" };
        let key = format!(
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\{svc}\\Parameters\\Interfaces\\{}",
            format_guid(&g)
        );
        let Some(txt) = reg_query(&key, "NameServer") else {
            return Vec::new();
        };
        parse_reg_nameserver_output(&txt)
            .into_iter()
            .filter_map(|s| s.parse::<T>().ok())
            .filter(|ip| ignore != Some(ip))
            .collect()
    }
    fn restore_dns_family(ipv6: bool, nm: &str, prev: &[String]) {
        let fam = if ipv6 { "ipv6" } else { "ip" };
        if let Some((first, rest)) = prev.split_first() {
            let _ = netsh(&[
                "interface",
                fam,
                "set",
                "dnsservers",
                nm,
                "source=static",
                &format!("address={first}"),
                "register=none",
                "validate=no",
            ]);
            for x in rest {
                let _ = netsh(&[
                    "interface",
                    fam,
                    "add",
                    "dnsservers",
                    nm,
                    &format!("address={x}"),
                    "validate=no",
                ]);
            }
        } else {
            let _ = netsh(&["interface", fam, "set", "dnsservers", nm, "source=dhcp"]);
        }
    }
    fn is_fletch_pid_alive(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        if pid == std::process::id() {
            return true;
        }
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return unsafe { GetLastError() } == ERROR_ACCESS_DENIED;
        }
        let mut code = 0u32;
        let running = unsafe { GetExitCodeProcess(h, &mut code) } != 0 && code == STILL_ACTIVE;
        let mut is_fletch = false;
        if running {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            if unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) } != 0 {
                let path = String::from_utf16_lossy(&buf[..len as usize]).to_ascii_lowercase();
                is_fletch = path.ends_with("fletch.exe") || path.contains("\\fletch");
            } else {
                is_fletch = true;
            }
        }
        unsafe {
            CloseHandle(h);
        }
        running && is_fletch
    }
    struct ForwardTableGuard(*mut MIB_IPFORWARD_TABLE2);
    impl ForwardTableGuard {
        fn fetch(family: u16) -> Option<Self> {
            let mut tbl: *mut MIB_IPFORWARD_TABLE2 = null_mut();
            if unsafe { GetIpForwardTable2(family, &mut tbl) } != NO_ERROR || tbl.is_null() {
                return None;
            }
            Some(Self(tbl))
        }
        fn rows(&self) -> &[MIB_IPFORWARD_ROW2] {
            unsafe {
                let base = addr_of!((*self.0).Table).cast::<MIB_IPFORWARD_ROW2>();
                from_raw_parts(base, (*self.0).NumEntries as usize)
            }
        }
    }
    impl Drop for ForwardTableGuard {
        fn drop(&mut self) {
            unsafe {
                FreeMibTable(self.0.cast());
            }
        }
    }
    fn purge_tun_routes_for_luid(luid_val: u64, v6: bool) {
        let family = if v6 { AF_INET6 } else { AF_INET };
        let Some(tbl) = ForwardTableGuard::fetch(family) else {
            return;
        };
        for r in tbl.rows() {
            let pl = r.DestinationPrefix.PrefixLength;
            if unsafe { r.InterfaceLuid.Value } != luid_val || (pl != 0 && pl != 1) {
                continue;
            }
            let is_managed = if v6 {
                let b = unsafe { r.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte };
                if pl == 0 {
                    b.iter().all(|&x| x == 0)
                } else {
                    (b[0] == 0x00 || b[0] == 0x80) && b[1..].iter().all(|&x| x == 0)
                }
            } else {
                let o = unsafe {
                    r.DestinationPrefix
                        .Prefix
                        .Ipv4
                        .sin_addr
                        .S_un
                        .S_addr
                        .to_ne_bytes()
                };
                if pl == 0 {
                    o == [0, 0, 0, 0]
                } else {
                    (o[0] == 0 || o[0] == 128) && o[1] == 0 && o[2] == 0 && o[3] == 0
                }
            };
            if is_managed {
                let _ = unsafe { DeleteIpForwardEntry2(r) };
            }
        }
    }
    fn delete_unicast_addr(luid_val: u64, ip: IpAddr, pfx: u8) {
        let mut r: MIB_UNICASTIPADDRESS_ROW = unsafe { zeroed() };
        unsafe { InitializeUnicastIpAddressEntry(&mut r) };
        r.InterfaceLuid = NET_LUID_LH { Value: luid_val };
        r.Address = sa(ip);
        r.OnLinkPrefixLength = pfx;
        unsafe {
            let _ = DeleteUnicastIpAddressEntry(&r);
        }
    }
    fn persist_journal(path: &Path, j: &TunOwnershipJournal) {
        if let Ok(bytes) = serde_json::to_vec(j) {
            let _ = write_bytes_atomic(path, &bytes);
        }
    }
    pub fn recover_stale_tun_ownership(workdir: &Path) {
        let path = workdir.join(JOURNAL_FILE);
        let Ok(raw) = std::fs::read(&path) else {
            return;
        };
        let Ok(j) = serde_json::from_slice::<TunOwnershipJournal>(&raw) else {
            let _ = std::fs::remove_file(&path);
            return;
        };
        if is_fletch_pid_alive(j.pid) {
            return;
        }
        klog_warn!(
            "[TUN] Recovering stale TUN route/DNS ownership from dead pid={} (luid={})",
            j.pid,
            j.luid
        );
        if j.split_v4 {
            purge_tun_routes_for_luid(j.luid, false);
        }
        if j.split_v6 {
            purge_tun_routes_for_luid(j.luid, true);
        }
        if !j.if_target.is_empty() {
            let nm = format!("name={}", j.if_target);
            if j.dns_v4_touched {
                let prev: Vec<String> = j.prev_dns_v4.iter().map(ToString::to_string).collect();
                restore_dns_family(false, &nm, &prev);
            }
            if j.dns_v6_touched {
                let prev: Vec<String> = j.prev_dns_v6.iter().map(ToString::to_string).collect();
                restore_dns_family(true, &nm, &prev);
            }
        }
        if let Some((ip, pfx)) = j.created_v4 {
            delete_unicast_addr(j.luid, V4(ip), pfx);
        }
        if let Some((ip, pfx)) = j.created_v6 {
            delete_unicast_addr(j.luid, V6(ip), pfx);
        }
        if j.firewall_rule {
            delete_system_tcp_firewall_rule();
        }
        let _ = std::fs::remove_file(&path);
    }
    fn chk(e: u32, op: &str) -> Result<()> {
        if e != NO_ERROR && e != E_EXIST {
            bail!("{op} err 0x{e:08X}");
        }
        Ok(())
    }
    fn sa(ip: IpAddr) -> SOCKADDR_INET {
        let mut s: SOCKADDR_INET = unsafe { zeroed() };
        match ip {
            V4(a) => {
                s.Ipv4 = SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_port: 0,
                    sin_zero: [0; 8],
                    sin_addr: IN_ADDR {
                        S_un: IN_ADDR_0 {
                            S_addr: u32::from_ne_bytes(a.octets()),
                        },
                    },
                }
            }
            V6(a) => {
                s.Ipv6 = SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: IN6_ADDR {
                        u: IN6_ADDR_0 { Byte: a.octets() },
                    },
                    Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
                }
            }
        }
        s
    }
    pub fn detect_physical_egress_for_bench() -> (u32, u32) {
        if T4.load(Acquire) || T6.load(Acquire) {
            return (E4.load(Acquire), E6.load(Acquire));
        }
        if E4.load(Acquire) == 0 && is_default_captured_by_tun(V4([1u8, 1, 1, 1].into())) {
            let v4 = discover_physical_gateway_if(AF_INET);
            if v4 != 0 {
                E4.store(v4, Release);
            }
        }
        let p6 = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
        if E6.load(Acquire) == 0 && is_default_captured_by_tun(V6(p6)) {
            let v6 = discover_physical_gateway_if(AF_INET6);
            if v6 != 0 {
                E6.store(v6, Release);
            }
        }
        (E4.load(Acquire), E6.load(Acquire))
    }
    pub fn refresh_physical_egress() -> bool {
        static LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
        let (_g, luid) = (LOCK.lock(), ACTIVE_LUID.load(Acquire));
        if luid == 0 {
            return false;
        }
        let v4 = discover_best_if(AF_INET, V4([1u8, 1, 1, 1].into()), luid);
        let p6 = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
        let v6 = discover_best_if(AF_INET6, V6(p6), luid);
        let (p4, p6) = (E4.swap(v4, AcqRel), E6.swap(v6, AcqRel));
        if (p4, p6) == (v4, v6) {
            return false;
        }
        bump_egress_generation();
        klog_info!("[TUN] Egress: ipv4={p4}->{v4}, ipv6={p6}->{v6}");
        true
    }
    unsafe extern "system" fn on_chg<T>(_: *const c_void, _: *const T, _: MIB_NOTIFICATION_TYPE) {
        refresh_physical_egress();
    }
    struct EgressWatcher([usize; 2]);
    impl EgressWatcher {
        fn start() -> Self {
            let (mut ih, mut rh) = (null_mut(), null_mut());
            unsafe {
                if NotifyIpInterfaceChange(
                    AF_UNSPEC,
                    Some(on_chg::<MIB_IPINTERFACE_ROW>),
                    null(),
                    false,
                    &mut ih,
                ) != NO_ERROR
                {
                    ih = null_mut();
                }
                if NotifyRouteChange2(
                    AF_UNSPEC,
                    Some(on_chg::<MIB_IPFORWARD_ROW2>),
                    null(),
                    false,
                    &mut rh,
                ) != NO_ERROR
                {
                    rh = null_mut();
                }
            }
            Self([ih as usize, rh as usize])
        }
    }
    impl Drop for EgressWatcher {
        fn drop(&mut self) {
            for h in self.0.into_iter().filter(|&h| h != 0) {
                unsafe {
                    CancelMibChangeNotify2(h as HANDLE);
                }
            }
        }
    }
    pub struct TunRouteGuard {
        addrs: Vec<MIB_UNICASTIPADDRESS_ROW>,
        routes: Vec<MIB_IPFORWARD_ROW2>,
        dns: Option<(String, Vec<String>, bool, Vec<String>)>,
        fw: AtomicBool,
        journal: Option<(PathBuf, Mutex<TunOwnershipJournal>)>,
        watcher: Option<EgressWatcher>,
    }
    impl TunRouteGuard {
        fn update_journal(&self, f: impl FnOnce(&mut TunOwnershipJournal)) {
            if let Some((ref p, ref jm)) = self.journal {
                let mut j = jm.lock();
                f(&mut j);
                persist_journal(p, &j);
            }
        }
        pub fn mark_firewall_rule_installed(&self) {
            self.fw.store(true, Release);
            self.update_journal(|j| j.firewall_rule = true);
        }
        pub fn clear_firewall_rule_installed(&self) {
            self.fw.store(false, Release);
            self.update_journal(|j| j.firewall_rule = false);
        }
        #[allow(clippy::too_many_arguments)]
        pub fn install(
            luid_val: u64,
            dev: &str,
            v4: Ipv4Net,
            v6: Option<Ipv6Net>,
            mtu: u32,
            auto_route: bool,
            strict_route: bool,
            auto_detect_interface: bool,
            dns: &[Ipv4Addr],
        ) -> Result<Self> {
            Self::install_with_journal(
                luid_val,
                dev,
                v4,
                v6,
                mtu,
                auto_route,
                strict_route,
                auto_detect_interface,
                dns,
                None,
            )
        }
        #[allow(clippy::too_many_arguments)]
        pub fn install_with_journal(
            luid_val: u64,
            dev: &str,
            v4: Ipv4Net,
            v6: Option<Ipv6Net>,
            mtu: u32,
            auto_route: bool,
            strict_route: bool,
            auto_detect_interface: bool,
            dns: &[Ipv4Addr],
            workdir: Option<&Path>,
        ) -> Result<Self> {
            let plan = plan_win_tun_routes(
                auto_route,
                strict_route,
                auto_detect_interface,
                v6.is_some(),
            );
            ACTIVE_LUID.store(luid_val, Release);
            AUTO_DETECT.store(plan.detect_egress, Release);
            if plan.detect_egress {
                refresh_physical_egress();
            } else {
                E4.store(0, Release);
                E6.store(0, Release);
                bump_egress_generation();
                if plan.warn_no_auto_detect_with_auto_route {
                    klog_warn!(
                        "[TUN] auto-route enabled with auto-detect-interface=false; outbound sockets rely on OS routing and may loop if the OS default route points to TUN"
                    );
                }
            }
            let (v4e, v6e) = (E4.load(Relaxed), E6.load(Relaxed));
            let mut g = Self {
                addrs: Vec::new(),
                routes: Vec::new(),
                dns: None,
                fw: AtomicBool::new(false),
                journal: None,
                watcher: plan.start_watcher.then(EgressWatcher::start),
            };
            let (luid, mut ifx, met) =
                (NET_LUID_LH { Value: luid_val }, 0u32, plan.interface_metric);
            let _ = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut ifx) };
            if let Some(wd) = workdir {
                let jp = wd.join(JOURNAL_FILE);
                let init = TunOwnershipJournal {
                    pid: std::process::id(),
                    luid: luid_val,
                    if_target: dev.to_string(),
                    ..Default::default()
                };
                persist_journal(&jp, &init);
                g.journal = Some((jp, Mutex::new(init)));
            }
            let created_v4 =
                add_unicast_addr(&luid, V4(v4.addr()), v4.prefix_len(), "IPv4", &mut g.addrs)?;
            set_if_mtu_metric(&luid, AF_INET, mtu, met);
            let mut created_v6 = false;
            let v6_ok = v6.is_some_and(|n| {
                match add_unicast_addr(&luid, V6(n.addr()), n.prefix_len(), "IPv6", &mut g.addrs) {
                    Ok(created) => {
                        created_v6 = created;
                        set_if_mtu_metric(&luid, AF_INET6, mtu, met);
                        true
                    }
                    Err(e) => {
                        klog_warn!("[TUN] IPv6 {n} failed ({e:#}); skipping");
                        false
                    }
                }
            });
            g.update_journal(|j| {
                j.created_v4 = created_v4.then_some((v4.addr(), v4.prefix_len()));
                j.created_v6 = v6
                    .filter(|_| created_v6)
                    .map(|n| (n.addr(), n.prefix_len()));
            });
            if !dns.is_empty() {
                let dns6 = v6
                    .filter(|_| v6_ok)
                    .map(crate::inbound::tun::system_tcp::derive_nat_v6);
                let prev4: Vec<Ipv4Addr> = query_prev_static_dns(&luid, false, dns.first());
                let prev6: Vec<Ipv6Addr> = if dns6.is_some() {
                    query_prev_static_dns(&luid, true, dns6.as_ref())
                } else {
                    Vec::new()
                };
                g.update_journal(|j| {
                    j.prev_dns_v4 = prev4.clone();
                    j.prev_dns_v6 = prev6.clone();
                    j.dns_v4_touched = true;
                    j.dns_v6_touched = dns6.is_some();
                });
                let (tgt, v6_set) = configure_dns(dev, ifx, dns, dns6);
                g.update_journal(|j| {
                    j.if_target = tgt.clone();
                    j.dns_v6_touched = v6_set;
                });
                g.dns = Some((
                    tgt,
                    prev4.iter().map(ToString::to_string).collect(),
                    v6_set,
                    prev6.iter().map(ToString::to_string).collect(),
                ));
            }
            if auto_route {
                purge_tun_routes_for_luid(luid_val, false);
                g.update_journal(|j| j.split_v4 = true);
                add_planned_routes(&luid, &plan.v4_routes, &mut g.routes)?;
                T4.store(true, Relaxed);
                if plan.detect_egress && v4e == 0 {
                    klog_warn!("[TUN] IPv4 auto-route has no physical egress");
                }
                if v6_ok {
                    purge_tun_routes_for_luid(luid_val, true);
                    g.update_journal(|j| j.split_v6 = true);
                    add_planned_routes(&luid, &plan.v6_routes, &mut g.routes)?;
                    T6.store(true, Relaxed);
                    if plan.detect_egress && v6e == 0 {
                        klog_info!("[TUN] IPv6 auto-route has no physical egress");
                    }
                }
            } else {
                purge_tun_routes_for_luid(luid_val, false);
                purge_tun_routes_for_luid(luid_val, true);
            }
            Ok(g)
        }
    }
    impl Drop for TunRouteGuard {
        fn drop(&mut self) {
            drop(self.watcher.take());
            ACTIVE_LUID.store(0, Release);
            AUTO_DETECT.store(true, Release);
            T4.store(false, Relaxed);
            T6.store(false, Relaxed);
            E4.store(0, Relaxed);
            E6.store(0, Relaxed);
            bump_egress_generation();
            for r in &self.routes {
                unsafe {
                    let _ = DeleteIpForwardEntry2(r);
                }
            }
            if let Some((ref t, ref prev4, v6_dns, ref prev6)) = self.dns {
                let n = format!("name={t}");
                restore_dns_family(false, &n, prev4);
                if v6_dns {
                    restore_dns_family(true, &n, prev6);
                }
            }
            for a in &self.addrs {
                unsafe {
                    let _ = DeleteUnicastIpAddressEntry(a);
                }
            }
            if self.fw.load(Acquire) {
                delete_system_tcp_firewall_rule();
            }
            if let Some((ref jp, _)) = self.journal {
                let _ = std::fs::remove_file(jp);
            }
        }
    }
    fn is_default_captured_by_tun(probe: IpAddr) -> bool {
        let (dst, mut br, mut bs): (SOCKADDR_INET, MIB_IPFORWARD_ROW2, SOCKADDR_INET) =
            (sa(probe), unsafe { zeroed() }, unsafe { zeroed() });
        if unsafe { GetBestRoute2(null(), 0, null(), &dst, 0, &mut br, &mut bs) } != NO_ERROR
            || br.InterfaceIndex == 0
        {
            return false;
        }
        if br.DestinationPrefix.PrefixLength != 0 {
            return true;
        }
        let mut ifr: MIB_IF_ROW2 = unsafe { zeroed() };
        ifr.InterfaceLuid = br.InterfaceLuid;
        unsafe { GetIfEntry2(&mut ifr) == NO_ERROR && matches!(ifr.Type, 53 | 131) }
    }
    fn scan_forward_table_best_if(
        family: u16,
        max_prefix_len: u8,
        skip_luid: Option<u64>,
        mut score_row: impl FnMut(&MIB_IPFORWARD_ROW2, &MIB_IPINTERFACE_ROW, bool) -> Option<u64>,
    ) -> u32 {
        let Some(tbl) = ForwardTableGuard::fetch(family) else {
            return 0;
        };
        let (mut best_if, mut best_sc) = (0u32, u64::MAX);
        for r in tbl.rows() {
            let pl = r.DestinationPrefix.PrefixLength;
            if pl > max_prefix_len
                || skip_luid.is_some_and(|skip| unsafe { r.InterfaceLuid.Value } == skip)
                || r.InterfaceIndex == 0
            {
                continue;
            }
            let mut ifc: MIB_IPINTERFACE_ROW = unsafe { zeroed() };
            (ifc.Family, ifc.InterfaceLuid) = (family, r.InterfaceLuid);
            if unsafe { GetIpInterfaceEntry(&mut ifc) } != NO_ERROR || !ifc.Connected {
                continue;
            }
            let gw = if family == AF_INET {
                unsafe { r.NextHop.Ipv4.sin_addr.S_un.S_addr != 0 }
            } else {
                unsafe { r.NextHop.Ipv6.sin6_addr.u.Byte.iter().any(|&b| b != 0) }
            };
            if let Some(sc) = score_row(r, &ifc, gw) {
                update_best_if(&mut best_if, &mut best_sc, r.InterfaceIndex, sc);
            }
        }
        best_if
    }
    fn discover_physical_gateway_if(family: u16) -> u32 {
        scan_forward_table_best_if(family, 0, None, |r, ifc, gw| {
            let mut ifr: MIB_IF_ROW2 = unsafe { zeroed() };
            ifr.InterfaceLuid = r.InterfaceLuid;
            if unsafe { GetIfEntry2(&mut ifr) } != NO_ERROR {
                return None;
            }
            score_physical_gateway_row(ifr.Type, gw, ifc.Metric, r.Metric)
        })
    }
    fn discover_best_if(family: u16, probe: IpAddr, skip: u64) -> u32 {
        let (dst, mut br, mut bs): (SOCKADDR_INET, MIB_IPFORWARD_ROW2, SOCKADDR_INET) =
            (sa(probe), unsafe { zeroed() }, unsafe { zeroed() });
        if unsafe { GetBestRoute2(null(), 0, null(), &dst, 0, &mut br, &mut bs) } == NO_ERROR
            && unsafe { br.InterfaceLuid.Value } != skip
            && br.InterfaceIndex != 0
        {
            return br.InterfaceIndex;
        }
        scan_forward_table_best_if(family, 1, Some(skip), |r, ifc, gw| {
            Some(score_best_if_row(
                r.DestinationPrefix.PrefixLength,
                gw,
                ifc.Metric,
                r.Metric,
            ))
        })
    }
    fn add_unicast_addr(
        luid: &NET_LUID_LH,
        ip: IpAddr,
        pfx: u8,
        lbl: &str,
        created: &mut Vec<MIB_UNICASTIPADDRESS_ROW>,
    ) -> Result<bool> {
        let mut r: MIB_UNICASTIPADDRESS_ROW = unsafe { zeroed() };
        unsafe { InitializeUnicastIpAddressEntry(&mut r) };
        (r.InterfaceLuid, r.Address, r.OnLinkPrefixLength, r.DadState) = (*luid, sa(ip), pfx, 4);
        let rc = unsafe { CreateUnicastIpAddressEntry(&r) };
        if rc == NO_ERROR {
            created.push(r);
            Ok(true)
        } else if rc == E_EXIST {
            let _ = unsafe { SetUnicastIpAddressEntry(&r) };
            Ok(false)
        } else {
            chk(rc, lbl)?;
            Ok(false)
        }
    }
    fn add_planned_routes(
        luid: &NET_LUID_LH,
        entries: &[TunRouteEntry],
        out: &mut Vec<MIB_IPFORWARD_ROW2>,
    ) -> Result<()> {
        for e in entries {
            let nh = match e.prefix {
                V4(_) => V4(Ipv4Addr::UNSPECIFIED),
                V6(_) => V6(Ipv6Addr::UNSPECIFIED),
            };
            let mut r: MIB_IPFORWARD_ROW2 = unsafe { zeroed() };
            unsafe { InitializeIpForwardEntry(&mut r) };
            (r.InterfaceLuid, r.DestinationPrefix.PrefixLength, r.Metric) =
                (*luid, e.prefix_len, e.metric);
            (r.DestinationPrefix.Prefix, r.NextHop) = (sa(e.prefix), sa(nh));
            chk(
                unsafe { CreateIpForwardEntry2(&r) },
                &format!("route {}/{}", e.prefix, e.prefix_len),
            )?;
            out.push(r);
        }
        Ok(())
    }
    fn set_if_mtu_metric(luid: &NET_LUID_LH, fam: u16, mtu: u32, met: Option<u32>) {
        let mut r: MIB_IPINTERFACE_ROW = unsafe { zeroed() };
        (r.Family, r.InterfaceLuid) = (fam, *luid);
        if unsafe { GetIpInterfaceEntry(&mut r) } == NO_ERROR {
            if let Some(m) = met {
                (r.UseAutomaticMetric, r.Metric) = (false, m);
            }
            if mtu >= 1280 {
                r.NlMtu = mtu;
            }
            if fam == AF_INET {
                r.SitePrefixLength = 0;
            }
            let _ = unsafe { SetIpInterfaceEntry(&mut r) };
        }
    }
    pub fn update_interface_mtu(luid_val: u64, mtu: u32, ipv6: bool) {
        let l = NET_LUID_LH { Value: luid_val };
        set_if_mtu_metric(&l, AF_INET, mtu, None);
        if ipv6 {
            set_if_mtu_metric(&l, AF_INET6, mtu, None);
        }
    }
    pub fn ensure_system_tcp_firewall_rule(v4: Ipv4Addr, v6: Option<Ipv6Addr>) -> bool {
        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        let raw = exe.to_string_lossy();
        let exe_s = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        let lip = v6.map_or_else(|| v4.to_string(), |a| format!("{v4},{a}"));
        let (nr, la) = (format!("name={FW_RULE}"), format!("localip={lip}"));
        delete_system_tcp_firewall_rule();
        let out = Command::new("netsh")
            .creation_flags(NO_WIN)
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &nr,
                "dir=in",
                "action=allow",
                "protocol=TCP",
                &la,
                "profile=any",
                "enable=yes",
            ])
            .raw_arg(format!("program=\"{exe_s}\""))
            .output();
        match out {
            Ok(o) if o.status.success() => true,
            Ok(o) => {
                klog_warn!(
                    "[TUN] netsh ({:?}): {}",
                    o.status.code(),
                    String::from_utf8_lossy(&o.stderr).trim()
                );
                false
            }
            Err(e) => {
                klog_warn!("[TUN] netsh spawn: {e}");
                false
            }
        }
    }
    pub fn delete_system_tcp_firewall_rule() {
        let _ = netsh(&[
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={FW_RULE}"),
        ]);
    }
    fn configure_dns(
        dev: &str,
        ifx: u32,
        dns: &[Ipv4Addr],
        dns6: Option<Ipv6Addr>,
    ) -> (String, bool) {
        let tgt = if ifx > 0 {
            ifx.to_string()
        } else {
            dev.to_string()
        };
        let nm = format!("name={tgt}");
        if let Some((f, rest)) = dns.split_first() {
            let _ = netsh(&[
                "interface",
                "ip",
                "set",
                "dnsservers",
                &nm,
                "source=static",
                &format!("address={f}"),
                "register=none",
                "validate=no",
            ]);
            for x in rest {
                let _ = netsh(&[
                    "interface",
                    "ip",
                    "add",
                    "dnsservers",
                    &nm,
                    &format!("address={x}"),
                    "validate=no",
                ]);
            }
        }
        let v6_set = if let Some(d6) = dns6 {
            let _ = netsh(&[
                "interface",
                "ipv6",
                "set",
                "dnsservers",
                &nm,
                "source=static",
                &format!("address={d6}"),
                "register=none",
                "validate=no",
            ]);
            true
        } else {
            false
        };
        (tgt, v6_set)
    }
}
#[cfg(not(windows))]
mod imp {
    use {
        anyhow::{bail, Result},
        ipnet::{Ipv4Net, Ipv6Net},
        std::{
            net::{Ipv4Addr, Ipv6Addr},
            path::Path,
        },
    };
    pub struct TunRouteGuard;
    impl TunRouteGuard {
        pub fn mark_firewall_rule_installed(&self) {}
        pub fn clear_firewall_rule_installed(&self) {}
        #[allow(clippy::too_many_arguments)]
        pub fn install(
            _: u64,
            _: &str,
            _: Ipv4Net,
            _: Option<Ipv6Net>,
            _: u32,
            _: bool,
            _: bool,
            _: bool,
            _: &[Ipv4Addr],
        ) -> Result<Self> {
            bail!("Windows TUN routing requires Windows")
        }
        #[allow(clippy::too_many_arguments)]
        pub fn install_with_journal(
            _: u64,
            _: &str,
            _: Ipv4Net,
            _: Option<Ipv6Net>,
            _: u32,
            _: bool,
            _: bool,
            _: bool,
            _: &[Ipv4Addr],
            _: Option<&Path>,
        ) -> Result<Self> {
            bail!("Windows TUN routing requires Windows")
        }
    }
    pub fn recover_stale_tun_ownership(_: &Path) {}
    pub fn detect_physical_egress_for_bench() -> (u32, u32) {
        (0, 0)
    }
    pub fn refresh_physical_egress() -> bool {
        false
    }
    pub fn update_interface_mtu(_: u64, _: u32, _: bool) {}
    pub fn ensure_system_tcp_firewall_rule(_: Ipv4Addr, _: Option<Ipv6Addr>) -> bool {
        false
    }
    pub fn delete_system_tcp_firewall_rule() {}
}
pub use imp::*;
