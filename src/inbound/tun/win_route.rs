#[cfg(windows)]
mod imp {
    use {
        crate::{
            dns::resolver::{
                bump_egress_generation, EGRESS_IPV4_IF_INDEX as E4, EGRESS_IPV6_IF_INDEX as E6,
                TUN_IPV4_ACTIVE as T4, TUN_IPV6_ACTIVE as T6,
            },
            klog_info, klog_warn,
        },
        anyhow::{bail, Result},
        core::ffi::c_void,
        ipnet::{Ipv4Net, Ipv6Net},
        std::{
            mem::zeroed,
            net::{
                IpAddr::{self, V4, V6},
                Ipv4Addr, Ipv6Addr,
            },
            os::windows::process::CommandExt,
            process::Command,
            ptr::{addr_of, null, null_mut},
            slice::from_raw_parts,
            sync::atomic::{AtomicBool, AtomicU64, Ordering::*},
        },
        windows_sys::Win32::{
            Foundation::{ERROR_OBJECT_ALREADY_EXISTS as E_EXIST, HANDLE, NO_ERROR},
            NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
            Networking::WinSock::*,
        },
    };
    const NO_WIN: u32 = 0x0800_0000;
    const FW_RULE: &str = "FletchTunSystemTcp";
    static ACTIVE_LUID: AtomicU64 = AtomicU64::new(0);
    fn netsh(a: &[&str]) -> std::io::Result<std::process::Output> {
        Command::new("netsh")
            .creation_flags(NO_WIN)
            .args(a)
            .output()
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
        routes: Vec<MIB_IPFORWARD_ROW2>,
        dns: Option<String>,
        fw: AtomicBool,
        watcher: Option<EgressWatcher>,
    }
    impl TunRouteGuard {
        pub fn mark_firewall_rule_installed(&self) {
            self.fw.store(true, Release);
        }
        pub fn install(
            luid_val: u64,
            dev: &str,
            v4: Ipv4Net,
            v6: Option<Ipv6Net>,
            mtu: u32,
            auto_route: bool,
            dns: &[Ipv4Addr],
        ) -> Result<Self> {
            ACTIVE_LUID.store(luid_val, Release);
            refresh_physical_egress();
            let (v4e, v6e) = (E4.load(Relaxed), E6.load(Relaxed));
            let mut g = Self {
                routes: Vec::new(),
                dns: None,
                fw: AtomicBool::new(false),
                watcher: Some(EgressWatcher::start()),
            };
            let (luid, mut ifx, met) = (
                NET_LUID_LH { Value: luid_val },
                0u32,
                auto_route.then_some(5),
            );
            let _ = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut ifx) };
            add_unicast_addr(&luid, V4(v4.addr()), v4.prefix_len(), "IPv4")?;
            set_if_mtu_metric(&luid, AF_INET, mtu, met);
            let v6_ok = v6.is_some_and(|n| {
                match add_unicast_addr(&luid, V6(n.addr()), n.prefix_len(), "IPv6") {
                    Ok(()) => {
                        set_if_mtu_metric(&luid, AF_INET6, mtu, met);
                        true
                    }
                    Err(e) => {
                        klog_warn!("[TUN] IPv6 {n} failed ({e:#}); skipping");
                        false
                    }
                }
            });
            if !dns.is_empty() {
                g.dns = Some(configure_dns(dev, ifx, dns));
            }
            if auto_route {
                add_split_route(&luid, false, &mut g.routes)?;
                T4.store(true, Relaxed);
                if v4e == 0 {
                    klog_warn!("[TUN] IPv4 auto-route has no physical egress");
                }
                if v6_ok {
                    add_split_route(&luid, true, &mut g.routes)?;
                    T6.store(true, Relaxed);
                    if v6e == 0 {
                        klog_info!("[TUN] IPv6 auto-route has no physical egress");
                    }
                }
            }
            Ok(g)
        }
    }
    impl Drop for TunRouteGuard {
        fn drop(&mut self) {
            drop(self.watcher.take());
            ACTIVE_LUID.store(0, Release);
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
            if let Some(ref t) = self.dns {
                let n = format!("name={t}");
                let _ = netsh(&["interface", "ip", "set", "dnsservers", &n, "source=dhcp"]);
            }
            if self.fw.load(Acquire) {
                delete_system_tcp_firewall_rule();
            }
        }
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
        let mut tbl: *mut MIB_IPFORWARD_TABLE2 = null_mut();
        if unsafe { GetIpForwardTable2(family, &mut tbl) } != NO_ERROR || tbl.is_null() {
            return 0;
        }
        let (mut best_if, mut best_sc) = (0u32, u64::MAX);
        unsafe {
            let base = addr_of!((*tbl).Table).cast::<MIB_IPFORWARD_ROW2>();
            for r in from_raw_parts(base, (*tbl).NumEntries as usize) {
                let pl = r.DestinationPrefix.PrefixLength;
                if pl > 1 || r.InterfaceLuid.Value == skip || r.InterfaceIndex == 0 {
                    continue;
                }
                let mut ifc: MIB_IPINTERFACE_ROW = zeroed();
                (ifc.Family, ifc.InterfaceLuid) = (family, r.InterfaceLuid);
                if GetIpInterfaceEntry(&mut ifc) != NO_ERROR || !ifc.Connected {
                    continue;
                }
                let gw = if family == AF_INET {
                    r.NextHop.Ipv4.sin_addr.S_un.S_addr != 0
                } else {
                    r.NextHop.Ipv6.sin6_addr.u.Byte.iter().any(|&b| b != 0)
                };
                let sc = if gw { 0 } else { 1_000_000 }
                    + if pl == 0 { 0 } else { 500_000 }
                    + ifc.Metric as u64
                    + r.Metric as u64;
                if sc < best_sc {
                    (best_sc, best_if) = (sc, r.InterfaceIndex);
                }
            }
            FreeMibTable(tbl.cast());
        }
        best_if
    }
    fn add_unicast_addr(luid: &NET_LUID_LH, ip: IpAddr, pfx: u8, lbl: &str) -> Result<()> {
        let mut r: MIB_UNICASTIPADDRESS_ROW = unsafe { zeroed() };
        unsafe { InitializeUnicastIpAddressEntry(&mut r) };
        (r.InterfaceLuid, r.Address, r.OnLinkPrefixLength, r.DadState) = (*luid, sa(ip), pfx, 4);
        chk(unsafe { CreateUnicastIpAddressEntry(&r) }, lbl)
    }
    fn add_split_route(
        luid: &NET_LUID_LH,
        v6: bool,
        out: &mut Vec<MIB_IPFORWARD_ROW2>,
    ) -> Result<()> {
        let (ps, nh) = if v6 {
            let hi = V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0));
            ([V6(Ipv6Addr::UNSPECIFIED), hi], V6(Ipv6Addr::UNSPECIFIED))
        } else {
            (
                [V4([0u8; 4].into()), V4([128u8, 0, 0, 0].into())],
                V4([0u8; 4].into()),
            )
        };
        for p in ps {
            let mut r: MIB_IPFORWARD_ROW2 = unsafe { zeroed() };
            unsafe { InitializeIpForwardEntry(&mut r) };
            (r.InterfaceLuid, r.DestinationPrefix.PrefixLength, r.Metric) = (*luid, 1, 0);
            (r.DestinationPrefix.Prefix, r.NextHop) = (sa(p), sa(nh));
            chk(
                unsafe { CreateIpForwardEntry2(&r) },
                &format!("route {p}/1"),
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
    fn configure_dns(dev: &str, ifx: u32, dns: &[Ipv4Addr]) -> String {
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
        tgt
    }
}
#[cfg(not(windows))]
mod imp {
    use {
        anyhow::{bail, Result},
        ipnet::{Ipv4Net, Ipv6Net},
        std::net::{Ipv4Addr, Ipv6Addr},
    };
    pub struct TunRouteGuard;
    impl TunRouteGuard {
        pub fn mark_firewall_rule_installed(&self) {}
        pub fn install(
            _: u64,
            _: &str,
            _: Ipv4Net,
            _: Option<Ipv6Net>,
            _: u32,
            _: bool,
            _: &[Ipv4Addr],
        ) -> Result<Self> {
            bail!("Windows TUN routing requires Windows")
        }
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
