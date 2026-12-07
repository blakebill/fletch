use crate::dns::resolver::{
    bump_egress_generation, EGRESS_IPV4_IF_INDEX, EGRESS_IPV6_IF_INDEX, TUN_IPV4_ACTIVE, TUN_IPV6_ACTIVE,
};
use anyhow::{bail, Result};
use ipnet::{Ipv4Net, Ipv6Net};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(windows)]
use {
    core::ffi::c_void,
    std::{mem::zeroed, net::IpAddr, os::windows::process::CommandExt, process::Command, sync::atomic::AtomicBool},
    windows_sys::Win32::{
        Foundation::{ERROR_OBJECT_ALREADY_EXISTS, HANDLE, NO_ERROR},
        NetworkManagement::{
            IpHelper::{
                CancelMibChangeNotify2, ConvertInterfaceLuidToIndex, CreateIpForwardEntry2,
                CreateUnicastIpAddressEntry, DeleteIpForwardEntry2, FreeMibTable, GetBestRoute2,
                GetIpForwardTable2, GetIpInterfaceEntry, InitializeIpForwardEntry,
                InitializeUnicastIpAddressEntry, NotifyIpInterfaceChange, NotifyRouteChange2,
                SetIpInterfaceEntry, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
                MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
            },
            Ndis::NET_LUID_LH,
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, AF_UNSPEC, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, SOCKADDR_IN,
            SOCKADDR_IN6, SOCKADDR_IN6_0, SOCKADDR_INET,
        },
    },
};

#[cfg(windows)] const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)] const SYSTEM_TCP_FIREWALL_RULE_NAME: &str = "FletchTunSystemTcp";

static ACTIVE_TUN_LUID: AtomicU64 = AtomicU64::new(0);

/// Re-probes the physical egress (skipping the active TUN) and bumps `EGRESS_GENERATION` when it changed.
pub fn refresh_physical_egress() -> bool {
    #[cfg(not(windows))]
    { false }
    #[cfg(windows)]
    {
        static LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
        let _g = LOCK.lock();
        let luid = ACTIVE_TUN_LUID.load(Ordering::Acquire);
        if luid == 0 { return false; }
        let v4 = discover_best_interface(AF_INET, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), luid);
        let v6 = discover_best_interface(AF_INET6, IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)), luid);
        let (p4, p6) = (EGRESS_IPV4_IF_INDEX.swap(v4, Ordering::AcqRel), EGRESS_IPV6_IF_INDEX.swap(v6, Ordering::AcqRel));
        if (p4, p6) == (v4, v6) { return false; }
        bump_egress_generation();
        crate::klog_info!("[TUN] Physical egress interfaces: ipv4_if={p4}->{v4}, ipv6_if={p6}->{v6}");
        true
    }
}

#[cfg(windows)]
unsafe extern "system" fn on_net_change<T>(_: *const c_void, _: *const T, _: MIB_NOTIFICATION_TYPE) { refresh_physical_egress(); }

/// Interface + route change subscriptions; `CancelMibChangeNotify2` waits for in-flight callbacks.
#[cfg(windows)]
struct EgressWatcher([usize; 2]);
#[cfg(windows)]
impl EgressWatcher {
    fn start() -> Self {
        let (mut ih, mut rh): (HANDLE, HANDLE) = (std::ptr::null_mut(), std::ptr::null_mut());
        unsafe {
            if NotifyIpInterfaceChange(AF_UNSPEC, Some(on_net_change::<MIB_IPINTERFACE_ROW>), std::ptr::null(), false, &mut ih) != NO_ERROR { ih = std::ptr::null_mut(); }
            if NotifyRouteChange2(AF_UNSPEC, Some(on_net_change::<MIB_IPFORWARD_ROW2>), std::ptr::null(), false, &mut rh) != NO_ERROR { rh = std::ptr::null_mut(); }
        }
        Self([ih as usize, rh as usize])
    }
}
#[cfg(windows)]
impl Drop for EgressWatcher {
    fn drop(&mut self) { for h in self.0.into_iter().filter(|&h| h != 0) { unsafe { CancelMibChangeNotify2(h as HANDLE); } } }
}

pub struct TunRouteGuard {
    #[cfg(windows)] installed_routes: Vec<MIB_IPFORWARD_ROW2>,
    #[cfg(windows)] dns_target: Option<String>,
    #[cfg(windows)] firewall_rule_installed: AtomicBool,
    #[cfg(windows)] watcher: Option<EgressWatcher>,
}

impl TunRouteGuard {
    pub fn mark_firewall_rule_installed(&self) {
        #[cfg(windows)] self.firewall_rule_installed.store(true, Ordering::Release);
    }

    #[cfg(not(windows))]
    pub fn install(
        _luid: u64, _device_name: &str, _v4: Ipv4Net, _v6: Option<Ipv6Net>,
        _mtu: u32, _auto_route: bool, _dns_servers: &[Ipv4Addr],
    ) -> Result<Self> { bail!("Windows TUN routing is only supported on Windows") }

    #[cfg(windows)]
    pub fn install(
        luid_val: u64, device_name: &str, v4: Ipv4Net, v6: Option<Ipv6Net>,
        mtu: u32, auto_route: bool, dns_servers: &[Ipv4Addr],
    ) -> Result<Self> {
        ACTIVE_TUN_LUID.store(luid_val, Ordering::Release);
        refresh_physical_egress();
        let (v4_eg, v6_eg) = (EGRESS_IPV4_IF_INDEX.load(Ordering::Relaxed), EGRESS_IPV6_IF_INDEX.load(Ordering::Relaxed));
        let mut guard = Self {
            installed_routes: Vec::new(), dns_target: None,
            firewall_rule_installed: AtomicBool::new(false), watcher: Some(EgressWatcher::start()),
        };

        let luid = NET_LUID_LH { Value: luid_val };
        let mut tun_if = 0u32;
        let _ = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut tun_if) };

        add_unicast_addr(&luid, IpAddr::V4(v4.addr()), v4.prefix_len(), "IPv4")?;
        configure_interface_mtu_and_metric(&luid, AF_INET, mtu, 5);
        let mut v6_ok = false;
        if let Some(net6) = v6 {
            match add_unicast_addr(&luid, IpAddr::V6(net6.addr()), net6.prefix_len(), "IPv6") {
                Ok(()) => { v6_ok = true; configure_interface_mtu_and_metric(&luid, AF_INET6, mtu, 5); }
                Err(e) => crate::klog_warn!("[TUN] Failed to assign IPv6 address {net6} ({e:#}); skipping IPv6 TUN routes"),
            }
        }
        if !dns_servers.is_empty() { guard.dns_target = Some(configure_interface_dns(device_name, tun_if, dns_servers)); }

        if auto_route {
            for p in [Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::new(128, 0, 0, 0)] {
                guard.installed_routes.push(add_route(&luid, IpAddr::V4(p), 1, 0)?);
            }
            TUN_IPV4_ACTIVE.store(true, Ordering::Relaxed);
            if v4_eg == 0 {
                crate::klog_warn!("[TUN] IPv4 auto-route active without physical IPv4 egress; direct IPv4 dials blocked to prevent TUN routing loop");
            }
            if v6_ok {
                for p in [Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)] {
                    guard.installed_routes.push(add_route(&luid, IpAddr::V6(p), 1, 0)?);
                }
                TUN_IPV6_ACTIVE.store(true, Ordering::Relaxed);
                if v6_eg == 0 {
                    crate::klog_info!("[TUN] IPv6 auto-route active without physical IPv6 egress; direct IPv6 dials blocked to prevent TUN routing loop (proxied IPv6 unaffected)");
                }
            }
        }
        Ok(guard)
    }
}

impl Drop for TunRouteGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        drop(self.watcher.take());
        ACTIVE_TUN_LUID.store(0, Ordering::Release);
        TUN_IPV4_ACTIVE.store(false, Ordering::Relaxed);
        TUN_IPV6_ACTIVE.store(false, Ordering::Relaxed);
        EGRESS_IPV4_IF_INDEX.store(0, Ordering::Relaxed);
        EGRESS_IPV6_IF_INDEX.store(0, Ordering::Relaxed);
        bump_egress_generation();
        #[cfg(windows)]
        {
            for r in &self.installed_routes { unsafe { let _ = DeleteIpForwardEntry2(r); } }
            if let Some(ref t) = self.dns_target {
                let _ = run_netsh(&["interface", "ip", "set", "dnsservers", &format!("name={t}"), "source=dhcp"]);
            }
            if self.firewall_rule_installed.load(Ordering::Acquire) { delete_system_tcp_firewall_rule(); }
        }
    }
}

#[cfg(windows)]
fn run_netsh(args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new("netsh").creation_flags(CREATE_NO_WINDOW).args(args).output()
}

#[cfg(windows)]
fn make_sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    let mut sa: SOCKADDR_INET = unsafe { zeroed() };
    match ip {
        IpAddr::V4(v4) => sa.Ipv4 = SOCKADDR_IN {
            sin_family: AF_INET, sin_port: 0, sin_zero: [0; 8],
            sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(v4.octets()) } },
        },
        IpAddr::V6(v6) => sa.Ipv6 = SOCKADDR_IN6 {
            sin6_family: AF_INET6, sin6_port: 0, sin6_flowinfo: 0,
            sin6_addr: IN6_ADDR { u: IN6_ADDR_0 { Byte: v6.octets() } },
            Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
        },
    }
    sa
}

#[cfg(windows)]
fn discover_best_interface(family: u16, probe: IpAddr, skip_luid: u64) -> u32 {
    let dst = make_sockaddr(probe);
    let (mut best_route, mut best_src): (MIB_IPFORWARD_ROW2, SOCKADDR_INET) = unsafe { (zeroed(), zeroed()) };
    if unsafe { GetBestRoute2(std::ptr::null(), 0, std::ptr::null(), &dst, 0, &mut best_route, &mut best_src) } == NO_ERROR
        && unsafe { best_route.InterfaceLuid.Value } != skip_luid && best_route.InterfaceIndex != 0
    {
        return best_route.InterfaceIndex;
    }
    let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIpForwardTable2(family, &mut table_ptr) } != NO_ERROR || table_ptr.is_null() { return 0; }
    let (mut best_if, mut best_score) = (0u32, u64::MAX);
    unsafe {
        let rows = std::slice::from_raw_parts(
            std::ptr::addr_of!((*table_ptr).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table_ptr).NumEntries as usize,
        );
        for row in rows {
            if row.DestinationPrefix.PrefixLength > 1 || row.InterfaceLuid.Value == skip_luid || row.InterfaceIndex == 0 { continue; }
            let mut iface: MIB_IPINTERFACE_ROW = zeroed();
            (iface.Family, iface.InterfaceLuid) = (family, row.InterfaceLuid);
            if GetIpInterfaceEntry(&mut iface) != NO_ERROR || !iface.Connected { continue; }
            let has_gw = if family == AF_INET { row.NextHop.Ipv4.sin_addr.S_un.S_addr != 0 }
                else { row.NextHop.Ipv6.sin6_addr.u.Byte.iter().any(|&b| b != 0) };
            let score = (if has_gw { 0 } else { 1_000_000 })
                + (if row.DestinationPrefix.PrefixLength == 0 { 0 } else { 500_000 })
                + iface.Metric as u64 + row.Metric as u64;
            if score < best_score { (best_score, best_if) = (score, row.InterfaceIndex); }
        }
        FreeMibTable(table_ptr.cast());
    }
    best_if
}

#[cfg(windows)]
fn add_unicast_addr(luid: &NET_LUID_LH, ip: IpAddr, prefix_len: u8, label: &str) -> Result<()> {
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { zeroed() };
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    (row.InterfaceLuid, row.Address, row.OnLinkPrefixLength, row.DadState) = (*luid, make_sockaddr(ip), prefix_len, 4);
    let err = unsafe { CreateUnicastIpAddressEntry(&row) };
    if err != NO_ERROR && err != ERROR_OBJECT_ALREADY_EXISTS {
        bail!("configure tun interface: CreateUnicastIpAddressEntry({label}) failed: 0x{err:08X}");
    }
    Ok(())
}

#[cfg(windows)]
fn add_route(luid: &NET_LUID_LH, prefix: IpAddr, prefix_len: u8, metric: u32) -> Result<MIB_IPFORWARD_ROW2> {
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = *luid;
    row.DestinationPrefix.Prefix = make_sockaddr(prefix);
    row.DestinationPrefix.PrefixLength = prefix_len;
    let unspec = if prefix.is_ipv4() { IpAddr::V4(Ipv4Addr::UNSPECIFIED) } else { IpAddr::V6(Ipv6Addr::UNSPECIFIED) };
    (row.NextHop, row.Metric) = (make_sockaddr(unspec), metric);
    let err = unsafe { CreateIpForwardEntry2(&row) };
    if err != NO_ERROR && err != ERROR_OBJECT_ALREADY_EXISTS {
        bail!("CreateIpForwardEntry2({prefix}/{prefix_len}) failed: 0x{err:08X}");
    }
    Ok(row)
}

#[cfg(windows)]
fn configure_interface_mtu_and_metric(luid: &NET_LUID_LH, family: u16, mtu: u32, metric: u32) {
    let mut row: MIB_IPINTERFACE_ROW = unsafe { zeroed() };
    (row.Family, row.InterfaceLuid) = (family, *luid);
    if unsafe { GetIpInterfaceEntry(&mut row) } == NO_ERROR {
        (row.UseAutomaticMetric, row.Metric) = (false, metric);
        if mtu >= 1280 { row.NlMtu = mtu; }
        if family == AF_INET { row.SitePrefixLength = 0; }
        let _ = unsafe { SetIpInterfaceEntry(&mut row) };
    }
}

pub fn update_interface_mtu(#[allow(unused)] luid_val: u64, #[allow(unused)] mtu: u32, #[allow(unused)] ipv6: bool) {
    #[cfg(windows)]
    {
        let luid = NET_LUID_LH { Value: luid_val };
        configure_interface_mtu_and_metric(&luid, AF_INET, mtu, 5);
        if ipv6 { configure_interface_mtu_and_metric(&luid, AF_INET6, mtu, 5); }
    }
}

pub fn ensure_system_tcp_firewall_rule(#[allow(unused)] tun_v4: Ipv4Addr, #[allow(unused)] tun_v6: Option<Ipv6Addr>) -> bool {
    #[cfg(not(windows))] { false }
    #[cfg(windows)]
    {
        let Ok(exe) = std::env::current_exe() else { return false };
        let raw = exe.to_string_lossy();
        let exe_str = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        let local_ip = match tun_v6 { Some(v6) => format!("{tun_v4},{v6}"), None => tun_v4.to_string() };
        delete_system_tcp_firewall_rule();
        let out = Command::new("netsh").creation_flags(CREATE_NO_WINDOW).args([
            "advfirewall", "firewall", "add", "rule", &format!("name={SYSTEM_TCP_FIREWALL_RULE_NAME}"),
            "dir=in", "action=allow", "protocol=TCP", &format!("localip={local_ip}"), "profile=any", "enable=yes",
        ]).raw_arg(format!("program=\"{exe_str}\"")).output();
        match out {
            Ok(o) if o.status.success() => true,
            Ok(o) => {
                crate::klog_warn!(
                    "[TUN] netsh advfirewall add rule ({SYSTEM_TCP_FIREWALL_RULE_NAME}, localip={local_ip}) failed (code={:?}): {} {}",
                    o.status.code(), String::from_utf8_lossy(&o.stdout).trim(), String::from_utf8_lossy(&o.stderr).trim()
                );
                false
            }
            Err(e) => { crate::klog_warn!("[TUN] failed to spawn netsh advfirewall: {e}"); false }
        }
    }
}

#[cfg(windows)]
pub fn delete_system_tcp_firewall_rule() {
    let _ = run_netsh(&["advfirewall", "firewall", "delete", "rule", &format!("name={SYSTEM_TCP_FIREWALL_RULE_NAME}")]);
}

#[cfg(windows)]
fn configure_interface_dns(device_name: &str, if_index: u32, dns_servers: &[Ipv4Addr]) -> String {
    let target = if if_index > 0 { if_index.to_string() } else { device_name.to_string() };
    let name_arg = format!("name={target}");
    if let Some((first, rest)) = dns_servers.split_first() {
        let _ = run_netsh(&["interface", "ip", "set", "dnsservers", &name_arg, "source=static", &format!("address={first}"), "register=none", "validate=no"]);
        for extra in rest {
            let _ = run_netsh(&["interface", "ip", "add", "dnsservers", &name_arg, &format!("address={extra}"), "validate=no"]);
        }
    }
    target
}
