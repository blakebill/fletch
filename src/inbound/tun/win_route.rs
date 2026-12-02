use crate::dns::resolver::{
    EGRESS_IPV4_IF_INDEX, EGRESS_IPV6_IF_INDEX, TUN_IPV4_ACTIVE, TUN_IPV6_ACTIVE,
};
use anyhow::{bail, Result};
use ipnet::{Ipv4Net, Ipv6Net};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(windows)]
use std::mem::zeroed;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::process::Command;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const SYSTEM_TCP_FIREWALL_RULE_NAME: &str = "FletchTunSystemTcp";
#[cfg(windows)]
use windows_sys::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
#[cfg(windows)]
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToIndex, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
    DeleteIpForwardEntry2, FreeMibTable, GetBestRoute2, GetIpForwardTable2, GetIpInterfaceEntry,
    InitializeIpForwardEntry, InitializeUnicastIpAddressEntry, SetIpInterfaceEntry,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
#[cfg(windows)]
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_IN6_0, SOCKADDR_INET,
};

pub struct TunRouteGuard {
    #[cfg(windows)]
    installed_routes: Vec<MIB_IPFORWARD_ROW2>,
    #[cfg(windows)]
    dns_target: Option<String>,
    #[cfg(windows)]
    firewall_rule_installed: AtomicBool,
}

impl TunRouteGuard {
    pub fn mark_firewall_rule_installed(&self) {
        #[cfg(windows)]
        self.firewall_rule_installed.store(true, Ordering::Release);
    }

    #[cfg(not(windows))]
    pub fn install(
        _luid: u64,
        _device_name: &str,
        _v4: Ipv4Net,
        _v6: Option<Ipv6Net>,
        _mtu: u32,
        _auto_route: bool,
        _dns_servers: &[Ipv4Addr],
    ) -> Result<Self> {
        bail!("Windows TUN routing is only supported on Windows")
    }

    #[cfg(windows)]
    pub fn install(
        luid_val: u64,
        device_name: &str,
        v4: Ipv4Net,
        v6: Option<Ipv6Net>,
        mtu: u32,
        auto_route: bool,
        dns_servers: &[Ipv4Addr],
    ) -> Result<Self> {
        // 1. Discover physical egress interface indices BEFORE installing TUN default routes
        // so outbound dials and bootstrap DNS bind IP_UNICAST_IF / IPV6_UNICAST_IF and never loop.
        let v4_egress = discover_best_v4_interface(luid_val);
        let v6_egress = discover_best_v6_interface(luid_val);
        EGRESS_IPV4_IF_INDEX.store(v4_egress, Ordering::Relaxed);
        EGRESS_IPV6_IF_INDEX.store(v6_egress, Ordering::Relaxed);
        crate::klog_info!(
            "[TUN] Physical egress interfaces detected: ipv4_if={v4_egress}, ipv6_if={v6_egress}"
        );

        let luid = NET_LUID_LH { Value: luid_val };
        let mut tun_if_index = 0u32;
        let _ = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut tun_if_index) };

        // Construct RAII guard early so any subsequent failure automatically rolls back routes,
        // DNS settings, and global routing flags.
        let mut guard = Self {
            installed_routes: Vec::new(),
            dns_target: None,
            firewall_rule_installed: AtomicBool::new(false),
        };

        // 2. Assign unicast IPv4 address (e.g. 198.18.0.1/30)
        add_unicast_v4(&luid, v4)?;
        configure_interface_mtu_and_metric(&luid, AF_INET, mtu, 5);

        // 3. Assign optional IPv6 unicast address
        let mut v6_unicast_ok = false;
        if let Some(net6) = v6 {
            match add_unicast_v6(&luid, net6) {
                Ok(()) => {
                    v6_unicast_ok = true;
                    configure_interface_mtu_and_metric(&luid, AF_INET6, mtu, 5);
                }
                Err(err) => {
                    crate::klog_warn!(
                        "[TUN] Failed to assign IPv6 address {net6} ({err:#}); skipping IPv6 TUN routes"
                    );
                }
            }
        }

        // 4. Register TUN interface DNS server(s) (e.g. 198.18.0.2) so Windows directs DNS into TUN
        if !dns_servers.is_empty() {
            let target = configure_interface_dns(device_name, tun_if_index, dns_servers);
            guard.dns_target = Some(target);
        }

        // 5. Install split default routes (0.0.0.0/1 + 128.0.0.0/1) with metric 0.
        // Require BOTH halves to succeed; any partial failure rolls back cleanly via `guard`'s Drop.
        if auto_route {
            let v4_splits = [
                (Ipv4Addr::new(0, 0, 0, 0), 1u8),
                (Ipv4Addr::new(128, 0, 0, 0), 1u8),
            ];
            for (prefix, len) in v4_splits {
                let row = add_v4_route(&luid, prefix, len, 0)?;
                guard.installed_routes.push(row);
            }
            TUN_IPV4_ACTIVE.store(true, Ordering::Relaxed);
            if v4_egress == 0 {
                crate::klog_warn!(
                    "[TUN] IPv4 auto-route active without physical IPv4 egress; direct IPv4 dials blocked to prevent TUN routing loop"
                );
            }

            if v6_unicast_ok {
                let v6_splits = [
                    (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 1u8),
                    (Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1u8),
                ];
                for (prefix, len) in v6_splits {
                    let row = add_v6_route(&luid, prefix, len, 0)?;
                    guard.installed_routes.push(row);
                }
                TUN_IPV6_ACTIVE.store(true, Ordering::Relaxed);
                if v6_egress == 0 {
                    crate::klog_info!(
                        "[TUN] IPv6 auto-route active without physical IPv6 egress; direct IPv6 dials blocked to prevent TUN routing loop (proxied IPv6 unaffected)"
                    );
                }
            }
        }

        Ok(guard)
    }
}

impl Drop for TunRouteGuard {
    fn drop(&mut self) {
        TUN_IPV4_ACTIVE.store(false, Ordering::Relaxed);
        TUN_IPV6_ACTIVE.store(false, Ordering::Relaxed);
        EGRESS_IPV4_IF_INDEX.store(0, Ordering::Relaxed);
        EGRESS_IPV6_IF_INDEX.store(0, Ordering::Relaxed);
        #[cfg(windows)]
        {
            for row in &self.installed_routes {
                unsafe {
                    let _ = DeleteIpForwardEntry2(row);
                }
            }
            if let Some(ref target) = self.dns_target {
                restore_interface_dns_dhcp(target);
            }
            if self.firewall_rule_installed.load(Ordering::Acquire) {
                delete_system_tcp_firewall_rule();
            }
        }
    }
}

#[cfg(windows)]
fn make_sockaddr_v4(ip: Ipv4Addr) -> SOCKADDR_INET {
    let mut sa: SOCKADDR_INET = unsafe { zeroed() };
    sa.Ipv4 = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(ip.octets()),
            },
        },
        sin_zero: [0; 8],
    };
    sa
}

#[cfg(windows)]
fn make_sockaddr_v6(ip: Ipv6Addr) -> SOCKADDR_INET {
    let mut sa: SOCKADDR_INET = unsafe { zeroed() };
    sa.Ipv6 = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: IN6_ADDR {
            u: IN6_ADDR_0 { Byte: ip.octets() },
        },
        Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
    };
    sa
}

#[cfg(windows)]
fn discover_best_v4_interface(skip_luid: u64) -> u32 {
    let dst = make_sockaddr_v4(Ipv4Addr::new(1, 1, 1, 1));
    let mut best_route: MIB_IPFORWARD_ROW2 = unsafe { zeroed() };
    let mut best_src: SOCKADDR_INET = unsafe { zeroed() };
    let ret = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &dst,
            0,
            &mut best_route,
            &mut best_src,
        )
    };
    if ret == NO_ERROR {
        let luid_val = unsafe { best_route.InterfaceLuid.Value };
        if luid_val != skip_luid && best_route.InterfaceIndex != 0 {
            return best_route.InterfaceIndex;
        }
    }
    // Fallback: scan routing table when residual TUN routes still win GetBestRoute2 (e.g. fast restart / core switch)
    discover_physical_interface_from_table(AF_INET, skip_luid)
}

#[cfg(windows)]
fn discover_best_v6_interface(skip_luid: u64) -> u32 {
    let dst = make_sockaddr_v6("2606:4700:4700::1111".parse().unwrap());
    let mut best_route: MIB_IPFORWARD_ROW2 = unsafe { zeroed() };
    let mut best_src: SOCKADDR_INET = unsafe { zeroed() };
    let ret = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &dst,
            0,
            &mut best_route,
            &mut best_src,
        )
    };
    if ret == NO_ERROR {
        let luid_val = unsafe { best_route.InterfaceLuid.Value };
        if luid_val != skip_luid && best_route.InterfaceIndex != 0 {
            return best_route.InterfaceIndex;
        }
    }
    discover_physical_interface_from_table(AF_INET6, skip_luid)
}

#[cfg(windows)]
fn discover_physical_interface_from_table(family: u16, skip_luid: u64) -> u32 {
    let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let ret = unsafe { GetIpForwardTable2(family, &mut table_ptr) };
    if ret != NO_ERROR || table_ptr.is_null() {
        return 0;
    }

    let mut best_if: u32 = 0;
    let mut best_score: u64 = u64::MAX;

    unsafe {
        let count = (*table_ptr).NumEntries as usize;
        let table_base = std::ptr::addr_of!((*table_ptr).Table).cast::<MIB_IPFORWARD_ROW2>();
        let rows = std::slice::from_raw_parts(table_base, count);
        for row in rows {
            if row.DestinationPrefix.PrefixLength > 1 {
                continue;
            }
            let luid_val = row.InterfaceLuid.Value;
            if luid_val == skip_luid || row.InterfaceIndex == 0 {
                continue;
            }
            let mut iface_row: MIB_IPINTERFACE_ROW = zeroed();
            iface_row.Family = family;
            iface_row.InterfaceLuid = row.InterfaceLuid;
            if GetIpInterfaceEntry(&mut iface_row) != NO_ERROR || iface_row.Connected == 0 {
                continue;
            }
            let iface_metric = iface_row.Metric as u64;
            // Prefer real physical gateways (non-zero NextHop) over on-link virtual adapters,
            // and prefer genuine default routes (/0) over VPN split routes (/1).
            let has_gateway = if family == AF_INET {
                row.NextHop.Ipv4.sin_addr.S_un.S_addr != 0
            } else {
                row.NextHop.Ipv6.sin6_addr.u.Byte.iter().any(|&b| b != 0)
            };
            let gw_penalty = if has_gateway { 0u64 } else { 1_000_000u64 };
            let prefix_penalty = if row.DestinationPrefix.PrefixLength == 0 {
                0u64
            } else {
                500_000u64
            };
            let score = gw_penalty + prefix_penalty + iface_metric + row.Metric as u64;
            if score < best_score {
                best_score = score;
                best_if = row.InterfaceIndex;
            }
        }
        FreeMibTable(table_ptr as *const _);
    }
    best_if
}

#[cfg(windows)]
fn add_unicast_v4(luid: &NET_LUID_LH, net: Ipv4Net) -> Result<()> {
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { zeroed() };
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = *luid;
    row.Address = make_sockaddr_v4(net.addr());
    row.OnLinkPrefixLength = net.prefix_len();
    row.DadState = 4; // IpDadStatePreferred
    let err = unsafe { CreateUnicastIpAddressEntry(&row) };
    if err != NO_ERROR && err != ERROR_OBJECT_ALREADY_EXISTS {
        bail!("configure tun interface: CreateUnicastIpAddressEntry(IPv4) failed: 0x{err:08X}");
    }
    Ok(())
}

#[cfg(windows)]
fn add_unicast_v6(luid: &NET_LUID_LH, net: Ipv6Net) -> Result<()> {
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { zeroed() };
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = *luid;
    row.Address = make_sockaddr_v6(net.addr());
    row.OnLinkPrefixLength = net.prefix_len();
    row.DadState = 4; // IpDadStatePreferred
    let err = unsafe { CreateUnicastIpAddressEntry(&row) };
    if err != NO_ERROR && err != ERROR_OBJECT_ALREADY_EXISTS {
        bail!("configure tun interface: CreateUnicastIpAddressEntry(IPv6) failed: 0x{err:08X}");
    }
    Ok(())
}

#[cfg(windows)]
pub fn update_interface_mtu(luid_val: u64, mtu: u32, ipv6: bool) {
    let luid = NET_LUID_LH { Value: luid_val };
    configure_interface_mtu_and_metric(&luid, AF_INET, mtu, 5);
    if ipv6 {
        configure_interface_mtu_and_metric(&luid, AF_INET6, mtu, 5);
    }
}

#[cfg(not(windows))]
pub fn update_interface_mtu(_luid_val: u64, _mtu: u32, _ipv6: bool) {}

/// Ensures Windows Defender Firewall allows inbound TCP strictly to the local private Wintun
/// adapter IP(s) for the current `fletch.exe` binary (zero exposure on LAN or WAN interfaces).
#[cfg(windows)]
pub fn ensure_system_tcp_firewall_rule(tun_v4: Ipv4Addr, tun_v6: Option<Ipv6Addr>) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let exe_raw = exe.to_string_lossy();
    let exe_str = exe_raw.strip_prefix(r"\\?\").unwrap_or(&exe_raw);
    let local_ip = match tun_v6 {
        Some(v6) => format!("{tun_v4},{v6}"),
        None => tun_v4.to_string(),
    };
    // Space-free rule name so Windows `netsh advfirewall` never misparses quoted `name=...` args.
    let rule_name = SYSTEM_TCP_FIREWALL_RULE_NAME;

    // Refresh cleanly so exe path or TUN IP changes never leave stale rules behind.
    delete_system_tcp_firewall_rule();

    let out = Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={rule_name}"),
            "dir=in",
            "action=allow",
            "protocol=TCP",
            &format!("localip={local_ip}"),
            "profile=any",
            "enable=yes",
        ])
        .raw_arg(format!("program=\"{exe_str}\""))
        .output();

    match out {
        Ok(o) if o.status.success() => true,
        Ok(o) => {
            let msg = String::from_utf8_lossy(&o.stdout);
            let err = String::from_utf8_lossy(&o.stderr);
            crate::klog_warn!(
                "[TUN] netsh advfirewall add rule ({rule_name}, localip={local_ip}) failed (code={:?}): {} {}",
                o.status.code(),
                msg.trim(),
                err.trim()
            );
            false
        }
        Err(e) => {
            crate::klog_warn!("[TUN] failed to spawn netsh advfirewall: {e}");
            false
        }
    }
}

#[cfg(not(windows))]
pub fn ensure_system_tcp_firewall_rule(_tun_v4: Ipv4Addr, _tun_v6: Option<Ipv6Addr>) -> bool {
    false
}

#[cfg(windows)]
fn configure_interface_mtu_and_metric(luid: &NET_LUID_LH, family: u16, mtu: u32, metric: u32) {
    let mut row: MIB_IPINTERFACE_ROW = unsafe { zeroed() };
    row.Family = family;
    row.InterfaceLuid = *luid;
    if unsafe { GetIpInterfaceEntry(&mut row) } == NO_ERROR {
        row.UseAutomaticMetric = 0;
        row.Metric = metric;
        if mtu >= 1280 {
            row.NlMtu = mtu;
        }
        if family == AF_INET {
            row.SitePrefixLength = 0;
        }
        let _ = unsafe { SetIpInterfaceEntry(&mut row) };
    }
}

#[cfg(windows)]
fn add_v4_route(
    luid: &NET_LUID_LH,
    prefix: Ipv4Addr,
    prefix_len: u8,
    metric: u32,
) -> Result<MIB_IPFORWARD_ROW2> {
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = *luid;
    row.DestinationPrefix.Prefix = make_sockaddr_v4(prefix);
    row.DestinationPrefix.PrefixLength = prefix_len;
    row.NextHop = make_sockaddr_v4(Ipv4Addr::UNSPECIFIED);
    row.Metric = metric;
    let err = unsafe { CreateIpForwardEntry2(&row) };
    if err != NO_ERROR && err != ERROR_OBJECT_ALREADY_EXISTS {
        bail!("CreateIpForwardEntry2({prefix}/{prefix_len}) failed: 0x{err:08X}");
    }
    Ok(row)
}

#[cfg(windows)]
fn add_v6_route(
    luid: &NET_LUID_LH,
    prefix: Ipv6Addr,
    prefix_len: u8,
    metric: u32,
) -> Result<MIB_IPFORWARD_ROW2> {
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = *luid;
    row.DestinationPrefix.Prefix = make_sockaddr_v6(prefix);
    row.DestinationPrefix.PrefixLength = prefix_len;
    row.NextHop = make_sockaddr_v6(Ipv6Addr::UNSPECIFIED);
    row.Metric = metric;
    let err = unsafe { CreateIpForwardEntry2(&row) };
    if err != NO_ERROR && err != ERROR_OBJECT_ALREADY_EXISTS {
        bail!("CreateIpForwardEntry2({prefix}/{prefix_len}) failed: 0x{err:08X}");
    }
    Ok(row)
}

#[cfg(windows)]
pub fn delete_system_tcp_firewall_rule() {
    let _ = Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={SYSTEM_TCP_FIREWALL_RULE_NAME}"),
        ])
        .output();
}

#[cfg(windows)]
fn configure_interface_dns(device_name: &str, if_index: u32, dns_servers: &[Ipv4Addr]) -> String {
    let target = if if_index > 0 {
        if_index.to_string()
    } else {
        device_name.to_string()
    };
    if let Some((first, rest)) = dns_servers.split_first() {
        let _ = Command::new("netsh")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "interface",
                "ip",
                "set",
                "dnsservers",
                &format!("name={target}"),
                "source=static",
                &format!("address={first}"),
                "register=none",
                "validate=no",
            ])
            .output();
        for extra in rest {
            let _ = Command::new("netsh")
                .creation_flags(CREATE_NO_WINDOW)
                .args([
                    "interface",
                    "ip",
                    "add",
                    "dnsservers",
                    &format!("name={target}"),
                    &format!("address={extra}"),
                    "validate=no",
                ])
                .output();
        }
    }
    target
}

#[cfg(windows)]
fn restore_interface_dns_dhcp(target: &str) {
    let _ = Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "interface",
            "ip",
            "set",
            "dnsservers",
            &format!("name={target}"),
            "source=dhcp",
        ])
        .output();
}
