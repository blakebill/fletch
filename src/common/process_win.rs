use crate::common::Network;
use std::net::SocketAddr;

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

#[cfg(windows)]
mod win_cache {
    use super::ProcessInfo;
    use lru::LruCache;
    use parking_lot::Mutex;
    use std::cell::RefCell;
    use std::num::NonZeroUsize;
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    const PID_CACHE_TTL: Duration = Duration::from_secs(30);

    thread_local! {
        // 4-byte aligned buffer (`Vec<u32>`) matching `MIB_*TABLE_OWNER_PID` alignment requirements.
        pub static TABLE_BUF: RefCell<Vec<u32>> = RefCell::new(Vec::with_capacity(16 * 1024));
    }

    static PID_CACHE: OnceLock<Mutex<LruCache<u32, (Instant, u64, ProcessInfo)>>> = OnceLock::new();

    fn cache() -> &'static Mutex<LruCache<u32, (Instant, u64, ProcessInfo)>> {
        PID_CACHE.get_or_init(|| Mutex::new(LruCache::new(NonZeroUsize::new(512).unwrap())))
    }

    pub fn get_cached_pid(pid: u32, creation_time: u64) -> Option<ProcessInfo> {
        let mut guard = cache().lock();
        if let Some((ts, cached_ct, info)) = guard.get(&pid) {
            if ts.elapsed() <= PID_CACHE_TTL && *cached_ct == creation_time {
                return Some(info.clone());
            }
            guard.pop(&pid);
        }
        None
    }

    pub fn put_cached_pid(creation_time: u64, info: &ProcessInfo) {
        cache()
            .lock()
            .put(info.pid, (Instant::now(), creation_time, info.clone()));
    }
}

#[cfg(windows)]
pub fn find_process_for_socket(network: Network, src: SocketAddr) -> Option<ProcessInfo> {
    let pid = match (network, src) {
        (Network::Tcp, SocketAddr::V4(v4)) => find_tcp_v4_pid(v4.ip().octets(), v4.port())
            .or_else(|| find_tcp_v6_pid(v4.ip().to_ipv6_mapped().octets(), v4.port())),
        (Network::Tcp, SocketAddr::V6(v6)) => find_tcp_v6_pid(v6.ip().octets(), v6.port())
            .or_else(|| {
                v6.ip()
                    .to_ipv4_mapped()
                    .and_then(|v4| find_tcp_v4_pid(v4.octets(), v6.port()))
            }),
        (Network::Udp, SocketAddr::V4(v4)) => find_udp_v4_pid(v4.ip().octets(), v4.port())
            .or_else(|| find_udp_v6_pid(v4.ip().to_ipv6_mapped().octets(), v4.port())),
        (Network::Udp, SocketAddr::V6(v6)) => find_udp_v6_pid(v6.ip().octets(), v6.port())
            .or_else(|| {
                v6.ip()
                    .to_ipv4_mapped()
                    .and_then(|v4| find_udp_v4_pid(v4.octets(), v6.port()))
            }),
    }?;
    if pid == 0 {
        return None;
    }
    let (creation_time, path) = query_process_identity(pid)?;
    if path.is_empty() {
        return None;
    }
    if let Some(cached) = win_cache::get_cached_pid(pid, creation_time) {
        return Some(cached);
    }
    let name = std::path::Path::new(&path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    let info = ProcessInfo { pid, name, path };
    win_cache::put_cached_pid(creation_time, &info);
    Some(info)
}

#[cfg(not(windows))]
pub fn find_process_for_socket(_network: Network, _src: SocketAddr) -> Option<ProcessInfo> {
    None
}

#[cfg(windows)]
fn port_to_network_u32(port: u16) -> u32 {
    u16::to_be(port) as u32
}

#[cfg(windows)]
fn fetch_table_reusable<F>(
    mut fetch: F,
    mut inspect: impl FnMut(&[u32], usize) -> Option<u32>,
) -> Option<u32>
where
    F: FnMut(*mut u8, &mut u32) -> u32,
{
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;

    win_cache::TABLE_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        if buf.len() < 1024 {
            buf.resize(16 * 1024, 0);
        }
        for _ in 0..3 {
            let cap_bytes = buf.len().saturating_mul(std::mem::size_of::<u32>());
            let mut size = cap_bytes.min(u32::MAX as usize) as u32;
            let rc = fetch(buf.as_mut_ptr() as *mut u8, &mut size);
            if rc == 0 {
                let valid_bytes = (size as usize).min(cap_bytes);
                return inspect(&buf, valid_bytes);
            }
            if rc == ERROR_INSUFFICIENT_BUFFER {
                let needed_bytes = (size as usize).saturating_add(4096).min(16 * 1024 * 1024);
                let needed_u32 = needed_bytes.div_ceil(std::mem::size_of::<u32>());
                buf.resize(needed_u32, 0);
                continue;
            }
            return None;
        }
        None
    })
}

/// Safely computes a bounded `(rows_ptr, count)` over a Windows `MIB_*TABLE_OWNER_PID` buffer
/// without ever creating an out-of-bounds or unaligned `&MIB_*TABLE_OWNER_PID` reference.
#[cfg(windows)]
unsafe fn table_rows_bounds<R>(buf: &[u32], valid_bytes: usize, row_off: usize) -> (*const R, usize) {
    let row_size = std::mem::size_of::<R>();
    if valid_bytes < std::mem::size_of::<u32>() || valid_bytes < row_off || row_size == 0 {
        return (std::ptr::null(), 0);
    }
    let num_entries = buf[0] as usize;
    let max_rows = (valid_bytes - row_off) / row_size;
    let count = num_entries.min(max_rows);
    let ptr = (buf.as_ptr() as *const u8).add(row_off) as *const R;
    (ptr, count)
}

#[cfg(windows)]
const MIB_TCP_STATE_LISTEN: u32 = 2;
#[cfg(windows)]
const MIB_TCP_STATE_TIME_WAIT: u32 = 11;
#[cfg(windows)]
const MIB_TCP_STATE_DELETE_TCB: u32 = 12;

#[cfg(windows)]
fn find_tcp_v4_pid(ip: [u8; 4], port: u16) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let target_ip = u32::from_ne_bytes(ip);
    let target_port = port_to_network_u32(port);
    fetch_table_reusable(
        |ptr, size| unsafe {
            GetExtendedTcpTable(ptr as *mut _, size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0)
        },
        |buf, valid_bytes| unsafe {
            let row_off = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
            let (rows_ptr, count) =
                table_rows_bounds::<MIB_TCPROW_OWNER_PID>(buf, valid_bytes, row_off);
            for i in 0..count {
                let row = rows_ptr.add(i).read_unaligned();
                if row.dwOwningPid == 0
                    || matches!(
                        row.dwState,
                        MIB_TCP_STATE_LISTEN | MIB_TCP_STATE_TIME_WAIT | MIB_TCP_STATE_DELETE_TCB
                    )
                {
                    continue;
                }
                if (row.dwLocalPort & 0xFFFF) == target_port && row.dwLocalAddr == target_ip {
                    return Some(row.dwOwningPid);
                }
            }
            None
        },
    )
}

#[cfg(windows)]
fn find_tcp_v6_pid(ip: [u8; 16], port: u16) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;

    let target_port = port_to_network_u32(port);
    fetch_table_reusable(
        |ptr, size| unsafe {
            GetExtendedTcpTable(ptr as *mut _, size, 0, AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
        },
        |buf, valid_bytes| unsafe {
            let row_off = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
            let (rows_ptr, count) =
                table_rows_bounds::<MIB_TCP6ROW_OWNER_PID>(buf, valid_bytes, row_off);
            for i in 0..count {
                let row = rows_ptr.add(i).read_unaligned();
                if row.dwOwningPid == 0
                    || matches!(
                        row.dwState,
                        MIB_TCP_STATE_LISTEN | MIB_TCP_STATE_TIME_WAIT | MIB_TCP_STATE_DELETE_TCB
                    )
                {
                    continue;
                }
                if (row.dwLocalPort & 0xFFFF) == target_port && row.ucLocalAddr == ip {
                    return Some(row.dwOwningPid);
                }
            }
            None
        },
    )
}

#[cfg(windows)]
fn find_udp_v4_pid(ip: [u8; 4], port: u16) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let target_ip = u32::from_ne_bytes(ip);
    let target_port = port_to_network_u32(port);
    fetch_table_reusable(
        |ptr, size| unsafe {
            GetExtendedUdpTable(ptr as *mut _, size, 0, AF_INET as u32, UDP_TABLE_OWNER_PID, 0)
        },
        |buf, valid_bytes| unsafe {
            let row_off = std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table);
            let (rows_ptr, count) =
                table_rows_bounds::<MIB_UDPROW_OWNER_PID>(buf, valid_bytes, row_off);
            let mut wildcard_pid = None;
            for i in 0..count {
                let row = rows_ptr.add(i).read_unaligned();
                if row.dwOwningPid == 0 {
                    continue;
                }
                if (row.dwLocalPort & 0xFFFF) == target_port {
                    if row.dwLocalAddr == target_ip {
                        return Some(row.dwOwningPid);
                    }
                    if row.dwLocalAddr == 0 {
                        wildcard_pid.get_or_insert(row.dwOwningPid);
                    }
                }
            }
            wildcard_pid
        },
    )
}

#[cfg(windows)]
fn find_udp_v6_pid(ip: [u8; 16], port: u16) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;

    let target_port = port_to_network_u32(port);
    fetch_table_reusable(
        |ptr, size| unsafe {
            GetExtendedUdpTable(ptr as *mut _, size, 0, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0)
        },
        |buf, valid_bytes| unsafe {
            let row_off = std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table);
            let (rows_ptr, count) =
                table_rows_bounds::<MIB_UDP6ROW_OWNER_PID>(buf, valid_bytes, row_off);
            let mut wildcard_pid = None;
            for i in 0..count {
                let row = rows_ptr.add(i).read_unaligned();
                if row.dwOwningPid == 0 {
                    continue;
                }
                if (row.dwLocalPort & 0xFFFF) == target_port {
                    if row.ucLocalAddr == ip {
                        return Some(row.dwOwningPid);
                    }
                    if row.ucLocalAddr == [0u8; 16] {
                        wildcard_pid.get_or_insert(row.dwOwningPid);
                    }
                }
            }
            wildcard_pid
        },
    )
}

#[cfg(windows)]
fn query_process_identity(pid: u32) -> Option<(u64, String)> {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut creation = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit_ft = creation;
        let mut kernel_ft = creation;
        let mut user_ft = creation;
        let times_ok = GetProcessTimes(
            handle,
            &mut creation,
            &mut exit_ft,
            &mut kernel_ft,
            &mut user_ft,
        );
        if times_ok == 0 {
            CloseHandle(handle);
            return None;
        }
        let creation_time =
            ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64);

        // Fast path: if PID + creation_time already cached, avoid querying image path string.
        if let Some(cached) = win_cache::get_cached_pid(pid, creation_time) {
            CloseHandle(handle);
            return Some((creation_time, cached.path));
        }

        let mut stack_buf = [0u16; 512];
        let mut len = stack_buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, stack_buf.as_mut_ptr(), &mut len);
        if ok != 0 {
            CloseHandle(handle);
            return Some((
                creation_time,
                String::from_utf16_lossy(&stack_buf[..len as usize]),
            ));
        }
        let mut heap_buf = vec![0u16; 2048];
        let mut heap_len = heap_buf.len() as u32;
        let ok2 = QueryFullProcessImageNameW(handle, 0, heap_buf.as_mut_ptr(), &mut heap_len);
        CloseHandle(handle);
        if ok2 == 0 {
            return None;
        }
        Some((
            creation_time,
            String::from_utf16_lossy(&heap_buf[..heap_len as usize]),
        ))
    }
}
