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
        pub static TABLE_BUF: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(64 * 1024));
    }

    static PID_CACHE: OnceLock<Mutex<LruCache<u32, (Instant, ProcessInfo)>>> = OnceLock::new();

    fn cache() -> &'static Mutex<LruCache<u32, (Instant, ProcessInfo)>> {
        PID_CACHE.get_or_init(|| Mutex::new(LruCache::new(NonZeroUsize::new(512).unwrap())))
    }

    pub fn get_cached_pid(pid: u32) -> Option<ProcessInfo> {
        let mut guard = cache().lock();
        if let Some((ts, info)) = guard.get(&pid) {
            if ts.elapsed() <= PID_CACHE_TTL {
                return Some(info.clone());
            }
            guard.pop(&pid);
        }
        None
    }

    pub fn put_cached_pid(info: &ProcessInfo) {
        cache()
            .lock()
            .put(info.pid, (Instant::now(), info.clone()));
    }
}

#[cfg(windows)]
pub fn find_process_for_socket(network: Network, src: SocketAddr) -> Option<ProcessInfo> {
    let pid = match (network, src) {
        (Network::Tcp, SocketAddr::V4(v4)) => find_tcp_v4_pid(v4.ip().octets(), v4.port()),
        (Network::Tcp, SocketAddr::V6(v6)) => find_tcp_v6_pid(v6.ip().octets(), v6.port()),
        (Network::Udp, SocketAddr::V4(v4)) => find_udp_v4_pid(v4.ip().octets(), v4.port()),
        (Network::Udp, SocketAddr::V6(v6)) => find_udp_v6_pid(v6.ip().octets(), v6.port()),
    }?;
    if let Some(cached) = win_cache::get_cached_pid(pid) {
        return Some(cached);
    }
    let path = query_process_path(pid).unwrap_or_default();
    let name = std::path::Path::new(&path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    let info = ProcessInfo { pid, name, path };
    win_cache::put_cached_pid(&info);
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
fn fetch_table_reusable<F>(mut fetch: F, mut inspect: impl FnMut(&[u8]) -> Option<u32>) -> Option<u32>
where
    F: FnMut(*mut u8, &mut u32) -> u32,
{
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;

    win_cache::TABLE_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        if buf.len() < 4096 {
            buf.resize(64 * 1024, 0);
        }
        for _ in 0..3 {
            let mut size = buf.len() as u32;
            let rc = fetch(buf.as_mut_ptr(), &mut size);
            if rc == 0 {
                return inspect(&buf[..size.min(buf.len() as u32) as usize]);
            }
            if rc == ERROR_INSUFFICIENT_BUFFER {
                let needed = (size as usize).saturating_add(4096).min(16 * 1024 * 1024);
                buf.resize(needed, 0);
                continue;
            }
            return None;
        }
        None
    })
}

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
        |buf| unsafe {
            if buf.len() < std::mem::size_of::<u32>() {
                return None;
            }
            let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let count = table.dwNumEntries as usize;
            let rows = std::slice::from_raw_parts(
                table.table.as_ptr() as *const MIB_TCPROW_OWNER_PID,
                count,
            );
            for row in rows {
                if (row.dwLocalPort & 0xFFFF) == target_port
                    && (row.dwLocalAddr == target_ip || row.dwLocalAddr == 0)
                {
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
        |buf| unsafe {
            if buf.len() < std::mem::size_of::<u32>() {
                return None;
            }
            let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
            let count = table.dwNumEntries as usize;
            let rows = std::slice::from_raw_parts(
                table.table.as_ptr() as *const MIB_TCP6ROW_OWNER_PID,
                count,
            );
            for row in rows {
                if (row.dwLocalPort & 0xFFFF) == target_port
                    && (row.ucLocalAddr == ip || row.ucLocalAddr == [0u8; 16])
                {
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
        |buf| unsafe {
            if buf.len() < std::mem::size_of::<u32>() {
                return None;
            }
            let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
            let count = table.dwNumEntries as usize;
            let rows = std::slice::from_raw_parts(
                table.table.as_ptr() as *const MIB_UDPROW_OWNER_PID,
                count,
            );
            for row in rows {
                if (row.dwLocalPort & 0xFFFF) == target_port
                    && (row.dwLocalAddr == target_ip || row.dwLocalAddr == 0)
                {
                    return Some(row.dwOwningPid);
                }
            }
            None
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
        |buf| unsafe {
            if buf.len() < std::mem::size_of::<u32>() {
                return None;
            }
            let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
            let count = table.dwNumEntries as usize;
            let rows = std::slice::from_raw_parts(
                table.table.as_ptr() as *const MIB_UDP6ROW_OWNER_PID,
                count,
            );
            for row in rows {
                if (row.dwLocalPort & 0xFFFF) == target_port
                    && (row.ucLocalAddr == ip || row.ucLocalAddr == [0u8; 16])
                {
                    return Some(row.dwOwningPid);
                }
            }
            None
        },
    )
}

#[cfg(windows)]
fn query_process_path(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut stack_buf = [0u16; 512];
        let mut len = stack_buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, stack_buf.as_mut_ptr(), &mut len);
        if ok != 0 {
            CloseHandle(handle);
            return Some(String::from_utf16_lossy(&stack_buf[..len as usize]));
        }
        let mut heap_buf = vec![0u16; 2048];
        let mut heap_len = heap_buf.len() as u32;
        let ok2 = QueryFullProcessImageNameW(handle, 0, heap_buf.as_mut_ptr(), &mut heap_len);
        CloseHandle(handle);
        if ok2 == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&heap_buf[..heap_len as usize]))
    }
}
