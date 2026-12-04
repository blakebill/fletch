#[cfg(not(windows))]
use crate::common::Network;
#[cfg(not(windows))]
use std::net::SocketAddr;

#[derive(Debug, Clone)]
pub struct ProcessInfo { pub pid: u32, pub name: String, pub path: String }

#[cfg(not(windows))]
pub fn find_process_for_socket(_network: Network, _src: SocketAddr) -> Option<ProcessInfo> { None }

#[cfg(windows)]
pub use win::find_process_for_socket;

#[cfg(windows)]
mod win {
    use super::ProcessInfo;
    use crate::common::Network;
    use lru::LruCache;
    use parking_lot::{Mutex, RwLock};
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, FILETIME},
        NetworkManagement::IpHelper::*,
        Networking::WinSock::{AF_INET, AF_INET6},
        System::Threading::{
            GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    };

    const SNAP_TTL: Duration = Duration::from_millis(50);
    const SNAP_MIN_REFRESH: Duration = Duration::from_millis(2);
    const PID_FAST_TTL: Duration = Duration::from_secs(2);
    const PID_CACHE_TTL: Duration = Duration::from_secs(30);
    const TCP_SKIP: [u32; 3] = [2, 11, 12]; // LISTEN, TIME_WAIT, DELETE_TCB

    #[derive(Default)]
    struct SocketPidSnapshot {
        tcp: HashMap<(IpAddr, u16), u32>, udp: HashMap<(IpAddr, u16), u32>,
        buf: Vec<u32>, built_at: Option<Instant>,
    }
    impl SocketPidSnapshot {
        fn lookup_one(map: &HashMap<(IpAddr, u16), u32>, ip: IpAddr, port: u16, udp: bool) -> Option<u32> {
            map.get(&(ip, port)).copied().or_else(|| {
                let any = if ip.is_ipv4() { IpAddr::V4(Ipv4Addr::UNSPECIFIED) }
                    else { IpAddr::V6(Ipv6Addr::UNSPECIFIED) };
                udp.then(|| map.get(&(any, port)).copied()).flatten()
            })
        }
        fn lookup(&self, network: Network, src: SocketAddr) -> Option<u32> {
            let (map, udp) = match network {
                Network::Tcp => (&self.tcp, false), Network::Udp => (&self.udp, true),
            };
            let p = src.port();
            match src.ip() {
                IpAddr::V4(v4) => Self::lookup_one(map, v4.into(), p, udp)
                    .or_else(|| Self::lookup_one(map, v4.to_ipv6_mapped().into(), p, udp)),
                IpAddr::V6(v6) => Self::lookup_one(map, v6.into(), p, udp)
                    .or_else(|| v6.to_ipv4_mapped().and_then(|v4| Self::lookup_one(map, v4.into(), p, udp))),
            }
        }
        fn refresh(&mut self) {
            self.tcp.clear(); self.udp.clear();
            let (buf, tcp, udp) = (&mut self.buf, &mut self.tcp, &mut self.udp);
            let port = |raw: u32| u16::from_be((raw & 0xFFFF) as u16);
            macro_rules! scan {
                ($r:ty, $t:ty, $api:ident, $af:ident, $cls:ident, |$x:ident| $f:expr) => {
                    scan_table::<$r>(buf, std::mem::offset_of!($t, table),
                        |p, s| unsafe { $api(p as *mut _, s, 0, $af as u32, $cls, 0) }, |$x| $f)
                };
            }
            let mut add_t = |ip: IpAddr, p, pid, st| if pid != 0 && !TCP_SKIP.contains(&st) {
                tcp.entry((ip, port(p))).or_insert(pid);
            };
            let mut add_u = |ip: IpAddr, p, pid| if pid != 0 { udp.entry((ip, port(p))).or_insert(pid); };
            scan!(MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, GetExtendedTcpTable, AF_INET,
                TCP_TABLE_OWNER_PID_ALL, |r| add_t(r.dwLocalAddr.to_ne_bytes().into(),
                    r.dwLocalPort, r.dwOwningPid, r.dwState));
            scan!(MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, GetExtendedTcpTable, AF_INET6,
                TCP_TABLE_OWNER_PID_ALL, |r| add_t(r.ucLocalAddr.into(),
                    r.dwLocalPort, r.dwOwningPid, r.dwState));
            scan!(MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, GetExtendedUdpTable, AF_INET,
                UDP_TABLE_OWNER_PID, |r| add_u(r.dwLocalAddr.to_ne_bytes().into(),
                    r.dwLocalPort, r.dwOwningPid));
            scan!(MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, GetExtendedUdpTable, AF_INET6,
                UDP_TABLE_OWNER_PID, |r| add_u(r.ucLocalAddr.into(), r.dwLocalPort, r.dwOwningPid));
            self.built_at = Some(Instant::now());
        }
    }

    fn scan_table<R>(
        buf: &mut Vec<u32>, row_off: usize,
        mut fetch: impl FnMut(*mut u8, &mut u32) -> u32, mut on_row: impl FnMut(R),
    ) {
        if buf.len() < 1024 { buf.resize(16 * 1024, 0); }
        for _ in 0..3 {
            let cap = buf.len().saturating_mul(4);
            let mut size = cap.min(u32::MAX as usize) as u32;
            let rc = fetch(buf.as_mut_ptr() as *mut u8, &mut size);
            if rc == 0 {
                let (valid, rsz) = ((size as usize).min(cap), std::mem::size_of::<R>());
                if valid >= 4 && valid >= row_off && rsz > 0 {
                    let count = (buf[0] as usize).min((valid - row_off) / rsz);
                    unsafe {
                        let rows = (buf.as_ptr() as *const u8).add(row_off) as *const R;
                        for i in 0..count { on_row(rows.add(i).read_unaligned()); }
                    }
                }
                return;
            }
            if rc != ERROR_INSUFFICIENT_BUFFER { return; }
            buf.resize((size as usize).saturating_add(4096).min(16 * 1024 * 1024).div_ceil(4), 0);
        }
    }

    fn lookup_pid(network: Network, src: SocketAddr) -> Option<u32> {
        static SNAP: OnceLock<RwLock<SocketPidSnapshot>> = OnceLock::new();
        let lock = SNAP.get_or_init(|| RwLock::new(SocketPidSnapshot::default()));
        let check = |snap: &SocketPidSnapshot| -> Option<Option<u32>> {
            let age = Instant::now().saturating_duration_since(snap.built_at?);
            if age > SNAP_TTL { return None; }
            snap.lookup(network, src).map(Some).or_else(|| (age < SNAP_MIN_REFRESH).then_some(None))
        };
        if let Some(res) = check(&lock.read()) { return res; }
        let mut snap = lock.write();
        if let Some(res) = check(&snap) { return res; }
        snap.refresh();
        snap.lookup(network, src)
    }

    fn resolve_pid_exe(pid: u32) -> Option<ProcessInfo> {
        static CACHE: OnceLock<Mutex<LruCache<u32, (Instant, u64, ProcessInfo)>>> = OnceLock::new();
        if pid == 0 { return None; }
        let cache = CACHE.get_or_init(|| {
            Mutex::new(LruCache::new(std::num::NonZeroUsize::new(512).unwrap()))
        });
        let prev = {
            let mut g = cache.lock();
            if let Some((ts, ct, info)) = g.get(&pid) {
                let age = ts.elapsed();
                if age <= PID_FAST_TTL { return Some(info.clone()); }
                if age <= PID_CACHE_TTL { Some((*ct, info.clone())) } else { g.pop(&pid); None }
            } else { None }
        };
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() { return None; }
            let mut ft = [FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 }; 4];
            if GetProcessTimes(handle, &mut ft[0], &mut ft[1], &mut ft[2], &mut ft[3]) == 0 {
                CloseHandle(handle); return None;
            }
            let ct = ((ft[0].dwHighDateTime as u64) << 32) | (ft[0].dwLowDateTime as u64);
            if let Some((cached_ct, info)) = prev.filter(|(c, _)| *c == ct) {
                CloseHandle(handle);
                cache.lock().put(pid, (Instant::now(), cached_ct, info.clone()));
                return Some(info);
            }
            let query = |b: &mut [u16]| {
                let mut l = b.len() as u32;
                (QueryFullProcessImageNameW(handle, 0, b.as_mut_ptr(), &mut l) != 0)
                    .then(|| String::from_utf16_lossy(&b[..l as usize]))
            };
            let path = query(&mut [0u16; 512]).or_else(|| query(&mut vec![0u16; 2048]));
            CloseHandle(handle);
            let path = path.filter(|p| !p.is_empty())?;
            let name = std::path::Path::new(&path).file_name().and_then(|s| s.to_str()).unwrap_or("");
            let info = ProcessInfo { pid, name: name.to_string(), path };
            cache.lock().put(pid, (Instant::now(), ct, info.clone()));
            Some(info)
        }
    }

    pub fn find_process_for_socket(network: Network, src: SocketAddr) -> Option<ProcessInfo> {
        resolve_pid_exe(lookup_pid(network, src)?)
    }
}
