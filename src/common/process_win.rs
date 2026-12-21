use crate::common::Network;
use std::{net::SocketAddr, sync::Arc};
#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: String,
}
#[cfg(not(windows))]
pub fn find_process_for_socket(_: Network, _: SocketAddr) -> Option<Arc<ProcessInfo>> {
    None
}
#[cfg(windows)]
pub use win::find_process_for_socket;

#[cfg(windows)]
mod win {
    use super::*;
    use std::{
        cell::RefCell,
        collections::HashMap,
        hash::{BuildHasherDefault, Hasher},
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        num::NonZeroUsize,
        sync::{
            atomic::{AtomicU64, Ordering::*},
            OnceLock,
        },
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER},
        NetworkManagement::IpHelper::{
            GetExtendedTcpTable as GetTcp, GetExtendedUdpTable as GetUdp,
            MIB_TCP6ROW_OWNER_PID as T6R, MIB_TCP6TABLE_OWNER_PID as T6T,
            MIB_TCPROW_OWNER_PID as T4R, MIB_TCPTABLE_OWNER_PID as T4T,
            MIB_UDP6ROW_OWNER_PID as U6R, MIB_UDP6TABLE_OWNER_PID as U6T,
            MIB_UDPROW_OWNER_PID as U4R, MIB_UDPTABLE_OWNER_PID as U4T,
            TCP_TABLE_OWNER_PID_ALL as TCP_ALL, UDP_TABLE_OWNER_PID as UDP_PID,
        },
        Networking::WinSock::{AF_INET, AF_INET6},
        System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    };
    use {arc_swap::ArcSwapOption, lru::LruCache, parking_lot::Mutex};
    #[link(name = "kernel32")]
    extern "system" {
        fn GetTickCount64() -> u64;
    }
    #[derive(Default)]
    struct U64Hash(u64);
    impl Hasher for U64Hash {
        #[inline]
        fn finish(&self) -> u64 {
            self.0
        }
        #[inline]
        fn write(&mut self, _: &[u8]) {}
        #[inline]
        fn write_u64(&mut self, v: u64) {
            let h = v.wrapping_mul(0x517c_c1b7_2722_0a95);
            self.0 = h ^ (h >> 32);
        }
    }
    type U64Map<V> = HashMap<u64, V, BuildHasherDefault<U64Hash>>;
    type V6Map = HashMap<(Ipv6Addr, u16), Arc<ProcessInfo>>;
    type TlsSlot = (u64, u64, u8, SocketAddr, Option<Arc<ProcessInfo>>);
    #[inline]
    fn v4k(ip: Ipv4Addr, p: u16) -> u64 {
        ((u32::from(ip) as u64) << 16) | p as u64
    }
    struct Snap {
        id: u64,
        built_ms: u64,
        tcp4: U64Map<Arc<ProcessInfo>>,
        udp4: U64Map<Arc<ProcessInfo>>,
        tcp6: V6Map,
        udp6: V6Map,
    }
    impl Snap {
        #[inline]
        fn lookup(&self, net: Network, src: SocketAddr) -> Option<Arc<ProcessInfo>> {
            let (m4, m6, u) = if matches!(net, Network::Tcp) {
                (&self.tcp4, &self.tcp6, false)
            } else {
                (&self.udp4, &self.udp6, true)
            };
            let p = src.port();
            let g4 = |ip| {
                m4.get(&v4k(ip, p))
                    .or_else(|| u.then(|| m4.get(&(p as u64))).flatten())
            };
            let g6 = |ip| {
                m6.get(&(ip, p))
                    .or_else(|| u.then(|| m6.get(&(Ipv6Addr::UNSPECIFIED, p))).flatten())
            };
            match src.ip() {
                IpAddr::V4(v4) => g4(v4).or_else(|| g6(v4.to_ipv6_mapped())),
                IpAddr::V6(v6) => g6(v6).or_else(|| v6.to_ipv4_mapped().and_then(g4)),
            }
            .cloned()
        }
    }
    fn fetch<R>(
        buf: &mut Vec<u32>,
        off: usize,
        mut api: impl FnMut(*mut std::ffi::c_void, &mut u32) -> u32,
        mut f: impl FnMut(R),
    ) {
        if buf.len() < 1024 {
            buf.resize(16 * 1024, 0);
        }
        for _ in 0..3 {
            let mut sz = (buf.len() * 4).min(u32::MAX as usize) as u32;
            match api(buf.as_mut_ptr() as _, &mut sz) {
                0 => {
                    let (v, rsz) = ((sz as usize).min(buf.len() * 4), std::mem::size_of::<R>());
                    if v >= off.max(4) && rsz > 0 {
                        let ptr = unsafe { (buf.as_ptr() as *const u8).add(off) as *const R };
                        for i in 0..(buf[0] as usize).min((v - off) / rsz) {
                            f(unsafe { ptr.add(i).read_unaligned() });
                        }
                    }
                    return;
                }
                ERROR_INSUFFICIENT_BUFFER => buf.resize(
                    (sz as usize).saturating_add(4096).min(16 << 20).div_ceil(4),
                    0,
                ),
                _ => return,
            }
        }
    }
    fn resolve_pid(pid: u32, now: u64) -> Option<Arc<ProcessInfo>> {
        type PidCache = LruCache<u32, (u64, Arc<ProcessInfo>)>;
        static CACHE: OnceLock<Mutex<PidCache>> = OnceLock::new();
        let cache =
            CACHE.get_or_init(|| Mutex::new(LruCache::new(NonZeroUsize::new(512).unwrap())));
        if let Some((ts, i)) = cache.lock().get(&pid) {
            if now.saturating_sub(*ts) <= 30_000 {
                return Some(Arc::clone(i));
            }
        }
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        let (mut b, mut l) = ([0u16; 2048], 2048u32);
        let ok = unsafe { QueryFullProcessImageNameW(h, 0, b.as_mut_ptr(), &mut l) } != 0;
        unsafe {
            CloseHandle(h);
        }
        if !ok || l == 0 {
            return None;
        }
        let path = String::from_utf16_lossy(&b[..(l as usize).min(b.len())]);
        let name = std::path::Path::new(&path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .into();
        let info = Arc::new(ProcessInfo { pid, name, path });
        cache.lock().put(pid, (now, Arc::clone(&info)));
        Some(info)
    }
    pub fn find_process_for_socket(net: Network, src: SocketAddr) -> Option<Arc<ProcessInfo>> {
        static SNAP: ArcSwapOption<Snap> = ArcSwapOption::const_empty();
        static SNAP_CUR: AtomicU64 = AtomicU64::new(0);
        static REFRESH: Mutex<Vec<u32>> = Mutex::new(Vec::new());
        thread_local! {
        static TLS: RefCell<TlsSlot> = RefCell::new((0, 0, 0, SocketAddr::from(([0; 4], 0)), None)); }
        let (nk, tick) = (matches!(net, Network::Udp) as u8, || unsafe {
            GetTickCount64()
        });
        let now0 = tick();
        let cur = SNAP_CUR.load(Acquire);
        if cur != 0 {
            if let Some(hit) = TLS.with(|c| {
                let r = c.borrow();
                (r.0 == cur && now0 <= r.1 && r.2 == nk && r.3 == src).then(|| r.4.clone())
            }) {
                return hit;
            }
        }
        let save_tls = |id: u64, exp: u64, val: &Option<Arc<ProcessInfo>>| {
            TLS.with(|c| *c.borrow_mut() = (id, exp, nk, src, val.clone()));
        };
        let check = |now: u64| -> Option<Option<Arc<ProcessInfo>>> {
            let g = SNAP.load();
            let s = g.as_deref()?;
            let age = now.saturating_sub(s.built_ms);
            if age > 50 {
                return None;
            }
            let hit = s.lookup(net, src);
            if hit.is_some() {
                save_tls(s.id, s.built_ms.saturating_add(50), &hit);
                Some(hit)
            } else if age < 2 {
                save_tls(s.id, s.built_ms.saturating_add(2), &None);
                Some(None)
            } else {
                None
            }
        };
        if let Some(hit) = check(now0) {
            return hit;
        }
        let mut buf = REFRESH.lock();
        let now = tick();
        if let Some(hit) = check(now) {
            return hit;
        }
        let (mut tcp4, mut udp4, mut tcp6, mut udp6) = (
            U64Map::default(),
            U64Map::default(),
            V6Map::new(),
            V6Map::new(),
        );
        let mut seen = U64Map::<Option<Arc<ProcessInfo>>>::default();
        let mut res = |pid: u32| -> Option<Arc<ProcessInfo>> {
            (pid != 0).then(|| {
                seen.entry(pid as u64)
                    .or_insert_with(|| resolve_pid(pid, now))
                    .clone()
            })?
        };
        macro_rules! scan {
            ($af:ident $r:ty, $t:ty, $f:ident, $c:ident, $m:expr, |$x:ident| $ok:expr => $k:expr) => {
                fetch::<$r>(
                    &mut buf,
                    std::mem::offset_of!($t, table),
                    |p, s| unsafe { $f(p as *mut _, s, 0, $af as u32, $c, 0) },
                    |$x| {
                        if $ok {
                            if let Some(i) = res($x.dwOwningPid) {
                                $m.entry($k).or_insert(i);
                            }
                        }
                    },
                );
            };
        }
        scan!(AF_INET T4R, T4T, GetTcp, TCP_ALL, tcp4, |r| ![2, 11, 12].contains(&r.dwState)
            => v4k(r.dwLocalAddr.to_ne_bytes().into(), u16::from_be(r.dwLocalPort as u16)));
        scan!(AF_INET6 T6R, T6T, GetTcp, TCP_ALL, tcp6, |r| ![2, 11, 12].contains(&r.dwState)
            => (r.ucLocalAddr.into(), u16::from_be(r.dwLocalPort as u16)));
        scan!(AF_INET U4R, U4T, GetUdp, UDP_PID, udp4, |r| true
            => v4k(r.dwLocalAddr.to_ne_bytes().into(), u16::from_be(r.dwLocalPort as u16)));
        scan!(AF_INET6 U6R, U6T, GetUdp, UDP_PID, udp6, |r| true
            => (r.ucLocalAddr.into(), u16::from_be(r.dwLocalPort as u16)));
        let (built_ms, id) = (tick(), SNAP_CUR.load(Relaxed).wrapping_add(1).max(1));
        let snap = Arc::new(Snap {
            id,
            built_ms,
            tcp4,
            udp4,
            tcp6,
            udp6,
        });
        let hit = snap.lookup(net, src);
        SNAP.store(Some(snap));
        SNAP_CUR.store(id, Release);
        save_tls(
            id,
            built_ms.saturating_add(if hit.is_some() { 50 } else { 2 }),
            &hit,
        );
        hit
    }
}
