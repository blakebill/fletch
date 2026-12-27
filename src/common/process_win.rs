use crate::common::Network;
use arc_swap::ArcSwapOption;
use parking_lot::Mutex;
use std::{
    cell::RefCell,
    collections::HashMap,
    hash::{BuildHasherDefault, Hasher},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::*},
        Arc,
    },
};
use tokio::sync::watch;

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone)]
pub enum ProcessLookup {
    Ready(Option<Arc<ProcessInfo>>),
    NeedRefresh,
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
type TlsSlot = (u64, u64, u64, u8, SocketAddr, Option<Arc<ProcessInfo>>);

#[inline]
fn v4k(ip: Ipv4Addr, p: u16) -> u64 {
    ((u32::from(ip) as u64) << 16) | p as u64
}

#[derive(Default)]
pub struct SnapTables {
    tcp4: U64Map<Arc<ProcessInfo>>,
    udp4: U64Map<Arc<ProcessInfo>>,
    tcp6: V6Map,
    udp6: V6Map,
}

impl SnapTables {
    #[inline]
    pub fn insert_tcp4(&mut self, ip: Ipv4Addr, port: u16, info: Arc<ProcessInfo>) {
        self.tcp4.entry(v4k(ip, port)).or_insert(info);
    }

    #[inline]
    pub fn insert_udp4(&mut self, ip: Ipv4Addr, port: u16, info: Arc<ProcessInfo>) {
        self.udp4.entry(v4k(ip, port)).or_insert(info);
    }

    #[inline]
    pub fn insert_tcp6(&mut self, ip: Ipv6Addr, port: u16, info: Arc<ProcessInfo>) {
        self.tcp6.entry((ip, port)).or_insert(info);
    }

    #[inline]
    pub fn insert_udp6(&mut self, ip: Ipv6Addr, port: u16, info: Arc<ProcessInfo>) {
        self.udp6.entry((ip, port)).or_insert(info);
    }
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

static NEXT_CACHE_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static TLS: RefCell<TlsSlot> = RefCell::new((0, 0, 0, 0, SocketAddr::from(([0; 4], 0)), None));
}

type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;
type SnapBuilder = Arc<dyn Fn(&mut Vec<u32>, u64) -> SnapTables + Send + Sync>;

pub struct ProcessSnapshotCache {
    cache_id: u64,
    snap: ArcSwapOption<Snap>,
    snap_cur: AtomicU64,
    refresh_buf: Mutex<Vec<u32>>,
    in_flight: AtomicBool,
    gen_tx: watch::Sender<u64>,
    clock: ClockFn,
    builder: SnapBuilder,
}

impl ProcessSnapshotCache {
    pub fn new(
        clock: impl Fn() -> u64 + Send + Sync + 'static,
        builder: impl Fn(&mut Vec<u32>, u64) -> SnapTables + Send + Sync + 'static,
    ) -> Arc<Self> {
        let (gen_tx, _) = watch::channel(0u64);
        Arc::new(Self {
            cache_id: NEXT_CACHE_ID.fetch_add(1, Relaxed),
            snap: ArcSwapOption::const_empty(),
            snap_cur: AtomicU64::new(0),
            refresh_buf: Mutex::new(Vec::new()),
            in_flight: AtomicBool::new(false),
            gen_tx,
            clock: Arc::new(clock),
            builder: Arc::new(builder),
        })
    }

    #[inline]
    fn save_tls(
        &self,
        id: u64,
        exp: u64,
        net: Network,
        src: SocketAddr,
        val: &Option<Arc<ProcessInfo>>,
    ) {
        let nk = matches!(net, Network::Udp) as u8;
        let cid = self.cache_id;
        TLS.with(|c| *c.borrow_mut() = (cid, id, exp, nk, src, val.clone()));
    }

    #[inline]
    fn probe_snap(&self, net: Network, src: SocketAddr, now: u64) -> ProcessLookup {
        let g = self.snap.load();
        let Some(s) = g.as_deref() else {
            return ProcessLookup::NeedRefresh;
        };
        let age = now.saturating_sub(s.built_ms);
        if age > 50 {
            return ProcessLookup::NeedRefresh;
        }
        let hit = s.lookup(net, src);
        if hit.is_some() {
            self.save_tls(s.id, s.built_ms.saturating_add(50), net, src, &hit);
            ProcessLookup::Ready(hit)
        } else if age < 2 {
            self.save_tls(s.id, s.built_ms.saturating_add(2), net, src, &None);
            ProcessLookup::Ready(None)
        } else {
            ProcessLookup::NeedRefresh
        }
    }

    pub fn try_lookup(&self, net: Network, src: SocketAddr) -> ProcessLookup {
        let nk = matches!(net, Network::Udp) as u8;
        let now0 = (self.clock)();
        let cur = self.snap_cur.load(Acquire);
        if cur != 0 {
            let cid = self.cache_id;
            if let Some(hit) = TLS.with(|c| {
                let r = c.borrow();
                (r.0 == cid && r.1 == cur && now0 <= r.2 && r.3 == nk && r.4 == src)
                    .then(|| r.5.clone())
            }) {
                return ProcessLookup::Ready(hit);
            }
        }
        self.probe_snap(net, src, now0)
    }

    fn build_and_publish_locked(&self, buf: &mut Vec<u32>, now: u64) -> Arc<Snap> {
        let tables = (self.builder)(buf, now);
        let built_ms = (self.clock)();
        let id = self.snap_cur.load(Relaxed).wrapping_add(1).max(1);
        let snap = Arc::new(Snap {
            id,
            built_ms,
            tcp4: tables.tcp4,
            udp4: tables.udp4,
            tcp6: tables.tcp6,
            udp6: tables.udp6,
        });
        self.snap.store(Some(Arc::clone(&snap)));
        self.snap_cur.store(id, Release);
        snap
    }

    fn refresh_blocking(&self) {
        let mut buf = self.refresh_buf.lock();
        let now = (self.clock)();
        if let Some(s) = self.snap.load_full() {
            if now.saturating_sub(s.built_ms) < 2 {
                return;
            }
        }
        let _ = self.build_and_publish_locked(&mut buf, now);
    }

    pub fn lookup_sync(&self, net: Network, src: SocketAddr) -> Option<Arc<ProcessInfo>> {
        if let ProcessLookup::Ready(hit) = self.try_lookup(net, src) {
            return hit;
        }
        let mut buf = self.refresh_buf.lock();
        let now = (self.clock)();
        if let ProcessLookup::Ready(hit) = self.probe_snap(net, src, now) {
            return hit;
        }
        let snap = self.build_and_publish_locked(&mut buf, now);
        let hit = snap.lookup(net, src);
        self.save_tls(
            snap.id,
            snap.built_ms
                .saturating_add(if hit.is_some() { 50 } else { 2 }),
            net,
            src,
            &hit,
        );
        hit
    }

    pub async fn lookup_async(
        self: &Arc<Self>,
        net: Network,
        src: SocketAddr,
    ) -> Option<Arc<ProcessInfo>> {
        if let ProcessLookup::Ready(hit) = self.try_lookup(net, src) {
            return hit;
        }
        let mut rx = self.gen_tx.subscribe();
        if self
            .in_flight
            .compare_exchange(false, true, AcqRel, Acquire)
            .is_ok()
        {
            if let ProcessLookup::Ready(hit) = self.try_lookup(net, src) {
                self.in_flight.store(false, Release);
                self.gen_tx.send_modify(|g| *g = g.wrapping_add(1));
                return hit;
            }
            struct InFlightGuard {
                cache: Arc<ProcessSnapshotCache>,
            }
            impl Drop for InFlightGuard {
                fn drop(&mut self) {
                    self.cache.in_flight.store(false, Release);
                    self.cache.gen_tx.send_modify(|g| *g = g.wrapping_add(1));
                }
            }
            let guard = InFlightGuard {
                cache: Arc::clone(self),
            };
            tokio::task::spawn_blocking(move || {
                let _guard = guard;
                _guard.cache.refresh_blocking();
            });
        }
        let _ = rx.changed().await;
        let now = (self.clock)();
        match self.probe_snap(net, src, now) {
            ProcessLookup::Ready(hit) => hit,
            ProcessLookup::NeedRefresh => {
                let g = self.snap.load();
                let s = g.as_deref()?;
                if now.saturating_sub(s.built_ms) > 50 {
                    return None;
                }
                let hit = s.lookup(net, src);
                self.save_tls(
                    s.id,
                    s.built_ms
                        .saturating_add(if hit.is_some() { 50 } else { 2 }),
                    net,
                    src,
                    &hit,
                );
                hit
            }
        }
    }
}

#[cfg(not(windows))]
pub fn try_find_process_for_socket(_: Network, _: SocketAddr) -> ProcessLookup {
    ProcessLookup::Ready(None)
}

#[cfg(not(windows))]
pub fn find_process_for_socket(_: Network, _: SocketAddr) -> Option<Arc<ProcessInfo>> {
    None
}

#[cfg(not(windows))]
pub async fn find_process_for_socket_async(_: Network, _: SocketAddr) -> Option<Arc<ProcessInfo>> {
    None
}

#[cfg(windows)]
pub use win::{
    find_process_for_socket, find_process_for_socket_async, try_find_process_for_socket,
};

#[cfg(windows)]
mod win {
    use super::*;
    use lru::LruCache;
    use std::{num::NonZeroUsize, sync::OnceLock};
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

    #[link(name = "kernel32")]
    extern "system" {
        fn GetTickCount64() -> u64;
    }

    #[inline]
    fn tick_ms() -> u64 {
        unsafe { GetTickCount64() }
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

    fn build_win32_tables(buf: &mut Vec<u32>, now: u64) -> SnapTables {
        let mut tables = SnapTables::default();
        let mut seen = U64Map::<Option<Arc<ProcessInfo>>>::default();
        let mut res = |pid: u32| -> Option<Arc<ProcessInfo>> {
            (pid != 0).then(|| {
                seen.entry(pid as u64)
                    .or_insert_with(|| resolve_pid(pid, now))
                    .clone()
            })?
        };
        macro_rules! scan {
            ($af:ident $r:ty, $t:ty, $f:ident, $c:ident, |$x:ident| $ok:expr => $insert:expr) => {
                fetch::<$r>(
                    buf,
                    std::mem::offset_of!($t, table),
                    |p, s| unsafe { $f(p as *mut _, s, 0, $af as u32, $c, 0) },
                    |$x| {
                        if $ok {
                            if let Some(i) = res($x.dwOwningPid) {
                                ($insert)(i);
                            }
                        }
                    },
                );
            };
        }
        scan!(AF_INET T4R, T4T, GetTcp, TCP_ALL, |r| ![2, 11, 12].contains(&r.dwState)
            => |i| tables.insert_tcp4(r.dwLocalAddr.to_ne_bytes().into(), u16::from_be(r.dwLocalPort as u16), i));
        scan!(AF_INET6 T6R, T6T, GetTcp, TCP_ALL, |r| ![2, 11, 12].contains(&r.dwState)
            => |i| tables.insert_tcp6(r.ucLocalAddr.into(), u16::from_be(r.dwLocalPort as u16), i));
        scan!(AF_INET U4R, U4T, GetUdp, UDP_PID, |r| true
            => |i| tables.insert_udp4(r.dwLocalAddr.to_ne_bytes().into(), u16::from_be(r.dwLocalPort as u16), i));
        scan!(AF_INET6 U6R, U6T, GetUdp, UDP_PID, |r| true
            => |i| tables.insert_udp6(r.ucLocalAddr.into(), u16::from_be(r.dwLocalPort as u16), i));
        tables
    }

    fn global_cache() -> &'static Arc<ProcessSnapshotCache> {
        static CACHE: OnceLock<Arc<ProcessSnapshotCache>> = OnceLock::new();
        CACHE.get_or_init(|| ProcessSnapshotCache::new(tick_ms, build_win32_tables))
    }

    pub fn try_find_process_for_socket(net: Network, src: SocketAddr) -> ProcessLookup {
        global_cache().try_lookup(net, src)
    }

    pub fn find_process_for_socket(net: Network, src: SocketAddr) -> Option<Arc<ProcessInfo>> {
        global_cache().lookup_sync(net, src)
    }

    pub async fn find_process_for_socket_async(
        net: Network,
        src: SocketAddr,
    ) -> Option<Arc<ProcessInfo>> {
        global_cache().lookup_async(net, src).await
    }
}
