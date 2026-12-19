#[cfg(windows)]
use anyhow::Context;
use {
    anyhow::{bail, Result},
    md5::{Digest as _, Md5},
    sha2::Sha256,
    std::path::{Path, PathBuf},
    uuid::Uuid,
};
#[cfg(all(windows, target_arch = "x86_64"))]
pub const EMBEDDED_WINTUN_AMD64_DLL: &[u8] = include_bytes!("../../../assets/wintun_amd64.dll");
#[cfg(all(windows, target_arch = "aarch64"))]
pub const EMBEDDED_WINTUN_ARM64_DLL: &[u8] = include_bytes!("../../../assets/wintun_arm64.dll");
#[cfg(all(windows, target_arch = "x86_64"))]
pub const EMBEDDED_WINTUN_DLL: &[u8] = EMBEDDED_WINTUN_AMD64_DLL;
#[cfg(all(windows, target_arch = "aarch64"))]
pub const EMBEDDED_WINTUN_DLL: &[u8] = EMBEDDED_WINTUN_ARM64_DLL;
#[cfg(all(windows, not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
pub const EMBEDDED_WINTUN_DLL: &[u8] = &[];
fn md5_wt(n: &str) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(b"wintun");
    h.update(n);
    h.finalize().into()
}
pub fn compute_deterministic_wintun_guid(name: &str) -> Uuid {
    Uuid::from_bytes_le(md5_wt(name))
}
#[cfg(windows)]
pub fn ensure_extracted_wintun_dll(workdir: &Path) -> Result<PathBuf> {
    if EMBEDDED_WINTUN_DLL.is_empty() {
        bail!(
            "wintun needs x86_64 or aarch64 ({})",
            std::env::consts::ARCH
        );
    }
    let abs = crate::common::absolutize_path(workdir);
    std::fs::create_dir_all(&abs).with_context(|| format!("create {}", abs.display()))?;
    let (dst, want) = (abs.join("wintun.dll"), Sha256::digest(EMBEDDED_WINTUN_DLL));
    let ok = || std::fs::read(&dst).is_ok_and(|b| Sha256::digest(&b) == want);
    if !ok() {
        if let Err(e) = crate::common::write_bytes_atomic(&dst, EMBEDDED_WINTUN_DLL) {
            if !ok() {
                return Err(e).with_context(|| format!("install {}", dst.display()));
            }
        }
    }
    Ok(dst)
}
#[cfg(not(windows))]
pub fn ensure_extracted_wintun_dll(_workdir: &Path) -> Result<PathBuf> {
    let _ = Sha256::digest([]);
    bail!("Wintun is only supported on Windows")
}
#[cfg(windows)]
mod win {
    use {
        super::*,
        crate::{inbound::tun::stack::stack_mono_ms, klog_info, klog_warn},
        anyhow::anyhow,
        parking_lot::Mutex,
        std::{
            ffi::{c_void, OsStr},
            hint::spin_loop,
            iter::once,
            mem::transmute,
            os::windows::ffi::OsStrExt,
            ptr::{null, null_mut},
            slice::{from_raw_parts as rp, from_raw_parts_mut as rpm},
            sync::{
                atomic::{AtomicU32, AtomicU64, Ordering::*},
                Arc,
            },
            thread::{sleep, yield_now},
            time::Duration,
        },
        windows_sys::Win32::{
            Foundation::{FreeLibrary, GetLastError, HANDLE, HMODULE},
            System::LibraryLoader::{
                GetProcAddress, LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH,
            },
        },
    };
    type Raw = *mut c_void;
    type LogCb = unsafe extern "system" fn(i32, u64, *const u16);
    #[repr(C, align(4))]
    struct WinGuid([u8; 16]);
    static LAST_LOG: Mutex<String> = Mutex::new(String::new());
    static ACTIVE_WINTUN_LIBS: Mutex<usize> = Mutex::new(0);
    static LAST_TX_ERR_MS: AtomicU64 = AtomicU64::new(0);
    fn wide<S: AsRef<OsStr>>(s: S) -> Vec<u16> {
        s.as_ref().encode_wide().chain(once(0)).collect()
    }
    fn err_code() -> u32 {
        unsafe { GetLastError() }
    }
    unsafe extern "system" fn logger_cb(lvl: i32, _: u64, msg: *const u16) {
        if msg.is_null() || lvl < 1 {
            return;
        }
        let mut n = 0;
        while n < 1024 && *msg.add(n) != 0 {
            n += 1;
        }
        let t = String::from_utf16_lossy(rp(msg, n));
        let s = t.trim();
        if s.is_empty() {
            return;
        }
        if let Some(mut g) = LAST_LOG.try_lock() {
            g.clear();
            g.push_str(s);
        }
        if lvl >= 2 {
            klog_warn!("[wintun] {s}");
        } else {
            klog_info!("[wintun] {s}");
        }
    }
    macro_rules! wintun_symbols { ($($f:ident : $s:literal ($($a:ty),*) $(-> $r:ty)?),* $(,)?) => {
        pub struct WintunLibrary { m: HMODULE, log: Option<unsafe extern "system" fn(Option<LogCb>)>,
            $($f: unsafe extern "system" fn($($a),*) $(-> $r)?,)* }
        impl WintunLibrary { fn bind(m: HMODULE) -> Result<Self> {
            $(let $f: unsafe extern "system" fn($($a),*) $(-> $r)? = unsafe {
                let Some(p) = GetProcAddress(m, concat!("Wintun", $s, "\0").as_ptr()) else {
                    FreeLibrary(m); bail!("missing Wintun{}", $s); }; transmute(p) };)*
            let log: Option<unsafe extern "system" fn(Option<LogCb>)> = unsafe {
                match GetProcAddress(m, b"WintunSetLogger\0".as_ptr()) {
                    Some(p) => Some(transmute::<
                        unsafe extern "system" fn() -> isize,
                        unsafe extern "system" fn(Option<LogCb>),
                    >(p)),
                    None => None,
                }
            };
            Ok(Self { m, log, $($f,)* }) } } }; }
    wintun_symbols! {
    create: "CreateAdapter"(*const u16, *const u16, *const WinGuid) -> Raw,
    open: "OpenAdapter"(*const u16) -> Raw, close: "CloseAdapter"(Raw),
    luid: "GetAdapterLUID"(Raw, *mut u64), start: "StartSession"(Raw, u32) -> Raw,
    end: "EndSession"(Raw), ev: "GetReadWaitEvent"(Raw) -> HANDLE,
    recv: "ReceivePacket"(Raw, *mut u32) -> *const u8, rel: "ReleaseReceivePacket"(Raw, *const u8),
    alloc: "AllocateSendPacket"(Raw, u32) -> *mut u8, send: "SendPacket"(Raw, *const u8), }
    unsafe impl Send for WintunLibrary {}
    unsafe impl Sync for WintunLibrary {}
    unsafe impl Send for WintunAdapter {}
    unsafe impl Sync for WintunAdapter {}
    unsafe impl Send for WintunSession {}
    unsafe impl Sync for WintunSession {}
    impl WintunLibrary {
        pub fn load(dll: &Path) -> Result<Arc<Self>> {
            let w = wide(crate::common::absolutize_path(dll));
            let m =
                unsafe { LoadLibraryExW(w.as_ptr(), null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH) };
            if m.is_null() {
                bail!("LoadLibraryExW 0x{:08X}", err_code());
            }
            let lib = Self::bind(m)?;
            *ACTIVE_WINTUN_LIBS.lock() += 1;
            if let Some(f) = lib.log {
                unsafe { f(Some(logger_cb)) };
            }
            Ok(Arc::new(lib))
        }
        pub fn create_or_open_adapter(
            self: &Arc<Self>,
            name: &str,
            ty: &str,
        ) -> Result<WintunAdapter> {
            let (nw, tw, g) = (wide(name), wide(ty), WinGuid(md5_wt(name)));
            if let Some(mut l) = LAST_LOG.try_lock() {
                l.clear();
            }
            let (mut ec, mut eo, mut ef, mut h) = (0u32, 0u32, 0u32, null_mut());
            let ok = |h: Raw, e: &mut u32| {
                !h.is_null() || {
                    *e = err_code();
                    false
                }
            };
            for i in 0..3u64 {
                h = unsafe { (self.create)(nw.as_ptr(), tw.as_ptr(), &g) };
                if ok(h, &mut ec) {
                    break;
                }
                h = unsafe { (self.open)(nw.as_ptr()) };
                if ok(h, &mut eo) || ec == 5 {
                    break;
                }
                h = unsafe { (self.create)(nw.as_ptr(), tw.as_ptr(), null()) };
                if ok(h, &mut ef) {
                    klog_warn!("[TUN] '{name}' fresh GUID (0x{ec:08X})");
                    break;
                }
                if i < 2 {
                    sleep(Duration::from_millis(350 * (i + 1)));
                }
            }
            if h.is_null() {
                let d = LAST_LOG.try_lock().map(|l| l.clone()).unwrap_or_default();
                let suf = if d.is_empty() {
                    String::new()
                } else {
                    format!(" [{d}]")
                };
                bail!("Wintun('{name}') c=0x{ec:08X} o=0x{eo:08X} fb=0x{ef:08X}{suf}");
            }
            let mut luid = 0u64;
            unsafe { (self.luid)(h, &mut luid) };
            Ok(WintunAdapter {
                lib: self.clone(),
                h,
                luid,
            })
        }
    }
    impl Drop for WintunLibrary {
        fn drop(&mut self) {
            let mut a = ACTIVE_WINTUN_LIBS.lock();
            *a = a.saturating_sub(1);
            if *a == 0 {
                if let Some(f) = self.log {
                    unsafe { f(None) };
                }
            }
            if !self.m.is_null() {
                unsafe { FreeLibrary(self.m) };
            }
        }
    }
    pub struct WintunAdapter {
        lib: Arc<WintunLibrary>,
        h: Raw,
        luid: u64,
    }
    impl WintunAdapter {
        pub fn luid(&self) -> u64 {
            self.luid
        }
        pub fn start_session(self: &Arc<Self>, ring: u32) -> Result<Arc<WintunSession>> {
            let h = unsafe { (self.lib.start)(self.h, ring) };
            if h.is_null() {
                bail!("WintunStartSession 0x{:08X}", err_code());
            }
            let ev = unsafe { (self.lib.ev)(h) };
            Ok(Arc::new(WintunSession {
                ad: self.clone(),
                h,
                ev,
                recv_lock: Mutex::new(()),
                sl: Mutex::new(()),
                uw: AtomicU32::new(0),
                lu: AtomicU64::new(0),
            }))
        }
    }
    impl Drop for WintunAdapter {
        fn drop(&mut self) {
            if !self.h.is_null() {
                unsafe { (self.lib.close)(self.h) };
            }
        }
    }
    struct UdpGuard<'a>(&'a AtomicU32);
    impl Drop for UdpGuard<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Release);
        }
    }
    pub struct WintunSession {
        ad: Arc<WintunAdapter>,
        h: Raw,
        ev: HANDLE,
        recv_lock: Mutex<()>,
        sl: Mutex<()>,
        uw: AtomicU32,
        lu: AtomicU64,
    }
    impl WintunSession {
        pub fn read_wait_event(&self) -> HANDLE {
            self.ev
        }
        #[inline]
        pub fn mark_udp_active(&self) {
            self.lu.store(stack_mono_ms(), Relaxed);
        }
        #[inline]
        pub fn is_udp_active(&self) -> bool {
            let l = self.lu.load(Relaxed);
            l != 0 && stack_mono_ms().saturating_sub(l) <= 200
        }
        pub fn try_receive_into(&self, buf: &mut Vec<u8>) -> Result<bool> {
            let (_g, mut sz, lib) = (self.recv_lock.lock(), 0u32, &self.ad.lib);
            let p = unsafe { (lib.recv)(self.h, &mut sz) };
            if p.is_null() {
                let e = err_code();
                return if e == 259 {
                    Ok(false)
                } else {
                    bail!("ReceivePacket 0x{e:08X}")
                };
            }
            buf.clear();
            buf.extend_from_slice(unsafe { rp(p, sz as usize) });
            unsafe { (lib.rel)(self.h, p) };
            Ok(true)
        }
        fn alloc_send<R>(
            &self,
            n: usize,
            f: impl FnOnce(&mut [u8]) -> R,
        ) -> Result<Option<R>, u32> {
            let (_g, lib) = (self.sl.lock(), &self.ad.lib);
            let p = unsafe { (lib.alloc)(self.h, n as u32) };
            if p.is_null() {
                let e = err_code();
                return if e == 111 { Ok(None) } else { Err(e) };
            }
            let r = f(unsafe { rpm(p, n) });
            unsafe { (lib.send)(self.h, p) };
            Ok(Some(r))
        }
        fn send_inner(&self, d: &[u8], udp: bool) -> Result<()> {
            if d.is_empty() || d.len() > u32::MAX as usize {
                return Ok(());
            }
            let _wg = udp.then(|| {
                self.uw.fetch_add(1, AcqRel);
                UdpGuard(&self.uw)
            });
            self.alloc_send(d.len(), |b| b.copy_from_slice(d))
                .map_err(|e| anyhow!("AllocateSendPacket 0x{e:08X}"))?;
            Ok(())
        }
        pub fn send_packet(&self, d: &[u8]) -> Result<()> {
            self.send_inner(d, false)
        }
        pub fn send_udp_packet(&self, d: &[u8]) -> Result<()> {
            self.send_inner(d, true)
        }
        pub fn transmit_in_place<R, F: FnOnce(&mut [u8]) -> R>(
            &self,
            n: usize,
            sc: &mut Vec<u8>,
            f: F,
        ) -> R {
            let mut f = Some(f);
            if n > 0 && n <= u32::MAX as usize {
                if self.uw.load(Acquire) > 0 {
                    for _ in 0..16 {
                        spin_loop();
                        if self.uw.load(Relaxed) == 0 {
                            break;
                        }
                    }
                    if self.uw.load(Acquire) > 0 {
                        yield_now();
                    }
                }
                match self.alloc_send(n, |d| (f.take().unwrap())(d)) {
                    Ok(Some(r)) => return r,
                    Ok(None) => {}
                    Err(e) => {
                        let (now, prev) = (stack_mono_ms(), LAST_TX_ERR_MS.load(Relaxed));
                        if now.saturating_sub(prev) >= 5_000
                            && LAST_TX_ERR_MS
                                .compare_exchange(prev, now, Relaxed, Relaxed)
                                .is_ok()
                        {
                            klog_warn!("[TUN] AllocateSend({n}) 0x{e:08X}");
                        }
                    }
                }
            }
            if sc.len() < n {
                sc.resize(n, 0);
            }
            (f.unwrap())(&mut sc[..n])
        }
    }
    impl Drop for WintunSession {
        fn drop(&mut self) {
            if !self.h.is_null() {
                unsafe { (self.ad.lib.end)(self.h) };
            }
        }
    }
}
#[cfg(windows)]
pub use win::{WintunAdapter, WintunLibrary, WintunSession};
