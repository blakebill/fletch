use anyhow::{bail, Context, Result};
use md5::{Digest as _, Md5};
use sha2::Sha256;
use std::path::Path;
use uuid::Uuid;

pub const EMBEDDED_WINTUN_AMD64_DLL: &[u8] = include_bytes!("../../../assets/wintun_amd64.dll");

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinGuid { pub data1: u32, pub data2: u16, pub data3: u16, pub data4: [u8; 8] }

impl WinGuid {
    pub fn from_md5_bytes(h: [u8; 16]) -> Self {
        Self {
            data1: u32::from_le_bytes(h[0..4].try_into().unwrap()),
            data2: u16::from_le_bytes(h[4..6].try_into().unwrap()),
            data3: u16::from_le_bytes(h[6..8].try_into().unwrap()),
            data4: h[8..16].try_into().unwrap(),
        }
    }
}

fn md5_wintun_digest(device_name: &str) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(b"wintun");
    h.update(device_name.as_bytes());
    h.finalize().into()
}

pub fn compute_deterministic_wintun_guid(device_name: &str) -> Uuid { Uuid::from_bytes_le(md5_wintun_digest(device_name)) }
pub fn compute_deterministic_wintun_win_guid(device_name: &str) -> WinGuid { WinGuid::from_md5_bytes(md5_wintun_digest(device_name)) }

pub fn ensure_extracted_wintun_dll(workdir: &Path) -> Result<std::path::PathBuf> {
    if !cfg!(target_arch = "x86_64") {
        bail!("embedded wintun_amd64.dll is only supported on x86_64 Windows (current arch: {})", std::env::consts::ARCH);
    }
    let abs = crate::common::absolutize_path(workdir);
    std::fs::create_dir_all(&abs).with_context(|| format!("failed to create workdir {}", abs.display()))?;
    let dst = abs.join("wintun.dll");
    let expected = Sha256::digest(EMBEDDED_WINTUN_AMD64_DLL);
    let matches_hash = |p: &Path| std::fs::read(p).map(|b| Sha256::digest(&b) == expected).unwrap_or(false);
    if !matches_hash(&dst) {
        if let Err(err) = crate::common::write_bytes_atomic(&dst, EMBEDDED_WINTUN_AMD64_DLL) {
            if !matches_hash(&dst) {
                return Err(err).context(format!(
                    "failed to install verified wintun.dll at {} (existing file missing or SHA-256 mismatch)",
                    dst.display()
                ));
            }
        }
    }
    Ok(dst)
}

#[cfg(windows)]
mod win {
    use super::*;
    use anyhow::anyhow;
    use parking_lot::Mutex;
    use std::{
        ffi::c_void, os::windows::ffi::OsStrExt,
        sync::{atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering}, Arc, OnceLock},
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Foundation::{FreeLibrary, GetLastError, HANDLE, HMODULE},
        System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH},
    };

    static LAST_WINTUN_LOG: Mutex<String> = Mutex::new(String::new());
    static ACTIVE_WINTUN_LIBS: AtomicUsize = AtomicUsize::new(0);
    static LAST_TX_ERR_LOG_MS: AtomicU64 = AtomicU64::new(0);

    type WintunAdapterHandle = *mut c_void;
    type WintunSessionHandle = *mut c_void;
    type WintunLoggerCallback = unsafe extern "system" fn(i32, u64, *const u16);

    unsafe extern "system" fn wintun_logger_cb(level: i32, _ts: u64, msg: *const u16) {
        if msg.is_null() || level < 1 { return; }
        let mut len = 0usize;
        while len < 1024 && *msg.add(len) != 0 { len += 1; }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(msg, len));
        let trimmed = text.trim();
        if trimmed.is_empty() { return; }
        if let Some(mut g) = LAST_WINTUN_LOG.try_lock() { g.clear(); g.push_str(trimmed); }
        if level >= 2 { crate::klog_warn!("[wintun] {trimmed}"); } else { crate::klog_info!("[wintun] {trimmed}"); }
    }

    macro_rules! wintun_symbols {
        (req: [$($f:ident : $sym:literal => $sig:ty),* $(,)?], opt: [$($of:ident : $osym:literal => $osig:ty),* $(,)?]) => {
            pub struct WintunLibrary { module: HMODULE, $($f: $sig,)* $($of: Option<$osig>,)* }
            impl WintunLibrary {
                fn bind_all(module: HMODULE) -> Result<Self> {
                    $(let $f: $sig = match unsafe { GetProcAddress(module, concat!($sym, "\0").as_ptr()) } {
                        Some(p) => unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $sig>(p) },
                        None => { unsafe { FreeLibrary(module) }; bail!("wintun.dll missing symbol {}", $sym); }
                    };)*
                    $(let $of: Option<$osig> = unsafe { GetProcAddress(module, concat!($osym, "\0").as_ptr()) }
                        .map(|p| unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $osig>(p) });)*
                    Ok(Self { module, $($f,)* $($of,)* })
                }
            }
        };
    }

    wintun_symbols! {
        req: [
            create_adapter: "WintunCreateAdapter" => unsafe extern "system" fn(*const u16, *const u16, *const WinGuid) -> WintunAdapterHandle,
            open_adapter: "WintunOpenAdapter" => unsafe extern "system" fn(*const u16) -> WintunAdapterHandle,
            close_adapter: "WintunCloseAdapter" => unsafe extern "system" fn(WintunAdapterHandle),
            get_adapter_luid: "WintunGetAdapterLUID" => unsafe extern "system" fn(WintunAdapterHandle, *mut u64),
            start_session: "WintunStartSession" => unsafe extern "system" fn(WintunAdapterHandle, u32) -> WintunSessionHandle,
            end_session: "WintunEndSession" => unsafe extern "system" fn(WintunSessionHandle),
            get_read_wait_event: "WintunGetReadWaitEvent" => unsafe extern "system" fn(WintunSessionHandle) -> HANDLE,
            receive_packet: "WintunReceivePacket" => unsafe extern "system" fn(WintunSessionHandle, *mut u32) -> *const u8,
            release_receive_packet: "WintunReleaseReceivePacket" => unsafe extern "system" fn(WintunSessionHandle, *const u8),
            allocate_send_packet: "WintunAllocateSendPacket" => unsafe extern "system" fn(WintunSessionHandle, u32) -> *mut u8,
            send_packet: "WintunSendPacket" => unsafe extern "system" fn(WintunSessionHandle, *const u8),
        ],
        opt: [set_logger: "WintunSetLogger" => unsafe extern "system" fn(Option<WintunLoggerCallback>)]
    }

    unsafe impl Send for WintunLibrary {}
    unsafe impl Sync for WintunLibrary {}

    impl WintunLibrary {
        pub fn load(dll_path: &Path) -> Result<Arc<Self>> {
            let abs = crate::common::absolutize_path(dll_path);
            let wide: Vec<u16> = abs.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
            let module = unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH) };
            if module.is_null() { bail!("LoadLibraryExW({}) failed with Win32 error 0x{:08X}", abs.display(), unsafe { GetLastError() }); }
            let lib = Self::bind_all(module)?;
            ACTIVE_WINTUN_LIBS.fetch_add(1, Ordering::AcqRel);
            if let Some(f) = lib.set_logger { unsafe { f(Some(wintun_logger_cb)) }; }
            Ok(Arc::new(lib))
        }

        pub fn create_or_open_adapter(self: &Arc<Self>, name: &str, tunnel_type: &str) -> Result<WintunAdapter> {
            let (name_w, type_w) = (to_wide_null(name), to_wide_null(tunnel_type));
            let guid = compute_deterministic_wintun_win_guid(name);
            if let Some(mut g) = LAST_WINTUN_LOG.try_lock() { g.clear(); }
            let (mut e_create, mut e_open, mut e_fb, mut handle) = (0u32, 0u32, 0u32, std::ptr::null_mut());
            for attempt in 0..3u32 {
                handle = unsafe { (self.create_adapter)(name_w.as_ptr(), type_w.as_ptr(), &guid) };
                if !handle.is_null() { break; }
                e_create = unsafe { GetLastError() };
                handle = unsafe { (self.open_adapter)(name_w.as_ptr()) };
                if !handle.is_null() { break; }
                e_open = unsafe { GetLastError() };
                if e_create == 5 { break; }
                handle = unsafe { (self.create_adapter)(name_w.as_ptr(), type_w.as_ptr(), std::ptr::null()) };
                if !handle.is_null() {
                    crate::klog_warn!("[TUN] WintunCreateAdapter('{name}') deterministic GUID failed (0x{e_create:08X}); recovered using fresh OS-allocated GUID");
                    break;
                }
                e_fb = unsafe { GetLastError() };
                if attempt < 2 { std::thread::sleep(Duration::from_millis(350 * (attempt as u64 + 1))); }
            }
            if handle.is_null() {
                let d = LAST_WINTUN_LOG.try_lock().map(|g| g.clone()).unwrap_or_default();
                let suf = if d.is_empty() { String::new() } else { format!(" [{d}]") };
                return Err(anyhow!("WintunCreateAdapter('{name}') failed (0x{e_create:08X}), WintunOpenAdapter failed (0x{e_open:08X}), fresh-GUID fallback failed (0x{e_fb:08X}){suf}"));
            }
            let mut luid = 0u64;
            unsafe { (self.get_adapter_luid)(handle, &mut luid) };
            Ok(WintunAdapter { lib: self.clone(), handle, luid })
        }
    }

    impl Drop for WintunLibrary {
        fn drop(&mut self) {
            if ACTIVE_WINTUN_LIBS.fetch_sub(1, Ordering::AcqRel) == 1 {
                if let Some(f) = self.set_logger { unsafe { f(None) }; }
            }
            if !self.module.is_null() { unsafe { FreeLibrary(self.module) }; }
        }
    }

    pub struct WintunAdapter { lib: Arc<WintunLibrary>, handle: WintunAdapterHandle, luid: u64 }
    unsafe impl Send for WintunAdapter {}
    unsafe impl Sync for WintunAdapter {}

    impl WintunAdapter {
        pub fn luid(&self) -> u64 { self.luid }
        pub fn start_session(self: &Arc<Self>, ring_capacity: u32) -> Result<Arc<WintunSession>> {
            let session = unsafe { (self.lib.start_session)(self.handle, ring_capacity) };
            if session.is_null() { bail!("WintunStartSession failed with Win32 error 0x{:08X}", unsafe { GetLastError() }); }
            let read_event = unsafe { (self.lib.get_read_wait_event)(session) };
            Ok(Arc::new(WintunSession {
                adapter: self.clone(), handle: session, read_event, send_lock: Mutex::new(()),
                udp_waiting: AtomicU32::new(0), last_udp_ms: AtomicU64::new(0),
            }))
        }
    }

    impl Drop for WintunAdapter {
        fn drop(&mut self) { if !self.handle.is_null() { unsafe { (self.lib.close_adapter)(self.handle) }; } }
    }

    #[inline]
    fn mono_millis_now() -> u64 {
        static EPOCH: OnceLock<Instant> = OnceLock::new();
        EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
    }

    struct UdpWaitGuard<'a>(&'a AtomicU32);
    impl Drop for UdpWaitGuard<'_> { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::Release); } }

    pub struct WintunSession {
        adapter: Arc<WintunAdapter>, handle: WintunSessionHandle, read_event: HANDLE,
        send_lock: Mutex<()>, udp_waiting: AtomicU32, last_udp_ms: AtomicU64,
    }
    unsafe impl Send for WintunSession {}
    unsafe impl Sync for WintunSession {}

    impl WintunSession {
        pub fn read_wait_event(&self) -> HANDLE { self.read_event }
        #[inline]
        pub fn mark_udp_active(&self) { self.last_udp_ms.store(mono_millis_now(), Ordering::Relaxed); }
        #[inline]
        pub fn is_udp_active(&self) -> bool {
            let last = self.last_udp_ms.load(Ordering::Relaxed);
            last != 0 && mono_millis_now().saturating_sub(last) <= 200
        }
        #[inline]
        pub fn has_udp_waiting(&self) -> bool { self.udp_waiting.load(Ordering::Acquire) > 0 }

        pub fn try_receive_into(&self, buf: &mut Vec<u8>) -> Result<bool> {
            let mut size = 0u32;
            let ptr = unsafe { (self.adapter.lib.receive_packet)(self.handle, &mut size) };
            if ptr.is_null() {
                let err = unsafe { GetLastError() };
                if err == 259 { return Ok(false); }
                bail!("WintunReceivePacket failed with Win32 error 0x{err:08X}");
            }
            buf.clear();
            buf.extend_from_slice(unsafe { std::slice::from_raw_parts(ptr, size as usize) });
            unsafe { (self.adapter.lib.release_receive_packet)(self.handle, ptr) };
            Ok(true)
        }

        fn send_locked(&self, data: &[u8]) -> Result<()> {
            let _g = self.send_lock.lock();
            let ptr = unsafe { (self.adapter.lib.allocate_send_packet)(self.handle, data.len() as u32) };
            if ptr.is_null() {
                let err = unsafe { GetLastError() };
                if err == 111 { return Ok(()); }
                bail!("WintunAllocateSendPacket failed with Win32 error 0x{err:08X}");
            }
            unsafe {
                std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
                (self.adapter.lib.send_packet)(self.handle, ptr);
            }
            Ok(())
        }

        pub fn send_packet(&self, data: &[u8]) -> Result<()> {
            if data.is_empty() || data.len() > u32::MAX as usize { return Ok(()); }
            self.send_locked(data)
        }

        pub fn send_udp_packet(&self, data: &[u8]) -> Result<()> {
            if data.is_empty() || data.len() > u32::MAX as usize { return Ok(()); }
            self.udp_waiting.fetch_add(1, Ordering::AcqRel);
            let _wg = UdpWaitGuard(&self.udp_waiting);
            self.send_locked(data)
        }

        pub fn transmit_in_place<R, F: FnOnce(&mut [u8]) -> R>(&self, len: usize, scratch: &mut Vec<u8>, f: F) -> R {
            if len > 0 && len <= u32::MAX as usize {
                if self.udp_waiting.load(Ordering::Acquire) > 0 {
                    for _ in 0..16 {
                        std::hint::spin_loop();
                        if self.udp_waiting.load(Ordering::Relaxed) == 0 { break; }
                    }
                    if self.udp_waiting.load(Ordering::Acquire) > 0 { std::thread::yield_now(); }
                }
                let _g = self.send_lock.lock();
                let ptr = unsafe { (self.adapter.lib.allocate_send_packet)(self.handle, len as u32) };
                if !ptr.is_null() {
                    let r = f(unsafe { std::slice::from_raw_parts_mut(ptr, len) });
                    unsafe { (self.adapter.lib.send_packet)(self.handle, ptr) };
                    return r;
                }
                let err = unsafe { GetLastError() };
                if err != 111 {
                    let (now, prev) = (mono_millis_now(), LAST_TX_ERR_LOG_MS.load(Ordering::Relaxed));
                    if now.saturating_sub(prev) >= 5_000
                        && LAST_TX_ERR_LOG_MS.compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
                    {
                        crate::klog_warn!("[TUN] WintunAllocateSendPacket(len={len}) failed with Win32 error 0x{err:08X}");
                    }
                }
            }
            if scratch.len() < len { scratch.resize(len, 0); }
            f(&mut scratch[..len])
        }

        pub fn send_packets_batch(
            &self, pkts: &mut std::collections::VecDeque<Vec<u8>>, recycle: &mut Vec<Vec<u8>>, max_recycle: usize,
        ) {
            if pkts.is_empty() { return; }
            let _g = self.send_lock.lock();
            let mut full = false;
            while let Some(mut data) = pkts.pop_front() {
                if !full && !data.is_empty() && data.len() <= u32::MAX as usize {
                    let ptr = unsafe { (self.adapter.lib.allocate_send_packet)(self.handle, data.len() as u32) };
                    if ptr.is_null() { if unsafe { GetLastError() } == 111 { full = true; } } else {
                        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len()); (self.adapter.lib.send_packet)(self.handle, ptr); }
                    }
                }
                if recycle.len() < max_recycle && data.capacity() <= 16_384 { data.clear(); recycle.push(data); }
            }
        }
    }

    impl Drop for WintunSession {
        fn drop(&mut self) { if !self.handle.is_null() { unsafe { (self.adapter.lib.end_session)(self.handle) }; } }
    }
    fn to_wide_null(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }
}

#[cfg(windows)] pub use win::{WintunAdapter, WintunLibrary, WintunSession};
