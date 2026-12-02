use anyhow::{anyhow, bail, Context, Result};
use md5::{Digest as _, Md5};
use sha2::Sha256;
use std::path::Path;
use uuid::Uuid;

#[cfg(windows)]
use parking_lot::Mutex;
#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
#[cfg(windows)]
use std::sync::{Arc, OnceLock};
#[cfg(windows)]
use std::time::{Duration, Instant};
#[cfg(windows)]
use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, HANDLE, HMODULE};
#[cfg(windows)]
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH,
};

/// Embedded official Wintun amd64 driver/userland DLL (copied from verified sing-tun dependency).
pub const EMBEDDED_WINTUN_AMD64_DLL: &[u8] = include_bytes!("../../../assets/wintun_amd64.dll");

/// Raw Win32 GUID layout (`Data1` LE u32, `Data2` LE u16, `Data3` LE u16, `Data4` [u8; 8]).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl WinGuid {
    pub fn from_md5_bytes(hash: [u8; 16]) -> Self {
        Self {
            data1: u32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]]),
            data2: u16::from_le_bytes([hash[4], hash[5]]),
            data3: u16::from_le_bytes([hash[6], hash[7]]),
            data4: [
                hash[8], hash[9], hash[10], hash[11], hash[12], hash[13], hash[14], hash[15],
            ],
        }
    }
}

/// Computes the deterministic Wintun software device GUID matching `sing-tun`
/// (`generateGUIDByDeviceName`) and Dart's `TunAdapterService.ComputeDeterministicWintunGuid`:
/// `MD5("wintun" + deviceName)` interpreted in Windows `GUID` byte layout.
pub fn compute_deterministic_wintun_guid(device_name: &str) -> Uuid {
    let mut hasher = Md5::new();
    hasher.update(b"wintun");
    hasher.update(device_name.as_bytes());
    let digest: [u8; 16] = hasher.finalize().into();
    Uuid::from_bytes_le(digest)
}

pub fn compute_deterministic_wintun_win_guid(device_name: &str) -> WinGuid {
    let mut hasher = Md5::new();
    hasher.update(b"wintun");
    hasher.update(device_name.as_bytes());
    let digest: [u8; 16] = hasher.finalize().into();
    WinGuid::from_md5_bytes(digest)
}

/// Ensures `{workdir}/wintun.dll` exists and matches the embedded DLL's SHA-256 hash.
/// Returns a lexically normalized absolute path suitable for `LoadLibraryExW(..., LOAD_WITH_ALTERED_SEARCH_PATH)`.
pub fn ensure_extracted_wintun_dll(workdir: &Path) -> Result<std::path::PathBuf> {
    if !cfg!(target_arch = "x86_64") {
        bail!(
            "embedded wintun_amd64.dll is only supported on x86_64 Windows (current arch: {})",
            std::env::consts::ARCH
        );
    }
    let abs_workdir = crate::common::absolutize_path(workdir);
    std::fs::create_dir_all(&abs_workdir)
        .with_context(|| format!("failed to create workdir {}", abs_workdir.display()))?;
    let dst = abs_workdir.join("wintun.dll");
    let expected_hash = Sha256::digest(EMBEDDED_WINTUN_AMD64_DLL);

    let needs_write = match std::fs::read(&dst) {
        Ok(existing) => Sha256::digest(&existing) != expected_hash,
        Err(_) => true,
    };

    if needs_write {
        if let Err(err) = crate::common::write_bytes_atomic(&dst, EMBEDDED_WINTUN_AMD64_DLL) {
            // If another instance holds wintun.dll locked, ONLY allow reusing it if its
            // SHA-256 digest strictly matches the embedded DLL — never load an untrusted/corrupt DLL.
            let verified_existing = std::fs::read(&dst)
                .map(|existing| Sha256::digest(&existing) == expected_hash)
                .unwrap_or(false);
            if !verified_existing {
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
static LAST_WINTUN_LOG: Mutex<String> = Mutex::new(String::new());
#[cfg(windows)]
static ACTIVE_WINTUN_LIBS: AtomicUsize = AtomicUsize::new(0);
#[cfg(windows)]
static LAST_TX_ERR_LOG_MS: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
unsafe extern "system" fn wintun_logger_cb(level: i32, _timestamp: u64, message: *const u16) {
    if message.is_null() {
        return;
    }
    let mut len = 0usize;
    while len < 1024 && *message.add(len) != 0 {
        len += 1;
    }
    let text = String::from_utf16_lossy(std::slice::from_raw_parts(message, len));
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return;
    }
    // WINTUN_LOG_INFO = 0, WINTUN_LOG_WARN = 1, WINTUN_LOG_ERR = 2
    if level >= 1 {
        if let Some(mut guard) = LAST_WINTUN_LOG.try_lock() {
            guard.clear();
            guard.push_str(trimmed);
        }
        if level >= 2 {
            crate::klog_warn!("[wintun] {trimmed}");
        } else {
            crate::klog_info!("[wintun] {trimmed}");
        }
    }
}

#[cfg(windows)]
type WintunAdapterHandle = *mut c_void;
#[cfg(windows)]
type WintunSessionHandle = *mut c_void;

#[cfg(windows)]
type WintunLoggerCallback =
    unsafe extern "system" fn(level: i32, timestamp: u64, message: *const u16);
#[cfg(windows)]
type FnWintunSetLogger = unsafe extern "system" fn(new_logger: Option<WintunLoggerCallback>);
#[cfg(windows)]
type FnWintunCreateAdapter = unsafe extern "system" fn(
    name: *const u16,
    tunnel_type: *const u16,
    requested_guid: *const WinGuid,
) -> WintunAdapterHandle;
#[cfg(windows)]
type FnWintunOpenAdapter = unsafe extern "system" fn(name: *const u16) -> WintunAdapterHandle;
#[cfg(windows)]
type FnWintunCloseAdapter = unsafe extern "system" fn(adapter: WintunAdapterHandle);
#[cfg(windows)]
type FnWintunGetAdapterLuid =
    unsafe extern "system" fn(adapter: WintunAdapterHandle, luid: *mut u64);
#[cfg(windows)]
type FnWintunStartSession =
    unsafe extern "system" fn(adapter: WintunAdapterHandle, capacity: u32) -> WintunSessionHandle;
#[cfg(windows)]
type FnWintunEndSession = unsafe extern "system" fn(session: WintunSessionHandle);
#[cfg(windows)]
type FnWintunGetReadWaitEvent = unsafe extern "system" fn(session: WintunSessionHandle) -> HANDLE;
#[cfg(windows)]
type FnWintunReceivePacket =
    unsafe extern "system" fn(session: WintunSessionHandle, packet_size: *mut u32) -> *const u8;
#[cfg(windows)]
type FnWintunReleaseReceivePacket =
    unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);
#[cfg(windows)]
type FnWintunAllocateSendPacket =
    unsafe extern "system" fn(session: WintunSessionHandle, packet_size: u32) -> *mut u8;
#[cfg(windows)]
type FnWintunSendPacket =
    unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);

#[cfg(windows)]
pub struct WintunLibrary {
    module: HMODULE,
    set_logger: Option<FnWintunSetLogger>,
    create_adapter: FnWintunCreateAdapter,
    open_adapter: FnWintunOpenAdapter,
    close_adapter: FnWintunCloseAdapter,
    get_adapter_luid: FnWintunGetAdapterLuid,
    start_session: FnWintunStartSession,
    end_session: FnWintunEndSession,
    get_read_wait_event: FnWintunGetReadWaitEvent,
    receive_packet: FnWintunReceivePacket,
    release_receive_packet: FnWintunReleaseReceivePacket,
    allocate_send_packet: FnWintunAllocateSendPacket,
    send_packet: FnWintunSendPacket,
}

#[cfg(windows)]
unsafe impl Send for WintunLibrary {}
#[cfg(windows)]
unsafe impl Sync for WintunLibrary {}

#[cfg(windows)]
impl WintunLibrary {
    pub fn load(dll_path: &Path) -> Result<Arc<Self>> {
        let abs_path = crate::common::absolutize_path(dll_path);
        let wide: Vec<u16> = abs_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let module = unsafe {
            LoadLibraryExW(
                wide.as_ptr(),
                std::ptr::null_mut(),
                LOAD_WITH_ALTERED_SEARCH_PATH,
            )
        };
        if module.is_null() {
            let err = unsafe { GetLastError() };
            bail!(
                "LoadLibraryExW({}) failed with Win32 error 0x{err:08X}",
                abs_path.display()
            );
        }

        macro_rules! load_sym {
            ($name:literal, $ty:ty) => {{
                let ptr = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) };
                match ptr {
                    Some(f) => unsafe {
                        std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(f)
                    },
                    None => {
                        unsafe { FreeLibrary(module) };
                        bail!("wintun.dll missing symbol {}", $name);
                    }
                }
            }};
        }

        let create_adapter = load_sym!("WintunCreateAdapter", FnWintunCreateAdapter);
        let open_adapter = load_sym!("WintunOpenAdapter", FnWintunOpenAdapter);
        let close_adapter = load_sym!("WintunCloseAdapter", FnWintunCloseAdapter);
        let get_adapter_luid = load_sym!("WintunGetAdapterLUID", FnWintunGetAdapterLuid);
        let start_session = load_sym!("WintunStartSession", FnWintunStartSession);
        let end_session = load_sym!("WintunEndSession", FnWintunEndSession);
        let get_read_wait_event = load_sym!("WintunGetReadWaitEvent", FnWintunGetReadWaitEvent);
        let receive_packet = load_sym!("WintunReceivePacket", FnWintunReceivePacket);
        let release_receive_packet =
            load_sym!("WintunReleaseReceivePacket", FnWintunReleaseReceivePacket);
        let allocate_send_packet = load_sym!("WintunAllocateSendPacket", FnWintunAllocateSendPacket);
        let send_packet = load_sym!("WintunSendPacket", FnWintunSendPacket);

        let set_logger: Option<FnWintunSetLogger> =
            unsafe { GetProcAddress(module, b"WintunSetLogger\0".as_ptr()) }.map(|f| unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, FnWintunSetLogger>(f)
            });

        ACTIVE_WINTUN_LIBS.fetch_add(1, Ordering::AcqRel);
        if let Some(f) = set_logger {
            unsafe { f(Some(wintun_logger_cb)) };
        }

        Ok(Arc::new(Self {
            module,
            set_logger,
            create_adapter,
            open_adapter,
            close_adapter,
            get_adapter_luid,
            start_session,
            end_session,
            get_read_wait_event,
            receive_packet,
            release_receive_packet,
            allocate_send_packet,
            send_packet,
        }))
    }

    pub fn create_or_open_adapter(
        self: &Arc<Self>,
        name: &str,
        tunnel_type: &str,
    ) -> Result<WintunAdapter> {
        let name_w = to_wide_null(name);
        let type_w = to_wide_null(tunnel_type);
        let guid = compute_deterministic_wintun_win_guid(name);

        if let Some(mut guard) = LAST_WINTUN_LOG.try_lock() {
            guard.clear();
        }

        let mut last_create_err = 0u32;
        let mut last_open_err = 0u32;
        let mut last_fallback_err = 0u32;
        let mut handle: WintunAdapterHandle = std::ptr::null_mut();

        for attempt in 0..3u32 {
            // 1. Preferred path: deterministic GUID matching Dart's TunAdapterService
            handle = unsafe { (self.create_adapter)(name_w.as_ptr(), type_w.as_ptr(), &guid) };
            if !handle.is_null() {
                break;
            }
            last_create_err = unsafe { GetLastError() };

            // 2. Existing healthy adapter fallback
            handle = unsafe { (self.open_adapter)(name_w.as_ptr()) };
            if !handle.is_null() {
                break;
            }
            last_open_err = unsafe { GetLastError() };

            // Never spin on Access Denied (0x5)
            if last_create_err == 5 {
                break;
            }

            // 3. Self-heal fallback: if the deterministic PnP devnode is wedged in Windows
            // Pending-Delete / Need-Restart state (commonly returning 0x00000002), let Windows PnP
            // allocate a fresh, clean GUID (`requested_guid = NULL`) so TUN recovers without reboot.
            handle = unsafe {
                (self.create_adapter)(name_w.as_ptr(), type_w.as_ptr(), std::ptr::null())
            };
            if !handle.is_null() {
                crate::klog_warn!(
                    "[TUN] WintunCreateAdapter('{name}') deterministic GUID failed (0x{last_create_err:08X}); recovered using fresh OS-allocated GUID"
                );
                break;
            }
            last_fallback_err = unsafe { GetLastError() };

            if attempt < 2 {
                std::thread::sleep(Duration::from_millis(350 * (attempt as u64 + 1)));
            }
        }

        if handle.is_null() {
            let detail = LAST_WINTUN_LOG
                .try_lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            let detail_suffix = if detail.is_empty() {
                String::new()
            } else {
                format!(" [{detail}]")
            };
            return Err(anyhow!(
                "WintunCreateAdapter('{name}') failed (0x{last_create_err:08X}), WintunOpenAdapter failed (0x{last_open_err:08X}), fresh-GUID fallback failed (0x{last_fallback_err:08X}){detail_suffix}"
            ));
        }

        let mut luid = 0u64;
        unsafe { (self.get_adapter_luid)(handle, &mut luid) };
        Ok(WintunAdapter {
            lib: self.clone(),
            handle,
            luid,
        })
    }
}

#[cfg(windows)]
impl Drop for WintunLibrary {
    fn drop(&mut self) {
        let prev = ACTIVE_WINTUN_LIBS.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            if let Some(f) = self.set_logger {
                unsafe { f(None) };
            }
        }
        if !self.module.is_null() {
            unsafe {
                FreeLibrary(self.module);
            }
        }
    }
}

#[cfg(windows)]
pub struct WintunAdapter {
    lib: Arc<WintunLibrary>,
    handle: WintunAdapterHandle,
    luid: u64,
}

#[cfg(windows)]
unsafe impl Send for WintunAdapter {}
#[cfg(windows)]
unsafe impl Sync for WintunAdapter {}

#[cfg(windows)]
#[inline]
fn mono_millis_now() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

#[cfg(windows)]
struct UdpWaitGuard<'a>(&'a AtomicU32);

#[cfg(windows)]
impl Drop for UdpWaitGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

#[cfg(windows)]
impl WintunAdapter {
    pub fn luid(&self) -> u64 {
        self.luid
    }

    pub fn start_session(self: &Arc<Self>, ring_capacity: u32) -> Result<Arc<WintunSession>> {
        let session = unsafe { (self.lib.start_session)(self.handle, ring_capacity) };
        if session.is_null() {
            let err = unsafe { GetLastError() };
            bail!("WintunStartSession failed with Win32 error 0x{err:08X}");
        }
        let read_event = unsafe { (self.lib.get_read_wait_event)(session) };
        Ok(Arc::new(WintunSession {
            adapter: self.clone(),
            handle: session,
            read_event,
            send_lock: Mutex::new(()),
            udp_waiting: AtomicU32::new(0),
            last_udp_ms: AtomicU64::new(0),
        }))
    }
}

#[cfg(windows)]
impl Drop for WintunAdapter {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                (self.lib.close_adapter)(self.handle);
            }
        }
    }
}

#[cfg(windows)]
pub struct WintunSession {
    adapter: Arc<WintunAdapter>,
    handle: WintunSessionHandle,
    read_event: HANDLE,
    send_lock: Mutex<()>,
    udp_waiting: AtomicU32,
    last_udp_ms: AtomicU64,
}

#[cfg(windows)]
unsafe impl Send for WintunSession {}
#[cfg(windows)]
unsafe impl Sync for WintunSession {}

#[cfg(windows)]
impl WintunSession {
    pub fn read_wait_event(&self) -> HANDLE {
        self.read_event
    }

    #[inline]
    pub fn mark_udp_active(&self) {
        self.last_udp_ms.store(mono_millis_now(), Ordering::Relaxed);
    }

    #[inline]
    pub fn is_udp_active(&self) -> bool {
        let last = self.last_udp_ms.load(Ordering::Relaxed);
        last != 0 && mono_millis_now().saturating_sub(last) <= 200
    }

    #[inline]
    pub fn has_udp_waiting(&self) -> bool {
        self.udp_waiting.load(Ordering::Acquire) > 0
    }

    /// Attempts to receive a single L3 IP packet without blocking into a reusable caller buffer.
    /// Returns `Ok(true)` if a packet was copied into `buf`, or `Ok(false)` when the ring is empty.
    pub fn try_receive_into(&self, buf: &mut Vec<u8>) -> Result<bool> {
        let mut size = 0u32;
        let ptr = unsafe { (self.adapter.lib.receive_packet)(self.handle, &mut size) };
        if ptr.is_null() {
            let err = unsafe { GetLastError() };
            // ERROR_NO_MORE_ITEMS = 259
            if err == 259 {
                return Ok(false);
            }
            bail!("WintunReceivePacket failed with Win32 error 0x{err:08X}");
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, size as usize) };
        buf.clear();
        buf.extend_from_slice(slice);
        unsafe { (self.adapter.lib.release_receive_packet)(self.handle, ptr) };
        Ok(true)
    }

    /// Attempts to receive a single L3 IP packet without blocking. Returns `Ok(None)` when ring is empty.
    pub fn try_receive(&self) -> Result<Option<Vec<u8>>> {
        let mut pkt = Vec::new();
        if self.try_receive_into(&mut pkt)? {
            Ok(Some(pkt))
        } else {
            Ok(None)
        }
    }

    /// Allocates and injects a single L3 IP packet into the Wintun adapter (serialized across threads).
    pub fn send_packet(&self, data: &[u8]) -> Result<()> {
        if data.is_empty() || data.len() > u32::MAX as usize {
            return Ok(());
        }
        let _guard = self.send_lock.lock();
        let ptr = unsafe { (self.adapter.lib.allocate_send_packet)(self.handle, data.len() as u32) };
        if ptr.is_null() {
            let err = unsafe { GetLastError() };
            // ERROR_BUFFER_OVERFLOW (111) -> ring temporarily full, drop cleanly
            if err == 111 {
                return Ok(());
            }
            bail!("WintunAllocateSendPacket failed with Win32 error 0x{err:08X}");
        }
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
            (self.adapter.lib.send_packet)(self.handle, ptr);
        }
        Ok(())
    }

    /// Priority UDP/DNS TX path: signals `udp_waiting` before acquiring `send_lock` so concurrent
    /// bulk TCP shards briefly yield the ring lock instead of starving low-latency UDP replies.
    pub fn send_udp_packet(&self, data: &[u8]) -> Result<()> {
        if data.is_empty() || data.len() > u32::MAX as usize {
            return Ok(());
        }
        self.mark_udp_active();
        self.udp_waiting.fetch_add(1, Ordering::AcqRel);
        let _wait_guard = UdpWaitGuard(&self.udp_waiting);
        let _guard = self.send_lock.lock();
        let ptr = unsafe { (self.adapter.lib.allocate_send_packet)(self.handle, data.len() as u32) };
        if ptr.is_null() {
            let err = unsafe { GetLastError() };
            if err == 111 {
                return Ok(());
            }
            bail!("WintunAllocateSendPacket failed with Win32 error 0x{err:08X}");
        }
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
            (self.adapter.lib.send_packet)(self.handle, ptr);
        }
        Ok(())
    }

    /// Zero-copy direct TX: allocates a slot straight inside the Wintun ring buffer, invokes `f`
    /// to serialize the L3 packet directly into ring memory (eliminating intermediate `Vec<u8>`,
    /// zero-fill `memset`, and extra `memcpy`), and commits it immediately. Holds `send_lock` for
    /// a single packet only and yields briefly when `udp_waiting > 0` so UDP replies cut ahead.
    pub fn transmit_in_place<R, F>(&self, len: usize, scratch: &mut Vec<u8>, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        if len > 0 && len <= u32::MAX as usize {
            if self.udp_waiting.load(Ordering::Acquire) > 0 {
                for _ in 0..16 {
                    std::hint::spin_loop();
                    if self.udp_waiting.load(Ordering::Relaxed) == 0 {
                        break;
                    }
                }
                if self.udp_waiting.load(Ordering::Acquire) > 0 {
                    std::thread::yield_now();
                }
            }
            let _guard = self.send_lock.lock();
            let ptr =
                unsafe { (self.adapter.lib.allocate_send_packet)(self.handle, len as u32) };
            if !ptr.is_null() {
                let slice = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
                let r = f(slice);
                unsafe { (self.adapter.lib.send_packet)(self.handle, ptr) };
                return r;
            }
            let err = unsafe { GetLastError() };
            if err != 111 {
                let now_ms = mono_millis_now();
                let prev_ms = LAST_TX_ERR_LOG_MS.load(Ordering::Relaxed);
                if now_ms.saturating_sub(prev_ms) >= 5_000
                    && LAST_TX_ERR_LOG_MS
                        .compare_exchange(prev_ms, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                        .is_ok()
                {
                    crate::klog_warn!(
                        "[TUN] WintunAllocateSendPacket(len={len}) failed with Win32 error 0x{err:08X}"
                    );
                }
            }
        }
        // Ring temporarily full (ERROR_BUFFER_OVERFLOW) or invalid length: serialize into scratch & drop cleanly
        if scratch.len() < len {
            scratch.resize(len, 0);
        }
        f(&mut scratch[..len])
    }

    /// Injects an entire batch of L3 IP packets into Wintun under a single lock acquisition
    /// and returns drained buffers straight back into the caller's local recycle pool.
    pub fn send_packets_batch(
        &self,
        pkts: &mut std::collections::VecDeque<Vec<u8>>,
        recycle: &mut Vec<Vec<u8>>,
        max_recycle: usize,
    ) {
        if pkts.is_empty() {
            return;
        }
        let _guard = self.send_lock.lock();
        let mut ring_full = false;
        while let Some(mut data) = pkts.pop_front() {
            if !ring_full && !data.is_empty() && data.len() <= u32::MAX as usize {
                let ptr = unsafe {
                    (self.adapter.lib.allocate_send_packet)(self.handle, data.len() as u32)
                };
                if ptr.is_null() {
                    let err = unsafe { GetLastError() };
                    if err == 111 {
                        // ERROR_BUFFER_OVERFLOW -> drop rest of burst cleanly, still recycle bufs
                        ring_full = true;
                    }
                } else {
                    unsafe {
                        std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
                        (self.adapter.lib.send_packet)(self.handle, ptr);
                    }
                }
            }
            if recycle.len() < max_recycle && data.capacity() <= 16_384 {
                data.clear();
                recycle.push(data);
            }
        }
    }
}

#[cfg(windows)]
impl Drop for WintunSession {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                (self.adapter.lib.end_session)(self.handle);
            }
        }
    }
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
