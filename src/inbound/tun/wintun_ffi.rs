#[cfg(windows)]
use anyhow::Context;
use {
    anyhow::{bail, Result},
    md5::{Digest as _, Md5},
    std::path::{Path, PathBuf},
    uuid::Uuid,
};
pub const WINTUN_VERSION: &str = "0.14.1";
pub const WINTUN_ZIP_URL: &str = "https://www.wintun.net/builds/wintun-0.14.1.zip";
pub const WINTUN_ZIP_SHA256: &str =
    "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";
pub const WINTUN_AMD64_SHA256: &str =
    "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
pub const WINTUN_ARM64_SHA256: &str =
    "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80";
fn md5_wt(n: &str) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(b"wintun");
    h.update(n);
    h.finalize().into()
}
pub fn compute_deterministic_wintun_guid(name: &str) -> Uuid {
    Uuid::from_bytes_le(md5_wt(name))
}
fn is_non_empty_file(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.len() > 0)
}
pub fn verify_wintun_dll_sha256(path: &Path, expected_sha256: &str) -> Result<()> {
    let bytes = std::fs::read(path).map_err(|e| anyhow::anyhow!("read {}: {e}", path.display()))?;
    if bytes.is_empty() {
        bail!("wintun.dll at {} is empty", path.display());
    }
    let got = hex::encode(crate::common::sha256_bytes(&bytes));
    if !got.eq_ignore_ascii_case(expected_sha256) {
        bail!(
            "wintun.dll SHA-256 mismatch at {}: expected {expected_sha256}, got {got}",
            path.display()
        );
    }
    Ok(())
}
fn expected_host_wintun_sha256() -> Result<&'static str> {
    #[cfg(target_arch = "x86_64")]
    return Ok(WINTUN_AMD64_SHA256);
    #[cfg(target_arch = "aarch64")]
    return Ok(WINTUN_ARM64_SHA256);
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    bail!(
        "wintun needs x86_64 or aarch64 ({})",
        std::env::consts::ARCH
    );
}
#[cfg(windows)]
fn system_root() -> PathBuf {
    std::env::var_os("SYSTEMROOT")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}
#[cfg(windows)]
fn wintun_arch_spec() -> Result<(&'static str, &'static str)> {
    #[cfg(target_arch = "x86_64")]
    return Ok(("amd64", WINTUN_AMD64_SHA256));
    #[cfg(target_arch = "aarch64")]
    return Ok(("arm64", WINTUN_ARM64_SHA256));
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    bail!(
        "wintun needs x86_64 or aarch64 ({})",
        std::env::consts::ARCH
    );
}
pub fn find_existing_wintun_dll_with_sha256(
    workdir: &Path,
    expected_sha256: &str,
) -> Option<PathBuf> {
    let check = |cand: PathBuf| -> Option<PathBuf> {
        if !is_non_empty_file(&cand) {
            return None;
        }
        match verify_wintun_dll_sha256(&cand, expected_sha256) {
            Ok(()) => Some(cand),
            Err(e) => {
                crate::klog_warn!("[TUN] Ignoring unverified wintun.dll: {e:#}");
                None
            }
        }
    };
    let wd_dll = crate::common::absolutize_path(workdir).join("wintun.dll");
    if let Some(ok) = check(wd_dll) {
        return Some(ok);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if let Some(ok) = check(dir.join("wintun.dll")) {
                return Some(ok);
            }
        }
    }
    #[cfg(windows)]
    {
        let sys_dll = system_root().join("System32").join("wintun.dll");
        if let Some(ok) = check(sys_dll) {
            return Some(ok);
        }
    }
    None
}
pub fn find_existing_wintun_dll(workdir: &Path) -> Option<PathBuf> {
    let expected = expected_host_wintun_sha256().ok()?;
    find_existing_wintun_dll_with_sha256(workdir, expected)
}
#[cfg(windows)]
pub async fn install_wintun_dll_from_zip_bytes(
    workdir: &Path,
    zip_bytes: &[u8],
    arch: &str,
    expected_zip_sha256: &str,
    expected_dll_sha256: &str,
) -> Result<PathBuf> {
    use {
        std::sync::atomic::{AtomicU64, Ordering},
        tokio::process::Command,
    };
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let got_zip = hex::encode(crate::common::sha256_bytes(zip_bytes));
    if !got_zip.eq_ignore_ascii_case(expected_zip_sha256) {
        bail!("wintun zip SHA-256 mismatch: expected {expected_zip_sha256}, got {got_zip}");
    }
    let abs = crate::common::absolutize_path(workdir);
    std::fs::create_dir_all(&abs).with_context(|| format!("create {}", abs.display()))?;
    let tmp_dir = abs.join(format!(
        ".wintun-tmp-{}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&tmp_dir).with_context(|| format!("create {}", tmp_dir.display()))?;
    let _guard = TempDirGuard(tmp_dir.clone());
    let zip_path = tmp_dir.join("wintun.zip");
    std::fs::write(&zip_path, zip_bytes)
        .with_context(|| format!("write {}", zip_path.display()))?;
    let entry = format!("wintun/bin/{arch}/wintun.dll");
    let tar_exe = system_root().join("System32").join("tar.exe");
    let out = Command::new(&tar_exe)
        .arg("-xf")
        .arg(&zip_path)
        .arg("-C")
        .arg(&tmp_dir)
        .arg(&entry)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .await
        .with_context(|| format!("run {}", tar_exe.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "tar extract {entry} failed (status {}): {}",
            out.status,
            stderr.trim()
        );
    }
    let extracted = tmp_dir
        .join("wintun")
        .join("bin")
        .join(arch)
        .join("wintun.dll");
    let dll = std::fs::read(&extracted).with_context(|| format!("read {}", extracted.display()))?;
    let got_dll = hex::encode(crate::common::sha256_bytes(&dll));
    if !got_dll.eq_ignore_ascii_case(expected_dll_sha256) {
        bail!("wintun.dll SHA-256 mismatch: expected {expected_dll_sha256}, got {got_dll}");
    }
    let dst = abs.join("wintun.dll");
    if let Err(e) = crate::common::write_bytes_atomic(&dst, &dll) {
        let already_ok = std::fs::read(&dst).is_ok_and(|b| {
            hex::encode(crate::common::sha256_bytes(&b)).eq_ignore_ascii_case(expected_dll_sha256)
        });
        if !already_ok {
            return Err(e).with_context(|| format!("install {}", dst.display()));
        }
    }
    Ok(dst)
}
#[cfg(windows)]
pub async fn ensure_wintun_dll(
    workdir: &Path,
    dns: &std::sync::Arc<crate::dns::DnsResolver>,
) -> Result<PathBuf> {
    let (arch, expected_dll_sha256) = wintun_arch_spec()?;
    if let Some(found) = find_existing_wintun_dll(workdir) {
        return Ok(found);
    }
    let abs = crate::common::absolutize_path(workdir);
    let dst = abs.join("wintun.dll");
    crate::klog_info!(
        "[TUN] wintun.dll not found locally; downloading Wintun {WINTUN_VERSION} ({arch}) from {WINTUN_ZIP_URL}"
    );
    let dl_res: Result<PathBuf> = async {
        let zip = crate::provider::fetch_url_bytes(
            WINTUN_ZIP_URL,
            dns,
            std::time::Duration::from_secs(30),
        )
        .await
        .with_context(|| format!("download {WINTUN_ZIP_URL}"))?;
        install_wintun_dll_from_zip_bytes(
            workdir,
            &zip,
            arch,
            WINTUN_ZIP_SHA256,
            expected_dll_sha256,
        )
        .await
    }
    .await;
    match dl_res {
        Ok(path) => {
            crate::klog_info!(
                "[TUN] Verified and installed Wintun {WINTUN_VERSION} ({arch}) to {}",
                path.display()
            );
            Ok(path)
        }
        Err(e) => bail!(
            "wintun.dll not found in {}, executable dir, or system PATH, and auto-download from {WINTUN_ZIP_URL} failed ({e:#}). Download Wintun {WINTUN_VERSION} manually and place wintun/bin/{arch}/wintun.dll at {}",
            abs.display(),
            dst.display()
        ),
    }
}
#[cfg(not(windows))]
pub async fn ensure_wintun_dll(
    _workdir: &Path,
    _dns: &std::sync::Arc<crate::dns::DnsResolver>,
) -> Result<PathBuf> {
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
            let abs = crate::common::absolutize_path(dll);
            let (_, expected_sha256) = wintun_arch_spec()?;
            verify_wintun_dll_sha256(&abs, expected_sha256)?;
            let w = wide(abs);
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
