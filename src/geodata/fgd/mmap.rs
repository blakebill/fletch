use anyhow::{anyhow, bail, Result};
use std::fs::File;
use std::{path::Path, sync::Arc};

pub(crate) fn drain_arc<T>(arc: Arc<T>) {
    for _ in 0..500 {
        if Arc::strong_count(&arc) == 1 {
            break;
        }
        std::thread::yield_now();
    }
    drop(arc);
}

pub(super) fn open_nonempty_file(path: &Path) -> Result<(File, usize)> {
    let file = File::open(path)?;
    let len = usize::try_from(file.metadata()?.len()).map_err(|_| anyhow!("file too large"))?;
    if len == 0 {
        bail!("cannot mmap empty file {}", path.display());
    }
    Ok((file, len))
}
#[cfg(windows)]
mod win_mmap {
    use super::open_nonempty_file;
    use anyhow::{bail, Result};
    use std::{ffi::c_void as Cv, fs::File, os::windows::io::AsRawHandle, path::Path, ptr, slice};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE as H};
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileMappingW(h: H, a: *const Cv, p: u32, hi: u32, lo: u32, n: *const u16) -> H;
        fn MapViewOfFile(h: H, access: u32, hi: u32, lo: u32, bytes: usize) -> *mut Cv;
        fn UnmapViewOfFile(base: *const Cv) -> i32;
    }
    pub struct WinMmap {
        _file: File,
        mapping: H,
        ptr: *const u8,
        len: usize,
    }
    unsafe impl Send for WinMmap {}
    unsafe impl Sync for WinMmap {}
    impl WinMmap {
        pub fn open(path: &Path) -> Result<Self> {
            let (file, len) = open_nonempty_file(path)?;
            unsafe {
                let m = CreateFileMappingW(
                    file.as_raw_handle() as H,
                    ptr::null(),
                    2,
                    0,
                    0,
                    ptr::null(),
                );
                if m.is_null() {
                    bail!("CreateFileMappingW: {}", std::io::Error::last_os_error());
                }
                let v = MapViewOfFile(m, 4, 0, 0, 0);
                if v.is_null() {
                    CloseHandle(m);
                    bail!("MapViewOfFile: {}", std::io::Error::last_os_error());
                }
                Ok(Self {
                    _file: file,
                    mapping: m,
                    ptr: v as *const u8,
                    len,
                })
            }
        }
        #[inline]
        pub fn as_slice(&self) -> &[u8] {
            unsafe { slice::from_raw_parts(self.ptr, self.len) }
        }
    }
    impl Drop for WinMmap {
        fn drop(&mut self) {
            unsafe {
                if !self.ptr.is_null() {
                    let _ = UnmapViewOfFile(self.ptr as *const Cv);
                }
                if !self.mapping.is_null() {
                    let _ = CloseHandle(self.mapping);
                }
            }
        }
    }
}
#[cfg(all(unix, target_pointer_width = "64"))]
mod unix_mmap {
    use super::open_nonempty_file;
    use anyhow::{bail, Result};
    use std::{ffi::c_void as Cv, fs::File, os::fd::AsRawFd, path::Path, ptr, slice};
    const PROT_READ: i32 = 1;
    const MAP_PRIVATE: i32 = 2;
    extern "C" {
        fn mmap(addr: *mut Cv, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut Cv;
        fn munmap(addr: *mut Cv, len: usize) -> i32;
    }
    pub struct UnixMmap {
        _file: File,
        ptr: *const u8,
        len: usize,
    }
    unsafe impl Send for UnixMmap {}
    unsafe impl Sync for UnixMmap {}
    impl UnixMmap {
        pub fn open(path: &Path) -> Result<Self> {
            let (file, len) = open_nonempty_file(path)?;
            let p = unsafe {
                mmap(
                    ptr::null_mut(),
                    len,
                    PROT_READ,
                    MAP_PRIVATE,
                    file.as_raw_fd(),
                    0,
                )
            };
            if p.is_null() || (p as isize) == -1 {
                bail!(
                    "mmap {}: {}",
                    path.display(),
                    std::io::Error::last_os_error()
                );
            }
            Ok(Self {
                _file: file,
                ptr: p as *const u8,
                len,
            })
        }
        #[inline]
        pub fn as_slice(&self) -> &[u8] {
            unsafe { slice::from_raw_parts(self.ptr, self.len) }
        }
    }
    impl Drop for UnixMmap {
        fn drop(&mut self) {
            unsafe {
                if !self.ptr.is_null() {
                    let _ = munmap(self.ptr as *mut Cv, self.len);
                }
            }
        }
    }
}
pub enum MmapBuf {
    #[cfg(windows)]
    Mmap(win_mmap::WinMmap),
    #[cfg(all(unix, target_pointer_width = "64"))]
    Mmap(unix_mmap::UnixMmap),
    Owned(Arc<[u8]>),
}
impl MmapBuf {
    pub fn open(path: &Path) -> Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self::Mmap(win_mmap::WinMmap::open(path)?))
        }
        #[cfg(all(unix, target_pointer_width = "64"))]
        {
            Ok(Self::Mmap(unix_mmap::UnixMmap::open(path)?))
        }
        #[cfg(not(any(windows, all(unix, target_pointer_width = "64"))))]
        {
            Ok(Self::Owned(Arc::from(std::fs::read(path)?)))
        }
    }
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        Self::Owned(Arc::from(bytes))
    }
    pub fn from_arc(bytes: Arc<[u8]>) -> Self {
        Self::Owned(bytes)
    }
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            #[cfg(any(windows, all(unix, target_pointer_width = "64")))]
            Self::Mmap(m) => m.as_slice(),
            Self::Owned(v) => v.as_ref(),
        }
    }
    pub fn is_mmap(&self) -> bool {
        #[cfg(any(windows, all(unix, target_pointer_width = "64")))]
        {
            matches!(self, Self::Mmap(_))
        }
        #[cfg(not(any(windows, all(unix, target_pointer_width = "64"))))]
        {
            false
        }
    }
}
impl AsRef<[u8]> for MmapBuf {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}
