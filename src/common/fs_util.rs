use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn write_bytes_atomic(path: &Path, content: &[u8]) -> std::io::Result<()> {
    if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) { std::fs::create_dir_all(p)?; }
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp_path = PathBuf::from(tmp);
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp_path)?;
        f.write_all(content)?;
        f.flush()?;
        drop(f);
        atomic_replace_file(&tmp_path, path)
    })();
    if res.is_err() { let _ = std::fs::remove_file(&tmp_path); }
    res
}

#[cfg(windows)]
pub fn atomic_replace_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    let wide = |p: &Path| -> Vec<u16> { p.as_os_str().encode_wide().chain(Some(0)).collect() };
    let (s, d) = (wide(src), wide(dst));
    let flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
    if unsafe { MoveFileExW(s.as_ptr(), d.as_ptr(), flags) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn atomic_replace_file(src: &Path, dst: &Path) -> std::io::Result<()> { std::fs::rename(src, dst) }

pub fn absolutize_path(path: &Path) -> PathBuf {
    let base = if path.as_os_str().is_empty() { Path::new(".") } else { path };
    let joined = if base.is_absolute() { base.to_path_buf() }
        else { std::env::current_dir().map_or_else(|_| base.to_path_buf(), |cwd| cwd.join(base)) };
    normalize_path_lexical(&joined)
}

pub fn normalize_path_lexical(path: &Path) -> PathBuf {
    let mut parts: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match parts.last() {
                Some(Component::Normal(_)) => { parts.pop(); }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                _ => parts.push(Component::ParentDir),
            },
            other => parts.push(other),
        }
    }
    let out: PathBuf = parts.into_iter().map(|c| c.as_os_str()).collect();
    if out.as_os_str().is_empty() { PathBuf::from(".") } else { out }
}
