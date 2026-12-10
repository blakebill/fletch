pub mod metadata;
pub mod process_win;
pub mod stream;
pub use metadata::{Metadata, Network, TargetAddr};
use std::{
    io::{self, Read},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};
pub use stream::{
    relay_bidirectional, relay_bidirectional_managed, AbortOnDropTcpStream, AsyncStream,
    ConnCounters, FirstByteObserveStream, PrefixedStream, StreamObserveHooks, TrackedStream,
    TrafficCounters,
};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) fn strip_rule_comment(line: &str) -> &str {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
        return "";
    }
    if t.split_once(',')
        .is_some_and(|(r, _)| r.trim().eq_ignore_ascii_case("DOMAIN-REGEX"))
    {
        return t;
    }
    t.as_bytes()
        .windows(2)
        .position(|w| w[1] == b'#' && w[0].is_ascii_whitespace())
        .map_or(t, |i| t[..i + 1].trim_end())
}
pub fn write_bytes_atomic(path: &Path, content: &[u8]) -> io::Result<()> {
    if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(p)?;
    }
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(
        ".tmp.{}.{}",
        std::process::id(),
        ATOMIC_TMP_SEQ.fetch_add(1, Relaxed)
    ));
    let tmp_path = PathBuf::from(tmp);
    let res = std::fs::write(&tmp_path, content).and_then(|_| atomic_replace_file(&tmp_path, path));
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    res
}
#[cfg(windows)]
pub fn atomic_replace_file(src: &Path, dst: &Path) -> io::Result<()> {
    use {
        std::os::windows::ffi::OsStrExt,
        windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        },
    };
    let w = |p: &Path| -> Vec<u16> { p.as_os_str().encode_wide().chain(Some(0)).collect() };
    let (s, d, fl) = (
        w(src),
        w(dst),
        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
    );
    if unsafe { MoveFileExW(s.as_ptr(), d.as_ptr(), fl) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
#[cfg(not(windows))]
pub fn atomic_replace_file(src: &Path, dst: &Path) -> io::Result<()> {
    std::fs::rename(src, dst)
}
pub fn absolutize_path(path: &Path) -> PathBuf {
    let base = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    let joined = if base.is_absolute() {
        base.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| base.to_path_buf(), |cwd| cwd.join(base))
    };
    normalize_path_lexical(&joined)
}
pub fn normalize_path_lexical(path: &Path) -> PathBuf {
    let mut parts: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match parts.last() {
                Some(Component::Normal(_)) => {
                    parts.pop();
                }
                Some(Component::RootDir) => {}
                _ => parts.push(Component::ParentDir),
            },
            other => parts.push(other),
        }
    }
    let out: PathBuf = parts.into_iter().map(|c| c.as_os_str()).collect();
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}
pub fn decode_zstd_frames<R: Read>(mut r: R, max_out: usize) -> anyhow::Result<Vec<u8>> {
    let (mut out, mut frames) = (Vec::new(), 0usize);
    loop {
        let (mut m, mut got) = ([0u8; 4], 0usize);
        while got < 4 {
            match r.read(&mut m[got..]) {
                Ok(0) if got == 0 => {
                    return if frames > 0 {
                        Ok(out)
                    } else {
                        anyhow::bail!("empty zstd")
                    }
                }
                Ok(0) => anyhow::bail!("truncated zstd frame header ({got} bytes)"),
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        if matches!(m[0], 0x50..=0x5F) && m[1..4] == [0x2A, 0x4D, 0x18] {
            let mut lb = [0u8; 4];
            r.read_exact(&mut lb)?;
            let skip = u32::from_le_bytes(lb) as u64;
            if io::copy(&mut (&mut r).take(skip), &mut io::sink())? != skip {
                anyhow::bail!("truncated zstd skippable frame (expected {skip}B)");
            }
        } else if m == [0x28, 0xB5, 0x2F, 0xFD] {
            let dec = ruzstd::decoding::StreamingDecoder::new(io::Cursor::new(m).chain(&mut r))
                .map_err(|e| anyhow::anyhow!("zstd decoder init failed: {e}"))?;
            let budget = max_out.saturating_add(1).saturating_sub(out.len()) as u64;
            dec.take(budget).read_to_end(&mut out)?;
            if out.len() > max_out {
                anyhow::bail!("zstd payload exceeds limit ({max_out}B)");
            }
        } else {
            anyhow::bail!("invalid zstd frame magic: {:02x?}", m);
        }
        frames += 1;
    }
}
