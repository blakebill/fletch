pub mod metadata;
pub mod process_win;
pub mod stream;
pub mod udp_frame;
pub use metadata::{Metadata, Network, TargetAddr};
use std::{
    collections::HashMap,
    future::Future,
    hash::{BuildHasher, Hasher},
    io::{self, Read},
    mem::MaybeUninit,
    net::IpAddr,
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        OnceLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
pub use stream::{
    relay_bidirectional, relay_bidirectional_managed, AbortOnDropTcpStream, AsyncStream,
    ConnCounters, FirstByteObserveStream, PrefixedStream, StreamObserveHooks, TrackedStream,
    TrafficCounters,
};

pub(crate) struct FastHasher(u64);
impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (mut h, mut i) = (self.0, 0);
        while i + 8 <= bytes.len() {
            let v = u64::from_ne_bytes(bytes[i..i + 8].try_into().unwrap());
            h = (h.rotate_left(5) ^ v).wrapping_mul(0x517C_C1B7_2722_0A95);
            i += 8;
        }
        while i < bytes.len() {
            h = (h.rotate_left(5) ^ bytes[i] as u64).wrapping_mul(0x517C_C1B7_2722_0A95);
            i += 1;
        }
        self.0 = h;
    }
    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.0 = (self.0.rotate_left(5) ^ i as u64).wrapping_mul(0x517C_C1B7_2722_0A95);
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0.rotate_left(5) ^ i as u64).wrapping_mul(0x517C_C1B7_2722_0A95);
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517C_C1B7_2722_0A95);
    }
    #[inline]
    fn write_u128(&mut self, i: u128) {
        self.write_u64(i as u64);
        self.write_u64((i >> 64) as u64);
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.write_u64(i as u64);
    }
}
#[derive(Clone, Default)]
pub(crate) struct FastBuildHasher;
impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher(0)
    }
}
pub(crate) type FastMap<K, V> = HashMap<K, V, FastBuildHasher>;

pub(crate) struct IdentityHasher(u64);
impl Hasher for IdentityHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        if bytes.len() >= 8 {
            self.0 ^= u64::from_ne_bytes(bytes[..8].try_into().unwrap());
        } else {
            for &b in bytes {
                self.0 = self.0.rotate_left(8) ^ b as u64;
            }
        }
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 ^= i;
    }
    #[inline]
    fn write_u128(&mut self, i: u128) {
        self.0 ^= (i as u64) ^ ((i >> 64) as u64);
    }
}
#[derive(Clone, Default)]
pub(crate) struct IdentityBuildHasher;
impl BuildHasher for IdentityBuildHasher {
    type Hasher = IdentityHasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        IdentityHasher(0)
    }
}

#[inline]
pub(crate) fn is_transient_udp_err(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
    ) || matches!(e.raw_os_error(), Some(10040 | 10054))
}

pub(crate) fn decode_base64_flex(raw: &str) -> anyhow::Result<Vec<u8>> {
    use base64::{
        engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
        Engine,
    };
    let clean: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() {
        anyhow::bail!("empty base64 input");
    }
    [&URL_SAFE_NO_PAD, &URL_SAFE, &STANDARD_NO_PAD, &STANDARD]
        .into_iter()
        .find_map(|e| e.decode(clean.as_bytes()).ok())
        .ok_or_else(|| anyhow::anyhow!("invalid base64 encoding"))
}

/// Process-wide 1 ms timer resolution guard (Windows only; a no-op elsewhere).
///
/// Tokio's Windows driver waits on IOCP with millisecond timeouts that the default
/// 15.625 ms system tick rounds up, so every `sleep(1..=15 ms)` — QUIC pacing and ACK
/// delay, `ReadFlushTimer`, smoltcp TUN poll deadlines — really fires after ~15.6 ms.
/// Go kernels avoid this via high-resolution waitable timers. Set
/// `FLETCH_HIGH_RES_TIMER=0` to opt out (e.g. on battery-sensitive hosts).
#[must_use = "the previous timer resolution is restored when the guard drops"]
pub struct HighResTimerGuard {
    active: bool,
}
impl HighResTimerGuard {
    pub fn acquire() -> Self {
        let opt_out = std::env::var("FLETCH_HIGH_RES_TIMER")
            .is_ok_and(|v| matches!(v.trim(), "0" | "false" | "off" | "no"));
        Self {
            active: !opt_out && sys_timer::begin(),
        }
    }
    pub fn is_active(&self) -> bool {
        self.active
    }
}
impl Drop for HighResTimerGuard {
    fn drop(&mut self) {
        if self.active {
            sys_timer::end();
        }
    }
}
#[cfg(windows)]
mod sys_timer {
    use windows_sys::Win32::{
        Media::{timeBeginPeriod, timeEndPeriod},
        System::Threading::{
            GetCurrentProcess, ProcessPowerThrottling, SetProcessInformation,
            PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION, PROCESS_POWER_THROTTLING_STATE,
        },
    };
    pub(super) fn begin() -> bool {
        // Windows 11 may silently ignore resolution requests from background processes;
        // explicitly opt this (windowless) kernel process out of that throttling.
        let st = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
            StateMask: 0,
        };
        // SAFETY: plain Win32 calls with a valid, correctly sized struct pointer.
        unsafe {
            SetProcessInformation(
                GetCurrentProcess(),
                ProcessPowerThrottling,
                (&st as *const PROCESS_POWER_THROTTLING_STATE).cast(),
                std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            );
            timeBeginPeriod(1) == 0
        }
    }
    pub(super) fn end() {
        // SAFETY: balanced with the successful `timeBeginPeriod(1)` in `begin`.
        unsafe {
            timeEndPeriod(1);
        }
    }
}
#[cfg(not(windows))]
mod sys_timer {
    pub(super) fn begin() -> bool {
        false
    }
    pub(super) fn end() {}
}

/// Shared 1-based monotonic millisecond clock (0 can safely serve as an "unset" sentinel).
#[inline]
pub(crate) fn mono_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

#[inline]
pub(crate) fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[inline]
pub(crate) fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[inline]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

#[inline]
pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    ring::digest::digest(&ring::digest::SHA256, data)
        .as_ref()
        .try_into()
        .expect("SHA-256 digest is 32 bytes")
}

#[inline]
pub(crate) fn xorshift64(s: &mut u64) -> u64 {
    let mut x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    x
}

#[inline]
pub(crate) fn strip_brackets(s: &str) -> &str {
    s.trim().trim_start_matches('[').trim_end_matches(']')
}

#[inline]
pub(crate) fn parse_ip_literal(s: &str) -> Option<IpAddr> {
    strip_brackets(s).parse().ok()
}

#[inline]
pub(crate) fn parse_ip_or_cidr(s: &str) -> Option<ipnet::IpNet> {
    let t = s.trim();
    t.parse()
        .ok()
        .or_else(|| t.parse::<IpAddr>().ok().map(ipnet::IpNet::from))
}

#[inline]
pub(crate) fn peel_no_resolve(raw: &str) -> (&str, bool) {
    let t = raw.trim();
    if let Some((head, tail)) = t.rsplit_once(',') {
        if tail.trim().eq_ignore_ascii_case("no-resolve") {
            return (head.trim(), true);
        }
    }
    (t, false)
}

#[inline]
pub(crate) fn clean_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[inline]
pub(crate) const fn socks5_reply_bytes(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

pub(crate) async fn timed<T, E: Into<anyhow::Error>>(
    to: Duration,
    f: impl Future<Output = anyhow::Result<T, E>>,
    msg: &str,
) -> anyhow::Result<T> {
    tokio::time::timeout(to, f)
        .await
        .map_err(|_| anyhow::anyhow!("{msg}"))?
        .map_err(Into::into)
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum HostLower<'a> {
    Borrowed(&'a str),
    Stack {
        buf: [MaybeUninit<u8>; 256],
        len: usize,
    },
    Heap(String),
}
impl<'a> HostLower<'a> {
    #[inline]
    pub fn from_exact(raw: &'a str) -> Self {
        let b = raw.as_bytes();
        if !b.iter().any(u8::is_ascii_uppercase) {
            return Self::Borrowed(raw);
        }
        if b.len() > 256 {
            return Self::Heap(raw.to_ascii_lowercase());
        }
        let mut buf = [MaybeUninit::<u8>::uninit(); 256];
        for (d, &s) in buf.iter_mut().zip(b) {
            d.write(s.to_ascii_lowercase());
        }
        Self::Stack { buf, len: b.len() }
    }
    #[inline]
    pub fn from_raw(raw: &'a str) -> Self {
        Self::from_exact(raw.trim().trim_end_matches('.'))
    }
    #[inline]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Heap(s) => s.as_str(),
            Self::Stack { buf, len } => unsafe {
                std::str::from_utf8_unchecked(std::slice::from_raw_parts(buf.as_ptr().cast(), *len))
            },
        }
    }
}

pub fn wildcard_domain_match(pat: &str, dom: &str) -> bool {
    let p = HostLower::from_raw(pat);
    let d = HostLower::from_raw(dom);
    wc_bytes(p.as_str().as_bytes(), d.as_str().as_bytes())
}

#[inline]
pub(crate) fn wc_bytes(p: &[u8], d: &[u8]) -> bool {
    if p.is_empty() || d.is_empty() {
        return false;
    }
    if let Some((sub, r)) = p
        .strip_prefix(b"+.")
        .map(|r| (false, r))
        .or_else(|| p.strip_prefix(b".").map(|r| (true, r)))
    {
        if r.is_empty() {
            return false;
        }
        if !r.iter().any(|&c| c == b'*' || c == b'?') {
            let (dl, rl) = (d.len(), r.len());
            return if dl < rl {
                false
            } else if dl == rl {
                !sub && d == r
            } else {
                d[dl - rl - 1] == b'.' && &d[dl - rl..] == r
            };
        }
        return (!sub && labels_wc(false, r, d)) || labels_wc(true, r, d);
    }
    if p.iter().any(|&c| c == b'*' || c == b'?') {
        labels_wc(false, p, d)
    } else {
        p == d
    }
}

fn labels_wc_slices(pre: bool, p: &[u8], dl: &[&[u8]], dp: &mut [bool]) -> bool {
    let n = dl.len();
    dp[0] = true;
    for pl in pre
        .then_some(&b"**"[..])
        .into_iter()
        .chain(p.split(|&c| c == b'.'))
    {
        if pl == b"**" {
            let mut s = false;
            for x in &mut dp[..=n] {
                s |= std::mem::replace(x, s);
            }
        } else {
            for j in (1..=n).rev() {
                dp[j] = dp[j - 1] && label_glob(pl, dl[j - 1]);
            }
            dp[0] = false;
        }
    }
    dp[n]
}

fn labels_wc(pre: bool, p: &[u8], d: &[u8]) -> bool {
    let mut stack = [&[][..]; 128];
    let mut n = 0usize;
    let mut overflow = false;
    for seg in d.split(|&c| c == b'.') {
        if n < stack.len() {
            stack[n] = seg;
            n += 1;
        } else {
            overflow = true;
            break;
        }
    }
    if !overflow {
        let mut dp = [false; 129];
        return labels_wc_slices(pre, p, &stack[..n], &mut dp[..=n]);
    }
    let dl: Vec<_> = d.split(|&c| c == b'.').collect();
    let mut dp = vec![false; dl.len() + 1];
    labels_wc_slices(pre, p, &dl, &mut dp)
}

fn label_glob(p: &[u8], t: &[u8]) -> bool {
    let (mut pi, mut ti, mut sp, mut st) = (0, 0, None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            sp = Some(pi);
            pi += 1;
            st = ti;
        } else if let Some(s) = sp {
            pi = s + 1;
            st += 1;
            ti = st;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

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
