use std::{
    future::Future,
    io::{self, ErrorKind as K, Result as IoResult},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::*},
        Arc,
    },
    task::{ready, Context, Poll},
    time::{Duration, Instant},
};
use {
    tokio::{
        io::{AsyncRead, AsyncWrite, ReadBuf},
        net::TcpStream,
    },
    tokio_util::sync::CancellationToken,
};

static KA_IDLE: AtomicU64 = AtomicU64::new(15);
static KA_IV: AtomicU64 = AtomicU64::new(15);

pub fn set_tcp_keepalive_config(idle: u64, iv: u64) {
    KA_IDLE.store(idle, Relaxed);
    KA_IV.store(iv, Relaxed);
}
pub fn tcp_keepalive_config() -> (u64, u64) {
    (KA_IDLE.load(Relaxed), KA_IV.load(Relaxed))
}
#[inline]
pub fn tune_tcp_socket(sock: &socket2::Socket) {
    let _ = sock.set_tcp_nodelay(true);
    let idle = KA_IDLE.load(Relaxed);
    if idle > 0 {
        let _ = sock.set_keepalive(true);
        let mut ka =
            socket2::TcpKeepalive::new().with_time(Duration::from_secs(idle.clamp(1, 7200)));
        let iv = KA_IV.load(Relaxed);
        if iv > 0 {
            ka = ka.with_interval(Duration::from_secs(iv.clamp(1, 600)));
        }
        let _ = sock.set_tcp_keepalive(&ka);
    } else {
        let _ = sock.set_keepalive(false);
    }
}
#[inline]
pub fn tune_tcp_stream(s: &TcpStream) {
    let sr = socket2::SockRef::from(s);
    let _ = sr.set_tcp_nodelay(true);
}
#[inline]
fn tune_udp_bufs(sock: &socket2::Socket, sizes: &[usize]) {
    for &sz in sizes {
        if sock.set_recv_buffer_size(sz).is_ok() {
            break;
        }
    }
    for &sz in sizes {
        if sock.set_send_buffer_size(sz).is_ok() {
            break;
        }
    }
}
#[inline]
pub fn tune_quic_udp_socket(sock: &socket2::Socket) {
    const SIZES: [usize; 7] = [
        4 << 20,
        7 << 19,
        3 << 20,
        2 << 20,
        1 << 20,
        512 << 10,
        256 << 10,
    ];
    tune_udp_bufs(sock, &SIZES);
}
#[inline]
pub fn tune_udp_socket(sock: &socket2::Socket) {
    const SIZES: [usize; 3] = [1 << 20, 512 << 10, 256 << 10];
    tune_udp_bufs(sock, &SIZES);
}

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + Sync + std::any::Any {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static> AsyncStream for T {}
pub type BoxedStream = Box<dyn AsyncStream>;

macro_rules! delegate_io {
    (fs) => {
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    };
    (w) => {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            b: &[u8],
        ) -> Poll<IoResult<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, b)
        }
        delegate_io!(fs);
    };
    (r) => {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            b: &mut ReadBuf<'_>,
        ) -> Poll<IoResult<()>> {
            Pin::new(&mut self.inner).poll_read(cx, b)
        }
    };
}

pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}
impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
    pub fn into_parts(mut self) -> (Vec<u8>, S) {
        if self.pos > 0 && self.pos <= self.prefix.len() {
            self.prefix.drain(..self.pos);
        }
        (self.prefix, self.inner)
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<IoResult<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(b.remaining());
            b.put_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            if self.pos == self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, b)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    delegate_io!(w);
}

#[repr(align(64))]
#[derive(Default)]
struct PaddedU64(AtomicU64);
#[derive(Default)]
pub struct TrafficCounters {
    up: PaddedU64,
    dn: PaddedU64,
}
impl TrafficCounters {
    #[inline]
    pub fn add_upload(&self, n: u64) {
        self.up.0.fetch_add(n, Relaxed);
    }
    #[inline]
    pub fn add_download(&self, n: u64) {
        self.dn.0.fetch_add(n, Relaxed);
    }
    pub fn totals(&self) -> (u64, u64) {
        (self.up.0.load(Relaxed), self.dn.0.load(Relaxed))
    }
}
pub struct ConnCounters {
    pub upload: AtomicU64,
    pub download: AtomicU64,
    pub cancel: CancellationToken,
}
impl Default for ConnCounters {
    fn default() -> Self {
        Self::new()
    }
}
impl ConnCounters {
    #[inline]
    pub fn new() -> Self {
        Self {
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            cancel: CancellationToken::new(),
        }
    }
}

pub type StreamCb = Box<dyn FnOnce(Option<&io::Error>, Duration) + Send + Sync>;
pub type ThroughputCb = Box<dyn FnOnce(u64, Duration) + Send + Sync>;
#[derive(Default)]
pub struct StreamObserveHooks {
    pub on_first_write: Option<StreamCb>,
    pub on_first_byte: Option<StreamCb>,
    pub on_close_throughput: Option<ThroughputCb>,
}

const ABORT_BEFORE_FIRST_BYTE_GRACE: Duration = Duration::from_millis(500);

pub struct FirstByteObserveStream {
    inner: BoxedStream,
    created_at: Option<Instant>,
    write_at: Option<Instant>,
    armed_at: Option<Instant>,
    rx_bytes: u64,
    first_rx_at: Option<Instant>,
    last_rx_at: Option<Instant>,
    on_first_write: Option<StreamCb>,
    on_first_byte: Option<StreamCb>,
    on_close_throughput: Option<ThroughputCb>,
}
impl FirstByteObserveStream {
    pub fn new(
        inner: BoxedStream,
        cb: impl FnOnce(Option<&io::Error>, Duration) + Send + Sync + 'static,
    ) -> Self {
        Self::from_hooks(
            inner,
            StreamObserveHooks {
                on_first_write: None,
                on_first_byte: Some(Box::new(cb)),
                on_close_throughput: None,
            },
        )
    }
    pub fn from_hooks(inner: BoxedStream, h: StreamObserveHooks) -> Self {
        Self {
            inner,
            created_at: h.on_first_byte.is_some().then(Instant::now),
            write_at: None,
            armed_at: None,
            rx_bytes: 0,
            first_rx_at: None,
            last_rx_at: None,
            on_first_write: h.on_first_write,
            on_first_byte: h.on_first_byte,
            on_close_throughput: h.on_close_throughput,
        }
    }
    fn fire(slot: &mut Option<StreamCb>, err: Option<&io::Error>, since: Option<Instant>) {
        if let Some(cb) = slot.take() {
            cb(err, since.map_or(Duration::ZERO, |t| t.elapsed()));
        }
    }
    fn fire_throughput(&mut self) {
        if let Some(cb) = self.on_close_throughput.take() {
            if self.rx_bytes >= 256 * 1024 {
                if let Some(active) = self
                    .last_rx_at
                    .zip(self.first_rx_at)
                    .map(|(l, f)| l.saturating_duration_since(f))
                    .filter(|&d| d >= Duration::from_millis(80))
                {
                    cb(self.rx_bytes, active);
                }
            }
        }
    }
}
impl Drop for FirstByteObserveStream {
    fn drop(&mut self) {
        self.fire_throughput();
        if self.on_first_write.is_some() {
            if self
                .write_at
                .is_some_and(|t| t.elapsed() >= ABORT_BEFORE_FIRST_BYTE_GRACE)
            {
                self.on_first_byte = None;
                let e = io::Error::new(K::TimedOut, "aborted during first write");
                Self::fire(&mut self.on_first_write, Some(&e), self.write_at);
            }
        } else if self.on_first_byte.is_some()
            && self
                .armed_at
                .is_some_and(|t| t.elapsed() >= ABORT_BEFORE_FIRST_BYTE_GRACE)
        {
            let e = io::Error::new(K::TimedOut, "aborted before first byte");
            Self::fire(&mut self.on_first_byte, Some(&e), self.armed_at);
        }
    }
}
impl AsyncRead for FirstByteObserveStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<IoResult<()>> {
        let t = self.get_mut();
        if (t.on_first_byte.is_none() && t.on_close_throughput.is_none()) || b.remaining() == 0 {
            return Pin::new(&mut t.inner).poll_read(cx, b);
        }
        let (before, res, since) = (
            b.filled().len(),
            Pin::new(&mut t.inner).poll_read(cx, b),
            t.armed_at.or(t.created_at),
        );
        match &res {
            Poll::Ready(Ok(())) => {
                let delta = b.filled().len().saturating_sub(before);
                if delta > 0 {
                    if t.on_close_throughput.is_some() {
                        t.rx_bytes = t.rx_bytes.saturating_add(delta as u64);
                        let now = Instant::now();
                        t.first_rx_at.get_or_insert(now);
                        t.last_rx_at = Some(now);
                    }
                    Self::fire(&mut t.on_first_byte, None, since);
                } else {
                    t.fire_throughput();
                    if t.on_first_byte.is_some() {
                        if t.armed_at.is_some() || t.on_first_write.is_some() {
                            t.on_first_write = None;
                            let e = io::Error::new(K::UnexpectedEof, "eof before first byte");
                            Self::fire(&mut t.on_first_byte, Some(&e), since);
                        } else {
                            t.on_first_byte = None;
                        }
                    }
                }
            }
            Poll::Ready(Err(e)) => {
                t.fire_throughput();
                Self::fire(&mut t.on_first_byte, Some(e), since);
            }
            Poll::Pending => {}
        }
        res
    }
}
impl AsyncWrite for FirstByteObserveStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<IoResult<usize>> {
        let t = self.get_mut();
        if (t.on_first_write.is_none() && t.on_first_byte.is_none()) || b.is_empty() {
            return Pin::new(&mut t.inner).poll_write(cx, b);
        }
        let now = Instant::now();
        let ws = t
            .on_first_write
            .is_some()
            .then(|| *t.write_at.get_or_insert(now));
        let res = Pin::new(&mut t.inner).poll_write(cx, b);
        match &res {
            Poll::Ready(Ok(0)) if ws.is_some() => {
                t.on_first_byte = None;
                let e = io::Error::new(K::WriteZero, "write zero on first write");
                Self::fire(&mut t.on_first_write, Some(&e), ws);
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(n)) => {
                if *n > 0 && t.on_first_byte.is_some() {
                    t.armed_at.get_or_insert(now);
                }
                Self::fire(&mut t.on_first_write, None, ws);
            }
            Poll::Ready(Err(e)) => {
                t.on_first_byte = None;
                Self::fire(&mut t.on_first_write, Some(e), ws);
            }
            Poll::Pending => {}
        }
        res
    }
    delegate_io!(fs);
}

#[allow(clippy::large_enum_variant)]
enum TrackedInner {
    Raw(BoxedStream),
    Observed(FirstByteObserveStream),
}
impl AsyncRead for TrackedInner {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<IoResult<()>> {
        match self.get_mut() {
            Self::Raw(s) => Pin::new(s).poll_read(cx, b),
            Self::Observed(s) => Pin::new(s).poll_read(cx, b),
        }
    }
}
impl AsyncWrite for TrackedInner {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<IoResult<usize>> {
        match self.get_mut() {
            Self::Raw(s) => Pin::new(s).poll_write(cx, b),
            Self::Observed(s) => Pin::new(s).poll_write(cx, b),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
        match self.get_mut() {
            Self::Raw(s) => Pin::new(s).poll_flush(cx),
            Self::Observed(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
        match self.get_mut() {
            Self::Raw(s) => Pin::new(s).poll_shutdown(cx),
            Self::Observed(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

pub struct TrackedStream {
    inner: TrackedInner,
    conn: Arc<ConnCounters>,
    global: Arc<TrafficCounters>,
}
impl TrackedStream {
    pub fn new(inner: BoxedStream, conn: Arc<ConnCounters>, global: Arc<TrafficCounters>) -> Self {
        let wrapped = if (&*inner as &dyn std::any::Any).is::<FirstByteObserveStream>() {
            TrackedInner::Observed(
                *(inner as Box<dyn std::any::Any + Send + Sync>)
                    .downcast::<FirstByteObserveStream>()
                    .unwrap(),
            )
        } else {
            TrackedInner::Raw(inner)
        };
        Self {
            inner: wrapped,
            conn,
            global,
        }
    }
    fn cancelled() -> io::Error {
        io::Error::new(K::ConnectionAborted, "connection closed by controller")
    }
}
impl AsyncRead for TrackedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<IoResult<()>> {
        let t = self.get_mut();
        if t.conn.cancel.is_cancelled() {
            return Poll::Ready(Err(Self::cancelled()));
        }
        let (before, res) = (b.filled().len(), Pin::new(&mut t.inner).poll_read(cx, b));
        if matches!(res, Poll::Ready(Ok(()))) {
            let d = (b.filled().len() - before) as u64;
            if d > 0 {
                t.conn.download.fetch_add(d, Relaxed);
                t.global.add_download(d);
            }
        }
        res
    }
}
impl AsyncWrite for TrackedStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<IoResult<usize>> {
        let t = self.get_mut();
        if t.conn.cancel.is_cancelled() {
            return Poll::Ready(Err(Self::cancelled()));
        }
        let res = Pin::new(&mut t.inner).poll_write(cx, b);
        if let Poll::Ready(Ok(n)) = res {
            let d = n as u64;
            if d > 0 {
                t.conn.upload.fetch_add(d, Relaxed);
                t.global.add_upload(d);
            }
        }
        res
    }
    delegate_io!(fs);
}

pub struct AbortOnDropTcpStream {
    inner: TcpStream,
    abort: Arc<AtomicBool>,
}
impl AbortOnDropTcpStream {
    pub fn pair(inner: TcpStream) -> (Self, Arc<AtomicBool>) {
        let flag = Arc::new(AtomicBool::new(false));
        (
            Self {
                inner,
                abort: flag.clone(),
            },
            flag,
        )
    }
}
impl AsyncRead for AbortOnDropTcpStream {
    delegate_io!(r);
}
impl AsyncWrite for AbortOnDropTcpStream {
    delegate_io!(w);
}
impl Drop for AbortOnDropTcpStream {
    fn drop(&mut self) {
        if self.abort.load(Acquire) {
            let _ = socket2::SockRef::from(&self.inner).set_linger(Some(Duration::ZERO));
        }
    }
}

pub const RELAY_INIT_BUFFER_BYTES: usize = 8 * 1024;
pub const RELAY_MID_BUFFER_BYTES: usize = 32 * 1024;
pub const RELAY_BUFFER_BYTES: usize = 128 * 1024;
pub const DEFAULT_HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Default)]
struct CopyHalf {
    buf: Vec<u8>,
    pos: usize,
    cap: usize,
    amt: u64,
    act: u64,
    eof: bool,
    dirty: bool,
    done: bool,
}
impl CopyHalf {
    fn poll<R: AsyncRead + ?Sized, W: AsyncWrite + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        mut r: Pin<&mut R>,
        mut w: Pin<&mut W>,
    ) -> Poll<IoResult<bool>> {
        if self.done {
            return Poll::Ready(Ok(false));
        }
        let mut chunks = 0usize;
        while !self.eof || self.pos < self.cap {
            if self.pos == self.cap {
                if chunks >= 64 {
                    return Poll::Ready(Ok(true));
                }
                let want = if self.amt >= 128 * 1024 {
                    RELAY_BUFFER_BYTES
                } else if self.amt >= 16 * 1024 {
                    RELAY_MID_BUFFER_BYTES
                } else {
                    RELAY_INIT_BUFFER_BYTES
                };
                if self.buf.len() < want {
                    self.buf.resize(want, 0);
                }
                let mut rb = ReadBuf::new(&mut self.buf);
                match r.as_mut().poll_read(cx, &mut rb) {
                    Poll::Ready(res) => {
                        res?;
                        match rb.filled().len() {
                            0 => {
                                self.eof = true;
                                break;
                            }
                            n => {
                                self.pos = 0;
                                self.cap = n;
                                chunks += 1;
                                self.act = self.act.wrapping_add(1);
                            }
                        }
                    }
                    Poll::Pending => {
                        if self.dirty {
                            ready!(w.as_mut().poll_flush(cx))?;
                            self.dirty = false;
                        }
                        return Poll::Pending;
                    }
                }
            }
            while self.pos < self.cap {
                let n = ready!(w.as_mut().poll_write(cx, &self.buf[self.pos..self.cap]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(K::WriteZero, "write zero")));
                }
                self.pos += n;
                self.amt += n as u64;
                self.act = self.act.wrapping_add(1);
                self.dirty = true;
            }
        }
        if self.dirty {
            ready!(w.as_mut().poll_flush(cx))?;
            self.dirty = false;
        }
        self.buf = Vec::new();
        if let Err(e) = ready!(w.as_mut().poll_shutdown(cx)) {
            if !matches!(
                e.kind(),
                K::NotConnected | K::BrokenPipe | K::ConnectionReset | K::InvalidInput
            ) {
                return Poll::Ready(Err(e));
            }
        }
        self.done = true;
        Poll::Ready(Ok(false))
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin {}
impl<T: AsyncRead + AsyncWrite + Unpin> Io for T {}

struct BidirectionalRelay<'a, A, B> {
    a: &'a mut A,
    b: &'a mut B,
    ab: CopyHalf,
    ba: CopyHalf,
    half_close: Duration,
    managed: bool,
    last_act: u64,
    idle_dl: Option<tokio::time::Instant>,
    remote_dl: Option<tokio::time::Instant>,
    sleep: Option<(tokio::time::Instant, Pin<Box<tokio::time::Sleep>>)>,
}
impl<A: Io, B: Io> Future for BidirectionalRelay<'_, A, B> {
    type Output = IoResult<(u64, u64)>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let t = self.get_mut();
        let step = |p: Poll<IoResult<bool>>| -> IoResult<Option<bool>> {
            match p {
                Poll::Ready(r) => Ok(Some(r?)),
                Poll::Pending => Ok(None),
            }
        };
        let ba_res = t.ba.poll(cx, Pin::new(&mut *t.b), Pin::new(&mut *t.a));
        let ab_res = t.ab.poll(cx, Pin::new(&mut *t.a), Pin::new(&mut *t.b));
        let (ba, ab) = (step(ba_res)?, step(ab_res)?);
        if ab == Some(false) && ba == Some(false) {
            return Poll::Ready(Ok((t.ab.amt, t.ba.amt)));
        }
        if ab == Some(true) || ba == Some(true) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if ab != Some(false) && ba != Some(false) {
            return Poll::Pending;
        }
        let (now, act) = (
            tokio::time::Instant::now(),
            if ab == Some(false) {
                t.ba.act
            } else {
                t.ab.act
            },
        );
        let idle = match t.idle_dl {
            Some(dl) if act == t.last_act => dl,
            _ => {
                t.last_act = act;
                *t.idle_dl.insert(now + t.half_close)
            }
        };
        let want = if ba == Some(false) && t.managed {
            idle.min(*t.remote_dl.get_or_insert(now + t.half_close))
        } else {
            idle
        };
        let end = |a: u64, b: u64, m: bool| {
            if m {
                Err(io::Error::new(
                    K::TimedOut,
                    "tcp half-close finishing timeout",
                ))
            } else {
                Ok((a, b))
            }
        };
        if now >= want {
            return Poll::Ready(end(t.ab.amt, t.ba.amt, t.managed));
        }
        let (sched, sl) = t
            .sleep
            .get_or_insert_with(|| (want, Box::pin(tokio::time::sleep_until(want))));
        if want != *sched {
            *sched = want;
            sl.as_mut().reset(want);
        }
        if sl.as_mut().poll(cx).is_ready() {
            Poll::Ready(end(t.ab.amt, t.ba.amt, t.managed))
        } else {
            Poll::Pending
        }
    }
}

async fn run_relay<A: Io, B: Io>(
    a: &mut A,
    b: &mut B,
    cancel: CancellationToken,
    half_close: Duration,
    managed: bool,
) -> IoResult<(u64, u64)> {
    let mut r = BidirectionalRelay {
        a,
        b,
        ab: CopyHalf::default(),
        ba: CopyHalf::default(),
        half_close,
        managed,
        last_act: 0,
        idle_dl: None,
        remote_dl: None,
        sleep: None,
    };
    tokio::select! { biased;
    _ = cancel.cancelled() => if managed { Err(TrackedStream::cancelled()) } else { Ok((r.ab.amt, r.ba.amt)) },
    res = &mut r => res }
}
pub async fn relay_bidirectional_with_half_close_timeout<
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
>(
    mut client: A,
    mut remote: B,
    cancel: CancellationToken,
    half_close_idle: Duration,
) -> IoResult<(u64, u64)> {
    run_relay(&mut client, &mut remote, cancel, half_close_idle, false).await
}
pub async fn relay_bidirectional<
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
>(
    client: A,
    remote: B,
    cancel: CancellationToken,
) -> IoResult<(u64, u64)> {
    relay_bidirectional_with_half_close_timeout(
        client,
        remote,
        cancel,
        DEFAULT_HALF_CLOSE_IDLE_TIMEOUT,
    )
    .await
}
pub async fn relay_bidirectional_managed<
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
>(
    client: &mut A,
    remote: &mut B,
    cancel: CancellationToken,
    half_close_timeout: Duration,
) -> IoResult<(u64, u64)> {
    run_relay(client, remote, cancel, half_close_timeout, true).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn first_byte_observe_drop_fires_only_after_grace_when_armed() {
        let fires = Arc::new(AtomicUsize::new(0));
        // 1. Idle (armed_at == None) drop after grace must not fire
        {
            let (s, _peer) = tokio::io::duplex(64);
            let f = fires.clone();
            let mut obs = FirstByteObserveStream::new(Box::new(s), move |_, _| {
                f.fetch_add(1, Ordering::SeqCst);
            });
            obs.created_at = Some(Instant::now() - Duration::from_millis(600));
            drop(obs);
        }
        assert_eq!(fires.load(Ordering::SeqCst), 0);

        // 2. Armed drop before grace must not fire
        {
            let (s, _peer) = tokio::io::duplex(64);
            let f = fires.clone();
            let mut obs = FirstByteObserveStream::new(Box::new(s), move |_, _| {
                f.fetch_add(1, Ordering::SeqCst);
            });
            obs.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            drop(obs);
        }
        assert_eq!(fires.load(Ordering::SeqCst), 0);

        // 3. Armed drop at or after grace fires TimedOut error
        let got_timeout = Arc::new(AtomicUsize::new(0));
        {
            let (s, _peer) = tokio::io::duplex(64);
            let f = fires.clone();
            let gt = got_timeout.clone();
            let mut obs = FirstByteObserveStream::new(Box::new(s), move |err, _| {
                f.fetch_add(1, Ordering::SeqCst);
                if err.is_some_and(|e| e.kind() == io::ErrorKind::TimedOut) {
                    gt.fetch_add(1, Ordering::SeqCst);
                }
            });
            obs.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            obs.armed_at = Some(Instant::now() - ABORT_BEFORE_FIRST_BYTE_GRACE);
            drop(obs);
        }
        assert_eq!(fires.load(Ordering::SeqCst), 1);
        assert_eq!(got_timeout.load(Ordering::SeqCst), 1);

        // 4. First-write callback stalled past grace fires TimedOut and clears on_first_byte
        let write_fires = Arc::new(AtomicUsize::new(0));
        let byte_fires = Arc::new(AtomicUsize::new(0));
        {
            let (s, _peer) = tokio::io::duplex(64);
            let wf = write_fires.clone();
            let bf = byte_fires.clone();
            let mut obs = FirstByteObserveStream::from_hooks(
                Box::new(s),
                StreamObserveHooks {
                    on_first_write: Some(Box::new(move |err, _| {
                        if err.is_some_and(|e| e.kind() == io::ErrorKind::TimedOut) {
                            wf.fetch_add(1, Ordering::SeqCst);
                        }
                    })),
                    on_first_byte: Some(Box::new(move |_, _| {
                        bf.fetch_add(1, Ordering::SeqCst);
                    })),
                    on_close_throughput: None,
                },
            );
            obs.write_at = Some(Instant::now() - ABORT_BEFORE_FIRST_BYTE_GRACE);
            drop(obs);
        }
        assert_eq!(write_fires.load(Ordering::SeqCst), 1);
        assert_eq!(byte_fires.load(Ordering::SeqCst), 0);
    }
}
