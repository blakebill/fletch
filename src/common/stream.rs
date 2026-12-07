use std::future::Future;
use std::io::{self, Result as IoResult};
use std::pin::Pin;
use std::sync::{atomic::{AtomicBool, AtomicU64, Ordering}, Arc};
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

static TCP_KEEPALIVE_IDLE_SECS: AtomicU64 = AtomicU64::new(15);
static TCP_KEEPALIVE_INTERVAL_SECS: AtomicU64 = AtomicU64::new(15);

pub fn set_tcp_keepalive_config(idle_secs: u64, interval_secs: u64) {
    TCP_KEEPALIVE_IDLE_SECS.store(idle_secs, Ordering::Relaxed);
    TCP_KEEPALIVE_INTERVAL_SECS.store(interval_secs, Ordering::Relaxed);
}
pub fn tcp_keepalive_config() -> (u64, u64) {
    (TCP_KEEPALIVE_IDLE_SECS.load(Ordering::Relaxed), TCP_KEEPALIVE_INTERVAL_SECS.load(Ordering::Relaxed))
}
#[inline]
pub fn tune_tcp_socket(sock: &socket2::Socket) {
    let sr = socket2::SockRef::from(sock);
    let _ = sr.set_tcp_nodelay(true);
    let idle = TCP_KEEPALIVE_IDLE_SECS.load(Ordering::Relaxed);
    if idle > 0 {
        let _ = sr.set_keepalive(true);
        let mut ka = socket2::TcpKeepalive::new().with_time(Duration::from_secs(idle.clamp(1, 7200)));
        let iv = TCP_KEEPALIVE_INTERVAL_SECS.load(Ordering::Relaxed);
        if iv > 0 { ka = ka.with_interval(Duration::from_secs(iv.clamp(1, 600))); }
        let _ = sr.set_tcp_keepalive(&ka);
    } else {
        let _ = sr.set_keepalive(false);
    }
}
#[inline] pub fn tune_tcp_stream(stream: &TcpStream) { let _ = stream.set_nodelay(true); }

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + Sync + std::any::Any {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static> AsyncStream for T {}
pub type BoxedStream = Box<dyn AsyncStream>;

macro_rules! delegate_io {
    (flush_shutdown) => {
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    };
    (read $ty:ty) => {
        impl AsyncRead for $ty {
            fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &mut ReadBuf<'_>)
                -> Poll<IoResult<()>> { Pin::new(&mut self.inner).poll_read(cx, b) }
        }
    };
    (write_generic $ty:ident) => {
        impl<S: AsyncWrite + Unpin> AsyncWrite for $ty<S> {
            fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8])
                -> Poll<IoResult<usize>> { Pin::new(&mut self.inner).poll_write(cx, b) }
            delegate_io!(flush_shutdown);
        }
    };
}

pub struct PrefixedStream<S> { prefix: Vec<u8>, pos: usize, inner: S }
impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self { Self { prefix, pos: 0, inner } }
}
impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &mut ReadBuf<'_>) -> Poll<IoResult<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let n = rem.len().min(b.remaining());
            b.put_slice(&rem[..n]);
            self.pos += n;
            if self.pos == self.prefix.len() { self.prefix.clear(); self.prefix.shrink_to_fit(); }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, b)
    }
}
delegate_io!(write_generic PrefixedStream);

#[repr(align(64))] #[derive(Default)] struct CachePaddedAtomicU64(AtomicU64);
#[derive(Default)]
pub struct TrafficCounters { upload_total: CachePaddedAtomicU64, download_total: CachePaddedAtomicU64 }
impl TrafficCounters {
    #[inline] pub fn add_upload(&self, n: u64) { self.upload_total.0.fetch_add(n, Ordering::Relaxed); }
    #[inline] pub fn add_download(&self, n: u64) { self.download_total.0.fetch_add(n, Ordering::Relaxed); }
    pub fn totals(&self) -> (u64, u64) {
        (self.upload_total.0.load(Ordering::Relaxed), self.download_total.0.load(Ordering::Relaxed))
    }
}
pub struct ConnCounters { pub upload: AtomicU64, pub download: AtomicU64, pub cancel: CancellationToken }
impl ConnCounters {
    #[inline] pub fn new() -> Self {
        Self { upload: AtomicU64::new(0), download: AtomicU64::new(0), cancel: CancellationToken::new() }
    }
}
pub type StreamCb = Box<dyn FnOnce(Option<&io::Error>, Duration) + Send + Sync>;

#[derive(Default)]
pub struct StreamObserveHooks {
    pub on_first_write: Option<StreamCb>,
    pub on_first_byte: Option<StreamCb>,
}

struct StreamObserver {
    active: bool,
    created_at: Option<Instant>,
    write_started_at: Option<Instant>,
    armed_at: Option<Instant>,
    on_first_write: Option<StreamCb>,
    on_first_byte: Option<StreamCb>,
}
impl StreamObserver {
    #[inline]
    fn empty() -> Self {
        Self { active: false, created_at: None, write_started_at: None, armed_at: None, on_first_write: None, on_first_byte: None }
    }
    fn from_hooks(hooks: StreamObserveHooks) -> Self {
        let active = hooks.on_first_write.is_some() || hooks.on_first_byte.is_some();
        Self {
            active, created_at: hooks.on_first_byte.is_some().then(Instant::now),
            write_started_at: None, armed_at: None,
            on_first_write: hooks.on_first_write, on_first_byte: hooks.on_first_byte,
        }
    }
    #[inline] fn refresh(&mut self) { self.active = self.on_first_write.is_some() || self.on_first_byte.is_some(); }
    fn fire_fb(&mut self, err: Option<&io::Error>) {
        if let Some(cb) = self.on_first_byte.take() {
            let lat = self.armed_at.or(self.created_at).map_or(Duration::ZERO, |t| t.elapsed());
            self.refresh();
            cb(err, lat);
        }
    }
    fn poll_read(&mut self, inner: &mut BoxedStream, cx: &mut Context<'_>, b: &mut ReadBuf<'_>) -> Poll<IoResult<()>> {
        if !self.active || self.on_first_byte.is_none() || b.remaining() == 0 {
            return Pin::new(inner).poll_read(cx, b);
        }
        let before = b.filled().len();
        match Pin::new(inner).poll_read(cx, b) {
            Poll::Ready(Ok(())) => {
                if b.filled().len() > before { self.fire_fb(None); }
                else if self.armed_at.is_some() {
                    let e = io::Error::new(io::ErrorKind::UnexpectedEof, "eof before first byte");
                    self.fire_fb(Some(&e));
                } else { self.on_first_byte = None; self.refresh(); }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => { self.fire_fb(Some(&e)); Poll::Ready(Err(e)) }
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_write(&mut self, inner: &mut BoxedStream, cx: &mut Context<'_>, b: &[u8]) -> Poll<IoResult<usize>> {
        if !self.active || b.is_empty() { return Pin::new(inner).poll_write(cx, b); }
        let now = Instant::now();
        if self.on_first_write.is_some() {
            let ws = *self.write_started_at.get_or_insert(now);
            return match Pin::new(inner).poll_write(cx, b) {
                Poll::Ready(Ok(0)) => {
                    let e = io::Error::new(io::ErrorKind::WriteZero, "write zero on first write");
                    if let Some(cb) = self.on_first_write.take() { self.refresh(); cb(Some(&e), ws.elapsed()); }
                    Poll::Ready(Err(e))
                }
                Poll::Ready(Ok(n)) => {
                    if self.on_first_byte.is_some() && self.armed_at.is_none() { self.armed_at = Some(now); }
                    if let Some(cb) = self.on_first_write.take() { self.refresh(); cb(None, ws.elapsed()); }
                    Poll::Ready(Ok(n))
                }
                Poll::Ready(Err(e)) => {
                    if let Some(cb) = self.on_first_write.take() { self.refresh(); cb(Some(&e), ws.elapsed()); }
                    Poll::Ready(Err(e))
                }
                Poll::Pending => Poll::Pending,
            };
        }
        let res = Pin::new(inner).poll_write(cx, b);
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) && self.armed_at.is_none() { self.armed_at = Some(now); }
        res
    }
}

pub struct FirstByteObserveStream { inner: BoxedStream, obs: StreamObserver }
impl FirstByteObserveStream {
    pub fn new(
        inner: BoxedStream, cb: impl FnOnce(Option<&io::Error>, Duration) + Send + Sync + 'static,
    ) -> Self {
        Self::from_hooks(inner, StreamObserveHooks { on_first_write: None, on_first_byte: Some(Box::new(cb)) })
    }
    pub fn from_hooks(inner: BoxedStream, hooks: StreamObserveHooks) -> Self {
        Self { inner, obs: StreamObserver::from_hooks(hooks) }
    }
}
impl AsyncRead for FirstByteObserveStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &mut ReadBuf<'_>) -> Poll<IoResult<()>> {
        let this = self.get_mut();
        this.obs.poll_read(&mut this.inner, cx, b)
    }
}
impl AsyncWrite for FirstByteObserveStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<IoResult<usize>> {
        let this = self.get_mut();
        this.obs.poll_write(&mut this.inner, cx, b)
    }
    delegate_io!(flush_shutdown);
}

pub struct TrackedStream { inner: BoxedStream, conn: Arc<ConnCounters>, global: Arc<TrafficCounters>, obs: StreamObserver }
impl TrackedStream {
    /// Automatically unboxes a `FirstByteObserveStream` so Smart-routed connections keep a single vtable layer.
    pub fn new(inner: BoxedStream, conn: Arc<ConnCounters>, global: Arc<TrafficCounters>) -> Self {
        if (&*inner as &dyn std::any::Any).is::<FirstByteObserveStream>() {
            if let Ok(b) = (inner as Box<dyn std::any::Any + Send + Sync>).downcast::<FirstByteObserveStream>() {
                let FirstByteObserveStream { inner, obs } = *b;
                return Self { inner, conn, global, obs };
            }
            unreachable!()
        }
        Self { inner, conn, global, obs: StreamObserver::empty() }
    }
    fn cancelled() -> io::Error {
        io::Error::new(io::ErrorKind::ConnectionAborted, "connection closed by controller")
    }
}
impl AsyncRead for TrackedStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &mut ReadBuf<'_>) -> Poll<IoResult<()>> {
        let this = self.get_mut();
        if this.conn.cancel.is_cancelled() { return Poll::Ready(Err(Self::cancelled())); }
        let before = b.filled().len();
        let res = if this.obs.active { this.obs.poll_read(&mut this.inner, cx, b) }
            else { Pin::new(&mut this.inner).poll_read(cx, b) };
        if matches!(res, Poll::Ready(Ok(()))) {
            let d = (b.filled().len() - before) as u64;
            if d > 0 { this.conn.download.fetch_add(d, Ordering::Relaxed); this.global.add_download(d); }
        }
        res
    }
}
impl AsyncWrite for TrackedStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<IoResult<usize>> {
        let this = self.get_mut();
        if this.conn.cancel.is_cancelled() { return Poll::Ready(Err(Self::cancelled())); }
        let res = if this.obs.active { this.obs.poll_write(&mut this.inner, cx, b) }
            else { Pin::new(&mut this.inner).poll_write(cx, b) };
        if let Poll::Ready(Ok(n)) = res {
            let d = n as u64;
            if d > 0 { this.conn.upload.fetch_add(d, Ordering::Relaxed); this.global.add_upload(d); }
        }
        res
    }
    delegate_io!(flush_shutdown);
}

pub struct AbortOnDropTcpStream {
    inner: TcpStream,
    abort_linger: Arc<AtomicBool>,
}
impl AbortOnDropTcpStream {
    pub fn pair(inner: TcpStream) -> (Self, Arc<AtomicBool>) {
        let flag = Arc::new(AtomicBool::new(false));
        (Self { inner, abort_linger: flag.clone() }, flag)
    }
}
delegate_io!(read AbortOnDropTcpStream);
impl AsyncWrite for AbortOnDropTcpStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<IoResult<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, b)
    }
    delegate_io!(flush_shutdown);
}
impl Drop for AbortOnDropTcpStream {
    fn drop(&mut self) {
        if self.abort_linger.load(Ordering::Acquire) {
            let _ = socket2::SockRef::from(&self.inner).set_linger(Some(Duration::ZERO));
        }
    }
}

pub const RELAY_INIT_BUFFER_BYTES: usize = 8 * 1024;
pub const RELAY_MID_BUFFER_BYTES: usize = 32 * 1024 - 128;
pub const RELAY_BUFFER_BYTES: usize = 64 * 1024 - 256;
pub const DEFAULT_HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(8);
const RELAY_GROW_MID: u64 = 16 * 1024;
const RELAY_GROW_MAX: u64 = 128 * 1024;
const RELAY_MAX_CHUNKS_PER_POLL: usize = 64;

#[derive(Clone, Copy)] enum CopyStep { Pending, Yield, Done(u64) }
#[derive(Default)]
struct AdaptiveCopyBuf {
    buf: Vec<u8>, pos: usize, cap: usize, amt: u64, activity: u64, read_done: bool, need_flush: bool,
}
impl AdaptiveCopyBuf {
    #[inline] fn ensure_buf(&mut self) {
        let t = if self.amt >= RELAY_GROW_MAX { RELAY_BUFFER_BYTES }
            else if self.amt >= RELAY_GROW_MID { RELAY_MID_BUFFER_BYTES } else { RELAY_INIT_BUFFER_BYTES };
        if self.buf.len() < t { self.buf = vec![0u8; t]; }
    }
    fn poll_copy<R: AsyncRead + ?Sized, W: AsyncWrite + ?Sized>(
        &mut self, cx: &mut Context<'_>, mut r: Pin<&mut R>, mut w: Pin<&mut W>,
    ) -> Poll<IoResult<CopyStep>> {
        let mut chunks = 0usize;
        loop {
            if self.pos == self.cap && !self.read_done {
                if chunks >= RELAY_MAX_CHUNKS_PER_POLL { return Poll::Ready(Ok(CopyStep::Yield)); }
                self.ensure_buf();
                let mut rb = ReadBuf::new(&mut self.buf);
                match r.as_mut().poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => match rb.filled().len() {
                        0 => self.read_done = true,
                        n => {
                            self.pos = 0; self.cap = n; chunks += 1;
                            self.activity = self.activity.wrapping_add(1);
                        }
                    },
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {
                        if self.need_flush { ready!(w.as_mut().poll_flush(cx))?; self.need_flush = false; }
                        return Poll::Ready(Ok(CopyStep::Pending));
                    }
                }
            }
            while self.pos < self.cap {
                let n = ready!(w.as_mut().poll_write(cx, &self.buf[self.pos..self.cap]))?;
                if n == 0 { return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "write zero"))); }
                self.pos += n; self.amt += n as u64;
                self.activity = self.activity.wrapping_add(1); self.need_flush = true;
            }
            if self.pos == self.cap && self.read_done {
                if self.need_flush { ready!(w.as_mut().poll_flush(cx))?; self.need_flush = false; }
                self.buf = Vec::new();
                return Poll::Ready(Ok(CopyStep::Done(self.amt)));
            }
        }
    }
}

enum TransferState { Running(AdaptiveCopyBuf), ShuttingDown(u64), Done(u64) }
impl TransferState {
    #[inline] fn activity(&self) -> u64 { match self { Self::Running(b) => b.activity, _ => u64::MAX } }
    #[inline] fn amt(&self) -> u64 {
        match self { Self::Running(b) => b.amt, Self::ShuttingDown(n) | Self::Done(n) => *n }
    }
}

fn poll_transfer<R: AsyncRead + ?Sized, W: AsyncWrite + ?Sized>(
    cx: &mut Context<'_>, state: &mut TransferState, mut r: Pin<&mut R>, mut w: Pin<&mut W>,
) -> IoResult<CopyStep> {
    loop {
        match state {
            TransferState::Running(buf) => match buf.poll_copy(cx, r.as_mut(), w.as_mut()) {
                Poll::Pending | Poll::Ready(Ok(CopyStep::Pending)) => return Ok(CopyStep::Pending),
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Ready(Ok(CopyStep::Yield)) => return Ok(CopyStep::Yield),
                Poll::Ready(Ok(CopyStep::Done(amt))) => *state = TransferState::ShuttingDown(amt),
            },
            TransferState::ShuttingDown(amt) => {
                let amt = *amt;
                match w.as_mut().poll_shutdown(cx) {
                    Poll::Pending => return Ok(CopyStep::Pending),
                    Poll::Ready(Err(e)) if !matches!(
                        e.kind(),
                        io::ErrorKind::NotConnected | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionReset | io::ErrorKind::InvalidInput
                    ) => return Err(e),
                    _ => { *state = TransferState::Done(amt); return Ok(CopyStep::Done(amt)); }
                }
            }
            TransferState::Done(amt) => return Ok(CopyStep::Done(*amt)),
        }
    }
}

struct BidirectionalRelay<'a, A, B> {
    a: &'a mut A,
    b: &'a mut B,
    a_to_b: TransferState,
    b_to_a: TransferState,
    half_close_idle: Duration,
    hard_remote_eof: bool,
    err_on_timeout: bool,
    sleep: Option<(tokio::time::Instant, Pin<Box<tokio::time::Sleep>>)>,
    idle_deadline: Option<tokio::time::Instant>,
    remote_eof_deadline: Option<tokio::time::Instant>,
    last_activity: u64,
}
impl<'a, A, B> BidirectionalRelay<'a, A, B> {
    fn new(a: &'a mut A, b: &'a mut B, half_close_idle: Duration, hard_remote_eof: bool, err_on_timeout: bool) -> Self {
        Self {
            a, b,
            a_to_b: TransferState::Running(AdaptiveCopyBuf::default()),
            b_to_a: TransferState::Running(AdaptiveCopyBuf::default()),
            half_close_idle, hard_remote_eof, err_on_timeout,
            sleep: None, idle_deadline: None, remote_eof_deadline: None, last_activity: 0,
        }
    }
}
impl<A: AsyncRead + AsyncWrite + Unpin, B: AsyncRead + AsyncWrite + Unpin> Future
    for BidirectionalRelay<'_, A, B>
{
    type Output = IoResult<(u64, u64)>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let ab = poll_transfer(cx, &mut this.a_to_b, Pin::new(&mut *this.a), Pin::new(&mut *this.b))?;
        let ba = poll_transfer(cx, &mut this.b_to_a, Pin::new(&mut *this.b), Pin::new(&mut *this.a))?;
        if let (CopyStep::Done(a), CopyStep::Done(b)) = (ab, ba) {
            return Poll::Ready(Ok((a, b)));
        }
        if matches!(ab, CopyStep::Yield) || matches!(ba, CopyStep::Yield) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let (ab_done, ba_done) = (matches!(ab, CopyStep::Done(_)), matches!(ba, CopyStep::Done(_)));
        if !ab_done && !ba_done {
            return Poll::Pending;
        }
        let now = tokio::time::Instant::now();
        let act = if ab_done { this.b_to_a.activity() } else { this.a_to_b.activity() };
        let idle_dl = match this.idle_deadline {
            Some(dl) if act == this.last_activity => dl,
            _ => {
                this.last_activity = act;
                let dl = now + this.half_close_idle;
                this.idle_deadline = Some(dl);
                dl
            }
        };
        let want_dl = if ba_done && this.hard_remote_eof {
            idle_dl.min(*this.remote_eof_deadline.get_or_insert(now + this.half_close_idle))
        } else {
            idle_dl
        };
        let finish = |a: u64, b: u64, err: bool| {
            if err { Err(io::Error::new(io::ErrorKind::TimedOut, "tcp half-close finishing timeout")) }
            else { Ok((a, b)) }
        };
        if now >= want_dl {
            return Poll::Ready(finish(this.a_to_b.amt(), this.b_to_a.amt(), this.err_on_timeout));
        }
        let (sched_dl, sleep) = this.sleep.get_or_insert_with(|| (want_dl, Box::pin(tokio::time::sleep_until(want_dl))));
        if want_dl != *sched_dl {
            *sched_dl = want_dl;
            sleep.as_mut().reset(want_dl);
        }
        if sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(finish(this.a_to_b.amt(), this.b_to_a.amt(), this.err_on_timeout));
        }
        Poll::Pending
    }
}

pub async fn relay_bidirectional_with_half_close_timeout<
    A: AsyncRead + AsyncWrite + Unpin, B: AsyncRead + AsyncWrite + Unpin,
>(mut client: A, mut remote: B, cancel: CancellationToken, half_close_idle: Duration) -> IoResult<(u64, u64)> {
    let mut relay = BidirectionalRelay::new(&mut client, &mut remote, half_close_idle, false, false);
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Ok((relay.a_to_b.amt(), relay.b_to_a.amt())),
        res = &mut relay => res,
    }
}

pub async fn relay_bidirectional<A: AsyncRead + AsyncWrite + Unpin, B: AsyncRead + AsyncWrite + Unpin>(
    client: A, remote: B, cancel: CancellationToken,
) -> IoResult<(u64, u64)> {
    relay_bidirectional_with_half_close_timeout(client, remote, cancel, DEFAULT_HALF_CLOSE_IDLE_TIMEOUT).await
}

pub async fn relay_bidirectional_managed<
    A: AsyncRead + AsyncWrite + Unpin, B: AsyncRead + AsyncWrite + Unpin,
>(client: &mut A, remote: &mut B, cancel: CancellationToken, half_close_timeout: Duration) -> IoResult<(u64, u64)> {
    let mut relay = BidirectionalRelay::new(client, remote, half_close_timeout, true, true);
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::ConnectionAborted, "connection closed by controller")),
        res = &mut relay => res,
    }
}
