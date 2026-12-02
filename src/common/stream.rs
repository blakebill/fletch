use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

static TCP_KEEPALIVE_IDLE_SECS: AtomicU64 = AtomicU64::new(15);
static TCP_KEEPALIVE_INTERVAL_SECS: AtomicU64 = AtomicU64::new(15);

/// Configures OS-level TCP keep-alive timings (`keep-alive-idle` / `keep-alive-interval`)
/// applied to newly dialed outbound sockets. Setting `idle_secs == 0` disables keep-alive.
pub fn set_tcp_keepalive_config(idle_secs: u64, interval_secs: u64) {
    TCP_KEEPALIVE_IDLE_SECS.store(idle_secs, Ordering::Relaxed);
    TCP_KEEPALIVE_INTERVAL_SECS.store(interval_secs, Ordering::Relaxed);
}

/// Applies low-latency TCP options and configured OS keep-alive probes without pinning
/// `SO_SNDBUF`/`SO_RCVBUF` (explicitly setting those on Windows disables TCP Receive Window
/// Auto-Tuning and Dynamic Send Buffering, capping peak throughput by ~10%).
#[inline]
pub fn tune_tcp_socket(sock: &socket2::Socket) {
    let _ = sock.set_nodelay(true);
    let idle_secs = TCP_KEEPALIVE_IDLE_SECS.load(Ordering::Relaxed);
    if idle_secs > 0 {
        let mut ka =
            socket2::TcpKeepalive::new().with_time(Duration::from_secs(idle_secs.clamp(5, 7200)));
        let interval_secs = TCP_KEEPALIVE_INTERVAL_SECS.load(Ordering::Relaxed);
        if interval_secs > 0 {
            ka = ka.with_interval(Duration::from_secs(interval_secs.clamp(1, 600)));
        }
        let _ = sock.set_tcp_keepalive(&ka);
    }
}

#[inline]
pub fn tune_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
}

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync + ?Sized> AsyncStream for T {}

pub type BoxedStream = Box<dyn AsyncStream>;

/// Prepends already-peeked bytes (e.g. from protocol sniffer or Mixed inbound) before the inner stream.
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
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.pos += n;
            if self.pos == self.prefix.len() {
                self.prefix.clear();
                self.prefix.shrink_to_fit();
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[repr(align(64))]
#[derive(Default)]
struct CachePaddedAtomicU64(AtomicU64);

/// Global traffic byte counters used by `/traffic` and `/connections`.
/// Upload and download counters sit on separate 64-byte cache lines to avoid cross-core false sharing.
#[derive(Default)]
pub struct TrafficCounters {
    upload_total: CachePaddedAtomicU64,
    download_total: CachePaddedAtomicU64,
}

impl TrafficCounters {
    #[inline]
    pub fn add_upload(&self, n: u64) {
        self.upload_total.0.fetch_add(n, Ordering::Relaxed);
    }

    #[inline]
    pub fn add_download(&self, n: u64) {
        self.download_total.0.fetch_add(n, Ordering::Relaxed);
    }

    pub fn totals(&self) -> (u64, u64) {
        (
            self.upload_total.0.load(Ordering::Relaxed),
            self.download_total.0.load(Ordering::Relaxed),
        )
    }
}

/// Per-connection atomic traffic counters and cancellation handle bundled into a single `Arc`.
pub struct ConnCounters {
    pub upload: AtomicU64,
    pub download: AtomicU64,
    pub cancel: CancellationToken,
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

/// Wraps an outbound stream to track per-connection and global byte counts and support forced cancellation.
pub struct TrackedStream {
    inner: BoxedStream,
    conn: Arc<ConnCounters>,
    global: Arc<TrafficCounters>,
}

impl TrackedStream {
    pub fn new(
        inner: BoxedStream,
        conn: Arc<ConnCounters>,
        global: Arc<TrafficCounters>,
    ) -> Self {
        Self {
            inner,
            conn,
            global,
        }
    }
}

impl AsyncRead for TrackedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.conn.cancel.is_cancelled() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection closed by controller",
            )));
        }
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let delta = (buf.filled().len() - before) as u64;
                if delta > 0 {
                    self.conn.download.fetch_add(delta, Ordering::Relaxed);
                    self.global.add_download(delta);
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for TrackedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.conn.cancel.is_cancelled() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection closed by controller",
            )));
        }
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    let delta = n as u64;
                    self.conn.upload.fetch_add(delta, Ordering::Relaxed);
                    self.global.add_upload(delta);
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Measures latency of the first write (used by Smart when a protocol sends its handshake on first write).
pub struct FirstWriteCallbackStream {
    inner: BoxedStream,
    started_at: Option<Instant>,
    fired: bool,
    callback: Option<Box<dyn FnOnce(Option<&io::Error>, Duration) + Send + Sync>>,
}

impl FirstWriteCallbackStream {
    pub fn new(
        inner: BoxedStream,
        callback: impl FnOnce(Option<&io::Error>, Duration) + Send + Sync + 'static,
    ) -> Self {
        Self {
            inner,
            started_at: None,
            fired: false,
            callback: Some(Box::new(callback)),
        }
    }

    fn fire(&mut self, err: Option<&io::Error>) {
        if self.fired {
            return;
        }
        self.fired = true;
        let elapsed = self
            .started_at
            .map(|t| t.elapsed())
            .unwrap_or_else(|| Duration::from_millis(0));
        if let Some(cb) = self.callback.take() {
            cb(err, elapsed);
        }
    }
}

impl AsyncRead for FirstWriteCallbackStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FirstWriteCallbackStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.fired || buf.is_empty() {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        if self.started_at.is_none() {
            self.started_at = Some(Instant::now());
        }
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(0)) => {
                let err = io::Error::new(io::ErrorKind::WriteZero, "write zero on first write");
                self.fire(Some(&err));
                Poll::Ready(Err(err))
            }
            Poll::Ready(Ok(n)) => {
                self.fire(None);
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => {
                self.fire(Some(&e));
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Tracks time-to-first-response-byte for adaptive routing telemetry:
/// Arms request timestamp on first non-empty accepted write and fires callback
/// once on the first received payload byte or read error.
/// Zero-lock steady state: relies on `Pin<&mut Self>` exclusivity for `AsyncRead`/`AsyncWrite`.
pub struct FirstByteObserveStream {
    inner: BoxedStream,
    created_at: Instant,
    armed_at: Option<Instant>,
    observed: bool,
    callback: Option<Box<dyn FnOnce(Option<&io::Error>, Duration) + Send + Sync>>,
}

impl FirstByteObserveStream {
    pub fn new(
        inner: BoxedStream,
        callback: impl FnOnce(Option<&io::Error>, Duration) + Send + Sync + 'static,
    ) -> Self {
        Self::with_initial_arm(inner, None, callback)
    }

    pub fn with_initial_arm(
        inner: BoxedStream,
        armed_at: Option<Instant>,
        callback: impl FnOnce(Option<&io::Error>, Duration) + Send + Sync + 'static,
    ) -> Self {
        Self {
            inner,
            created_at: Instant::now(),
            armed_at,
            observed: false,
            callback: Some(Box::new(callback)),
        }
    }

    fn observe(&mut self, err: Option<&io::Error>) {
        if self.observed {
            return;
        }
        self.observed = true;
        // Measure from first client write if one occurred (ignoring browser preconnect/keep-alive
        // idle time); fall back to stream creation time for server-speaks-first protocols (SSH/SMTP).
        let latency = self.armed_at.unwrap_or(self.created_at).elapsed();
        if let Some(cb) = self.callback.take() {
            cb(err, latency);
        }
    }
}

impl AsyncRead for FirstByteObserveStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.observed || buf.remaining() == 0 {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    this.observe(None);
                } else if this.armed_at.is_some() {
                    let eof = io::Error::new(io::ErrorKind::UnexpectedEof, "eof before first byte");
                    this.observe(Some(&eof));
                } else {
                    // Clean EOF before client sent any request (e.g. idle preconnect close): do not penalize.
                    this.observed = true;
                    this.callback = None;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => {
                this.observe(Some(&e));
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for FirstByteObserveStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        let now = (!this.observed && !buf.is_empty() && this.armed_at.is_none()).then(Instant::now);
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    if let Some(t) = now {
                        this.armed_at = Some(t);
                    }
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub const RELAY_INIT_BUFFER_BYTES: usize = 8 * 1024;
pub const RELAY_MID_BUFFER_BYTES: usize = 32 * 1024 - 128;
/// Leave 256 B headroom below 64 KiB so full AEAD/TLS-framed batches (SS-2022, VMess, TLS 1.3)
/// fit inside a single 64 KiB OS socket buffer without splitting trailing auth tags across writes.
pub const RELAY_BUFFER_BYTES: usize = 64 * 1024 - 256;

const RELAY_GROW_MID_THRESHOLD: u64 = 16 * 1024;
const RELAY_GROW_MAX_THRESHOLD: u64 = 128 * 1024;
const RELAY_MAX_CHUNKS_PER_POLL: usize = 64;
/// Idle timeout after one direction reaches EOF (half-close) so zombie connections whose peer
/// never replies with FIN are reclaimed without ever cutting off active post-FIN streams.
pub const DEFAULT_HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy)]
enum CopyStep {
    Pending,
    Yield,
    Done(u64),
}

struct AdaptiveCopyBuf {
    buf: Vec<u8>,
    pos: usize,
    cap: usize,
    amt: u64,
    activity: u64,
    read_done: bool,
    need_flush: bool,
}

impl AdaptiveCopyBuf {
    #[inline]
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
            cap: 0,
            amt: 0,
            activity: 0,
            read_done: false,
            need_flush: false,
        }
    }

    #[inline]
    fn ensure_buf(&mut self) {
        let target = if self.amt >= RELAY_GROW_MAX_THRESHOLD {
            RELAY_BUFFER_BYTES
        } else if self.amt >= RELAY_GROW_MID_THRESHOLD {
            RELAY_MID_BUFFER_BYTES
        } else {
            RELAY_INIT_BUFFER_BYTES
        };
        if self.buf.len() < target {
            self.buf = vec![0u8; target];
        }
    }

    fn poll_copy<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
    ) -> Poll<io::Result<CopyStep>>
    where
        R: AsyncRead + ?Sized,
        W: AsyncWrite + ?Sized,
    {
        let mut chunks = 0usize;
        loop {
            if self.pos == self.cap && !self.read_done {
                if chunks >= RELAY_MAX_CHUNKS_PER_POLL {
                    return Poll::Ready(Ok(CopyStep::Yield));
                }
                self.ensure_buf();
                let mut read_buf = ReadBuf::new(&mut self.buf);
                match reader.as_mut().poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => {
                        let n = read_buf.filled().len();
                        if n == 0 {
                            self.read_done = true;
                        } else {
                            self.pos = 0;
                            self.cap = n;
                            self.activity = self.activity.wrapping_add(1);
                            chunks += 1;
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {
                        if self.need_flush {
                            match writer.as_mut().poll_flush(cx) {
                                Poll::Ready(Ok(())) => self.need_flush = false,
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        return Poll::Ready(Ok(CopyStep::Pending));
                    }
                }
            }

            while self.pos < self.cap {
                let n = ready!(writer.as_mut().poll_write(cx, &self.buf[self.pos..self.cap]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte into writer",
                    )));
                }
                self.pos += n;
                self.amt += n as u64;
                self.activity = self.activity.wrapping_add(1);
                self.need_flush = true;
            }

            if self.pos == self.cap && self.read_done {
                if self.need_flush {
                    ready!(writer.as_mut().poll_flush(cx))?;
                    self.need_flush = false;
                }
                self.buf = Vec::new();
                return Poll::Ready(Ok(CopyStep::Done(self.amt)));
            }
        }
    }
}

enum TransferState {
    Running(AdaptiveCopyBuf),
    ShuttingDown(u64),
    Done(u64),
}

impl TransferState {
    #[inline]
    fn activity(&self) -> u64 {
        match self {
            TransferState::Running(buf) => buf.activity,
            TransferState::ShuttingDown(_) | TransferState::Done(_) => u64::MAX,
        }
    }

    #[inline]
    fn amt(&self) -> u64 {
        match self {
            TransferState::Running(buf) => buf.amt,
            TransferState::ShuttingDown(amt) | TransferState::Done(amt) => *amt,
        }
    }
}

fn poll_transfer<R, W>(
    cx: &mut Context<'_>,
    state: &mut TransferState,
    mut reader: Pin<&mut R>,
    mut writer: Pin<&mut W>,
) -> io::Result<CopyStep>
where
    R: AsyncRead + ?Sized,
    W: AsyncWrite + ?Sized,
{
    loop {
        match state {
            TransferState::Running(buf) => match buf.poll_copy(cx, reader.as_mut(), writer.as_mut()) {
                Poll::Pending => return Ok(CopyStep::Pending),
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Ready(Ok(CopyStep::Pending)) => return Ok(CopyStep::Pending),
                Poll::Ready(Ok(CopyStep::Yield)) => return Ok(CopyStep::Yield),
                Poll::Ready(Ok(CopyStep::Done(amt))) => {
                    *state = TransferState::ShuttingDown(amt);
                }
            },
            TransferState::ShuttingDown(amt) => {
                let amt = *amt;
                match writer.as_mut().poll_shutdown(cx) {
                    Poll::Pending => return Ok(CopyStep::Pending),
                    Poll::Ready(Err(e))
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotConnected
                                | io::ErrorKind::BrokenPipe
                                | io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        *state = TransferState::Done(amt);
                        return Ok(CopyStep::Done(amt));
                    }
                    Poll::Ready(Err(e)) => return Err(e),
                    Poll::Ready(Ok(())) => {
                        *state = TransferState::Done(amt);
                        return Ok(CopyStep::Done(amt));
                    }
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
    half_close_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    last_half_close_activity: u64,
}

impl<'a, A, B> BidirectionalRelay<'a, A, B> {
    fn new(a: &'a mut A, b: &'a mut B, half_close_idle: Duration) -> Self {
        Self {
            a,
            b,
            a_to_b: TransferState::Running(AdaptiveCopyBuf::new()),
            b_to_a: TransferState::Running(AdaptiveCopyBuf::new()),
            half_close_idle,
            half_close_sleep: None,
            last_half_close_activity: 0,
        }
    }
}

impl<A, B> Future for BidirectionalRelay<'_, A, B>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    type Output = io::Result<(u64, u64)>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let ab = poll_transfer(
            cx,
            &mut this.a_to_b,
            Pin::new(&mut *this.a),
            Pin::new(&mut *this.b),
        )?;
        let ba = poll_transfer(
            cx,
            &mut this.b_to_a,
            Pin::new(&mut *this.b),
            Pin::new(&mut *this.a),
        )?;

        match (ab, ba) {
            (CopyStep::Done(a_amt), CopyStep::Done(b_amt)) => Poll::Ready(Ok((a_amt, b_amt))),
            (CopyStep::Yield, _) | (_, CopyStep::Yield) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            (CopyStep::Done(_), _) | (_, CopyStep::Done(_)) => {
                let other_act = if matches!(ab, CopyStep::Done(_)) {
                    this.b_to_a.activity()
                } else {
                    this.a_to_b.activity()
                };
                match this.half_close_sleep.as_mut() {
                    None => {
                        this.last_half_close_activity = other_act;
                        let mut sleep = Box::pin(tokio::time::sleep(this.half_close_idle));
                        if sleep.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(Ok((this.a_to_b.amt(), this.b_to_a.amt())));
                        }
                        this.half_close_sleep = Some(sleep);
                    }
                    Some(sleep) => {
                        if other_act != this.last_half_close_activity {
                            this.last_half_close_activity = other_act;
                            sleep
                                .as_mut()
                                .reset(tokio::time::Instant::now() + this.half_close_idle);
                            if sleep.as_mut().poll(cx).is_ready() {
                                return Poll::Ready(Ok((this.a_to_b.amt(), this.b_to_a.amt())));
                            }
                        } else if sleep.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(Ok((this.a_to_b.amt(), this.b_to_a.amt())));
                        }
                    }
                }
                Poll::Pending
            }
            _ => Poll::Pending,
        }
    }
}

/// Lock-free adaptive bidirectional TCP stream relay (lazy 8 KiB -> 32 KiB -> 64 KiB buffers)
/// with half-close propagation, idle-after-half-close reclamation, and cancellation.
pub async fn relay_bidirectional_with_half_close_timeout<A, B>(
    mut client: A,
    mut remote: B,
    cancel: CancellationToken,
    half_close_idle: Duration,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut relay = BidirectionalRelay::new(&mut client, &mut remote, half_close_idle);
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Ok((relay.a_to_b.amt(), relay.b_to_a.amt())),
        res = &mut relay => res,
    }
}

/// Lock-free adaptive bidirectional TCP stream relay using `DEFAULT_HALF_CLOSE_IDLE_TIMEOUT` (15s).
pub async fn relay_bidirectional<A, B>(
    client: A,
    remote: B,
    cancel: CancellationToken,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    relay_bidirectional_with_half_close_timeout(
        client,
        remote,
        cancel,
        DEFAULT_HALF_CLOSE_IDLE_TIMEOUT,
    )
    .await
}
