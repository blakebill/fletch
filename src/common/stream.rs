use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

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

/// Global traffic byte counters used by `/traffic` and `/connections`.
#[derive(Default)]
pub struct TrafficCounters {
    pub upload_total: AtomicU64,
    pub download_total: AtomicU64,
}

impl TrafficCounters {
    pub fn add_upload(&self, n: u64) {
        self.upload_total.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_download(&self, n: u64) {
        self.download_total.fetch_add(n, Ordering::Relaxed);
    }

    pub fn totals(&self) -> (u64, u64) {
        (
            self.upload_total.load(Ordering::Relaxed),
            self.download_total.load(Ordering::Relaxed),
        )
    }
}

/// Wraps an outbound stream to track per-connection and global byte counts and support forced cancellation.
pub struct TrackedStream {
    inner: BoxedStream,
    conn_up: Arc<AtomicU64>,
    conn_down: Arc<AtomicU64>,
    global: Arc<TrafficCounters>,
    cancel: CancellationToken,
}

impl TrackedStream {
    pub fn new(
        inner: BoxedStream,
        conn_up: Arc<AtomicU64>,
        conn_down: Arc<AtomicU64>,
        global: Arc<TrafficCounters>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            inner,
            conn_up,
            conn_down,
            global,
            cancel,
        }
    }
}

impl AsyncRead for TrackedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.cancel.is_cancelled() {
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
                    self.conn_down.fetch_add(delta, Ordering::Relaxed);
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
        if self.cancel.is_cancelled() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection closed by controller",
            )));
        }
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    let delta = n as u64;
                    self.conn_up.fetch_add(delta, Ordering::Relaxed);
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
        if self.fired {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        if self.started_at.is_none() {
            self.started_at = Some(Instant::now());
        }
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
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

/// Exact port of `d:\WorkFiles\mihomo\adapter\outboundgroup\smart_first_byte.go`:
/// Arms request timestamp on first write (or first read if server-first) and fires callback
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
        Self {
            inner,
            created_at: Instant::now(),
            armed_at: None,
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
                } else {
                    let eof = io::Error::new(io::ErrorKind::UnexpectedEof, "eof before first byte");
                    this.observe(Some(&eof));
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
        if !this.observed && !buf.is_empty() && this.armed_at.is_none() {
            this.armed_at = Some(Instant::now());
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub const RELAY_BUFFER_BYTES: usize = 32 * 1024;

/// Lock-free bidirectional TCP stream relay (32 KiB buffers) with half-close propagation and cancellation.
pub async fn relay_bidirectional<A, B>(
    mut client: A,
    mut remote: B,
    cancel: CancellationToken,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Ok((0, 0)),
        res = tokio::io::copy_bidirectional_with_sizes(
            &mut client,
            &mut remote,
            RELAY_BUFFER_BYTES,
            RELAY_BUFFER_BYTES,
        ) => res,
    }
}
