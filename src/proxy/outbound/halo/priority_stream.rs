use super::super::{prelude::ext::*, QuicBiStream};
use quinn::{RecvStream, SendStream};
use std::{
    any::Any,
    sync::{
        atomic::{AtomicUsize, Ordering::AcqRel},
        Arc,
    },
    time::Instant,
};
pub(crate) const PRIORITY_LOW_LAT: i32 = 20;
const PRIORITY_INIT: i32 = 10;
const PRIORITY_BULK: i32 = 0;
const BULK_RATE_WINDOW: Duration = Duration::from_millis(500);
const BULK_IDLE_DEMOTE: Duration = Duration::from_millis(1000);
const BULK_PROMOTE_BYTES: u64 = 128 * 1024;
const BULK_QUIET_BYTES: u64 = 32 * 1024;
const HEALTH_MIN_BULK_BYTES: u64 = 256 * 1024;
pub(crate) trait QuicStreamHealthSink: Send + Sync + 'static {
    fn on_first_rx(&self, ttfb_ms: u64);
    fn on_bulk_sample(&self, rx_bytes: u64, elapsed_ms: u64, max_rx_gap_ms: u64);
}
const HEALTH_WINDOW: Duration = Duration::from_millis(250);
pub(crate) struct PriorityQuicBiStream {
    inner: QuicBiStream,
    _owner: Option<Arc<dyn Any + Send + Sync>>,
    counters: Option<(Arc<AtomicUsize>, Arc<AtomicUsize>)>,
    rate_win_start: Instant,
    rate_win_bytes: u64,
    low_lat: bool,
    demoted: bool,
    pinned_bulk: bool,
    halo_fast_bytes: bool,
    health_sink: Option<Arc<dyn QuicStreamHealthSink>>,
    created_at: Option<Instant>,
    first_io_at: Option<Instant>,
    first_rx_reported: bool,
    rx_bytes: u64,
    window_start: Option<Instant>,
    last_rx_at: Option<Instant>,
    max_rx_gap_ms: u64,
}
impl PriorityQuicBiStream {
    pub(crate) fn new(
        send: SendStream,
        recv: RecvStream,
        low_lat: bool,
        counters: Option<(Arc<AtomicUsize>, Arc<AtomicUsize>)>,
    ) -> Self {
        let _ = send.set_priority(if low_lat {
            PRIORITY_LOW_LAT
        } else {
            PRIORITY_INIT
        });
        if let Some((active, _)) = &counters {
            active.fetch_add(1, AcqRel);
        }
        Self {
            inner: QuicBiStream { send, recv },
            _owner: None,
            counters,
            rate_win_start: Instant::now(),
            rate_win_bytes: 0,
            low_lat,
            demoted: false,
            pinned_bulk: false,
            halo_fast_bytes: false,
            health_sink: None,
            created_at: None,
            first_io_at: None,
            first_rx_reported: false,
            rx_bytes: 0,
            window_start: None,
            last_rx_at: None,
            max_rx_gap_ms: 0,
        }
    }
    pub(crate) fn with_immediate_bulk(mut self) -> Self {
        if !self.low_lat {
            self.pinned_bulk = true;
            if !self.demoted {
                self.demoted = true;
                let _ = self.inner.send.set_priority(PRIORITY_BULK);
                if let Some((_, bulk)) = &self.counters {
                    bulk.fetch_add(1, AcqRel);
                }
            }
        }
        self
    }
    pub(crate) fn with_owner(mut self, owner: Arc<dyn Any + Send + Sync>) -> Self {
        self._owner = Some(owner);
        self
    }
    pub(crate) fn with_health_sink(mut self, sink: Arc<dyn QuicStreamHealthSink>) -> Self {
        self.health_sink = Some(sink);
        self.created_at = Some(Instant::now());
        self
    }
    pub(crate) fn with_halo_fast_bytes(mut self) -> Self {
        self.halo_fast_bytes = true;
        self
    }
    #[inline]
    fn account_bytes(&mut self, n: usize) {
        if self.low_lat || self.pinned_bulk || n == 0 {
            return;
        }
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.rate_win_start);
        if elapsed >= BULK_RATE_WINDOW {
            if self.demoted
                && (self.rate_win_bytes < BULK_QUIET_BYTES || elapsed >= BULK_IDLE_DEMOTE)
            {
                self.demoted = false;
                let _ = self.inner.send.set_priority(PRIORITY_INIT);
                if let Some((_, bulk)) = &self.counters {
                    bulk.fetch_sub(1, AcqRel);
                }
            }
            self.rate_win_start = now;
            self.rate_win_bytes = 0;
        }
        self.rate_win_bytes = self.rate_win_bytes.saturating_add(n as u64);
        if !self.demoted && self.rate_win_bytes >= BULK_PROMOTE_BYTES {
            self.demoted = true;
            let _ = self.inner.send.set_priority(PRIORITY_BULK);
            if let Some((_, bulk)) = &self.counters {
                bulk.fetch_add(1, AcqRel);
            }
        }
    }
    #[inline]
    fn reset_rx_health_window(&mut self) {
        self.rx_bytes = 0;
        self.window_start = None;
        self.last_rx_at = None;
        self.max_rx_gap_ms = 0;
    }
    fn record_rx_health(&mut self, n: usize) {
        if self.health_sink.is_none() {
            return;
        }
        let now = Instant::now();
        if !self.first_rx_reported {
            self.first_rx_reported = true;
            let origin = self.first_io_at.or(self.created_at).unwrap_or(now);
            let ttfb_ms = now.saturating_duration_since(origin).as_millis() as u64;
            if let Some(sink) = &self.health_sink {
                sink.on_first_rx(ttfb_ms);
            }
        }
        if self
            .last_rx_at
            .is_some_and(|prev| now.saturating_duration_since(prev) >= Duration::from_millis(1500))
            && self.rx_bytes < HEALTH_MIN_BULK_BYTES
        {
            self.rx_bytes = n as u64;
            self.window_start = Some(now);
            self.last_rx_at = Some(now);
            self.max_rx_gap_ms = 0;
            return;
        }
        if let Some(prev) = self.last_rx_at {
            let gap = now.saturating_duration_since(prev).as_millis() as u64;
            if gap > self.max_rx_gap_ms {
                self.max_rx_gap_ms = gap;
            }
        }
        self.last_rx_at = Some(now);
        if self.window_start.is_none() {
            self.window_start = Some(now);
        }
        self.rx_bytes = self.rx_bytes.saturating_add(n as u64);
        if self.rx_bytes >= HEALTH_MIN_BULK_BYTES {
            if let Some(ws) = self.window_start {
                let elapsed = now.saturating_duration_since(ws);
                if elapsed >= HEALTH_WINDOW {
                    let elapsed_ms = (elapsed.as_millis() as u64).max(1);
                    if let Some(sink) = &self.health_sink {
                        sink.on_bulk_sample(self.rx_bytes, elapsed_ms, self.max_rx_gap_ms);
                    }
                    self.rx_bytes = 0;
                    self.window_start = Some(now);
                    self.last_rx_at = Some(now);
                    self.max_rx_gap_ms = 0;
                }
            }
        }
    }
    fn flush_rx_health(&mut self) {
        if self.health_sink.is_none() || self.rx_bytes < HEALTH_MIN_BULK_BYTES {
            return;
        }
        let now = Instant::now();
        let mut max_gap = self.max_rx_gap_ms;
        let end = if let Some(prev) = self.last_rx_at {
            let gap = now.saturating_duration_since(prev);
            if gap < Duration::from_millis(500) {
                let gap_ms = gap.as_millis() as u64;
                if gap_ms > max_gap {
                    max_gap = gap_ms;
                }
                now
            } else {
                prev
            }
        } else {
            now
        };
        let elapsed_ms = self
            .window_start
            .map(|ws| end.saturating_duration_since(ws).as_millis() as u64)
            .unwrap_or(1)
            .max(1);
        if let Some(sink) = &self.health_sink {
            sink.on_bulk_sample(self.rx_bytes, elapsed_ms, max_gap);
        }
        self.rx_bytes = 0;
        self.max_rx_gap_ms = 0;
    }
}
impl Drop for PriorityQuicBiStream {
    fn drop(&mut self) {
        self.flush_rx_health();
        if let Some((active, bulk)) = &self.counters {
            active.fetch_sub(1, AcqRel);
            if self.demoted {
                bulk.fetch_sub(1, AcqRel);
            }
        }
    }
}
impl AsyncRead for PriorityQuicBiStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>, b: &mut ReadBuf<'_>) -> P<()> {
        let before = b.filled().len();
        let had_cap = b.remaining() > 0;
        let res = Pin::new(&mut self.inner).poll_read(cx, b);
        if matches!(res, Ready(Ok(()))) {
            let n = b.filled().len().saturating_sub(before);
            if n > 0 {
                if self.halo_fast_bytes {
                    crate::transport::halo::HaloTelemetry::global()
                        .bytes_fast_stream
                        .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                }
                self.account_bytes(n);
                self.record_rx_health(n);
            } else if had_cap {
                self.flush_rx_health();
            }
        }
        res
    }
}
impl AsyncWrite for PriorityQuicBiStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>, b: &[u8]) -> P<usize> {
        if self.health_sink.is_some() && self.first_io_at.is_none() && !b.is_empty() {
            self.first_io_at = Some(Instant::now());
        }
        let res = Pin::new(&mut self.inner).poll_write(cx, b);
        if let Ready(Ok(n)) = res {
            if n > 0 && self.halo_fast_bytes {
                crate::transport::halo::HaloTelemetry::global()
                    .bytes_fast_stream
                    .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
            }
            self.account_bytes(n);
            if n > 0
                && self.health_sink.is_some()
                && (self
                    .last_rx_at
                    .is_some_and(|t| t.elapsed() >= Duration::from_millis(80))
                    || self.rx_bytes < HEALTH_MIN_BULK_BYTES)
            {
                self.reset_rx_health_window();
            }
        }
        res
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
