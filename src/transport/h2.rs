use super::{arr, clean_path, copy_buf, eof_err, format_uri_host, inv_err, io_err};
use super::{oth_err, put_or_spill, read_http_headers, timed, LazyHeaderStream, RespHeaderMode};
use std::{
    collections::HashMap,
    future::Future,
    io::{ErrorKind as K, Result as IoRes},
    pin::Pin,
    sync::{
        atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use {
    crate::common::stream::{BoxedStream as BoxS, PrefixedStream},
    parking_lot::Mutex,
};
use {
    anyhow::{bail, Result},
    bytes::{BufMut, Bytes, BytesMut},
    http::{Method, Request},
};
use {
    std::task::{
        ready, Context as Ctx,
        Poll::{self, Ready},
    },
    tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
};
type P<T> = Poll<IoRes<T>>;
pub const H2_STREAM_WINDOW: u32 = 4 * 1024 * 1024;
pub const H2_SERVER_STREAM_WINDOW: u32 = 4 * 1024 * 1024;
pub const H2_CONN_WINDOW: u32 = 16 * 1024 * 1024;
pub const H2_MAX_FRAME_SIZE: u32 = 64 * 1024;
pub const H2_MAX_SEND_BUF: usize = 1024 * 1024;
pub const H2_CLIENT_MAX_SEND_BUF: usize = 512 * 1024;
const H2_BULK_WINDOW: Duration = Duration::from_millis(500);
const H2_BULK_IDLE_DEMOTE: Duration = Duration::from_millis(1000);
const H2_BULK_PROMOTE_BYTES: u64 = 128 * 1024;
const H2_BULK_QUIET_BYTES: u64 = 32 * 1024;

pub async fn h2_client_handshake<T>(
    io: T,
    to: Duration,
    err_ctx: &'static str,
) -> Result<(
    h2::client::SendRequest<Bytes>,
    h2::client::Connection<T, Bytes>,
)>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut b = h2::client::Builder::new();
    b.initial_window_size(H2_STREAM_WINDOW)
        .initial_connection_window_size(H2_CONN_WINDOW)
        .max_frame_size(H2_MAX_FRAME_SIZE)
        .max_send_buffer_size(H2_CLIENT_MAX_SEND_BUF)
        .enable_push(false);
    timed(to, b.handshake(io), err_ctx).await
}

pub async fn h2_server_handshake<T>(
    io: T,
    to: Duration,
    err_ctx: &'static str,
) -> Result<h2::server::Connection<T, Bytes>>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut b = h2::server::Builder::new();
    b.initial_window_size(H2_SERVER_STREAM_WINDOW)
        .initial_connection_window_size(H2_CONN_WINDOW)
        .max_frame_size(H2_MAX_FRAME_SIZE)
        .max_send_buffer_size(H2_MAX_SEND_BUF)
        .max_concurrent_streams(256);
    timed(to, b.handshake(io), err_ctx).await
}
enum Rx {
    Resp(Mutex<h2::client::ResponseFuture>),
    Data(h2::RecvStream),
    Trailers(h2::RecvStream),
    Done,
}
struct H2BulkState {
    ctr: Arc<AtomicUsize>,
    win_start: Instant,
    win_bytes: u64,
    promoted: bool,
    pinned: bool,
}
pub struct H2Stream {
    send: h2::SendStream<Bytes>,
    rx: Rx,
    raw: BytesMut,
    out: BytesMut,
    tx: BytesMut,
    tx_slab_cap: usize,
    grpc: bool,
    srv_grpc: bool,
    acct: Option<(Arc<AtomicU64>, Arc<AtomicUsize>)>,
    bulk: Option<H2BulkState>,
    peer_cap: Option<Arc<AtomicU8>>,
    fast_bytes: bool,
}
#[inline]
fn note_io_bytes(
    acct: &Option<(Arc<AtomicU64>, Arc<AtomicUsize>)>,
    bulk: &mut Option<H2BulkState>,
    fast_bytes: bool,
    n: usize,
) {
    if n == 0 {
        return;
    }
    let n = n as u64;
    if fast_bytes {
        crate::transport::halo::HaloTelemetry::global()
            .bytes_fast_stream
            .fetch_add(n, Ordering::Relaxed);
    }
    if let Some((b, _)) = acct {
        b.fetch_add(n, Ordering::Relaxed);
    }
    if let Some(st) = bulk {
        if st.pinned {
            return;
        }
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(st.win_start);
        if elapsed >= H2_BULK_WINDOW {
            if st.promoted && (st.win_bytes < H2_BULK_QUIET_BYTES || elapsed >= H2_BULK_IDLE_DEMOTE)
            {
                st.promoted = false;
                st.ctr.fetch_sub(1, Ordering::AcqRel);
            }
            st.win_start = now;
            st.win_bytes = 0;
        }
        st.win_bytes = st.win_bytes.saturating_add(n);
        if !st.promoted && st.win_bytes >= H2_BULK_PROMOTE_BYTES {
            st.promoted = true;
            st.ctr.fetch_add(1, Ordering::AcqRel);
        }
    }
}
impl Drop for H2Stream {
    fn drop(&mut self) {
        if let Some((_, act)) = &self.acct {
            act.fetch_sub(1, Ordering::AcqRel);
        }
        if let Some(st) = &self.bulk {
            if st.promoted {
                st.ctr.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }
}
impl H2Stream {
    pub fn from_client_parts(
        send: h2::SendStream<Bytes>,
        resp: h2::client::ResponseFuture,
        bytes: Arc<AtomicU64>,
        active: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            send,
            rx: Rx::Resp(Mutex::new(resp)),
            raw: BytesMut::new(),
            out: BytesMut::with_capacity(8192),
            tx: BytesMut::new(),
            tx_slab_cap: 16 * 1024,
            grpc: false,
            srv_grpc: false,
            acct: Some((bytes, active)),
            bulk: None,
            peer_cap: None,
            fast_bytes: false,
        }
    }
    pub fn with_peer_cap_probe(mut self, slot: Arc<AtomicU8>) -> Self {
        self.peer_cap = Some(slot);
        self
    }
    pub fn with_fast_stream_bytes(mut self) -> Self {
        self.fast_bytes = true;
        self
    }
    pub fn with_bulk_counter(mut self, ctr: Arc<AtomicUsize>, immediate: bool) -> Self {
        if let Some(prev) = self.bulk.take() {
            if prev.promoted {
                prev.ctr.fetch_sub(1, Ordering::AcqRel);
            }
        }
        if immediate {
            ctr.fetch_add(1, Ordering::AcqRel);
        }
        self.bulk = Some(H2BulkState {
            ctr,
            win_start: Instant::now(),
            win_bytes: 0,
            promoted: immediate,
            pinned: immediate,
        });
        self
    }
    pub fn from_server_parts(
        send: h2::SendStream<Bytes>,
        recv: h2::RecvStream,
        grpc: bool,
    ) -> Self {
        Self {
            send,
            rx: Rx::Data(recv),
            raw: BytesMut::with_capacity(if grpc { 8192 } else { 0 }),
            out: BytesMut::with_capacity(8192),
            tx: BytesMut::new(),
            tx_slab_cap: 16 * 1024,
            grpc,
            srv_grpc: grpc,
            acct: None,
            bulk: None,
            peer_cap: None,
            fast_bytes: false,
        }
    }
    async fn connect(s: BoxS, uri: String, grpc: bool, to: Duration) -> Result<Self> {
        let mut b = Request::builder()
            .method(if grpc { Method::POST } else { Method::PUT })
            .uri(uri);
        if grpc {
            b = b
                .header("content-type", "application/grpc")
                .header("te", "trailers")
                .header("user-agent", "grpc-go/1.64.0");
        }
        let (cli, conn) = h2_client_handshake(s, to, "H2 handshake timeout").await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let (resp, send) = timed(to, cli.ready(), "H2 ready timeout")
            .await?
            .send_request(b.body(())?, false)?;
        Ok(Self {
            send,
            rx: Rx::Resp(Mutex::new(resp)),
            raw: BytesMut::with_capacity(if grpc { 8192 } else { 0 }),
            out: BytesMut::with_capacity(8192),
            tx: BytesMut::new(),
            tx_slab_cap: 16 * 1024,
            grpc,
            srv_grpc: false,
            acct: None,
            bulk: None,
            peer_cap: None,
            fast_bytes: false,
        })
    }
    fn poll_cap(&mut self, cx: &mut Ctx<'_>, want: usize) -> P<usize> {
        let target_cap = if want >= 16 * 1024 {
            (want * 2).min(128 * 1024)
        } else {
            want
        };
        if self.send.capacity() < target_cap {
            self.send.reserve_capacity(target_cap);
        }
        loop {
            if self.send.capacity() > 0 {
                return Ready(Ok(self.send.capacity()));
            }
            match ready!(self.send.poll_capacity(cx)) {
                None => return Ready(Err(io_err(K::BrokenPipe, "H2 closed"))),
                Some(Err(e)) => return Ready(Err(oth_err(e))),
                Some(Ok(0)) => {}
                Some(Ok(c)) => return Ready(Ok(c)),
            }
        }
    }
    fn poll_drain(&mut self, cx: &mut Ctx<'_>) -> P<()> {
        while !self.tx.is_empty() {
            let n = ready!(self.poll_cap(cx, self.tx.len()))?.min(self.tx.len());
            self.send
                .send_data(self.tx.split_to(n).freeze(), false)
                .map_err(oth_err)?;
            note_io_bytes(&self.acct, &mut self.bulk, self.fast_bytes, n);
        }
        Ready(Ok(()))
    }
}
pub async fn connect_h2(s: BoxS, host: &str, path: &str, to: Duration) -> Result<H2Stream> {
    H2Stream::connect(
        s,
        format!("https://{}{}", format_uri_host(host), clean_path(path)),
        false,
        to,
    )
    .await
}
pub async fn connect_grpc(s: BoxS, host: &str, svc: &str, to: Duration) -> Result<H2Stream> {
    H2Stream::connect(
        s,
        format!(
            "https://{}/{}/Tun",
            format_uri_host(host),
            svc.trim_matches('/')
        ),
        true,
        to,
    )
    .await
}
pub fn decode_grpc_gun_frames(raw: &mut BytesMut, out: &mut BytesMut) -> IoRes<()> {
    while raw.len() >= 5 {
        if raw[0] != 0 {
            return Err(inv_err(format!("gRPC flag 0x{:02x}", raw[0])));
        }
        let gl = u32::from_be_bytes(arr(&raw[1..])) as usize;
        if gl > 4 * 1024 * 1024 {
            return Err(inv_err("gRPC frame > 4MiB"));
        }
        if raw.len() < 5 + gl {
            break;
        }
        let body = &raw.split_to(5 + gl)[5..];
        if body.is_empty() {
            continue;
        }
        if body[0] != 0x0a {
            return Err(inv_err("invalid gRPC protobuf tag"));
        }
        let (mut pl, mut sh, mut vl) = (0usize, 0u32, 0usize);
        for (i, &b) in body[1..].iter().enumerate() {
            if i >= 5 || (i == 4 && (b & 0xf0) != 0) {
                return Err(inv_err("gRPC varint overflow"));
            }
            pl |= ((b & 0x7f) as usize) << sh;
            sh += 7;
            if (b & 0x80) == 0 {
                vl = i + 1;
                break;
            }
        }
        let end = (vl > 0)
            .then(|| 1usize.checked_add(vl)?.checked_add(pl))
            .flatten()
            .filter(|&e| e <= body.len())
            .ok_or_else(|| inv_err("invalid gRPC payload"))?;
        out.put_slice(&body[1 + vl..end]);
    }
    Ok(())
}
impl AsyncRead for H2Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Ctx<'_>, buf: &mut ReadBuf<'_>) -> P<()> {
        let t = self.get_mut();
        if copy_buf(&mut t.out, buf) {
            return Ready(Ok(()));
        }
        loop {
            match &mut t.rx {
                Rx::Resp(f) => match ready!(Pin::new(f.get_mut()).poll(cx)) {
                    Ok(r) if r.status().is_success() => {
                        if let Some(slot) = t.peer_cap.take() {
                            let v = if r.headers().contains_key("accept-ranges") {
                                if r.headers().contains_key("x-content-type-options") {
                                    3
                                } else {
                                    2
                                }
                            } else {
                                1
                            };
                            slot.store(v, Ordering::Release);
                        }
                        t.rx = Rx::Data(r.into_body());
                    }
                    Ok(r) => {
                        t.rx = Rx::Done;
                        return Ready(Err(io_err(
                            K::ConnectionRefused,
                            format!("H2 {}", r.status()),
                        )));
                    }
                    Err(e) => {
                        t.rx = Rx::Done;
                        return Ready(Err(oth_err(e)));
                    }
                },
                Rx::Data(recv) => match ready!(recv.poll_data(cx)) {
                    None if t.grpc => {
                        if !t.raw.is_empty() {
                            t.rx = Rx::Done;
                            return Ready(Err(eof_err("truncated gRPC")));
                        }
                        let Rx::Data(r) = std::mem::replace(&mut t.rx, Rx::Done) else {
                            unreachable!()
                        };
                        t.rx = Rx::Trailers(r);
                    }
                    None => {
                        t.rx = Rx::Done;
                        return Ready(Ok(()));
                    }
                    Some(Err(e)) => return Ready(Err(oth_err(e))),
                    Some(Ok(c)) => {
                        let _ = recv.flow_control().release_capacity(c.len());
                        note_io_bytes(&t.acct, &mut t.bulk, t.fast_bytes, c.len());
                        if !t.grpc {
                            if !c.is_empty() {
                                put_or_spill(&c, &mut t.out, buf);
                                return Ready(Ok(()));
                            }
                        } else {
                            t.raw.put_slice(&c);
                            decode_grpc_gun_frames(&mut t.raw, &mut t.out)?;
                            if copy_buf(&mut t.out, buf) {
                                return Ready(Ok(()));
                            }
                        }
                    }
                },
                Rx::Trailers(recv) => {
                    let tr = ready!(recv.poll_trailers(cx)).map_err(oth_err)?;
                    t.rx = Rx::Done;
                    let hdr = |k| {
                        tr.as_ref()
                            .and_then(|h| h.get(k))
                            .and_then(|v| v.to_str().ok())
                    };
                    if let Some(c) = hdr("grpc-status").filter(|s| s.trim() != "0") {
                        return Ready(Err(oth_err(format!(
                            "gRPC {c}: {}",
                            hdr("grpc-message").unwrap_or("")
                        ))));
                    }
                    return Ready(Ok(()));
                }
                Rx::Done => return Ready(Ok(())),
            }
        }
    }
}
impl AsyncWrite for H2Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Ctx<'_>, buf: &[u8]) -> P<usize> {
        let t = self.get_mut();
        if buf.is_empty() {
            return Ready(Ok(0));
        }
        ready!(t.poll_drain(cx))?;
        let want = buf.len().min(H2_MAX_FRAME_SIZE as usize);
        let cap = ready!(t.poll_cap(cx, want))?;
        if !t.grpc {
            let n = want.min(cap);
            if t.tx.capacity() < n {
                t.tx.reserve(t.tx_slab_cap.max(n));
                t.tx_slab_cap = (t.tx_slab_cap * 4).min(256 * 1024);
            }
            t.tx.put_slice(&buf[..n]);
            let chunk = t.tx.split_to(n).freeze();
            t.send.send_data(chunk, false).map_err(oth_err)?;
            note_io_bytes(&t.acct, &mut t.bulk, t.fast_bytes, n);
            return Ready(Ok(n));
        }
        let n = want;
        let vl = 1 + usize::from(n >= 128) + usize::from(n >= 16384);
        t.tx.reserve(6 + vl + n);
        t.tx.put_u8(0);
        t.tx.put_u32((1 + vl + n) as u32);
        t.tx.put_u8(0x0a);
        let mut r = n;
        while r >= 0x80 {
            t.tx.put_u8((r as u8 & 0x7f) | 0x80);
            r >>= 7;
        }
        t.tx.put_u8(r as u8);
        t.tx.put_slice(&buf[..n]);
        let _ = t.poll_drain(cx)?;
        Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        self.get_mut().poll_drain(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        ready!(self.as_mut().poll_flush(cx))?;
        let t = self.get_mut();
        if t.srv_grpc {
            let mut tr = http::HeaderMap::new();
            tr.insert("grpc-status", http::HeaderValue::from_static("0"));
            if t.send.send_trailers(tr).is_err() {
                let _ = t.send.send_data(Bytes::new(), true);
            }
        } else {
            let _ = t.send.send_data(Bytes::new(), true);
        }
        Ready(Ok(()))
    }
}
fn build_http_req(
    m: &str,
    h: &str,
    p: &str,
    c: &str,
    upg: bool,
    ex: &[(String, String)],
) -> String {
    let m = if m.trim().is_empty() { "GET" } else { m.trim() };
    let mut r = format!(
        "{m} {} HTTP/1.1\r\nHost: {}\r\nConnection: {c}\r\n",
        clean_path(p),
        format_uri_host(h)
    );
    if upg {
        r.push_str("Upgrade: websocket\r\n");
    }
    let skip = ["host", "connection", if upg { "upgrade" } else { "" }];
    for (k, v) in ex {
        let kl = k.trim();
        if !kl.is_empty() && !skip.iter().any(|s| kl.eq_ignore_ascii_case(s)) {
            r.push_str(&format!("{kl}: {}\r\n", v.trim()));
        }
    }
    r.push_str("\r\n");
    r
}
pub type HttpObfsStream = LazyHeaderStream<BoxS>;
pub fn connect_http_obfs(
    s: BoxS,
    m: &str,
    h: &str,
    p: &str,
    ex: &[(String, String)],
) -> HttpObfsStream {
    LazyHeaderStream::new(
        s,
        BytesMut::from(build_http_req(m, h, p, "keep-alive", false, ex).as_bytes()),
        RespHeaderMode::HttpObfs,
    )
}
pub async fn connect_http_upgrade_with_headers(
    mut s: BoxS,
    m: &str,
    host: &str,
    path: &str,
    ex: &[(String, String)],
    to: Duration,
) -> Result<BoxS> {
    let req = build_http_req(m, host, path, "Upgrade", true, ex);
    let left = timed(
        to,
        async {
            s.write_all(req.as_bytes()).await?;
            s.flush().await?;
            let (code, line, left) = read_http_headers(&mut s, 8192, "EOF HTTPUpgrade 101").await?;
            if code != Some(101) {
                bail!("HTTPUpgrade: {line}");
            }
            Ok::<_, anyhow::Error>(left)
        },
        "HTTPUpgrade timeout",
    )
    .await?;
    Ok(if left.is_empty() {
        s
    } else {
        Box::new(PrefixedStream::new(left, s))
    })
}

pub async fn accept_h2_connection<S, F, Fut>(
    s: S,
    grpc: bool,
    expected_path: String,
    to: Duration,
    on_stream: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(H2Stream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut conn = h2_server_handshake(s, to, "server H2 handshake timeout").await?;
    let want_path = if grpc {
        let svc = expected_path.trim_matches('/');
        if svc.is_empty() {
            "/GunService/".to_string()
        } else {
            format!("/{svc}/")
        }
    } else {
        clean_path(&expected_path)
    };
    let on_stream = std::sync::Arc::new(on_stream);
    while let Some(res) = conn.accept().await {
        let (req, mut respond) = match res {
            Ok(pair) => pair,
            Err(_) => break,
        };
        let path = req.uri().path();
        let path_ok = if grpc {
            path.starts_with(&want_path)
        } else {
            want_path == "/" || path == want_path
        };
        if !path_ok {
            if let Ok(r) = http::Response::builder().status(404).body(()) {
                let _ = respond.send_response(r, true);
            }
            continue;
        }
        let mut rb = http::Response::builder().status(200);
        if grpc {
            rb = rb.header("content-type", "application/grpc");
        }
        let Ok(resp) = rb.body(()) else {
            continue;
        };
        let Ok(send) = respond.send_response(resp, false) else {
            continue;
        };
        let h2_stream = H2Stream::from_server_parts(send, req.into_body(), grpc);
        let cb = on_stream.clone();
        tokio::spawn(async move {
            cb(h2_stream).await;
        });
    }
    Ok(())
}

pub async fn accept_http_obfs(mut s: BoxS, to: Duration) -> Result<BoxS> {
    let (_, _, left) = timed(
        to,
        read_http_headers(&mut s, 8192, "EOF HTTP obfs request"),
        "server HTTP obfs timeout",
    )
    .await?;
    let inner: BoxS = if left.is_empty() {
        s
    } else {
        Box::new(PrefixedStream::new(left, s))
    };
    Ok(Box::new(LazyHeaderStream::new(
        inner,
        BytesMut::from("HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n\r\n".as_bytes()),
        RespHeaderMode::None,
    )))
}

pub async fn accept_http_upgrade(mut s: BoxS, expected_path: &str, to: Duration) -> Result<BoxS> {
    let want_path = clean_path(expected_path);
    let left = timed(
        to,
        async {
            let (h, end) = super::read_http_raw(&mut s, 8192, "EOF HTTPUpgrade request").await?;
            let first = std::str::from_utf8(
                &h[..h.windows(2).position(|w| w == b"\r\n").unwrap_or(end)],
            )
            .unwrap_or("");
            let req_path = first.split_whitespace().nth(1).unwrap_or("");
            let req_clean = req_path.split('?').next().unwrap_or(req_path);
            if want_path != "/" && req_clean != want_path {
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut s,
                    b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n",
                )
                .await;
                anyhow::bail!("HTTPUpgrade path mismatch: {req_clean}");
            }
            tokio::io::AsyncWriteExt::write_all(
                &mut s,
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            )
            .await?;
            tokio::io::AsyncWriteExt::flush(&mut s).await?;
            Ok::<Vec<u8>, anyhow::Error>(h[end..].to_vec())
        },
        "server HTTPUpgrade timeout",
    )
    .await?;
    Ok(if left.is_empty() {
        s
    } else {
        Box::new(PrefixedStream::new(left, s))
    })
}

pub fn write_quic_varint(v: u64, out: &mut BytesMut) {
    if v < (1 << 6) {
        out.put_u8(v as u8);
    } else if v < (1 << 14) {
        out.put_u16((v as u16) | 0x4000);
    } else if v < (1 << 30) {
        out.put_u32((v as u32) | 0x8000_0000);
    } else {
        out.put_u64(v | 0xc000_0000_0000_0000);
    }
}

pub fn read_quic_varint_slice(buf: &[u8]) -> Option<(u64, usize)> {
    let f = *buf.first()?;
    let len = 1usize << (f >> 6);
    (buf.len() >= len).then(|| {
        (
            buf[1..len]
                .iter()
                .fold((f & 0x3f) as u64, |v, &b| (v << 8) | b as u64),
            len,
        )
    })
}

pub async fn read_quic_varint_async<R: AsyncRead + Unpin>(r: &mut R) -> Result<u64> {
    let f = r.read_u8().await?;
    let mut v = (f & 0x3f) as u64;
    for _ in 1..(1usize << (f >> 6)) {
        v = (v << 8) | r.read_u8().await? as u64;
    }
    Ok(v)
}

pub fn put_qpack_int(bits: u8, mask: u8, mut v: usize, out: &mut BytesMut) {
    let mp = ((1u16 << bits) - 1) as usize;
    if v < mp {
        out.put_u8(mask | v as u8);
    } else {
        out.put_u8(mask | mp as u8);
        v -= mp;
        while v >= 128 {
            out.put_u8(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        out.put_u8(v as u8);
    }
}

fn read_qpack_int(buf: &[u8], pos: &mut usize, bits: u8) -> Option<usize> {
    let mp = ((1u16 << bits) - 1) as usize;
    let mut v = (*buf.get(*pos)? as usize) & mp;
    *pos += 1;
    if v < mp {
        return Some(v);
    }
    let mut sh = 0u32;
    loop {
        let b = *buf.get(*pos)?;
        *pos += 1;
        v = v.checked_add(((b & 0x7f) as usize).checked_shl(sh)?)?;
        if (b & 0x80) == 0 {
            return Some(v);
        }
        sh = sh.checked_add(7)?;
        if sh > 28 {
            return None;
        }
    }
}

// RFC 7541 Appendix B canonical HPACK/QPACK static Huffman codes for printable ASCII + NUL.
const HUFFMAN_CODES: &[(u8, u32, u8)] = &[
    (b'0', 0x00, 5),
    (b'1', 0x01, 5),
    (b'2', 0x02, 5),
    (b'a', 0x03, 5),
    (b'c', 0x04, 5),
    (b'e', 0x05, 5),
    (b'i', 0x06, 5),
    (b'o', 0x07, 5),
    (b's', 0x08, 5),
    (b't', 0x09, 5),
    (b' ', 0x14, 6),
    (b'%', 0x15, 6),
    (b'-', 0x16, 6),
    (b'.', 0x17, 6),
    (b'/', 0x18, 6),
    (b'3', 0x19, 6),
    (b'4', 0x1a, 6),
    (b'5', 0x1b, 6),
    (b'6', 0x1c, 6),
    (b'7', 0x1d, 6),
    (b'8', 0x1e, 6),
    (b'9', 0x1f, 6),
    (b'=', 0x20, 6),
    (b'A', 0x21, 6),
    (b'_', 0x22, 6),
    (b'b', 0x23, 6),
    (b'd', 0x24, 6),
    (b'f', 0x25, 6),
    (b'g', 0x26, 6),
    (b'h', 0x27, 6),
    (b'l', 0x28, 6),
    (b'm', 0x29, 6),
    (b'n', 0x2a, 6),
    (b'p', 0x2b, 6),
    (b'r', 0x2c, 6),
    (b'u', 0x2d, 6),
    (b':', 0x5c, 7),
    (b'B', 0x5d, 7),
    (b'C', 0x5e, 7),
    (b'D', 0x5f, 7),
    (b'E', 0x60, 7),
    (b'F', 0x61, 7),
    (b'G', 0x62, 7),
    (b'H', 0x63, 7),
    (b'I', 0x64, 7),
    (b'J', 0x65, 7),
    (b'K', 0x66, 7),
    (b'L', 0x67, 7),
    (b'M', 0x68, 7),
    (b'N', 0x69, 7),
    (b'O', 0x6a, 7),
    (b'P', 0x6b, 7),
    (b'Q', 0x6c, 7),
    (b'R', 0x6d, 7),
    (b'S', 0x6e, 7),
    (b'T', 0x6f, 7),
    (b'U', 0x70, 7),
    (b'V', 0x71, 7),
    (b'W', 0x72, 7),
    (b'Y', 0x73, 7),
    (b'j', 0x74, 7),
    (b'k', 0x75, 7),
    (b'q', 0x76, 7),
    (b'v', 0x77, 7),
    (b'w', 0x78, 7),
    (b'x', 0x79, 7),
    (b'y', 0x7a, 7),
    (b'z', 0x7b, 7),
    (b'&', 0xf8, 8),
    (b'*', 0xf9, 8),
    (b',', 0xfa, 8),
    (b';', 0xfb, 8),
    (b'X', 0xfc, 8),
    (b'Z', 0xfd, 8),
    (b'!', 0x3f8, 10),
    (b'"', 0x3f9, 10),
    (b'(', 0x3fa, 10),
    (b')', 0x3fb, 10),
    (b'?', 0x3fc, 10),
    (b'\'', 0x7fa, 11),
    (b'+', 0x7fb, 11),
    (b'|', 0x7fc, 11),
    (b'#', 0xffa, 12),
    (b'>', 0xffb, 12),
    (0, 0x1ff8, 13),
    (b'$', 0x1ff9, 13),
    (b'@', 0x1ffa, 13),
    (b'[', 0x1ffb, 13),
    (b']', 0x1ffc, 13),
    (b'~', 0x1ffd, 13),
    (b'^', 0x3ffc, 14),
    (b'}', 0x3ffd, 14),
    (b'<', 0x7ffc, 15),
    (b'`', 0x7ffd, 15),
    (b'{', 0x7ffe, 15),
    (b'\\', 0x7fff0, 19),
];

fn huffman_fast8_table() -> &'static [Option<(u8, u8)>; 256] {
    static TBL: std::sync::OnceLock<[Option<(u8, u8)>; 256]> = std::sync::OnceLock::new();
    TBL.get_or_init(|| {
        let mut t = [None; 256];
        for &(sym, code, len) in HUFFMAN_CODES {
            if len <= 8 {
                let shift = 8 - len;
                let base = (code << shift) as usize;
                let span = 1usize << shift;
                for slot in &mut t[base..base + span] {
                    *slot = Some((sym, len));
                }
            }
        }
        t
    })
}

pub(crate) fn decode_hpack_huffman(input: &[u8]) -> Option<Vec<u8>> {
    const MAX_HUFFMAN_OUT: usize = 8192;
    let fast8 = huffman_fast8_table();
    let (mut out, mut acc, mut bits) = (
        Vec::with_capacity((input.len() * 2).min(MAX_HUFFMAN_OUT)),
        0u64,
        0u8,
    );
    for &byte in input {
        acc = (acc << 8) | byte as u64;
        bits += 8;
        while bits >= 5 {
            let matched = if bits >= 8 {
                let idx = ((acc >> (bits - 8)) & 0xff) as usize;
                fast8[idx]
            } else {
                let idx = ((acc << (8 - bits)) & 0xff) as usize;
                fast8[idx].filter(|&(_, len)| len <= bits)
            }
            .or_else(|| {
                for &(sym, code, len) in HUFFMAN_CODES {
                    if len > 8 && bits >= len {
                        let top = ((acc >> (bits - len)) & ((1u64 << len) - 1)) as u32;
                        if top == code {
                            return Some((sym, len));
                        }
                    }
                }
                None
            });
            if let Some((sym, len)) = matched {
                if out.len() >= MAX_HUFFMAN_OUT {
                    return None;
                }
                out.push(sym);
                bits -= len;
                acc &= (1u64 << bits) - 1;
            } else {
                break;
            }
        }
    }
    if bits > 7 || (bits > 0 && acc != (1u64 << bits) - 1) {
        return None;
    }
    Some(out)
}

fn read_qpack_str(buf: &[u8], pos: &mut usize, bits: u8) -> Option<String> {
    let h = (*buf.get(*pos)? & (1u8 << bits)) != 0;
    let len = read_qpack_int(buf, pos, bits)?;
    let end = pos.checked_add(len)?;
    let raw = buf.get(*pos..end)?;
    *pos = end;
    let bytes = if h {
        decode_hpack_huffman(raw)?
    } else {
        raw.to_vec()
    };
    String::from_utf8(bytes).ok()
}

fn static_qpack_name(idx: usize) -> Option<&'static str> {
    match idx {
        0 => Some(":authority"),
        1 => Some(":path"),
        5 => Some("cookie"),
        15..=21 => Some(":method"),
        22 | 23 => Some(":scheme"),
        24..=28 | 63..=71 => Some(":status"),
        84 => Some("authorization"),
        95 => Some("user-agent"),
        _ => None,
    }
}

fn static_qpack_pair(idx: usize) -> Option<(&'static str, &'static str)> {
    match idx {
        1 => Some((":path", "/")),
        17 => Some((":method", "GET")),
        18 => Some((":method", "HEAD")),
        20 => Some((":method", "POST")),
        22 => Some((":scheme", "http")),
        23 => Some((":scheme", "https")),
        25 => Some((":status", "200")),
        27 => Some((":status", "404")),
        _ => None,
    }
}

pub fn encode_h3_headers_frame(prefix: &[u8], headers: &[(&str, &str)]) -> BytesMut {
    let mut qp = BytesMut::with_capacity(256);
    qp.put_slice(prefix);
    for &(k, v) in headers {
        put_qpack_int(3, 0x20, k.len(), &mut qp);
        qp.put_slice(k.as_bytes());
        put_qpack_int(7, 0, v.len(), &mut qp);
        qp.put_slice(v.as_bytes());
    }
    let mut frame = BytesMut::with_capacity(16 + qp.len());
    write_quic_varint(1, &mut frame);
    write_quic_varint(qp.len() as u64, &mut frame);
    frame.put_slice(&qp);
    frame
}

pub fn encode_h3_response_headers(status: &str, headers: &[(&str, &str)]) -> BytesMut {
    let mut all = Vec::with_capacity(1 + headers.len());
    all.push((":status", status));
    all.extend_from_slice(headers);
    encode_h3_headers_frame(&[0, 0], &all)
}

pub fn encode_h3_data_frame(body: &[u8]) -> BytesMut {
    let mut frame = BytesMut::with_capacity(16 + body.len());
    write_quic_varint(0, &mut frame);
    write_quic_varint(body.len() as u64, &mut frame);
    frame.put_slice(body);
    frame
}

fn insert_h3_hdr(map: &mut HashMap<String, String>, key: String, val: String) {
    if key == "cookie" {
        map.entry(key)
            .and_modify(|cur| {
                if !cur.is_empty() {
                    cur.push_str("; ");
                }
                cur.push_str(&val);
            })
            .or_insert(val);
    } else {
        map.insert(key, val);
    }
}

pub fn decode_h3_headers(qp: &[u8]) -> HashMap<String, String> {
    const MAX_H3_HEADERS: usize = 64;
    let mut map = HashMap::new();
    let mut pos = 0usize;
    if read_qpack_int(qp, &mut pos, 8).is_none() || read_qpack_int(qp, &mut pos, 7).is_none() {
        return map;
    }
    let mut count = 0usize;
    while pos < qp.len() && count < MAX_H3_HEADERS {
        count += 1;
        let b = qp[pos];
        if (b & 0x80) != 0 {
            let is_static = (b & 0x40) != 0;
            let Some(idx) = read_qpack_int(qp, &mut pos, 6) else {
                break;
            };
            if is_static {
                if let Some((k, v)) = static_qpack_pair(idx) {
                    insert_h3_hdr(&mut map, k.to_string(), v.to_string());
                }
            }
        } else if (b & 0xc0) == 0x40 {
            let is_static = (b & 0x10) != 0;
            let Some(idx) = read_qpack_int(qp, &mut pos, 4) else {
                break;
            };
            let Some(val) = read_qpack_str(qp, &mut pos, 7) else {
                break;
            };
            if is_static {
                if let Some(k) = static_qpack_name(idx) {
                    insert_h3_hdr(&mut map, k.to_string(), val);
                }
            }
        } else if (b & 0xe0) == 0x20 {
            let Some(name) = read_qpack_str(qp, &mut pos, 3) else {
                break;
            };
            let Some(val) = read_qpack_str(qp, &mut pos, 7) else {
                break;
            };
            insert_h3_hdr(&mut map, name.to_ascii_lowercase(), val);
        } else if (b & 0xf0) == 0x10 {
            if read_qpack_int(qp, &mut pos, 4).is_none() {
                break;
            }
        } else if read_qpack_int(qp, &mut pos, 3).is_none()
            || read_qpack_str(qp, &mut pos, 7).is_none()
        {
            break;
        }
    }
    map
}

pub async fn read_h3_headers_raw<R: AsyncRead + Unpin>(r: &mut R, lbl: &str) -> Result<Vec<u8>> {
    for _ in 0..8 {
        let ft = read_quic_varint_async(r).await?;
        let fl = read_quic_varint_async(r).await? as usize;
        if fl > 16_384 {
            bail!("{lbl} H3 frame > 16KiB");
        }
        let mut body = vec![0u8; fl];
        if fl > 0 {
            r.read_exact(&mut body).await?;
        }
        if ft == 1 {
            return Ok(body);
        }
    }
    bail!("{lbl} H3 missing HEADERS")
}

pub async fn read_h3_headers_map<R: AsyncRead + Unpin>(
    r: &mut R,
    lbl: &str,
) -> Result<HashMap<String, String>> {
    Ok(decode_h3_headers(&read_h3_headers_raw(r, lbl).await?))
}
