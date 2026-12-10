use super::{arr, clean_path, copy_buf, eof_err, format_uri_host, inv_err, io_err};
use super::{oth_err, put_or_spill, read_http_headers, timed, LazyHeaderStream, RespHeaderMode};
use std::{
    future::Future,
    io::{ErrorKind as K, Result as IoRes},
    pin::Pin,
    time::Duration,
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
    tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
};
type P<T> = Poll<IoRes<T>>;
enum Rx {
    Resp(Mutex<h2::client::ResponseFuture>),
    Data(h2::RecvStream),
    Trailers(h2::RecvStream),
    Done,
}
pub struct H2Stream {
    send: h2::SendStream<Bytes>,
    rx: Rx,
    raw: BytesMut,
    out: BytesMut,
    tx: BytesMut,
    grpc: bool,
}
impl H2Stream {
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
        let (cli, conn) = timed(to, h2::client::handshake(s), "H2 handshake timeout").await?;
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
            grpc,
        })
    }
    fn poll_cap(&mut self, cx: &mut Ctx<'_>, want: usize) -> P<usize> {
        if self.send.capacity() < want {
            self.send.reserve_capacity(want);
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
                    Ok(r) if r.status().is_success() => t.rx = Rx::Data(r.into_body()),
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
        let n = buf.len().min(16384);
        let _ = ready!(t.poll_cap(cx, n))?;
        if t.grpc {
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
        }
        t.tx.put_slice(&buf[..n]);
        let _ = t.poll_drain(cx)?;
        Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        self.get_mut().poll_drain(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        ready!(self.as_mut().poll_flush(cx))?;
        let _ = self.get_mut().send.send_data(Bytes::new(), true);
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
