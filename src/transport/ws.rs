use super::{clean_path, copy_buf, format_uri_host, oth_err, put_or_spill, timed};
use std::{
    io::Result as IoRes,
    pin::Pin,
    task::{
        ready, Context as Ctx,
        Poll::{self, Pending, Ready},
    },
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, http::header::*, Message as M};
use {
    anyhow::Result,
    bytes::{Bytes, BytesMut},
    futures_util::{Sink, Stream},
    std::time::Duration,
};
type P<T> = Poll<IoRes<T>>;
pub struct WsStream<S> {
    inner: tokio_tungstenite::WebSocketStream<S>,
    buf: BytesMut,
    eof: bool,
    pong: bool,
}
pub async fn connect_ws<S: AsyncRead + AsyncWrite + Unpin>(
    s: S,
    host: &str,
    path: &str,
    ex: &[(String, String)],
    tls: bool,
    to: Duration,
) -> Result<WsStream<S>> {
    let p = clean_path(path);
    let clean = p.split_once('?').map_or_else(
        || p.clone(),
        |(b, q)| {
            let keep: Vec<_> = q
                .split('&')
                .filter(|x| !x.split('=').next().unwrap_or("").eq_ignore_ascii_case("ed"))
                .collect();
            if keep.is_empty() {
                b.into()
            } else {
                format!("{b}?{}", keep.join("&"))
            }
        },
    );
    let mut req = format!(
        "{}://{}{clean}",
        if tls { "wss" } else { "ws" },
        format_uri_host(host)
    )
    .into_client_request()?;
    for (k, v) in ex {
        if let (Ok(n), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            req.headers_mut().insert(n, val);
        }
    }
    let (inner, _) = timed(
        to,
        tokio_tungstenite::client_async(req, s),
        "WebSocket timeout",
    )
    .await?;
    Ok(WsStream {
        inner,
        buf: BytesMut::with_capacity(8192),
        eof: false,
        pong: false,
    })
}
impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>, d: &mut ReadBuf<'_>) -> P<()> {
        loop {
            if self.pong
                && Pin::new(&mut self.inner)
                    .poll_flush(cx)
                    .map_err(oth_err)?
                    .is_ready()
            {
                self.pong = false;
            }
            if copy_buf(&mut self.buf, d) || self.eof {
                return Ready(Ok(()));
            }
            match Pin::new(&mut self.inner).poll_next(cx) {
                Pending => return Pending,
                Ready(None | Some(Ok(M::Close(_)))) => {
                    self.eof = true;
                    return Ready(Ok(()));
                }
                Ready(Some(Err(e))) => return Ready(Err(oth_err(e))),
                Ready(Some(Ok(M::Ping(_)))) => self.pong = true,
                Ready(Some(Ok(msg))) => {
                    let b = match &msg {
                        M::Binary(v) => v.as_ref(),
                        M::Text(t) => t.as_bytes(),
                        _ => continue,
                    };
                    if !b.is_empty() {
                        put_or_spill(b, &mut self.buf, d);
                        return Ready(Ok(()));
                    }
                }
            }
        }
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>, b: &[u8]) -> P<usize> {
        if b.is_empty() {
            return Ready(Ok(0));
        }
        ready!(Pin::new(&mut self.inner).poll_ready(cx)).map_err(oth_err)?;
        Pin::new(&mut self.inner)
            .start_send(M::Binary(Bytes::copy_from_slice(b)))
            .map_err(oth_err)?;
        if Pin::new(&mut self.inner)
            .poll_flush(cx)
            .map_err(oth_err)?
            .is_ready()
        {
            self.pong = false;
        }
        Ready(Ok(b.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        ready!(Pin::new(&mut self.inner).poll_flush(cx)).map_err(oth_err)?;
        self.pong = false;
        Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        self.poll_flush(cx)
    }
}
