use super::{clean_path, copy_buf, format_uri_host, oth_err, put_or_spill, timed};
use crate::common::stream::{BoxedStream as BoxS, PrefixedStream};
use std::{
    io::Result as IoRes,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{
        ready, Context as Ctx,
        Poll::{self, Pending, Ready},
    },
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest,
    handshake::server::{ErrorResponse, Request as WsReq, Response as WsResp},
    http::{header::*, StatusCode},
    Message as M,
};
use {
    anyhow::Result,
    base64::{engine::general_purpose as b64, Engine},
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

fn decode_ws_early_data(val: &str, max_ed: usize) -> Option<Vec<u8>> {
    let s = val.trim();
    if s.is_empty() {
        return None;
    }
    let decoded = b64::URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| b64::URL_SAFE.decode(s))
        .or_else(|_| b64::STANDARD_NO_PAD.decode(s))
        .or_else(|_| b64::STANDARD.decode(s))
        .ok()?;
    let limit = if max_ed > 0 { max_ed } else { 4096 };
    (!decoded.is_empty() && decoded.len() <= limit).then_some(decoded)
}

pub async fn accept_ws<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static>(
    s: S,
    expected_path: &str,
    ed_header: &str,
    max_ed: usize,
    to: Duration,
) -> Result<BoxS> {
    let want_path = clean_path(expected_path.split('?').next().unwrap_or(expected_path));
    let ed_hdr_name = if ed_header.trim().is_empty() {
        "sec-websocket-protocol".to_string()
    } else {
        ed_header.trim().to_ascii_lowercase()
    };
    let early_out: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let early_cb = early_out.clone();
    let cb = move |req: &WsReq, mut resp: WsResp| -> std::result::Result<WsResp, ErrorResponse> {
        let req_path = req.uri().path();
        if want_path != "/" && req_path != want_path {
            let mut err = ErrorResponse::new(Some("Not Found".into()));
            *err.status_mut() = StatusCode::NOT_FOUND;
            return Err(err);
        }
        if let Some(proto_val) = req.headers().get("sec-websocket-protocol") {
            if let Ok(s) = proto_val.to_str() {
                if ed_hdr_name == "sec-websocket-protocol" {
                    if let Some(ed) = decode_ws_early_data(s, max_ed) {
                        if let Ok(mut g) = early_cb.lock() {
                            *g = ed;
                        }
                    }
                }
                if let Ok(hv) = HeaderValue::from_str(s) {
                    resp.headers_mut().insert("sec-websocket-protocol", hv);
                }
            }
        }
        if ed_hdr_name != "sec-websocket-protocol" {
            if let Some(v) = req
                .headers()
                .get(&ed_hdr_name)
                .and_then(|h| h.to_str().ok())
            {
                if let Some(ed) = decode_ws_early_data(v, max_ed) {
                    if let Ok(mut g) = early_cb.lock() {
                        *g = ed;
                    }
                }
            }
        }
        Ok(resp)
    };
    let inner = timed(
        to,
        tokio_tungstenite::accept_hdr_async(s, cb),
        "server WebSocket handshake timeout",
    )
    .await?;
    let ws = WsStream {
        inner,
        buf: BytesMut::with_capacity(8192),
        eof: false,
        pong: false,
    };
    let early = early_out
        .lock()
        .map(|mut g| std::mem::take(&mut *g))
        .unwrap_or_default();
    if early.is_empty() {
        Ok(Box::new(ws))
    } else {
        Ok(Box::new(PrefixedStream::new(early, ws)))
    }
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
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        ready!(Pin::new(&mut self.inner).poll_flush(cx)).map_err(oth_err)?;
        self.pong = false;
        Pin::new(self.inner.get_mut()).poll_shutdown(cx)
    }
}
