use super::{clean_path, copy_bytes_to_read_buf, format_uri_host, io_err};
use anyhow::{anyhow, Result};
use bytes::{Bytes, BytesMut};
use futures_util::{Sink, Stream};
use std::{io, pin::Pin, task::{ready, Context, Poll}, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::{
    tungstenite::{client::IntoClientRequest, http::header::{HeaderName, HeaderValue}, Message},
    WebSocketStream,
};

pub struct WsStream<S> { inner: WebSocketStream<S>, read_buf: BytesMut, eof: bool, pong_needs_flush: bool }

pub async fn connect_ws<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S, host: &str, path: &str, extra_headers: &[(String, String)], is_tls: bool, timeout: Duration,
) -> Result<WsStream<S>> {
    let p = clean_path(path);
    let clean = match p.split_once('?') {
        Some((base, q)) => {
            let kept: Vec<&str> = q.split('&').filter(|kv| !kv.split('=').next().unwrap_or("").eq_ignore_ascii_case("ed")).collect();
            if kept.is_empty() { base.into() } else { format!("{base}?{}", kept.join("&")) }
        }
        None => p,
    };
    let mut req = format!("{}://{}{}", if is_tls { "wss" } else { "ws" }, format_uri_host(host), clean).into_client_request()?;
    for (k, v) in extra_headers {
        if let (Ok(n), Ok(val)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) { req.headers_mut().insert(n, val); }
    }
    let (ws, _) = tokio::time::timeout(timeout, tokio_tungstenite::client_async(req, stream))
        .await.map_err(|_| anyhow!("WebSocket handshake timeout"))??;
    Ok(WsStream { inner: ws, read_buf: BytesMut::with_capacity(8192), eof: false, pong_needs_flush: false })
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    fn try_flush_pong(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.pong_needs_flush {
            if let Poll::Ready(res) = Pin::new(&mut self.inner).poll_flush(cx) {
                res.map_err(|e| io_err(io::ErrorKind::Other, e))?;
                self.pong_needs_flush = false;
            }
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.try_flush_pong(cx)?;
        if copy_bytes_to_read_buf(&mut self.read_buf, buf) || self.eof { return Poll::Ready(Ok(())); }
        loop {
            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Pending => { self.try_flush_pong(cx)?; return Poll::Pending; }
                Poll::Ready(None) => { self.eof = true; return Poll::Ready(Ok(())); }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(io_err(io::ErrorKind::Other, e))),
                Poll::Ready(Some(Ok(msg))) => {
                    let data: &[u8] = match &msg {
                        Message::Binary(d) => d.as_ref(),
                        Message::Text(t) => t.as_bytes(),
                        Message::Close(_) => { self.eof = true; return Poll::Ready(Ok(())); }
                        Message::Ping(_) => { self.pong_needs_flush = true; continue; }
                        Message::Pong(_) | Message::Frame(_) => continue,
                    };
                    if data.is_empty() { continue; }
                    let n = data.len().min(buf.remaining());
                    buf.put_slice(&data[..n]);
                    if n < data.len() { self.read_buf.extend_from_slice(&data[n..]); }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() { return Poll::Ready(Ok(0)); }
        ready!(Pin::new(&mut self.inner).poll_ready(cx)).map_err(|e| io_err(io::ErrorKind::Other, e))?;
        Pin::new(&mut self.inner).start_send(Message::Binary(Bytes::copy_from_slice(buf))).map_err(|e| io_err(io::ErrorKind::Other, e))?;
        if let Poll::Ready(res) = Pin::new(&mut self.inner).poll_flush(cx) {
            res.map_err(|e| io_err(io::ErrorKind::Other, e))?;
            self.pong_needs_flush = false;
        }
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.inner).poll_flush(cx)).map_err(|e| io_err(io::ErrorKind::Other, e))?;
        self.pong_needs_flush = false;
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { self.as_mut().poll_flush(cx) }
}
