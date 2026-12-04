use crate::common::stream::BoxedStream;
use crate::dns::DnsResolver;
use crate::transport::tcp::dial_direct_tcp;
use crate::transport::tls::{connect_tls, TlsOptions};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::header::{HeaderValue, AUTHORIZATION, HOST, LOCATION, USER_AGENT};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use std::sync::Arc;
use std::time::{Duration, Instant};
use url::Url;

const MAX_REDIRECTS: usize = 5;
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

pub async fn fetch_url_bytes(url_str: &str, dns: &Arc<DnsResolver>, timeout: Duration) -> Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut cur = Url::parse(url_str.trim()).with_context(|| format!("invalid provider url: {url_str}"))?;
    for _ in 0..=MAX_REDIRECTS {
        let is_tls = match cur.scheme().to_ascii_lowercase().as_str() {
            "https" => true, "http" => false, s => bail!("unsupported provider URL scheme: {s}"),
        };
        let raw_host = cur.host_str().ok_or_else(|| anyhow!("provider URL missing host"))?.to_string();
        let dial_host = raw_host.trim_start_matches('[').trim_end_matches(']').to_string();
        let def_port = if is_tls { 443 } else { 80 };
        let port = cur.port_or_known_default().unwrap_or(def_port);
        let path_q = match (cur.path(), cur.query()) {
            ("", Some(q)) => format!("/?{q}"), ("", None) => "/".into(),
            (p, Some(q)) => format!("{p}?{q}"), (p, None) => p.into(),
        };
        let host_hdr = if port == def_port { raw_host.clone() } else { format!("{raw_host}:{port}") };
        let auth_hdr = if !cur.username().is_empty() || cur.password().is_some() {
            let dec = |s: &str| percent_encoding::percent_decode_str(s).decode_utf8_lossy().into_owned();
            let cred = format!("{}:{}", dec(cur.username()), cur.password().map(dec).unwrap_or_default());
            let b64 = base64::engine::general_purpose::STANDARD.encode(cred);
            Some(HeaderValue::from_str(&format!("Basic {b64}"))?)
        } else { None };

        let (mut last_err, mut resp_opt) = (anyhow!("provider HTTP fetch failed"), None);
        for attempt in 0..2 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() { bail!("provider HTTP fetch timed out"); }
            let to = if attempt == 0 { (rem / 2).max(Duration::from_secs(3)).min(rem) } else { rem };
            let res = tokio::time::timeout(to, async {
                let tcp = dial_direct_tcp(dns, &dial_host, None, port, true, to).await?;
                let stream: BoxedStream = if is_tls {
                    let opts = TlsOptions {
                        sni: dial_host.clone(), alpn: vec!["http/1.1".into()], skip_cert_verify: false,
                    };
                    Box::new(connect_tls(tcp, &opts, to).await?)
                } else { Box::new(tcp) };
                let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
                tokio::spawn(async move { let _ = conn.await; });
                let ua = format!("Fletch/{}", crate::cli::FLETCH_VERSION);
                let mut req = Request::builder().method(Method::GET).uri(&path_q)
                    .header(HOST, HeaderValue::from_str(&host_hdr)?)
                    .header(USER_AGENT, HeaderValue::from_str(&ua)?);
                if let Some(ref auth) = auth_hdr { req = req.header(AUTHORIZATION, auth.clone()); }
                let resp = sender.send_request(req.body(Empty::<Bytes>::new())?).await?;
                let status = resp.status();
                let loc = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()).map(str::to_string);
                let body = Limited::new(resp.into_body(), MAX_BODY_BYTES).collect().await
                    .map_err(|e| anyhow!("provider response body error (limit {MAX_BODY_BYTES}B): {e}"))?
                    .to_bytes();
                Ok::<_, anyhow::Error>((status, loc, body.to_vec()))
            }).await.map_err(|_| anyhow!("provider HTTP fetch timed out")).and_then(|r| r);

            match res {
                Ok(ok) => { resp_opt = Some(ok); break; }
                Err(e) => {
                    last_err = e;
                    let left = deadline.saturating_duration_since(Instant::now());
                    if attempt == 0 && left > Duration::from_millis(100) {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                    } else { break; }
                }
            }
        }
        let (status, location, body) = resp_opt.ok_or(last_err)?;
        if status.is_redirection() {
            if let Some(loc) = location {
                let mut next = cur.join(&loc)?;
                if next.origin() != cur.origin() {
                    let _ = next.set_username("");
                    let _ = next.set_password(None);
                }
                cur = next;
                continue;
            }
        }
        if !status.is_success() { bail!("provider HTTP fetch returned status {}", status.as_u16()); }
        return Ok(body);
    }
    bail!("provider HTTP fetch exceeded redirect limit")
}
