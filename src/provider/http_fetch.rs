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
    let mut current = Url::parse(url_str.trim()).with_context(|| format!("invalid provider url: {url_str}"))?;
    for _ in 0..=MAX_REDIRECTS {
        let scheme = current.scheme().to_ascii_lowercase();
        let is_tls = match scheme.as_str() {
            "https" => true,
            "http" => false,
            other => bail!("unsupported provider URL scheme: {other}"),
        };
        let raw_host = current
            .host_str()
            .ok_or_else(|| anyhow!("provider URL missing host"))?
            .to_string();
        let dial_host = raw_host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = current.port_or_known_default().unwrap_or(if is_tls { 443 } else { 80 });
        let mut path_and_query = current.path().to_string();
        if path_and_query.is_empty() {
            path_and_query.push('/');
        }
        if let Some(q) = current.query() {
            path_and_query.push('?');
            path_and_query.push_str(q);
        }

        let host_header = if (is_tls && port == 443) || (!is_tls && port == 80) {
            raw_host.clone()
        } else {
            format!("{raw_host}:{port}")
        };

        let basic_auth_header = if !current.username().is_empty() || current.password().is_some() {
            let user = percent_encoding::percent_decode_str(current.username())
                .decode_utf8_lossy()
                .into_owned();
            let pass = current
                .password()
                .map(|p| {
                    percent_encoding::percent_decode_str(p)
                        .decode_utf8_lossy()
                        .into_owned()
                })
                .unwrap_or_default();
            let b64 =
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
            Some(HeaderValue::from_str(&format!("Basic {b64}"))?)
        } else {
            None
        };

        let mut last_err = anyhow!("provider HTTP fetch failed");
        let mut resp_opt = None;
        for attempt in 0..2 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                bail!("provider HTTP fetch timed out");
            }
            let attempt_timeout = if attempt == 0 {
                (rem / 2).max(Duration::from_secs(3)).min(rem)
            } else {
                rem
            };
            let attempt_res = tokio::time::timeout(attempt_timeout, async {
                let tcp =
                    dial_direct_tcp(dns, &dial_host, None, port, true, attempt_timeout).await?;
                let stream: BoxedStream = if is_tls {
                    let tls_opts = TlsOptions {
                        sni: dial_host.clone(),
                        alpn: vec!["http/1.1".to_string()],
                        skip_cert_verify: false,
                    };
                    Box::new(connect_tls(tcp, &tls_opts, attempt_timeout).await?)
                } else {
                    Box::new(tcp)
                };

                let io = TokioIo::new(stream);
                let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });

                let mut req_builder = Request::builder()
                    .method(Method::GET)
                    .uri(&path_and_query)
                    .header(HOST, HeaderValue::from_str(&host_header)?)
                    .header(
                        USER_AGENT,
                        HeaderValue::from_str(&format!("Fletch/{}", crate::cli::FLETCH_VERSION))?,
                    );
                if let Some(ref auth) = basic_auth_header {
                    req_builder = req_builder.header(AUTHORIZATION, auth.clone());
                }
                let req = req_builder.body(Empty::<Bytes>::new())?;

                let resp = sender.send_request(req).await?;
                let status = resp.status();
                let loc = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                let body = Limited::new(resp.into_body(), MAX_BODY_BYTES)
                    .collect()
                    .await
                    .map_err(|e| anyhow!("provider response body error (limit {} bytes): {e}", MAX_BODY_BYTES))?
                    .to_bytes();
                Ok::<_, anyhow::Error>((status, loc, body.to_vec()))
            })
            .await
            .map_err(|_| anyhow!("provider HTTP fetch timed out"))
            .and_then(|r| r);

            match attempt_res {
                Ok(ok) => {
                    resp_opt = Some(ok);
                    break;
                }
                Err(e) => {
                    last_err = e;
                    if attempt == 0 && deadline.saturating_duration_since(Instant::now()) > Duration::from_millis(100) {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                    } else {
                        break;
                    }
                }
            }
        }
        let (status, location, body) = resp_opt.ok_or(last_err)?;
        if status.is_redirection() {
            if let Some(loc) = location {
                let mut next = current.join(&loc)?;
                // Never leak URL Basic Auth credentials across cross-origin redirects
                if next.origin() != current.origin() {
                    let _ = next.set_username("");
                    let _ = next.set_password(None);
                }
                current = next;
                continue;
            }
        }
        if !status.is_success() {
            bail!("provider HTTP fetch returned status {}", status.as_u16());
        }
        return Ok(body);
    }
    bail!("provider HTTP fetch exceeded redirect limit")
}
