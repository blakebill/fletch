pub mod h2;
pub mod tcp;
pub mod tls;
pub mod ws;

use crate::common::stream::BoxedStream;
use crate::config::ProxyConfig;
use crate::dns::DnsResolver;
use anyhow::{bail, Result};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct StreamTransportOptions {
    pub network: String,
    pub tls: bool,
    pub sni: String,
    pub alpn: Vec<String>,
    pub skip_cert_verify: bool,
    pub ws_path: String,
    pub ws_headers: Vec<(String, String)>,
    pub ws_max_early_data: usize,
    pub has_ws_opts: bool,
    pub h2_path: String,
    pub h2_hosts: Vec<String>,
    pub http_method: String,
    pub http_path: String,
    pub http_hosts: Vec<String>,
    pub http_headers: Vec<(String, String)>,
    pub grpc_service_name: String,
    pub tcp_concurrent: bool,
}

impl StreamTransportOptions {
    pub fn from_proxy(cfg: &ProxyConfig, force_tls: bool) -> Self {
        Self::from_proxy_with_concurrency(cfg, force_tls, true)
    }

    pub fn from_proxy_with_concurrency(
        cfg: &ProxyConfig,
        force_tls: bool,
        tcp_concurrent: bool,
    ) -> Self {
        let network = cfg.effective_network().trim().to_ascii_lowercase();
        let tls = force_tls || cfg.tls.unwrap_or(false);
        let sni = cfg.effective_sni();
        let mut alpn = cfg.alpn.clone().unwrap_or_default();
        if alpn.is_empty() && matches!(network.as_str(), "h2" | "grpc") {
            alpn.push("h2".to_string());
        } else if alpn.is_empty() && matches!(network.as_str(), "ws" | "httpupgrade") && tls {
            alpn.push("http/1.1".to_string());
        }

        let has_ws_opts = cfg.ws_opts.is_some();
        let (ws_path, ws_headers, ws_max_early_data) = if let Some(w) = &cfg.ws_opts {
            (
                if w.path.is_empty() {
                    "/".to_string()
                } else {
                    w.path.clone()
                },
                w.headers
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                w.max_early_data,
            )
        } else {
            ("/".to_string(), Vec::new(), 0)
        };

        let (h2_path, h2_hosts) = if let Some(h) = &cfg.h2_opts {
            (
                if h.path.is_empty() {
                    "/".to_string()
                } else {
                    h.path.clone()
                },
                h.host.clone(),
            )
        } else {
            ("/".to_string(), vec![sni.clone()])
        };

        let (http_method, http_path, http_hosts, http_headers) = if let Some(h) = &cfg.http_opts {
            let method = if h.method.is_empty() {
                "GET".to_string()
            } else {
                h.method.clone()
            };
            let path = h
                .path
                .first()
                .cloned()
                .unwrap_or_else(|| "/".to_string());
            let hosts = h
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.as_vec())
                .unwrap_or_else(|| vec![sni.clone()]);
            let extra_headers: Vec<(String, String)> = h
                .headers
                .iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
                .filter_map(|(k, v)| v.as_vec().into_iter().next().map(|val| (k.clone(), val)))
                .collect();
            (method, path, hosts, extra_headers)
        } else {
            ("GET".to_string(), "/".to_string(), vec![sni.clone()], Vec::new())
        };

        let grpc_service_name = cfg
            .grpc_opts
            .as_ref()
            .map(|g| g.grpc_service_name.clone())
            .unwrap_or_default();

        Self {
            network,
            tls,
            sni,
            alpn,
            skip_cert_verify: cfg.skip_cert_verify.unwrap_or(false),
            ws_path,
            ws_headers,
            ws_max_early_data,
            has_ws_opts,
            h2_path,
            h2_hosts,
            http_method,
            http_path,
            http_hosts,
            http_headers,
            grpc_service_name,
            tcp_concurrent,
        }
    }

    pub fn validate_network(&self) -> Result<()> {
        match self.network.as_str() {
            "" | "tcp" | "ws" | "h2" | "grpc" | "http" | "httpupgrade" => Ok(()),
            other => bail!(
                "unsupported stream transport network '{other}' (supported: tcp, ws, h2, grpc, http, httpupgrade)"
            ),
        }
    }
}

fn host_with_nondefault_port(base: &str, port: u16, is_tls: bool) -> String {
    let trimmed = base.trim();
    let is_default = (is_tls && port == 443) || (!is_tls && port == 80);
    if is_default {
        return trimmed.to_string();
    }
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            if trimmed[end + 1..].starts_with(':') {
                return trimmed.to_string();
            }
            return format!("{trimmed}:{port}");
        }
    }
    if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
        return format!("[{trimmed}]:{port}");
    }
    if trimmed.contains(':') {
        return trimmed.to_string();
    }
    format!("{trimmed}:{port}")
}

pub async fn wrap_stream_transport(
    mut stream: BoxedStream,
    server: &str,
    port: u16,
    opts: &StreamTransportOptions,
    timeout: Duration,
) -> Result<BoxedStream> {
    opts.validate_network()?;

    if opts.tls {
        let tls_opts = tls::TlsOptions {
            sni: opts.sni.clone(),
            alpn: opts.alpn.clone(),
            skip_cert_verify: opts.skip_cert_verify,
        };
        stream = Box::new(tls::connect_tls(stream, &tls_opts, timeout).await?);
    }

    match opts.network.as_str() {
        "ws" => {
            let host_header = opts
                .ws_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| {
                    let base = if opts.sni.is_empty() {
                        server
                    } else {
                        opts.sni.as_str()
                    };
                    host_with_nondefault_port(base, port, opts.tls)
                });
            let ws_stream = ws::connect_ws(
                stream,
                &host_header,
                &opts.ws_path,
                &opts.ws_headers,
                opts.tls,
                timeout,
            )
            .await?;
            Ok(Box::new(ws_stream))
        }
        "h2" => {
            let host = opts
                .h2_hosts
                .first()
                .cloned()
                .unwrap_or_else(|| opts.sni.clone());
            let h2_stream = h2::connect_h2(stream, &host, &opts.h2_path, timeout).await?;
            Ok(Box::new(h2_stream))
        }
        "grpc" => {
            let host = opts.sni.clone();
            let svc = if opts.grpc_service_name.is_empty() {
                "GunService"
            } else {
                opts.grpc_service_name.as_str()
            };
            let grpc_stream = h2::connect_grpc(stream, &host, svc, timeout).await?;
            Ok(Box::new(grpc_stream))
        }
        "http" => {
            let host = opts
                .http_hosts
                .first()
                .cloned()
                .unwrap_or_else(|| opts.sni.clone());
            let http_stream = h2::HttpObfsStream::with_headers(
                stream,
                &opts.http_method,
                &host,
                &opts.http_path,
                &opts.http_headers,
            );
            Ok(Box::new(http_stream))
        }
        "httpupgrade" => {
            let (host, path, extra_headers) = if opts.has_ws_opts {
                let h = opts
                    .ws_headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| v.clone())
                    .unwrap_or_else(|| opts.sni.clone());
                (h, opts.ws_path.as_str(), opts.ws_headers.as_slice())
            } else {
                let h = opts
                    .http_hosts
                    .first()
                    .cloned()
                    .unwrap_or_else(|| opts.sni.clone());
                (h, opts.http_path.as_str(), opts.http_headers.as_slice())
            };
            let http_stream = h2::connect_http_upgrade_with_headers(
                stream,
                &opts.http_method,
                &host,
                path,
                extra_headers,
                timeout,
            )
            .await?;
            Ok(http_stream)
        }
        "" | "tcp" => Ok(stream),
        other => bail!("unsupported stream transport network '{other}'"),
    }
}

pub async fn dial_stream_transport(
    dns: &DnsResolver,
    server: &str,
    port: u16,
    opts: &StreamTransportOptions,
    timeout: Duration,
) -> Result<BoxedStream> {
    opts.validate_network()?;
    let tcp_stream = tcp::dial_proxy_tcp(dns, server, port, opts.tcp_concurrent, timeout).await?;
    wrap_stream_transport(Box::new(tcp_stream), server, port, opts, timeout).await
}
