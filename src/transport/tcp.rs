use crate::dns::{dial_physical_tcp, DnsResolver};
use anyhow::{anyhow, Result};
use futures_util::future::select_ok;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;

pub async fn dial_proxy_tcp(
    dns: &DnsResolver,
    host: &str,
    port: u16,
    concurrent: bool,
    timeout: Duration,
) -> Result<TcpStream> {
    let ips = if let Ok(ip) = host.trim().parse::<IpAddr>() {
        vec![ip]
    } else {
        dns.resolve_proxy_server(host).await?
    };
    dial_ips_tcp(&ips, port, concurrent, timeout).await
}

pub async fn dial_direct_tcp(
    dns: &DnsResolver,
    host: &str,
    dst_ip: Option<IpAddr>,
    port: u16,
    concurrent: bool,
    timeout: Duration,
) -> Result<TcpStream> {
    let ips = if let Some(ip) = dst_ip {
        vec![ip]
    } else if let Ok(ip) = host.trim().parse::<IpAddr>() {
        vec![ip]
    } else {
        dns.resolve_direct(host).await?
    };
    dial_ips_tcp(&ips, port, concurrent, timeout).await
}

pub async fn dial_ips_tcp(
    ips: &[IpAddr],
    port: u16,
    concurrent: bool,
    timeout: Duration,
) -> Result<TcpStream> {
    if ips.is_empty() {
        return Err(anyhow!("no destination IP addresses to dial"));
    }
    if !concurrent || ips.len() == 1 {
        let mut last_err = anyhow!("tcp dial failed");
        for &ip in ips {
            match dial_physical_tcp(SocketAddr::new(ip, port), timeout).await {
                Ok(s) => return Ok(s),
                Err(e) => last_err = e,
            }
        }
        return Err(last_err);
    }

    let futs: Vec<_> = ips
        .iter()
        .take(4)
        .map(|&ip| Box::pin(dial_physical_tcp(SocketAddr::new(ip, port), timeout)))
        .collect();
    match select_ok(futs).await {
        Ok((stream, _)) => Ok(stream),
        Err(e) => Err(e),
    }
}
