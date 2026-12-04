use crate::dns::{dial_physical_tcp, DnsResolver};
use anyhow::{anyhow, Result};
use futures_util::future::select_ok;
use std::{net::{IpAddr, SocketAddr}, time::Duration};
use tokio::net::TcpStream;

#[inline]
pub(crate) fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    host.trim().trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok()
}

pub async fn dial_proxy_tcp(dns: &DnsResolver, host: &str, port: u16, concurrent: bool, timeout: Duration) -> Result<TcpStream> {
    let ips = match parse_ip_literal(host) { Some(ip) => vec![ip], None => dns.resolve_proxy_server(host).await? };
    dial_ips_tcp(&ips, port, concurrent, timeout).await
}

pub async fn dial_direct_tcp(
    dns: &DnsResolver, host: &str, dst_ip: Option<IpAddr>, port: u16, concurrent: bool, timeout: Duration,
) -> Result<TcpStream> {
    let ips = match dst_ip.or_else(|| parse_ip_literal(host)) { Some(ip) => vec![ip], None => dns.resolve_direct(host).await? };
    dial_ips_tcp(&ips, port, concurrent, timeout).await
}

pub async fn dial_ips_tcp(ips: &[IpAddr], port: u16, concurrent: bool, timeout: Duration) -> Result<TcpStream> {
    if ips.is_empty() { return Err(anyhow!("no destination IP addresses to dial")); }
    let mut last_err = anyhow!("tcp dial failed");
    if !concurrent || ips.len() == 1 {
        for &ip in ips {
            match dial_physical_tcp(SocketAddr::new(ip, port), timeout).await { Ok(s) => return Ok(s), Err(e) => last_err = e }
        }
        return Err(last_err);
    }
    for batch in ips.chunks(4) {
        let futs: Vec<_> = batch.iter().map(|&ip| Box::pin(dial_physical_tcp(SocketAddr::new(ip, port), timeout))).collect();
        match select_ok(futs).await { Ok((s, _)) => return Ok(s), Err(e) => last_err = e }
    }
    Err(last_err)
}
