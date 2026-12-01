use crate::common::stream::{BoxedStream, PrefixedStream};
use crate::common::{Metadata, Network, TargetAddr};
use crate::tunnel::Tunnel;
use anyhow::{bail, Result};
use bytes::{BufMut, BytesMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

pub async fn start_mixed_listener(
    bind_addr: SocketAddr,
    tunnel: Arc<Tunnel>,
    shutdown: CancellationToken,
) -> Result<SocketAddr> {
    let listener = TcpListener::bind(bind_addr).await.map_err(|e| {
        anyhow::anyhow!("Failed to bind Mixed proxy listener on {bind_addr}: {e}")
    })?;
    let local = listener.local_addr()?;
    crate::flog_event!(
        crate::log_store::LogLevel::Info,
        "inbound",
        "mixed_ready",
        "Mixed proxy listening at {local}"
    );

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                res = listener.accept() => {
                    match res {
                        Ok((stream, peer)) => {
                            crate::common::stream::tune_tcp_stream(&stream);
                            let t = tunnel.clone();
                            tokio::spawn(async move {
                                if let Err(err) = handle_mixed_client(stream, peer, t).await {
                                    crate::klog_debug!("mixed client {peer} closed: {err:#}");
                                }
                            });
                        }
                        Err(err) => {
                            crate::klog_warn!("mixed accept error: {err}");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });

    Ok(local)
}

async fn handle_mixed_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    tunnel: Arc<Tunnel>,
) -> Result<()> {
    let mut buf = [0u8; 512];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    if buf[0] == 0x05 {
        handle_socks5(stream, &buf[..n], peer, tunnel).await
    } else if buf[0] == 0x04 {
        let client: BoxedStream = if n > 1 {
            Box::new(PrefixedStream::new(buf[1..n].to_vec(), stream))
        } else {
            Box::new(stream)
        };
        handle_socks4(client, peer, tunnel).await
    } else {
        handle_http(stream, &buf[..n], peer, tunnel).await
    }
}

async fn handle_socks4(
    mut stream: BoxedStream,
    peer: SocketAddr,
    tunnel: Arc<Tunnel>,
) -> Result<()> {
    let cmd = stream.read_u8().await?;
    let port = stream.read_u16().await?;
    let mut ip_bytes = [0u8; 4];
    stream.read_exact(&mut ip_bytes).await?;
    // Read null-terminated userid (bounded to 512 bytes to prevent unbounded memory/CPU DoS)
    const MAX_SOCKS4_STR_LEN: usize = 512;
    let mut userid_len = 0usize;
    loop {
        let b = stream.read_u8().await?;
        if b == 0 {
            break;
        }
        userid_len += 1;
        if userid_len > MAX_SOCKS4_STR_LEN {
            bail!("SOCKS4 userid exceeds {MAX_SOCKS4_STR_LEN} bytes");
        }
    }
    let target = if ip_bytes[0] == 0 && ip_bytes[1] == 0 && ip_bytes[2] == 0 && ip_bytes[3] != 0 {
        // SOCKS4a domain (bounded to 512 bytes)
        let mut domain = Vec::with_capacity(64);
        loop {
            let b = stream.read_u8().await?;
            if b == 0 {
                break;
            }
            if domain.len() >= MAX_SOCKS4_STR_LEN {
                bail!("SOCKS4a domain exceeds {MAX_SOCKS4_STR_LEN} bytes");
            }
            domain.push(b);
        }
        TargetAddr::Domain(String::from_utf8(domain)?, port)
    } else {
        TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip_bytes)), port))
    };
    if cmd != 0x01 {
        stream.write_all(&[0x00, 0x5b, 0, 0, 0, 0, 0, 0]).await?;
        bail!("unsupported SOCKS4 command {cmd}");
    }
    stream.write_all(&[0x00, 0x5a, 0, 0, 0, 0, 0, 0]).await?;
    let meta = Metadata::from_target(Network::Tcp, "Socks4", Some(peer), target);
    tunnel.handle_tcp_stream(stream, meta).await
}

async fn read_at_least(
    stream: &mut TcpStream,
    buf: &mut [u8],
    filled: &mut usize,
    need: usize,
) -> Result<()> {
    while *filled < need {
        let n = stream.read(&mut buf[*filled..]).await?;
        if n == 0 {
            bail!("unexpected EOF during SOCKS5 handshake");
        }
        *filled += n;
    }
    Ok(())
}

async fn handle_socks5(
    mut stream: TcpStream,
    initial: &[u8],
    peer: SocketAddr,
    tunnel: Arc<Tunnel>,
) -> Result<()> {
    let mut buf = [0u8; 512];
    let mut filled = initial.len();
    buf[..filled].copy_from_slice(initial);

    read_at_least(&mut stream, &mut buf, &mut filled, 2).await?;
    let nmethods = buf[1] as usize;
    let greet_len = 2 + nmethods;
    read_at_least(&mut stream, &mut buf, &mut filled, greet_len).await?;

    // Select No-Auth (0x00)
    stream.write_all(&[0x05, 0x00]).await?;

    // Shift any pipelined request bytes that arrived together with the greeting
    if filled > greet_len {
        buf.copy_within(greet_len..filled, 0);
        filled -= greet_len;
    } else {
        filled = 0;
    }

    read_at_least(&mut stream, &mut buf, &mut filled, 4).await?;
    if buf[0] != 0x05 {
        bail!("invalid SOCKS5 request version");
    }
    let cmd = buf[1];
    let req_len = match buf[3] {
        0x01 => 4 + 4 + 2,
        0x04 => 4 + 16 + 2,
        0x03 => {
            read_at_least(&mut stream, &mut buf, &mut filled, 5).await?;
            5 + (buf[4] as usize) + 2
        }
        other => bail!("invalid SOCKS5 address type: 0x{other:02x}"),
    };
    read_at_least(&mut stream, &mut buf, &mut filled, req_len).await?;
    let (target, _) = TargetAddr::parse_socks5_slice(&buf[3..req_len])?;

    match cmd {
        0x01 => {
            // CONNECT
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            let meta = Metadata::from_target(Network::Tcp, "Socks5", Some(peer), target);
            let client: BoxedStream = if filled > req_len {
                Box::new(PrefixedStream::new(buf[req_len..filled].to_vec(), stream))
            } else {
                Box::new(stream)
            };
            tunnel.handle_tcp_stream(client, meta).await
        }
        0x03 => {
            // UDP ASSOCIATE
            let bind_ip = stream.local_addr()?.ip();
            let udp_sock = Arc::new(UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?);
            let local_udp = udp_sock.local_addr()?;

            let mut reply = BytesMut::with_capacity(32);
            reply.put_slice(&[0x05, 0x00, 0x00]);
            TargetAddr::Ip(local_udp).write_socks5(&mut reply)?;
            stream.write_all(&reply).await?;

            handle_socks5_udp_associate(stream, udp_sock, peer, tunnel).await
        }
        other => {
            stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            bail!("unsupported SOCKS5 command 0x{other:02x}");
        }
    }
}

async fn handle_socks5_udp_associate(
    mut ctrl_tcp: TcpStream,
    udp_sock: Arc<UdpSocket>,
    peer_tcp: SocketAddr,
    tunnel: Arc<Tunnel>,
) -> Result<()> {
    let mut buf = vec![0u8; 65535];
    let mut ctrl_buf = [0u8; 64];

    // Lazy dial UDP relay upon receiving first valid client UDP datagram so rules/sniffer see destination
    let (first_n, client_udp, first_target, consumed) = loop {
        let (n, src) = tokio::select! {
            res = udp_sock.recv_from(&mut buf) => res?,
            _ = ctrl_tcp.read(&mut ctrl_buf) => return Ok(()),
        };
        // RFC 1928 §7: drop truncated datagrams and fragmented packets (FRAG != 0)
        if n < 4 || buf[2] != 0x00 {
            continue;
        }
        if let Ok((tgt, off)) = TargetAddr::parse_socks5_slice(&buf[3..n]) {
            break (n, src, tgt, off);
        }
    };
    let first_payload = &buf[3 + consumed..first_n];

    let mut meta = Metadata::from_target(
        Network::Udp,
        "Socks5",
        Some(SocketAddr::new(peer_tcp.ip(), client_udp.port())),
        first_target.clone(),
    );
    let (dialed, active) = tunnel
        .dial_udp_for_meta(&mut meta, Some(first_payload))
        .await?;
    let relay = dialed.conn;

    // Use `meta.target_addr()` (after Fake-IP translation / sniffing override) instead of raw `first_target`.
    let first_resolved_target = meta.target_addr();
    let fake_reverse: Arc<parking_lot::RwLock<std::collections::HashMap<String, IpAddr>>> =
        Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new()));
    if meta.is_fake_ip {
        if let TargetAddr::Ip(fake_sa) = &first_target {
            if !meta.dst_host.is_empty() {
                fake_reverse
                    .write()
                    .insert(meta.dst_host.to_ascii_lowercase(), fake_sa.ip());
            }
        }
    }

    if let Ok(sent) = relay.send_to(first_payload, &first_resolved_target).await {
        active.stats.upload.fetch_add(sent as u64, Ordering::Relaxed);
        tunnel.connections.traffic.add_upload(sent as u64);
    }

    let udp_recv = udp_sock.clone();
    let relay_recv = relay.clone();
    let active_recv = active.clone();
    let traffic_recv = tunnel.connections.traffic.clone();
    let cancel = active.stats.cancel.clone();
    let tunnel_c2r = tunnel.clone();
    let fake_rev_c2r = fake_reverse.clone();
    let fake_rev_r2c = fake_reverse.clone();

    let c2r = async {
        let mut rbuf = vec![0u8; 65535];
        loop {
            let (n, src) = udp_sock.recv_from(&mut rbuf).await?;
            // Enforce client peer, minimum header length, and FRAG == 0
            if src != client_udp || n < 4 || rbuf[2] != 0x00 {
                continue;
            }
            if let Ok((mut tgt, off)) = TargetAddr::parse_socks5_slice(&rbuf[3..n]) {
                // Translate Fake-IP destinations on subsequent datagrams so 198.18.x.x is never sent upstream.
                if let TargetAddr::Ip(sa) = tgt {
                    if tunnel_c2r.dns.fakeip.is_fake_ip(sa.ip()) {
                        if let Some(host) = tunnel_c2r.dns.fakeip.lookup(sa.ip()) {
                            fake_rev_c2r
                                .write()
                                .insert(host.to_ascii_lowercase(), sa.ip());
                            tgt = TargetAddr::Domain(host, sa.port());
                        } else {
                            continue;
                        }
                    }
                }
                let payload = &rbuf[3 + off..n];
                if let Ok(sent) = relay.send_to(payload, &tgt).await {
                    active.stats.upload.fetch_add(sent as u64, Ordering::Relaxed);
                    tunnel.connections.traffic.add_upload(sent as u64);
                }
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };

    let r2c = async {
        let mut rbuf = vec![0u8; 65535];
        loop {
            let (n, mut src_target) = relay_recv.recv_from(&mut rbuf).await?;
            if let TargetAddr::Domain(ref host, port) = src_target {
                if let Some(&fake_ip) = fake_rev_r2c.read().get(&host.to_ascii_lowercase()) {
                    src_target = TargetAddr::Ip(SocketAddr::new(fake_ip, port));
                }
            }
            let mut pkt = BytesMut::with_capacity(32 + n);
            pkt.put_slice(&[0x00, 0x00, 0x00]);
            src_target.write_socks5(&mut pkt)?;
            pkt.put_slice(&rbuf[..n]);
            udp_recv.send_to(&pkt, client_udp).await?;
            active_recv.stats.download.fetch_add(n as u64, Ordering::Relaxed);
            traffic_recv.add_download(n as u64);
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };

    let ctrl_watch = async {
        let mut b = [0u8; 16];
        loop {
            match ctrl_tcp.read(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    };

    tokio::select! {
        _ = cancel.cancelled() => {}
        _ = ctrl_watch => {}
        _ = c2r => {}
        _ = r2c => {}
    }

    tunnel.connections.unregister(active.id);
    Ok(())
}

async fn handle_http(
    mut stream: TcpStream,
    initial: &[u8],
    peer: SocketAddr,
    tunnel: Arc<Tunnel>,
) -> Result<()> {
    let mut header_bytes = Vec::with_capacity(1024);
    header_bytes.extend_from_slice(initial);
    let mut tmp = [0u8; 1024];
    let mut header_end = header_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4);

    while header_end.is_none() && header_bytes.len() < 32 * 1024 {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        header_bytes.extend_from_slice(&tmp[..n]);
        if let Some(pos) = header_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos + 4);
            break;
        }
    }

    let Some(end_idx) = header_end else {
        bail!("incomplete HTTP proxy request headers");
    };
    let head_str = std::str::from_utf8(&header_bytes[..end_idx])?;
    let leftover = header_bytes[end_idx..].to_vec();

    let mut lines = head_str.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let mut req_parts = first_line.split_whitespace();
    let method = req_parts.next().unwrap_or("");
    let uri = req_parts.next().unwrap_or("");
    let version = req_parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = TargetAddr::parse_host_port(uri)?;
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let meta = Metadata::from_target(Network::Tcp, "HTTP", Some(peer), target);
        let client: crate::common::stream::BoxedStream = if leftover.is_empty() {
            Box::new(stream)
        } else {
            Box::new(PrefixedStream::new(leftover, stream))
        };
        return tunnel.handle_tcp_stream(client, meta).await;
    }

    // Plain HTTP proxy request: convert absolute URI (`http://host[:port]/path`) to origin-form (`/path`)
    let (target, origin_path, host_header) = if let Ok(parsed) = url::Url::parse(uri) {
        let raw_host = parsed
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("HTTP proxy URI missing host"))?
            .to_string();
        let bare_host = raw_host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = parsed.port().unwrap_or(80);
        let mut path = parsed.path().to_string();
        if path.is_empty() {
            path = "/".to_string();
        }
        if let Some(q) = parsed.query() {
            path.push('?');
            path.push_str(q);
        }
        let target = if let Ok(ip) = bare_host.parse::<IpAddr>() {
            TargetAddr::Ip(SocketAddr::new(ip, port))
        } else {
            TargetAddr::Domain(bare_host, port)
        };
        let host_hdr = if port == 80 {
            raw_host
        } else {
            format!("{raw_host}:{port}")
        };
        (target, path, host_hdr)
    } else {
        // Fallback: extract Host header
        let mut found_host = String::new();
        for l in head_str.split("\r\n").skip(1) {
            if let Some((k, v)) = l.split_once(':') {
                if k.trim().eq_ignore_ascii_case("host") {
                    found_host = v.trim().to_string();
                    break;
                }
            }
        }
        if found_host.is_empty() {
            bail!("HTTP request missing absolute URI and Host header");
        }
        let target = if found_host.contains(':') {
            TargetAddr::parse_host_port(&found_host)?
        } else {
            TargetAddr::parse_host_port(&format!("{found_host}:80"))?
        };
        (target, uri.to_string(), found_host)
    };

    let mut rewritten = Vec::with_capacity(header_bytes.len() + 48);
    rewritten.extend_from_slice(format!("{method} {origin_path} {version}\r\n").as_bytes());
    let mut saw_host = false;
    for l in head_str.split("\r\n").skip(1) {
        if l.is_empty() {
            break;
        }
        if let Some((k, _)) = l.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            if kl == "proxy-connection" || kl == "proxy-authorization" || kl == "connection" {
                continue;
            }
            if kl == "host" {
                saw_host = true;
            }
        }
        rewritten.extend_from_slice(l.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    if !saw_host {
        rewritten.extend_from_slice(format!("Host: {host_header}\r\n").as_bytes());
    }
    // Force Connection: close on plain HTTP proxy tunnels so clients never reuse this
    // single-destination upstream TCP stream for a different host.
    rewritten.extend_from_slice(b"Connection: close\r\n\r\n");
    rewritten.extend_from_slice(&leftover);

    let meta = Metadata::from_target(Network::Tcp, "HTTP", Some(peer), target);
    let client = Box::new(PrefixedStream::new(rewritten, stream));
    tunnel.handle_tcp_stream(client, meta).await
}
