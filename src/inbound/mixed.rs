use crate::common::stream::{BoxedStream, PrefixedStream};
use crate::common::{Metadata, Network, TargetAddr};
use crate::tunnel::Tunnel;
use anyhow::{bail, Result};
use bytes::{BufMut, BytesMut};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

/// Computes the concrete bind IP(s) for inbound proxy listeners from `allow-lan`,
/// `bind-address`, and `ipv6`. Returns `(ip, required)` pairs where secondary dual-stack
/// IPv6 bindings are marked `required = false` so IPv4-only hosts degrade gracefully.
pub fn resolve_inbound_bind_ips(
    allow_lan: bool,
    bind_address: &str,
    ipv6: bool,
) -> Vec<(IpAddr, bool)> {
    if !allow_lan {
        let mut out = vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), true)];
        if ipv6 {
            out.push((IpAddr::V6(Ipv6Addr::LOCALHOST), false));
        }
        return out;
    }

    let trimmed = bind_address.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    if unbracketed.is_empty() || unbracketed == "*" {
        let mut out = vec![(IpAddr::V4(Ipv4Addr::UNSPECIFIED), true)];
        if ipv6 {
            out.push((IpAddr::V6(Ipv6Addr::UNSPECIFIED), false));
        }
        return out;
    }

    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return vec![(ip, true)];
    }

    crate::klog_warn!(
        "[inbound] Invalid bind-address '{bind_address}'; falling back to wildcard bind"
    );
    let mut out = vec![(IpAddr::V4(Ipv4Addr::UNSPECIFIED), true)];
    if ipv6 {
        out.push((IpAddr::V6(Ipv6Addr::UNSPECIFIED), false));
    }
    out
}

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_UDP_ASSOC_RELAYS: usize = 16;

#[inline]
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

#[inline]
fn is_transient_udp_recv_err(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::ConnectionReset
        || matches!(err.raw_os_error(), Some(10040) | Some(10054))
}

async fn run_handshake<F, T>(shutdown: &CancellationToken, fut: F) -> Result<Option<T>>
where
    F: std::future::Future<Output = Result<T>>,
{
    tokio::select! {
        _ = shutdown.cancelled() => Ok(None),
        res = tokio::time::timeout(HANDSHAKE_TIMEOUT, fut) => {
            match res {
                Ok(inner) => inner.map(Some),
                Err(_) => bail!("inbound proxy handshake timed out after {}s", HANDSHAKE_TIMEOUT.as_secs()),
            }
        }
    }
}

pub async fn start_mixed_listener(
    bind_addr: SocketAddr,
    tunnel: Arc<Tunnel>,
    shutdown: CancellationToken,
) -> Result<SocketAddr> {
    let domain = if bind_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)).map_err(|e| {
        anyhow::anyhow!("Failed to create Mixed proxy socket for {bind_addr}: {e}")
    })?;
    if bind_addr.is_ipv6() {
        let _ = sock.set_only_v6(true);
    }
    #[cfg(not(windows))]
    let _ = sock.set_reuse_address(true);
    sock.set_nonblocking(true)?;
    sock.bind(&bind_addr.into()).map_err(|e| {
        anyhow::anyhow!("Failed to bind Mixed proxy listener on {bind_addr}: {e}")
    })?;
    sock.listen(1024).map_err(|e| {
        anyhow::anyhow!("Failed to listen on Mixed proxy socket {bind_addr}: {e}")
    })?;
    let std_listener: std::net::TcpListener = sock.into();
    let listener = TcpListener::from_std(std_listener).map_err(|e| {
        anyhow::anyhow!("Failed to adopt Mixed proxy listener on {bind_addr}: {e}")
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
                            let sd = shutdown.clone();
                            tokio::spawn(async move {
                                if let Err(err) = handle_mixed_client(stream, peer, t, sd).await {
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
    shutdown: CancellationToken,
) -> Result<()> {
    let mut buf = [0u8; 512];
    let Some(n) = run_handshake(&shutdown, async { Ok(stream.read(&mut buf).await?) }).await? else {
        return Ok(());
    };
    if n == 0 {
        return Ok(());
    }
    if buf[0] == 0x05 {
        handle_socks5(stream, &buf[..n], peer, tunnel, shutdown).await
    } else if buf[0] == 0x04 {
        let client: BoxedStream = if n > 1 {
            Box::new(PrefixedStream::new(buf[1..n].to_vec(), stream))
        } else {
            Box::new(stream)
        };
        handle_socks4(client, peer, tunnel, shutdown).await
    } else {
        handle_http(stream, &buf[..n], peer, tunnel, shutdown).await
    }
}

async fn handle_socks4(
    mut stream: BoxedStream,
    peer: SocketAddr,
    tunnel: Arc<Tunnel>,
    shutdown: CancellationToken,
) -> Result<()> {
    let Some(target) = run_handshake(&shutdown, async {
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
        let target = if ip_bytes[0] == 0 && ip_bytes[1] == 0 && ip_bytes[2] == 0 && ip_bytes[3] != 0
        {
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
            let host = String::from_utf8(domain)?;
            if host.trim().is_empty() {
                bail!("SOCKS4a domain is empty");
            }
            TargetAddr::Domain(host, port)
        } else {
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip_bytes)), port))
        };
        if cmd != 0x01 {
            let _ = stream.write_all(&[0x00, 0x5b, 0, 0, 0, 0, 0, 0]).await;
            bail!("unsupported SOCKS4 command {cmd}");
        }
        stream
            .write_all(&[0x00, 0x5a, 0, 0, 0, 0, 0, 0])
            .await?;
        Ok(target)
    })
    .await?
    else {
        return Ok(());
    };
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
    shutdown: CancellationToken,
) -> Result<()> {
    let mut buf = [0u8; 512];
    let mut filled = initial.len();
    buf[..filled].copy_from_slice(initial);

    let handshake_res = run_handshake(&shutdown, async {
        read_at_least(&mut stream, &mut buf, &mut filled, 2).await?;
        let nmethods = buf[1] as usize;
        let greet_len = 2 + nmethods;
        read_at_least(&mut stream, &mut buf, &mut filled, greet_len).await?;

        if nmethods == 0 || !buf[2..greet_len].contains(&0x00) {
            let _ = stream.write_all(&[0x05, 0xFF]).await;
            bail!("SOCKS5 client does not support No-Auth (0x00)");
        }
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
                Ok((cmd, target, req_len, None))
            }
            0x03 => {
                // UDP ASSOCIATE
                let bind_ip = stream.local_addr()?.ip();
                let udp_sock = Arc::new(UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?);
                #[cfg(windows)]
                {
                    use std::os::windows::io::AsRawSocket;
                    crate::dns::disable_udp_connreset_raw(udp_sock.as_raw_socket() as usize);
                }
                let local_udp = udp_sock.local_addr()?;

                let mut reply = BytesMut::with_capacity(32);
                reply.put_slice(&[0x05, 0x00, 0x00]);
                TargetAddr::Ip(local_udp).write_socks5(&mut reply)?;
                stream.write_all(&reply).await?;
                Ok((cmd, target, req_len, Some(udp_sock)))
            }
            other => {
                let _ = stream
                    .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                bail!("unsupported SOCKS5 command 0x{other:02x}");
            }
        }
    })
    .await?;

    let Some((cmd, target, req_len, udp_sock_opt)) = handshake_res else {
        return Ok(());
    };

    match cmd {
        0x01 => {
            let meta = Metadata::from_target(Network::Tcp, "Socks5", Some(peer), target);
            let client: BoxedStream = if filled > req_len {
                Box::new(PrefixedStream::new(buf[req_len..filled].to_vec(), stream))
            } else {
                Box::new(stream)
            };
            tunnel.handle_tcp_stream(client, meta).await
        }
        0x03 => {
            let udp_sock = udp_sock_opt.expect("UDP socket bound for cmd 0x03");
            handle_socks5_udp_associate(stream, udp_sock, peer, tunnel, shutdown).await
        }
        _ => unreachable!(),
    }
}

async fn handle_socks5_udp_associate(
    mut ctrl_tcp: TcpStream,
    udp_sock: Arc<UdpSocket>,
    peer_tcp: SocketAddr,
    tunnel: Arc<Tunnel>,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut buf = vec![0u8; 65535];
    let mut ctrl_buf = [0u8; 64];
    let expected_peer_ip = canonical_ip(peer_tcp.ip());

    // Wait for first valid client UDP datagram from the same IP as the TCP control peer.
    let (first_n, client_udp, first_target, consumed) = loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            res = udp_sock.recv_from(&mut buf) => {
                let (n, src) = match res {
                    Ok(v) => v,
                    Err(e) if is_transient_udp_recv_err(&e) => continue,
                    Err(e) => return Err(e.into()),
                };
                if canonical_ip(src.ip()) != expected_peer_ip {
                    continue;
                }
                // RFC 1928 §7: drop truncated datagrams and fragmented packets (FRAG != 0)
                if n < 4 || buf[2] != 0x00 {
                    continue;
                }
                if let Ok((tgt, off)) = TargetAddr::parse_socks5_slice(&buf[3..n]) {
                    break (n, src, tgt, off);
                }
            }
            cres = ctrl_tcp.read(&mut ctrl_buf) => {
                match cres {
                    Ok(0) | Err(_) => return Ok(()),
                    Ok(_) => continue,
                }
            }
        }
    };

    let fake_host_rev: Arc<parking_lot::RwLock<std::collections::HashMap<String, IpAddr>>> =
        Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new()));
    let fake_ip_rev: Arc<parking_lot::RwLock<std::collections::HashMap<IpAddr, IpAddr>>> =
        Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new()));
    let assoc_cancel = CancellationToken::new();

    struct RelaySlot {
        relay: Arc<dyn crate::proxy::PacketRelay>,
        active: Arc<crate::tunnel::ActiveConnection>,
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_datagram(
        raw_target: TargetAddr,
        payload: &[u8],
        is_first: bool,
        peer_tcp: SocketAddr,
        client_udp: SocketAddr,
        udp_sock: &Arc<UdpSocket>,
        tunnel: &Arc<Tunnel>,
        fake_host_rev: &Arc<parking_lot::RwLock<std::collections::HashMap<String, IpAddr>>>,
        fake_ip_rev: &Arc<parking_lot::RwLock<std::collections::HashMap<IpAddr, IpAddr>>>,
        assoc_cancel: &CancellationToken,
        relays: &mut std::collections::HashMap<String, RelaySlot>,
        r2c_tasks: &mut Vec<tokio::task::JoinHandle<()>>,
    ) -> Result<()> {
        let mut meta = Metadata::from_target(
            Network::Udp,
            "Socks5",
            Some(SocketAddr::new(peer_tcp.ip(), client_udp.port())),
            raw_target.clone(),
        );
        if let Err(err) = tunnel.prepare_udp_meta(&mut meta, Some(payload)) {
            if is_first {
                return Err(err);
            }
            crate::klog_debug!("[Socks5 UDP] dropped datagram: {err:#}");
            return Ok(());
        }

        let (outbound, rule_type, rule_payload) = tunnel.resolve_route(&mut meta).await;
        let ob_name = outbound.name().to_string();
        if ob_name.eq_ignore_ascii_case("REJECT") || ob_name.eq_ignore_ascii_case("REJECT-DROP") {
            if is_first {
                bail!("UDP rejected by {ob_name} outbound");
            }
            return Ok(());
        }

        let fake_ip_orig = if meta.is_fake_ip {
            match &raw_target {
                TargetAddr::Ip(sa) => Some(sa.ip()),
                _ => None,
            }
        } else {
            None
        };
        if let Some(fake_ip) = fake_ip_orig {
            if !meta.dst_host.is_empty() {
                fake_host_rev
                    .write()
                    .insert(meta.dst_host.to_ascii_lowercase(), fake_ip);
            }
            if let Some(real_ip) = meta.dst_ip {
                fake_ip_rev.write().insert(canonical_ip(real_ip), fake_ip);
            }
        }

        let slot = if let Some(existing) = relays.get(&ob_name) {
            if existing.active.stats.cancel.is_cancelled() {
                let id = existing.active.id;
                relays.remove(&ob_name);
                tunnel.connections.unregister(id);
                None
            } else {
                Some((existing.relay.clone(), existing.active.clone()))
            }
        } else {
            None
        };

        let (relay, active) = if let Some(pair) = slot {
            pair
        } else {
            if relays.len() >= MAX_UDP_ASSOC_RELAYS {
                crate::klog_debug!(
                    "[Socks5 UDP] reached max {MAX_UDP_ASSOC_RELAYS} outbound relays for {client_udp}"
                );
                return Ok(());
            }
            let dialed = match outbound.dial_udp(&meta).await {
                Ok(d) => d,
                Err(err) => {
                    if is_first {
                        return Err(err);
                    }
                    crate::klog_debug!("[Socks5 UDP] dial via '{ob_name}' failed: {err:#}");
                    return Ok(());
                }
            };
            let active = tunnel.connections.register(
                &meta,
                rule_type,
                rule_payload,
                dialed.chain.clone(),
            );
            let relay = dialed.conn;
            relays.insert(
                ob_name.clone(),
                RelaySlot {
                    relay: relay.clone(),
                    active: active.clone(),
                },
            );

            let udp_send = udp_sock.clone();
            let relay_recv = relay.clone();
            let active_recv = active.clone();
            let traffic_recv = tunnel.connections.traffic.clone();
            let host_rev = fake_host_rev.clone();
            let ip_rev = fake_ip_rev.clone();
            let assoc_c = assoc_cancel.clone();
            let conn_c = active.stats.cancel.clone();
            r2c_tasks.push(tokio::spawn(async move {
                let mut rbuf = vec![0u8; 65535];
                loop {
                    let recv_res = tokio::select! {
                        _ = assoc_c.cancelled() => break,
                        _ = conn_c.cancelled() => break,
                        res = relay_recv.recv_from(&mut rbuf) => res,
                    };
                    let Ok((n, mut src_target)) = recv_res else {
                        break;
                    };
                    match &src_target {
                        TargetAddr::Domain(host, port) => {
                            if let Some(&fake_ip) = host_rev.read().get(&host.to_ascii_lowercase()) {
                                src_target = TargetAddr::Ip(SocketAddr::new(fake_ip, *port));
                            }
                        }
                        TargetAddr::Ip(sa) => {
                            if let Some(&fake_ip) = ip_rev.read().get(&canonical_ip(sa.ip())) {
                                src_target = TargetAddr::Ip(SocketAddr::new(fake_ip, sa.port()));
                            }
                        }
                    }
                    let mut pkt = BytesMut::with_capacity(32 + n);
                    pkt.put_slice(&[0x00, 0x00, 0x00]);
                    if src_target.write_socks5(&mut pkt).is_err() {
                        continue;
                    }
                    pkt.put_slice(&rbuf[..n]);
                    if udp_send.send_to(&pkt, client_udp).await.is_err() {
                        break;
                    }
                    active_recv.stats.download.fetch_add(n as u64, Ordering::Relaxed);
                    traffic_recv.add_download(n as u64);
                }
            }));
            (relay, active)
        };

        let resolved_target = meta.target_addr();
        if let Ok(sent) = relay.send_to(payload, &resolved_target).await {
            active.stats.upload.fetch_add(sent as u64, Ordering::Relaxed);
            tunnel.connections.traffic.add_upload(sent as u64);
            if let Some(fake_ip) = fake_ip_orig {
                if !meta.dst_host.is_empty() {
                    let cached_ips = tunnel.dns.lookup_cached_ips_any(&meta.dst_host);
                    if !cached_ips.is_empty() {
                        let mut map = fake_ip_rev.write();
                        for real_ip in cached_ips {
                            map.insert(canonical_ip(real_ip), fake_ip);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    let mut relays: std::collections::HashMap<String, RelaySlot> = std::collections::HashMap::new();
    let mut r2c_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    let first_payload = &buf[3 + consumed..first_n];
    let first_res = dispatch_datagram(
        first_target,
        first_payload,
        true,
        peer_tcp,
        client_udp,
        &udp_sock,
        &tunnel,
        &fake_host_rev,
        &fake_ip_rev,
        &assoc_cancel,
        &mut relays,
        &mut r2c_tasks,
    )
    .await;
    if let Err(err) = first_res {
        assoc_cancel.cancel();
        for t in r2c_tasks {
            t.abort();
        }
        for (_, slot) in relays {
            tunnel.connections.unregister(slot.active.id);
        }
        return Err(err);
    }

    let first_conn_cancel = relays
        .values()
        .next()
        .map(|s| s.active.stats.cancel.clone())
        .unwrap_or_else(CancellationToken::new);

    let mut rbuf = vec![0u8; 65535];
    let mut b = [0u8; 16];
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = first_conn_cancel.cancelled(), if relays.len() == 1 => break,
            cres = ctrl_tcp.read(&mut b) => {
                match cres {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
            res = udp_sock.recv_from(&mut rbuf) => {
                let (n, src) = match res {
                    Ok(v) => v,
                    Err(e) if is_transient_udp_recv_err(&e) => continue,
                    Err(_) => break,
                };
                // Enforce client peer, minimum header length, and FRAG == 0
                if src != client_udp || n < 4 || rbuf[2] != 0x00 {
                    continue;
                }
                if let Ok((tgt, off)) = TargetAddr::parse_socks5_slice(&rbuf[3..n]) {
                    let payload = &rbuf[3 + off..n];
                    let _ = dispatch_datagram(
                        tgt,
                        payload,
                        false,
                        peer_tcp,
                        client_udp,
                        &udp_sock,
                        &tunnel,
                        &fake_host_rev,
                        &fake_ip_rev,
                        &assoc_cancel,
                        &mut relays,
                        &mut r2c_tasks,
                    )
                    .await;
                }
            }
        }
    }

    assoc_cancel.cancel();
    for t in r2c_tasks {
        t.abort();
    }
    for (_, slot) in relays {
        tunnel.connections.unregister(slot.active.id);
    }
    Ok(())
}

async fn handle_http(
    mut stream: TcpStream,
    initial: &[u8],
    peer: SocketAddr,
    tunnel: Arc<Tunnel>,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut header_bytes = Vec::with_capacity(1024);
    header_bytes.extend_from_slice(initial);
    let mut tmp = [0u8; 1024];

    let Some(end_idx) = run_handshake(&shutdown, async {
        let mut header_end = header_bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|pos| pos + 4);

        while header_end.is_none() && header_bytes.len() < 32 * 1024 {
            let prev_len = header_bytes.len();
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            header_bytes.extend_from_slice(&tmp[..n]);
            let scan_from = prev_len.saturating_sub(3);
            if let Some(pos) = header_bytes[scan_from..]
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(scan_from + pos + 4);
                break;
            }
        }

        header_end.ok_or_else(|| anyhow::anyhow!("incomplete HTTP proxy request headers"))
    })
    .await?
    else {
        return Ok(());
    };

    let head_str = std::str::from_utf8(&header_bytes[..end_idx])?;
    let leftover = header_bytes[end_idx..].to_vec();

    // Split on `\n` (trimming trailing `\r`) so bare-`\n` lines cannot smuggle
    // `Proxy-Authorization`, `Proxy-Connection`, or `Host` headers past filtering.
    let mut lines = head_str
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l));
    let first_line = lines.next().unwrap_or("");
    let mut req_parts = first_line.split_whitespace();
    let method = req_parts.next().unwrap_or("");
    let uri = req_parts.next().unwrap_or("");
    let version = req_parts.next().unwrap_or("HTTP/1.1");
    if method.is_empty() || uri.is_empty() {
        bail!("malformed HTTP proxy request line");
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = TargetAddr::parse_host_port(uri)?;
        let Some(()) = run_handshake(&shutdown, async {
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            Ok(())
        })
        .await?
        else {
            return Ok(());
        };
        let meta = Metadata::from_target(Network::Tcp, "HTTP", Some(peer), target);
        let client: crate::common::stream::BoxedStream = if leftover.is_empty() {
            Box::new(stream)
        } else {
            Box::new(PrefixedStream::new(leftover, stream))
        };
        return tunnel.handle_tcp_stream(client, meta).await;
    }

    // Plain HTTP proxy request: require `http://` scheme on absolute URIs and convert to origin-form (`/path`)
    let (target, origin_path, host_header, is_absolute_uri) = if uri.contains("://") {
        let parsed = url::Url::parse(uri)
            .map_err(|e| anyhow::anyhow!("invalid HTTP proxy URI '{uri}': {e}"))?;
        if !parsed.scheme().eq_ignore_ascii_case("http") {
            bail!("unsupported HTTP proxy URI scheme '{}'", parsed.scheme());
        }
        let raw_host = parsed
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("HTTP proxy URI missing host"))?
            .to_string();
        let bare_host = raw_host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        if bare_host.is_empty() {
            bail!("HTTP proxy URI has empty host");
        }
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
        (target, path, host_hdr, true)
    } else {
        // Fallback: extract Host header
        let mut found_host = String::new();
        for l in head_str
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .skip(1)
        {
            if l.is_empty() {
                break;
            }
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
        let target = if found_host.starts_with('[') {
            if let Some(end) = found_host.find(']') {
                let after = &found_host[end + 1..];
                if after.is_empty() {
                    TargetAddr::parse_host_port(&format!("{found_host}:80"))?
                } else if after.starts_with(':') {
                    TargetAddr::parse_host_port(&found_host)?
                } else {
                    bail!("invalid bracketed IPv6 Host header '{found_host}'");
                }
            } else {
                bail!("unterminated IPv6 Host header '{found_host}'");
            }
        } else if found_host.contains(':') {
            TargetAddr::parse_host_port(&found_host)?
        } else {
            TargetAddr::parse_host_port(&format!("{found_host}:80"))?
        };
        (target, uri.to_string(), found_host, false)
    };

    let mut rewritten = Vec::with_capacity(header_bytes.len() + 48);
    rewritten.extend_from_slice(format!("{method} {origin_path} {version}\r\n").as_bytes());
    let mut saw_host = false;
    for l in head_str
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .skip(1)
    {
        if l.is_empty() {
            break;
        }
        if let Some((k, _)) = l.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            if kl == "proxy-connection" || kl == "proxy-authorization" || kl == "connection" {
                continue;
            }
            if kl == "host" {
                if is_absolute_uri {
                    // Always rewrite Host from the absolute URI so client Host cannot desync routing.
                    continue;
                }
                saw_host = true;
            }
        }
        rewritten.extend_from_slice(l.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    if is_absolute_uri || !saw_host {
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
