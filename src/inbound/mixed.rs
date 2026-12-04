use crate::common::{
    stream::{AbortOnDropTcpStream, BoxedStream, PrefixedStream},
    Metadata, Network, TargetAddr,
};
use crate::tunnel::Tunnel;
use anyhow::{bail, Result};
use bytes::{BufMut, BytesMut};
use parking_lot::RwLock;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{atomic::{AtomicBool, Ordering}, Arc},
    time::Duration,
};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream, UdpSocket}};
use tokio_util::sync::CancellationToken;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_UDP_ASSOC_RELAYS: usize = 16;

fn dual_stack_ips(v4: Ipv4Addr, v6: Ipv6Addr, ipv6: bool) -> Vec<(IpAddr, bool)> {
    let mut out = vec![(IpAddr::V4(v4), true)];
    if ipv6 { out.push((IpAddr::V6(v6), false)); }
    out
}

pub fn resolve_inbound_bind_ips(allow_lan: bool, bind_address: &str, ipv6: bool) -> Vec<(IpAddr, bool)> {
    if !allow_lan { return dual_stack_ips(Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST, ipv6); }
    let t = bind_address.trim();
    let bare = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(t);
    if bare.is_empty() || bare == "*" { return dual_stack_ips(Ipv4Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED, ipv6); }
    if let Ok(ip) = bare.parse::<IpAddr>() { return vec![(ip, true)]; }
    crate::klog_warn!("[inbound] Invalid bind-address '{bind_address}'; falling back to wildcard bind");
    dual_stack_ips(Ipv4Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED, ipv6)
}

#[inline]
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip { IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip), v4 => v4 }
}
#[inline]
fn is_transient_udp_err(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::ConnectionReset || matches!(e.raw_os_error(), Some(10040) | Some(10054))
}

async fn run_handshake<F: std::future::Future<Output = Result<T>>, T>(sd: &CancellationToken, fut: F) -> Result<Option<T>> {
    tokio::select! {
        _ = sd.cancelled() => Ok(None),
        res = tokio::time::timeout(HANDSHAKE_TIMEOUT, fut) => match res {
            Ok(inner) => inner.map(Some),
            Err(_) => bail!("inbound proxy handshake timed out after {}s", HANDSHAKE_TIMEOUT.as_secs()),
        },
    }
}

async fn tunnel_tcp_target(
    tunnel: &Tunnel, stream: TcpStream, leftover: Vec<u8>, inbound: &str, peer: SocketAddr, target: TargetAddr,
) -> Result<()> {
    tunnel.handle_inbound_tcp_socket(stream, leftover, Metadata::from_target(Network::Tcp, inbound, Some(peer), target)).await
}

pub async fn start_mixed_listener(bind_addr: SocketAddr, tunnel: Arc<Tunnel>, shutdown: CancellationToken) -> Result<SocketAddr> {
    let sock = Socket::new(if bind_addr.is_ipv6() { Domain::IPV6 } else { Domain::IPV4 }, Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| anyhow::anyhow!("Failed to create Mixed proxy socket for {bind_addr}: {e}"))?;
    if bind_addr.is_ipv6() { let _ = sock.set_only_v6(true); }
    #[cfg(not(windows))] let _ = sock.set_reuse_address(true);
    sock.set_nonblocking(true)?;
    sock.bind(&bind_addr.into()).map_err(|e| anyhow::anyhow!("Failed to bind Mixed proxy listener on {bind_addr}: {e}"))?;
    sock.listen(1024).map_err(|e| anyhow::anyhow!("Failed to listen on Mixed proxy socket {bind_addr}: {e}"))?;
    let listener = TcpListener::from_std(sock.into())
        .map_err(|e| anyhow::anyhow!("Failed to adopt Mixed proxy listener on {bind_addr}: {e}"))?;
    let local = listener.local_addr()?;
    crate::flog_event!(crate::log_store::LogLevel::Info, "inbound", "mixed_ready", "Mixed proxy listening at {local}");
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                res = listener.accept() => match res {
                    Ok((stream, peer)) => {
                        crate::common::stream::tune_tcp_stream(&stream);
                        let (t, sd) = (tunnel.clone(), shutdown.clone());
                        tokio::spawn(async move {
                            if let Err(err) = handle_mixed_client(stream, peer, t, sd).await {
                                crate::klog_debug!("mixed client {peer} closed: {err:#}");
                            }
                        });
                    }
                    Err(e) => { crate::klog_warn!("mixed accept error: {e}"); tokio::time::sleep(Duration::from_millis(50)).await; }
                }
            }
        }
    });
    Ok(local)
}

async fn handle_mixed_client(mut stream: TcpStream, peer: SocketAddr, tunnel: Arc<Tunnel>, shutdown: CancellationToken) -> Result<()> {
    let mut buf = [0u8; 512];
    let Some(n) = run_handshake(&shutdown, async { Ok(stream.read(&mut buf).await?) }).await? else { return Ok(()); };
    if n == 0 { return Ok(()); }
    match buf[0] {
        0x05 => handle_socks5(stream, &buf[..n], peer, tunnel, shutdown).await,
        0x04 => {
            let (wrapped, abort_linger) = AbortOnDropTcpStream::pair(stream);
            let cli: BoxedStream = if n > 1 { Box::new(PrefixedStream::new(buf[1..n].to_vec(), wrapped)) } else { Box::new(wrapped) };
            handle_socks4(cli, peer, tunnel, shutdown, abort_linger).await
        }
        _ => handle_http(stream, &buf[..n], peer, tunnel, shutdown).await,
    }
}

async fn read_cstr(stream: &mut BoxedStream, max_len: usize, label: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    loop {
        let b = stream.read_u8().await?;
        if b == 0 { return Ok(out); }
        if out.len() >= max_len { bail!("{label} exceeds {max_len} bytes"); }
        out.push(b);
    }
}

async fn handle_socks4(
    mut stream: BoxedStream, peer: SocketAddr, tunnel: Arc<Tunnel>, shutdown: CancellationToken,
    abort_linger: Arc<AtomicBool>,
) -> Result<()> {
    let Some(target) = run_handshake(&shutdown, async {
        let (cmd, port, mut ip) = (stream.read_u8().await?, stream.read_u16().await?, [0u8; 4]);
        stream.read_exact(&mut ip).await?;
        let _ = read_cstr(&mut stream, 512, "SOCKS4 userid").await?;
        let target = if ip[..3] == [0, 0, 0] && ip[3] != 0 {
            let host = String::from_utf8(read_cstr(&mut stream, 512, "SOCKS4a domain").await?)?;
            if host.trim().is_empty() { bail!("SOCKS4a domain is empty"); }
            TargetAddr::Domain(host, port)
        } else { TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port)) };
        if cmd != 0x01 { let _ = stream.write_all(&[0, 0x5b, 0, 0, 0, 0, 0, 0]).await; bail!("unsupported SOCKS4 command {cmd}"); }
        stream.write_all(&[0, 0x5a, 0, 0, 0, 0, 0, 0]).await?;
        Ok(target)
    }).await? else { return Ok(()); };
    tunnel.handle_tcp_stream_with_abort(
        stream,
        Metadata::from_target(Network::Tcp, "Socks4", Some(peer), target),
        Some(&abort_linger),
    ).await
}

async fn read_at_least(stream: &mut TcpStream, buf: &mut [u8], filled: &mut usize, need: usize) -> Result<()> {
    while *filled < need {
        let n = stream.read(&mut buf[*filled..]).await?;
        if n == 0 { bail!("unexpected EOF during SOCKS5 handshake"); }
        *filled += n;
    }
    Ok(())
}

async fn handle_socks5(
    mut stream: TcpStream, initial: &[u8], peer: SocketAddr, tunnel: Arc<Tunnel>, shutdown: CancellationToken,
) -> Result<()> {
    let (mut buf, mut filled) = ([0u8; 512], initial.len());
    buf[..filled].copy_from_slice(initial);
    let Some((cmd, target, req_len, udp_opt)) = run_handshake(&shutdown, async {
        read_at_least(&mut stream, &mut buf, &mut filled, 2).await?;
        let (nm, glen) = (buf[1] as usize, 2 + buf[1] as usize);
        read_at_least(&mut stream, &mut buf, &mut filled, glen).await?;
        if nm == 0 || !buf[2..glen].contains(&0x00) {
            let _ = stream.write_all(&[0x05, 0xFF]).await;
            bail!("SOCKS5 client does not support No-Auth (0x00)");
        }
        stream.write_all(&[0x05, 0x00]).await?;
        if filled > glen { buf.copy_within(glen..filled, 0); filled -= glen; } else { filled = 0; }
        read_at_least(&mut stream, &mut buf, &mut filled, 4).await?;
        if buf[0] != 0x05 { bail!("invalid SOCKS5 request version"); }
        let cmd = buf[1];
        let rlen = match buf[3] {
            0x01 => 10, 0x04 => 22,
            0x03 => { read_at_least(&mut stream, &mut buf, &mut filled, 5).await?; 7 + (buf[4] as usize) }
            other => bail!("invalid SOCKS5 address type: 0x{other:02x}"),
        };
        read_at_least(&mut stream, &mut buf, &mut filled, rlen).await?;
        let (target, _) = TargetAddr::parse_socks5_slice(&buf[3..rlen])?;
        match cmd {
            0x01 => { stream.write_all(&[0x05, 0, 0, 0x01, 0, 0, 0, 0, 0, 0]).await?; Ok((cmd, target, rlen, None)) }
            0x03 => {
                let udp = Arc::new(UdpSocket::bind(SocketAddr::new(stream.local_addr()?.ip(), 0)).await?);
                #[cfg(windows)] { use std::os::windows::io::AsRawSocket; crate::dns::disable_udp_connreset_raw(udp.as_raw_socket() as usize); }
                let mut reply = BytesMut::with_capacity(32);
                reply.put_slice(&[0x05, 0x00, 0x00]);
                TargetAddr::Ip(udp.local_addr()?).write_socks5(&mut reply)?;
                stream.write_all(&reply).await?;
                Ok((cmd, target, rlen, Some(udp)))
            }
            other => { let _ = stream.write_all(&[0x05, 0x07, 0, 0x01, 0, 0, 0, 0, 0, 0]).await; bail!("unsupported SOCKS5 command 0x{other:02x}"); }
        }
    }).await? else { return Ok(()); };
    if cmd == 0x01 {
        let left = if filled > req_len { buf[req_len..filled].to_vec() } else { Vec::new() };
        tunnel_tcp_target(&tunnel, stream, left, "Socks5", peer, target).await
    } else { handle_socks5_udp_associate(stream, udp_opt.unwrap(), peer, tunnel, shutdown).await }
}

struct RelaySlot {
    relay: Arc<dyn crate::proxy::PacketRelay>,
    active: Arc<crate::tunnel::ActiveConnection>,
}
struct UdpAssocState {
    peer_tcp: SocketAddr, client_udp: SocketAddr, udp_sock: Arc<UdpSocket>, tunnel: Arc<Tunnel>,
    fake_host_rev: Arc<RwLock<HashMap<String, IpAddr>>>, fake_ip_rev: Arc<RwLock<HashMap<IpAddr, IpAddr>>>,
    cancel: CancellationToken, relays: HashMap<String, RelaySlot>, r2c_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl UdpAssocState {
    fn teardown(&mut self) {
        self.cancel.cancel();
        for t in self.r2c_tasks.drain(..) { t.abort(); }
        for (_, s) in self.relays.drain() { self.tunnel.connections.unregister(s.active.id); }
    }
    async fn dispatch(&mut self, raw_target: TargetAddr, payload: &[u8], is_first: bool) -> Result<()> {
        let mut meta = Metadata::from_target(
            Network::Udp, "Socks5", Some(SocketAddr::new(self.peer_tcp.ip(), self.client_udp.port())), raw_target.clone(),
        );
        if let Err(err) = self.tunnel.prepare_udp_meta(&mut meta, Some(payload)) {
            if is_first { return Err(err); }
            crate::klog_debug!("[Socks5 UDP] dropped datagram: {err:#}");
            return Ok(());
        }
        let (ob, rt, rp) = self.tunnel.resolve_route(&mut meta).await;
        let ob_name = ob.name().to_string();
        if ob_name.eq_ignore_ascii_case("REJECT") || ob_name.eq_ignore_ascii_case("REJECT-DROP") {
            if is_first { bail!("UDP rejected by {ob_name} outbound"); }
            return Ok(());
        }
        let fake_orig = match (&raw_target, meta.is_fake_ip) { (TargetAddr::Ip(sa), true) => Some(sa.ip()), _ => None };
        if let Some(fip) = fake_orig {
            if !meta.dst_host.is_empty() { self.fake_host_rev.write().insert(meta.dst_host.to_ascii_lowercase(), fip); }
            if let Some(rip) = meta.dst_ip { self.fake_ip_rev.write().insert(canonical_ip(rip), fip); }
        }
        if self.relays.get(&ob_name).is_some_and(|e| e.active.stats.cancel.is_cancelled()) {
            if let Some(old) = self.relays.remove(&ob_name) { self.tunnel.connections.unregister(old.active.id); }
        }
        let (relay, active) = if let Some(s) = self.relays.get(&ob_name) {
            (s.relay.clone(), s.active.clone())
        } else {
            if self.relays.len() >= MAX_UDP_ASSOC_RELAYS {
                crate::klog_debug!("[Socks5 UDP] reached max {MAX_UDP_ASSOC_RELAYS} outbound relays for {}", self.client_udp);
                return Ok(());
            }
            let dialed = match ob.dial_udp(&meta).await {
                Ok(d) => d,
                Err(e) if is_first => return Err(e),
                Err(e) => { crate::klog_debug!("[Socks5 UDP] dial via '{ob_name}' failed: {e:#}"); return Ok(()); }
            };
            let active = self.tunnel.connections.register(&meta, rt, rp, dialed.chain.clone());
            let relay = dialed.conn;
            self.relays.insert(ob_name, RelaySlot { relay: relay.clone(), active: active.clone() });
            let (us, rr, ar, tr, hr, ir, ac, cc, cu) = (
                self.udp_sock.clone(), relay.clone(), active.clone(), self.tunnel.connections.traffic.clone(),
                self.fake_host_rev.clone(), self.fake_ip_rev.clone(), self.cancel.clone(),
                active.stats.cancel.clone(), self.client_udp,
            );
            self.r2c_tasks.push(tokio::spawn(async move {
                let mut rb = vec![0u8; 65535];
                loop {
                    let res = tokio::select! { _ = ac.cancelled() => break, _ = cc.cancelled() => break, r = rr.recv_from(&mut rb) => r };
                    let Ok((n, mut src_t)) = res else { break };
                    match &src_t {
                        TargetAddr::Domain(h, p) => if let Some(&f) = hr.read().get(&h.to_ascii_lowercase()) { src_t = TargetAddr::Ip(SocketAddr::new(f, *p)); },
                        TargetAddr::Ip(sa) => if let Some(&f) = ir.read().get(&canonical_ip(sa.ip())) { src_t = TargetAddr::Ip(SocketAddr::new(f, sa.port())); },
                    }
                    let mut pkt = BytesMut::with_capacity(32 + n);
                    pkt.put_slice(&[0, 0, 0]);
                    if src_t.write_socks5(&mut pkt).is_err() { continue; }
                    pkt.put_slice(&rb[..n]);
                    if us.send_to(&pkt, cu).await.is_err() { break; }
                    ar.stats.download.fetch_add(n as u64, Ordering::Relaxed);
                    tr.add_download(n as u64);
                }
            }));
            (relay, active)
        };
        if let Ok(sent) = relay.send_to(payload, &meta.target_addr()).await {
            active.stats.upload.fetch_add(sent as u64, Ordering::Relaxed);
            self.tunnel.connections.traffic.add_upload(sent as u64);
            if let Some(fip) = fake_orig.filter(|_| !meta.dst_host.is_empty()) {
                let ips = self.tunnel.dns.lookup_cached_ips_any(&meta.dst_host);
                if !ips.is_empty() { let mut m = self.fake_ip_rev.write(); for rip in ips { m.insert(canonical_ip(rip), fip); } }
            }
        }
        Ok(())
    }
}

async fn handle_socks5_udp_associate(
    mut ctrl_tcp: TcpStream, udp_sock: Arc<UdpSocket>, peer_tcp: SocketAddr, tunnel: Arc<Tunnel>, shutdown: CancellationToken,
) -> Result<()> {
    let (mut buf, mut cbuf, exp_ip) = (vec![0u8; 65535], [0u8; 64], canonical_ip(peer_tcp.ip()));
    let (fn_, cli_udp, ftgt, off) = loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            res = udp_sock.recv_from(&mut buf) => match res {
                Ok((n, src)) if canonical_ip(src.ip()) == exp_ip && n >= 4 && buf[2] == 0 => {
                    if let Ok((t, o)) = TargetAddr::parse_socks5_slice(&buf[3..n]) { break (n, src, t, o); }
                }
                Ok(_) => {}
                Err(e) if is_transient_udp_err(&e) => {}
                Err(e) => return Err(e.into()),
            },
            c = ctrl_tcp.read(&mut cbuf) => if matches!(c, Ok(0) | Err(_)) { return Ok(()); },
        }
    };
    let mut st = UdpAssocState {
        peer_tcp, client_udp: cli_udp, udp_sock: udp_sock.clone(), tunnel,
        fake_host_rev: Arc::new(RwLock::new(HashMap::new())), fake_ip_rev: Arc::new(RwLock::new(HashMap::new())),
        cancel: CancellationToken::new(), relays: HashMap::new(), r2c_tasks: Vec::new(),
    };
    if let Err(e) = st.dispatch(ftgt, &buf[3 + off..fn_], true).await { st.teardown(); return Err(e); }
    let first_c = st.relays.values().next().map(|s| s.active.stats.cancel.clone()).unwrap_or_default();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = first_c.cancelled(), if st.relays.len() == 1 => break,
            c = ctrl_tcp.read(&mut cbuf) => if matches!(c, Ok(0) | Err(_)) { break; },
            res = udp_sock.recv_from(&mut buf) => match res {
                Ok((n, src)) if src == cli_udp && n >= 4 && buf[2] == 0 => {
                    if let Ok((t, o)) = TargetAddr::parse_socks5_slice(&buf[3..n]) { let _ = st.dispatch(t, &buf[3 + o..n], false).await; }
                }
                Ok(_) => {}
                Err(e) if is_transient_udp_err(&e) => {}
                Err(_) => break,
            },
        }
    }
    st.teardown();
    Ok(())
}

async fn read_http_header(stream: &mut TcpStream, initial: &[u8]) -> Result<(Vec<u8>, usize)> {
    let (mut buf, mut tmp, mut scan) = (Vec::with_capacity(1024), [0u8; 1024], 0usize);
    buf.extend_from_slice(initial);
    loop {
        if let Some(pos) = buf[scan..].windows(4).position(|w| w == b"\r\n\r\n") { return Ok((buf, scan + pos + 4)); }
        if buf.len() >= 32 * 1024 { break; }
        scan = buf.len().saturating_sub(3);
        let n = stream.read(&mut tmp).await?;
        if n == 0 { break; }
        buf.extend_from_slice(&tmp[..n]);
    }
    bail!("incomplete HTTP proxy request headers")
}

async fn handle_http(
    mut stream: TcpStream, initial: &[u8], peer: SocketAddr, tunnel: Arc<Tunnel>, shutdown: CancellationToken,
) -> Result<()> {
    let Some((hdr_bytes, end_idx)) = run_handshake(&shutdown, read_http_header(&mut stream, initial)).await? else { return Ok(()); };
    let (head_str, leftover) = (std::str::from_utf8(&hdr_bytes[..end_idx])?, hdr_bytes[end_idx..].to_vec());
    let lines: Vec<&str> = head_str.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).collect();
    let mut parts = lines.first().copied().unwrap_or("").split_whitespace();
    let (method, uri, version) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or("HTTP/1.1"));
    if method.is_empty() || uri.is_empty() { bail!("malformed HTTP proxy request line"); }
    if method.eq_ignore_ascii_case("CONNECT") {
        let target = TargetAddr::parse_host_port(uri)?;
        let Some(()) = run_handshake(&shutdown, async {
            stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?; Ok(())
        }).await? else { return Ok(()); };
        return tunnel_tcp_target(&tunnel, stream, leftover, "HTTP", peer, target).await;
    }
    let hdr_lines = &lines[1..];
    let (target, origin_path, host_hdr, is_abs) = if uri.contains("://") {
        let p = url::Url::parse(uri).map_err(|e| anyhow::anyhow!("invalid HTTP proxy URI '{uri}': {e}"))?;
        if !p.scheme().eq_ignore_ascii_case("http") {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n").await;
            let _ = stream.shutdown().await;
            bail!("unsupported HTTP proxy URI scheme '{}'", p.scheme());
        }
        let raw_h = p.host_str().ok_or_else(|| anyhow::anyhow!("HTTP proxy URI missing host"))?.to_string();
        let bare = raw_h.trim_start_matches('[').trim_end_matches(']').to_string();
        if bare.is_empty() { bail!("HTTP proxy URI has empty host"); }
        let port = p.port().unwrap_or(80);
        let mut path = if p.path().is_empty() { "/".into() } else { p.path().to_string() };
        if let Some(q) = p.query() { path.push('?'); path.push_str(q); }
        let tgt = match bare.parse::<IpAddr>() { Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)), Err(_) => TargetAddr::Domain(bare, port) };
        (tgt, path, if port == 80 { raw_h } else { format!("{raw_h}:{port}") }, true)
    } else {
        let found = hdr_lines.iter().copied().take_while(|l| !l.is_empty())
            .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("host")).map(|(_, v)| v.trim().to_string()))
            .filter(|h| !h.is_empty()).ok_or_else(|| anyhow::anyhow!("HTTP request missing absolute URI and Host header"))?;
        let tgt = if let Some(rest) = found.strip_prefix('[') {
            let end = rest.find(']').ok_or_else(|| anyhow::anyhow!("unterminated IPv6 Host header '{found}'"))?;
            match &rest[end + 1..] {
                "" => TargetAddr::parse_host_port(&format!("{found}:80"))?,
                s if s.starts_with(':') => TargetAddr::parse_host_port(&found)?,
                _ => bail!("invalid bracketed IPv6 Host header '{found}'"),
            }
        } else if found.contains(':') { TargetAddr::parse_host_port(&found)? }
        else { TargetAddr::parse_host_port(&format!("{found}:80"))? };
        (tgt, uri.to_string(), found, false)
    };
    let mut out = Vec::with_capacity(hdr_bytes.len() + 48);
    out.extend_from_slice(format!("{method} {origin_path} {version}\r\n").as_bytes());
    let mut saw_host = false;
    for &l in hdr_lines.iter().take_while(|l| !l.is_empty()) {
        if let Some((k, _)) = l.split_once(':') {
            let kl = k.trim();
            if kl.eq_ignore_ascii_case("proxy-connection") || kl.eq_ignore_ascii_case("proxy-authorization") || kl.eq_ignore_ascii_case("connection") { continue; }
            if kl.eq_ignore_ascii_case("host") { if is_abs { continue; } saw_host = true; }
        }
        out.extend_from_slice(l.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if is_abs || !saw_host { out.extend_from_slice(format!("Host: {host_hdr}\r\n").as_bytes()); }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(&leftover);
    tunnel_tcp_target(&tunnel, stream, out, "HTTP", peer, target).await
}
