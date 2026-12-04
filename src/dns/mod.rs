pub mod fakeip;
pub mod resolver;
pub use fakeip::FakeIpPool;
pub use resolver::{
    bind_egress_socket_options, bump_egress_generation, create_physical_udp_socket, create_std_udp_socket_for_ip,
    create_udp_socket_for_ip, current_egress_generation, dial_physical_tcp, in_dns_detour, DnsQueryRecord,
    DnsRecordsSnapshot, DnsResolver, EGRESS_IPV4_IF_INDEX, EGRESS_IPV6_IF_INDEX,
};
use anyhow::{anyhow, Result};
use socket2::{Domain, Protocol, Socket, Type};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::{net::{TcpListener, TcpStream, UdpSocket}, sync::Semaphore, time::{sleep, timeout}};
use tokio_util::sync::CancellationToken;

/// Starts a standalone UDP + TCP DNS server bound to `listen_addr` forwarding packets to `resolver`.
pub async fn start_dns_listener(
    listen_addr: &str, resolver: Arc<DnsResolver>, shutdown: CancellationToken,
) -> Result<SocketAddr> {
    let t = listen_addr.trim();
    let addr: SocketAddr = (if t.starts_with(':') { format!("0.0.0.0{t}") } else { t.to_string() })
        .parse().map_err(|e| anyhow!("Invalid dns.listen '{listen_addr}': {e}"))?;
    let udp = UdpSocket::from_std(bind_dns_socket(addr, false)?.into())?;
    let local_addr = udp.local_addr()?;
    let tcp = TcpListener::from_std(bind_dns_socket(local_addr, true)?.into())?;
    crate::flog_event!(crate::log_store::LogLevel::Info, "dns", "dns_ready",
        "DNS server listening (UDP+TCP) at {local_addr}");
    let (u, ur, usd) = (Arc::new(udp), resolver.clone(), shutdown.clone());
    tokio::spawn(async move {
        let (sem, mut buf, mut fast) = (Arc::new(Semaphore::new(256)), vec![0u8; 4096], [0u8; 512]);
        loop {
            match tokio::select! { _ = usd.cancelled() => break, r = u.recv_from(&mut buf) => r } {
                Ok((n, a)) if n > 0 => {
                    if let Some(m) = ur.try_handle_dns_wire_fast(&buf[..n], &mut fast) {
                        let f = &fast[..m];
                        if u.try_send_to(f, a).is_err() { let _ = u.send_to(f, a).await; }
                    } else if let Ok(p) = sem.clone().try_acquire_owned() {
                        let (q, s, r) = (buf[..n].to_vec(), u.clone(), ur.clone());
                        tokio::spawn(async move {
                            let _p = p;
                            if let Ok(b) = r.handle_dns_packet(&q).await { let _ = s.send_to(&b, a).await; }
                        });
                    }
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset
                    || matches!(e.raw_os_error(), Some(10054 | 10040)) => {}
                Err(e) => { crate::klog_warn!("[DNS] UDP: {e}"); sleep(Duration::from_millis(20)).await; }
            }
        }
    });
    tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(256));
        loop {
            match tokio::select! { _ = shutdown.cancelled() => break, r = tcp.accept() => r } {
                Ok((s, _)) => if let Ok(p) = sem.clone().try_acquire_owned() {
                    let (rs, sd) = (resolver.clone(), shutdown.clone());
                    tokio::spawn(async move {
                        let _p = p;
                        tokio::select! { _ = sd.cancelled() => {} _ = serve_dns_tcp_stream(s, rs) => {} }
                    });
                },
                Err(e) => { crate::klog_warn!("[DNS] TCP: {e}"); sleep(Duration::from_millis(50)).await; }
            }
        }
    });
    Ok(local_addr)
}
fn bind_dns_socket(addr: SocketAddr, is_tcp: bool) -> Result<Socket> {
    let dom = if addr.is_ipv6() { Domain::IPV6 } else { Domain::IPV4 };
    let (ty, pr, lbl) = if is_tcp { (Type::STREAM, Protocol::TCP, "TCP") }
    else { (Type::DGRAM, Protocol::UDP, "UDP") };
    let sock = Socket::new(dom, ty, Some(pr))
        .map_err(|e| anyhow!("Failed to create DNS {lbl} socket for {addr}: {e}"))?;
    if addr.is_ipv6() { let _ = sock.set_only_v6(true); }
    #[cfg(windows)]
    if !is_tcp {
        use std::os::windows::io::AsRawSocket;
        disable_udp_connreset_raw(sock.as_raw_socket() as usize);
    }
    #[cfg(not(windows))]
    if is_tcp { let _ = sock.set_reuse_address(true); }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into()).map_err(|e| anyhow!("Failed to bind DNS {lbl} listener on {addr}: {e}"))?;
    if is_tcp { sock.listen(128)?; }
    Ok(sock)
}
#[cfg(windows)]
pub(crate) fn disable_udp_connreset_raw(raw_socket: usize) {
    use windows_sys::Win32::Networking::WinSock::SIO_UDP_CONNRESET;
    #[link(name = "ws2_32")] extern "system" {
        fn WSAIoctl(s: usize, c: u32, ib: *const core::ffi::c_void, il: u32, ob: *mut core::ffi::c_void,
            ol: u32, r: *mut u32, ov: *mut core::ffi::c_void, cb: *const core::ffi::c_void) -> i32;
    }
    let (en, mut r) = (0u32, 0u32);
    unsafe { WSAIoctl(raw_socket, SIO_UDP_CONNRESET, (&en as *const u32).cast(), 4,
        std::ptr::null_mut(), 0, &mut r, std::ptr::null_mut(), std::ptr::null()); }
}
/// Serves length-prefixed RFC 1035 DNS queries over any framed stream with 10s I/O timeouts.
pub async fn serve_dns_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S, resolver: &DnsResolver, max_query_len: usize,
) -> std::io::Result<()> {
    const TO: Duration = Duration::from_secs(10);
    let (mut req, mut frame, mut fast) = (Vec::new(), Vec::new(), [0u8; 514]);
    loop {
        let mut lb = [0u8; 2];
        match timeout(TO, stream.read_exact(&mut lb)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() != std::io::ErrorKind::UnexpectedEof => return Err(e),
            _ => return Ok(()),
        }
        let n = u16::from_be_bytes(lb) as usize;
        if n == 0 || n > max_query_len { return Ok(()); }
        req.resize(n, 0);
        let Ok(r) = timeout(TO, stream.read_exact(&mut req)).await else { return Ok(()); }; r?;
        let wire: &[u8] = if let Some(m) = resolver.try_handle_dns_wire_fast(&req, &mut fast[2..]) {
            fast[..2].copy_from_slice(&(m as u16).to_be_bytes()); &fast[..2 + m]
        } else {
            let Ok(resp) = resolver.handle_dns_packet(&req).await else { return Ok(()); };
            if resp.len() > u16::MAX as usize { return Ok(()); }
            frame.clear(); frame.extend_from_slice(&(resp.len() as u16).to_be_bytes());
            frame.extend_from_slice(&resp); &frame
        };
        let Ok(r) = timeout(TO, async { stream.write_all(wire).await?; stream.flush().await }).await else {
            return Ok(());
        };
        r?;
    }
}
/// Serves length-prefixed RFC 1035 DNS queries over a TCP stream with 10s I/O timeouts.
pub async fn serve_dns_tcp_stream(stream: TcpStream, resolver: Arc<DnsResolver>) -> std::io::Result<()> {
    serve_dns_stream(stream, &resolver, usize::MAX).await
}
