pub mod fakeip;
pub mod resolver;

pub use fakeip::FakeIpPool;
pub use resolver::{
    bind_egress_socket_options, create_physical_udp_socket, create_std_udp_socket_for_ip,
    create_udp_socket_for_ip, dial_physical_tcp, DnsQueryRecord, DnsRecordsSnapshot, DnsResolver,
    EGRESS_IPV4_IF_INDEX, EGRESS_IPV6_IF_INDEX,
};

use anyhow::{anyhow, Result};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

/// Starts a standalone UDP + TCP DNS server bound to `listen_addr` (e.g. `127.0.0.1:5353`,
/// `0.0.0.0:1053`, `:1053`, `[::1]:5353`) forwarding DNS wire packets to `resolver`.
pub async fn start_dns_listener(
    listen_addr: &str,
    resolver: Arc<DnsResolver>,
    shutdown: CancellationToken,
) -> Result<SocketAddr> {
    let trimmed = listen_addr.trim();
    let normalized = if trimmed.starts_with(':') {
        format!("0.0.0.0{trimmed}")
    } else {
        trimmed.to_string()
    };
    let addr: SocketAddr = normalized
        .parse()
        .map_err(|e| anyhow!("Invalid dns.listen address '{listen_addr}': {e}"))?;

    // Bind UDP listener (with IPV6_V6ONLY for v6 and SIO_UDP_CONNRESET disabled on Windows)
    let udp_sock = bind_dns_udp_socket(addr)?;
    let local_addr = udp_sock.local_addr()?;

    // Bind TCP listener on the exact same resolved port (important when port 0 is requested in tests)
    let tcp_listener = bind_dns_tcp_listener(local_addr)?;

    crate::flog_event!(
        crate::log_store::LogLevel::Info,
        "dns",
        "dns_ready",
        "DNS server listening (UDP+TCP) at {local_addr}"
    );

    // UDP serve loop with bounded concurrency semaphore
    let udp_arc = Arc::new(udp_sock);
    let udp_res = resolver.clone();
    let udp_sd = shutdown.clone();
    tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(256));
        let mut buf = vec![0u8; 4096];
        loop {
            tokio::select! {
                _ = udp_sd.cancelled() => break,
                res = udp_arc.recv_from(&mut buf) => {
                    match res {
                        Ok((n, peer)) if n > 0 => {
                            let Ok(permit) = sem.clone().try_acquire_owned() else {
                                continue;
                            };
                            let pkt = buf[..n].to_vec();
                            let sock_c = udp_arc.clone();
                            let res_c = udp_res.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Ok(reply) = res_c.handle_dns_packet(&pkt).await {
                                    let _ = sock_c.send_to(&reply, peer).await;
                                }
                            });
                        }
                        Ok(_) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset
                            || err.raw_os_error() == Some(10054)
                            || err.raw_os_error() == Some(10040) => {}
                        Err(err) => {
                            crate::klog_warn!("[DNS] UDP listen recv error: {err}");
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    }
                }
            }
        }
    });

    // TCP serve loop with 10s idle timeout & graceful shutdown
    let tcp_res = resolver;
    let tcp_sd = shutdown;
    tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(256));
        loop {
            tokio::select! {
                _ = tcp_sd.cancelled() => break,
                res = tcp_listener.accept() => {
                    match res {
                        Ok((stream, _peer)) => {
                            let Ok(permit) = sem.clone().try_acquire_owned() else {
                                continue;
                            };
                            let res_c = tcp_res.clone();
                            let sd_c = tcp_sd.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_dns_tcp_client(stream, res_c, sd_c).await;
                            });
                        }
                        Err(err) => {
                            crate::klog_warn!("[DNS] TCP listen accept error: {err}");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });

    Ok(local_addr)
}

fn bind_dns_udp_socket(addr: SocketAddr) -> Result<UdpSocket> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| anyhow!("Failed to create DNS UDP socket for {addr}: {e}"))?;
    if addr.is_ipv6() {
        let _ = sock.set_only_v6(true);
    }
    #[cfg(windows)]
    disable_udp_connreset_sock(&sock);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())
        .map_err(|e| anyhow!("Failed to bind DNS UDP listener on {addr}: {e}"))?;
    let std_sock: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_sock)?)
}

fn bind_dns_tcp_listener(addr: SocketAddr) -> Result<TcpListener> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| anyhow!("Failed to create DNS TCP socket for {addr}: {e}"))?;
    if addr.is_ipv6() {
        let _ = sock.set_only_v6(true);
    }
    #[cfg(not(windows))]
    let _ = sock.set_reuse_address(true);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())
        .map_err(|e| anyhow!("Failed to bind DNS TCP listener on {addr}: {e}"))?;
    sock.listen(128)?;
    let std_listener: std::net::TcpListener = sock.into();
    Ok(TcpListener::from_std(std_listener)?)
}

#[cfg(windows)]
pub(crate) fn disable_udp_connreset_raw(raw_socket: usize) {
    use windows_sys::Win32::Networking::WinSock::SIO_UDP_CONNRESET;
    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            dwiocontrolcode: u32,
            lpvinbuffer: *const core::ffi::c_void,
            cbinbuffer: u32,
            lpvoutbuffer: *mut core::ffi::c_void,
            cboutbuffer: u32,
            lpcbbytesreturned: *mut u32,
            lpoverlapped: *mut core::ffi::c_void,
            lpcompletionroutine: *const core::ffi::c_void,
        ) -> i32;
    }
    let enable: u32 = 0;
    let mut bytes_returned: u32 = 0;
    unsafe {
        let _ = WSAIoctl(
            raw_socket,
            SIO_UDP_CONNRESET,
            (&enable as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            std::ptr::null(),
        );
    }
}

#[cfg(windows)]
fn disable_udp_connreset_sock(sock: &Socket) {
    use std::os::windows::io::AsRawSocket;
    disable_udp_connreset_raw(sock.as_raw_socket() as usize);
}

async fn handle_dns_tcp_client(
    mut stream: TcpStream,
    resolver: Arc<DnsResolver>,
    shutdown: CancellationToken,
) {
    loop {
        let mut len_buf = [0u8; 2];
        let read_len = tokio::select! {
            _ = shutdown.cancelled() => return,
            r = tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut len_buf)) => r,
        };
        match read_len {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if msg_len == 0 || msg_len > 65_535 {
            return;
        }
        let mut req = vec![0u8; msg_len];
        let read_body = tokio::select! {
            _ = shutdown.cancelled() => return,
            r = tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut req)) => r,
        };
        if !matches!(read_body, Ok(Ok(_))) {
            return;
        }
        let Ok(resp) = resolver.handle_dns_packet(&req).await else {
            return;
        };
        if resp.len() > u16::MAX as usize {
            return;
        }
        let mut frame = Vec::with_capacity(2 + resp.len());
        frame.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        frame.extend_from_slice(&resp);
        if tokio::time::timeout(Duration::from_secs(10), stream.write_all(&frame))
            .await
            .is_err()
        {
            return;
        }
    }
}
