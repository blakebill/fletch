pub mod fakeip;
pub mod resolver;
pub use fakeip::FakeIpPool;
pub use resolver::*;
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use std::{
    io::ErrorKind::{ConnectionReset, UnexpectedEof},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
    time::{sleep, timeout},
};
use {
    crate::klog_warn,
    anyhow::{anyhow, Result},
    socket2::{Domain, Protocol, Socket, Type},
};
pub async fn start_dns_listener(
    listen: &str,
    r: Arc<DnsResolver>,
    sd: tokio_util::sync::CancellationToken,
) -> Result<SocketAddr> {
    let t = listen.trim();
    let addr: SocketAddr = (if t.starts_with(':') {
        format!("0.0.0.0{t}")
    } else {
        t.into()
    })
    .parse()
    .map_err(|e| anyhow!("Invalid dns.listen '{listen}': {e}"))?;
    let udp = Arc::new(UdpSocket::from_std(bind_dns_socket(addr, false)?.into())?);
    let l = udp.local_addr()?;
    let tcp = TcpListener::from_std(bind_dns_socket(l, true)?.into())?;
    crate::flog_event!(
        crate::log_store::LogLevel::Info,
        "dns",
        "dns_ready",
        "DNS UDP+TCP at {l}"
    );
    tokio::spawn(async move {
        let (sem, mut buf, mut fb) = (Arc::new(Semaphore::new(512)), vec![0u8; 4096], [0u8; 512]);
        loop {
            tokio::select! { _ = sd.cancelled() => break,
                v = udp.recv_from(&mut buf) => match v {
                    Ok((n, a)) if n > 0 => if let Some(m) = r.try_handle_dns_wire_fast(&buf[..n], &mut fb) {
                        if udp.try_send_to(&fb[..m], a).is_err() { let _ = udp.send_to(&fb[..m], a).await; }
                    } else if let Ok(p) = sem.clone().try_acquire_owned() {
                        let (q, u, d) = (buf[..n].to_vec(), udp.clone(), r.clone());
                        tokio::spawn(async move { let _p = p;
                            if let Ok(b) = d.handle_dns_packet(&q).await { let _ = u.send_to(&b, a).await; }
                        }); }
                    Err(e) if e.kind() != ConnectionReset && !matches!(e.raw_os_error(), Some(10054|10040))
                        => { klog_warn!("[DNS] UDP: {e}"); sleep(Duration::from_millis(20)).await; }
                    _ => {} },
                v = tcp.accept() => match v {
                    Ok((s, _)) => if let Ok(p) = sem.clone().try_acquire_owned() {
                        let (d, c) = (r.clone(), sd.clone());
                        tokio::spawn(async move { let _p = p;
                            let _ = c.run_until_cancelled(serve_dns_tcp_stream(s, d)).await; }); }
                    Err(e) => { klog_warn!("[DNS] TCP: {e}"); sleep(Duration::from_millis(50)).await; } },
            }
        }
    });
    Ok(l)
}
fn bind_dns_socket(addr: SocketAddr, tcp: bool) -> Result<Socket> {
    let (dom, ty, pr) = (
        if addr.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        },
        if tcp { Type::STREAM } else { Type::DGRAM },
        if tcp { Protocol::TCP } else { Protocol::UDP },
    );
    let s = Socket::new(dom, ty, Some(pr)).map_err(|e| anyhow!("DNS socket {addr}: {e}"))?;
    if addr.is_ipv6() {
        let _ = s.set_only_v6(!addr.ip().is_unspecified());
    }
    #[cfg(windows)]
    if !tcp {
        disable_udp_connreset_raw(s.as_raw_socket() as usize);
    }
    #[cfg(not(windows))]
    if tcp {
        let _ = s.set_reuse_address(true);
    }
    s.set_nonblocking(true)?;
    s.bind(&addr.into())
        .map_err(|e| anyhow!("DNS bind {addr}: {e}"))?;
    if tcp {
        s.listen(128)?;
    }
    Ok(s)
}
#[cfg(windows)]
pub(crate) fn disable_udp_connreset_raw(s: usize) {
    use {
        core::ffi::c_void as V,
        std::ptr::{null, null_mut},
    };
    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            c: u32,
            i: *const V,
            il: u32,
            o: *mut V,
            ol: u32,
            r: *mut u32,
            ov: *mut V,
            cb: *const V,
        ) -> i32;
    }
    let (en, mut r, c) = (
        0u32,
        0u32,
        windows_sys::Win32::Networking::WinSock::SIO_UDP_CONNRESET,
    );
    unsafe {
        WSAIoctl(
            s,
            c,
            (&en as *const u32).cast(),
            4,
            null_mut(),
            0,
            &mut r,
            null_mut(),
            null(),
        );
    }
}
pub async fn serve_dns_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    res: &DnsResolver,
    max_len: usize,
) -> std::io::Result<()> {
    let (to, mut req, mut frame) = (Duration::from_secs(10), Vec::new(), Vec::new());
    let (mut fb, mut lb) = ([0u8; 514], [0u8; 2]);
    while let Ok(r) = timeout(to, s.read_exact(&mut lb)).await {
        if let Err(e) = r {
            return if e.kind() == UnexpectedEof {
                Ok(())
            } else {
                Err(e)
            };
        }
        let n = u16::from_be_bytes(lb) as usize;
        if n == 0 || n > max_len {
            break;
        }
        req.resize(n, 0);
        match timeout(to, s.read_exact(&mut req)).await {
            Ok(r) => {
                r?;
            }
            Err(_) => break,
        }
        let w: &[u8] = if let Some(m) = res.try_handle_dns_wire_fast(&req, &mut fb[2..]) {
            fb[..2].copy_from_slice(&(m as u16).to_be_bytes());
            &fb[..2 + m]
        } else {
            let Ok(r) = res.handle_dns_packet(&req).await else {
                break;
            };
            let Ok(l) = u16::try_from(r.len()) else { break };
            frame.splice(.., l.to_be_bytes());
            frame.extend_from_slice(&r);
            &frame
        };
        let wr = async {
            s.write_all(w).await?;
            s.flush().await
        };
        match timeout(to, wr).await {
            Ok(r) => r?,
            _ => break,
        }
    }
    Ok(())
}
pub async fn serve_dns_tcp_stream(s: TcpStream, r: Arc<DnsResolver>) -> std::io::Result<()> {
    serve_dns_stream(s, &r, usize::MAX).await
}
