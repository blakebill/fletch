#![allow(dead_code)]

use fletch::init_crypto_provider;
use ipnet::IpNet;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant as SmolInstant;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

// ==================== Virtual smoltcp L3 Device ====================

pub struct MockTunDevice {
    pub mtu: usize,
    pub rx: VecDeque<Vec<u8>>,
    pub tx: VecDeque<Vec<u8>>,
}

impl MockTunDevice {
    pub fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        }
    }
}

pub struct MockRxToken(pub Vec<u8>);

impl RxToken for MockRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

pub struct MockTxToken<'a>(pub &'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for MockTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for MockTunDevice {
    type RxToken<'a>
        = MockRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = MockTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((MockRxToken(pkt), MockTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(MockTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

// ==================== TLS, Crypto & Echo Servers ====================

pub fn generate_self_signed_tls() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    init_crypto_provider();
    let cert = rcgen::generate_simple_self_signed(vec![
        "localhost".to_string(),
        "www.example.com".to_string(),
        "127.0.0.1".to_string(),
    ])
    .unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    (cert_der, key_der)
}

pub fn inc_nonce_le(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        let (next, ov) = b.overflowing_add(1);
        *b = next;
        if !ov {
            break;
        }
    }
}

pub fn free_port() -> u16 {
    use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket as StdUdpSocket};
    use std::sync::atomic::{AtomicU16, Ordering};

    const BASE: u16 = 20_000;
    const SPAN: u16 = 12_000;
    static CURSOR: AtomicU16 = AtomicU16::new(u16::MAX);

    let _ = CURSOR.compare_exchange(
        u16::MAX,
        (std::process::id() as u16) % SPAN,
        Ordering::Relaxed,
        Ordering::Relaxed,
    );
    for _ in 0..SPAN {
        let off = CURSOR.fetch_add(1, Ordering::Relaxed) % SPAN;
        let port = BASE + off;
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let Ok(tcp) = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        ) else {
            continue;
        };
        if tcp.bind(&addr.into()).is_ok() && StdUdpSocket::bind(addr).is_ok() {
            return port;
        }
    }
    panic!("failed to reserve free TCP/UDP port in 20000..32000");
}

pub async fn start_tcp_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

pub async fn start_udp_echo_server() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, peer)) => {
                    let _ = sock.send_to(&buf[..n], peer).await;
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::ConnectionReset
                        || matches!(e.raw_os_error(), Some(10040 | 10054)) => {}
                Err(_) => break,
            }
        }
    });
    addr
}

pub async fn http_get_json(addr: SocketAddr, path: &str) -> serde_json::Value {
    for attempt in 0..3 {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match s.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => raw.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() => {
                    break;
                }
                Err(_) if attempt < 2 => {
                    raw.clear();
                    break;
                }
                Err(e) => panic!("http_get_json failed: {e}"),
            }
        }
        if !raw.is_empty() {
            let text = String::from_utf8_lossy(&raw);
            let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
            return serde_json::from_str(body).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("http_get_json failed after retries for {path}");
}

// ==================== Protobuf `.dat` Builder Helpers ====================

fn pb_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn pb_len_delim(field_num: u64, payload: &[u8], out: &mut Vec<u8>) {
    pb_varint((field_num << 3) | 2, out);
    pb_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

fn pb_varint_field(field_num: u64, val: u64, out: &mut Vec<u8>) {
    pb_varint(field_num << 3, out);
    pb_varint(val, out);
}

pub type GeositeDomainEntry<'a> = (u64, &'a str, &'a [&'a str]);
pub type GeositeEntry<'a> = (&'a str, &'a [GeositeDomainEntry<'a>]);

pub fn build_geosite_dat(entries: &[GeositeEntry<'_>]) -> Vec<u8> {
    let mut root = Vec::new();
    for &(code, domains) in entries {
        let mut entry = Vec::new();
        pb_len_delim(1, code.as_bytes(), &mut entry);
        for &(dtype, val, attrs) in domains {
            let mut dom = Vec::new();
            pb_varint_field(1, dtype, &mut dom);
            pb_len_delim(2, val.as_bytes(), &mut dom);
            for &attr in attrs {
                let mut ab = Vec::new();
                pb_len_delim(1, attr.as_bytes(), &mut ab);
                pb_len_delim(3, &ab, &mut dom);
            }
            pb_len_delim(2, &dom, &mut entry);
        }
        pb_len_delim(1, &entry, &mut root);
    }
    root
}

pub fn build_geoip_dat(entries: &[(&str, &[IpNet], bool)]) -> Vec<u8> {
    let mut root = Vec::new();
    for &(code, cidrs, reverse) in entries {
        let mut entry = Vec::new();
        pb_len_delim(1, code.as_bytes(), &mut entry);
        for net in cidrs {
            let mut cb = Vec::new();
            match net {
                IpNet::V4(v4) => {
                    pb_len_delim(1, &v4.network().octets(), &mut cb);
                    pb_varint_field(2, v4.prefix_len() as u64, &mut cb);
                }
                IpNet::V6(v6) => {
                    pb_len_delim(1, &v6.network().octets(), &mut cb);
                    pb_varint_field(2, v6.prefix_len() as u64, &mut cb);
                }
            }
            pb_len_delim(2, &cb, &mut entry);
        }
        if reverse {
            pb_varint_field(3, 1, &mut entry);
        }
        pb_len_delim(1, &entry, &mut root);
    }
    root
}

// ==================== Benchmark / Process Telemetry Helpers ====================

#[cfg(windows)]
pub fn process_memory_bytes() -> (u64, u64) {
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    unsafe {
        let mut pmc: PROCESS_MEMORY_COUNTERS_EX = std::mem::zeroed();
        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        let ok = K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc as *mut _ as *mut _, pmc.cb);
        if ok != 0 {
            (pmc.WorkingSetSize as u64, pmc.PrivateUsage as u64)
        } else {
            (0, 0)
        }
    }
}

#[cfg(not(windows))]
pub fn process_memory_bytes() -> (u64, u64) {
    (0, 0)
}

#[cfg(windows)]
pub fn process_cpu_time_ms() -> f64 {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
    unsafe {
        let mut cr: FILETIME = std::mem::zeroed();
        let mut ex: FILETIME = std::mem::zeroed();
        let mut kr: FILETIME = std::mem::zeroed();
        let mut us: FILETIME = std::mem::zeroed();
        if GetProcessTimes(GetCurrentProcess(), &mut cr, &mut ex, &mut kr, &mut us) != 0 {
            let k = ((kr.dwHighDateTime as u64) << 32) | (kr.dwLowDateTime as u64);
            let u = ((us.dwHighDateTime as u64) << 32) | (us.dwLowDateTime as u64);
            ((k + u) as f64) / 10_000.0
        } else {
            0.0
        }
    }
}

#[cfg(not(windows))]
pub fn process_cpu_time_ms() -> f64 {
    0.0
}

pub fn xorshift64(s: &mut u64) -> u64 {
    let mut x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    x
}

pub fn percentile_us(sorted_us: &[u64], pct: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_us.len() - 1) as f64) * pct) as usize;
    sorted_us[idx] as f64 / 1000.0
}

/// Register a real IPv4 TCP NAT session via `SystemTcpNat::process_packet` with a synthetic SYN
/// packet and bind a local loopback TCP socket to the NAT-allocated ephemeral port.
pub fn bind_v4_via_system_tcp_nat(
    nat: &fletch::inbound::tun::system_tcp::SystemTcpNat,
    lo: std::net::Ipv4Addr,
    orig_dst: SocketAddr,
) -> socket2::Socket {
    use fletch::inbound::tun::stack::internet_checksum;
    use fletch::inbound::tun::system_tcp::SystemTcpAction;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::sync::atomic::{AtomicU16, Ordering};

    static NEXT_SYN_SPORT: AtomicU16 = AtomicU16::new(40_000);
    let SocketAddr::V4(dst_v4) = orig_dst else {
        panic!("expected IPv4 orig_dst, got {orig_dst}");
    };
    let syn_src_ip = Ipv4Addr::new(198, 18, 0, 10);
    let mut last_err = None;
    for _ in 0..64 {
        let raw_sport = NEXT_SYN_SPORT.fetch_add(1, Ordering::Relaxed);
        let sport = if raw_sport < 10_000 {
            40_000 + (raw_sport % 10_000)
        } else {
            raw_sport
        };
        let mut syn = [0u8; 40];
        syn[0] = 0x45;
        syn[2..4].copy_from_slice(&40u16.to_be_bytes());
        syn[8] = 64;
        syn[9] = 6;
        syn[12..16].copy_from_slice(&syn_src_ip.octets());
        syn[16..20].copy_from_slice(&dst_v4.ip().octets());
        let ip_ck = internet_checksum(0, &syn[..20]);
        syn[10..12].copy_from_slice(&ip_ck.to_be_bytes());
        syn[20..22].copy_from_slice(&sport.to_be_bytes());
        syn[22..24].copy_from_slice(&dst_v4.port().to_be_bytes());
        syn[32] = 0x50;
        syn[33] = 0x02;
        let mut psum = 6u32 + 20u32;
        for w in syn[12..20].as_chunks::<2>().0 {
            psum += u16::from_be_bytes(*w) as u32;
        }
        let tcp_ck = internet_checksum(psum, &syn[20..40]);
        syn[36..38].copy_from_slice(&tcp_ck.to_be_bytes());

        assert_eq!(
            nat.process_packet(&mut syn),
            SystemTcpAction::Inject,
            "SystemTcpNat::process_packet must register SYN for {orig_dst}"
        );
        let nat_port = u16::from_be_bytes([syn[20], syn[21]]);
        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        sock.set_nonblocking(true).unwrap();
        let _ = sock.set_tcp_nodelay(true);
        match sock.bind(&SocketAddr::V4(SocketAddrV4::new(lo, nat_port)).into()) {
            Ok(()) => return sock,
            Err(e) => last_err = Some(e),
        }
    }
    panic!("failed to bind loopback socket on SystemTcpNat allocated port: {last_err:?}");
}
