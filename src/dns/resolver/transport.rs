use crate::common::{
    is_transient_udp_err,
    stream::{self as cs},
    TargetAddr,
};
use crate::proxy::PacketRelay;
use crate::rules::RuleSetLookup;
use hickory_proto::op::{Message, ResponseCode::*};
use hickory_proto::rr::RecordType as RT;
use hyper::{
    client::conn::{http1, http2},
    header::{ACCEPT, CONTENT_TYPE},
    Method, Request,
};
use std::future::Future;
use std::net::{
    IpAddr::{self, V4, V6},
    Ipv4Addr, Ipv6Addr, SocketAddr,
};
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use std::sync::{atomic::Ordering::*, Arc, Weak};
use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};
use {
    anyhow::{anyhow, bail, Result},
    bytes::Bytes,
};
use {
    http_body_util::{BodyExt, Full, Limited},
    hyper_util::rt::{TokioExecutor, TokioIo},
};
use {rustls::pki_types::ServerName, tokio_rustls::TlsConnector};
use {
    socket2::{Domain, Protocol, Socket, Type},
    tokio::time::timeout,
};

use super::config_view::UpstreamKind as UK;
use super::*;

pub(super) async fn query_one(
    r: &DnsResolver,
    c: &Cfg,
    host: &str,
    srv: &Spec,
    sc: Sc,
    rs_override: Option<&dyn RuleSetLookup>,
) -> Result<QOut> {
    if matches!(srv.kind, UK::System) {
        return system_lookup(host, c.ipv6)
            .await
            .map(|v| (v, NoError, Some(60), None));
    }
    if !c.ipv6 {
        return query_cname(r, c, host, RT::A, srv, sc, rs_override).await;
    }
    let (ra, r6) = tokio::join!(
        query_cname(r, c, host, RT::A, srv, sc, rs_override),
        query_cname(r, c, host, RT::AAAA, srv, sc, rs_override)
    );
    let (mut vs, mut ok, mut rc, mut ttl, mut empty_ttl, mut v, mut e) =
        (vec![], false, ServFail, None, None, None, None);
    for res in [ra, r6] {
        match res {
            Err(er) => {
                if e.is_none() {
                    e = Some(er);
                }
            }
            Ok((ips, c, t, vi)) => {
                ok = true;
                if rc != NoError {
                    rc = c;
                }
                if !ips.is_empty() {
                    ttl = min_ttl(ttl, t);
                    v = vi.or(v);
                } else {
                    empty_ttl = min_ttl(empty_ttl, t);
                    v = v.or(vi);
                }
                for ip in ips {
                    if !vs.contains(&ip) {
                        vs.push(ip);
                    }
                }
            }
        }
    }
    if !vs.is_empty() {
        Ok((vs, NoError, ttl, v))
    } else if ok {
        Ok((vec![], rc, empty_ttl, v))
    } else {
        Err(e.unwrap_or_else(|| anyhow!("dns {} failed", srv.raw)))
    }
}
pub(super) async fn tls_conn<S: DnsStream>(
    cfg: &Arc<rustls::ClientConfig>,
    sni: &str,
    s: S,
) -> Result<tokio_rustls::client::TlsStream<S>> {
    let sn = ServerName::try_from(sni.to_string()).map_err(|_| anyhow!("bad TLS host: {sni}"))?;
    timed(
        3000,
        "DNS TLS",
        TlsConnector::from(cfg.clone()).connect(sn, s),
    )
    .await
}
pub(super) async fn stream_one<
    S: DnsStream,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<S>>,
    K: FnOnce() -> String,
>(
    r: &DnsResolver,
    view_gen: u64,
    srv: &Spec,
    req: &[u8],
    mk_key: K,
    tr: Option<(Vec<u8>, Message)>,
    dial: F,
) -> Result<(Vec<u8>, Message)> {
    let res = match &srv.kind {
        UK::Doh {
            host, port, path, ..
        } => doh_pooled(r, view_gen, mk_key(), host, *port, path, req, dial).await,
        UK::Tls { sni, .. } => {
            framed(tls_conn(&r.tls_cfg, sni, dial().await?).await?, req, "DoT").await
        }
        _ => framed(dial().await?, req, "TCP DNS").await,
    };
    match (res, tr) {
        (Ok(v), _) | (Err(_), Some(v)) => Ok(v),
        (Err(e), None) => Err(e),
    }
}
pub(super) async fn bootstrap(r: &DnsResolver, c: &Cfg, host: &str, depth: u8) -> Result<IpAddr> {
    let clean = strip_b(host);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(ip);
    }
    if depth > 2 {
        bail!("DNS bootstrap depth exceeded for {host}");
    }
    let norm = norm_dom(clean);
    let (al_opt, hips) = host_chain_norm(c, &norm);
    let qh = al_opt.as_deref().unwrap_or(&norm);
    if let Some(ip) = hips
        .and_then(|v| v.first().copied())
        .or_else(|| strip_b(qh).parse().ok())
    {
        return Ok(ip);
    }
    let epoch0 = r.cache_epoch.load(Acquire);
    let key = format!("bootstrap:{qh}");
    if let Some(ip) = r
        .get_cached_for_gen(&key, c.gen)
        .and_then(|x| x.0.first().copied())
    {
        return Ok(ip);
    }
    let mut cands = vec![];
    let mut add = |l: &[Spec], d: bool| {
        for s in l {
            if !matches!(s.kind, UK::System)
                && (!d || is_dir(s))
                && !srv_eq(s, &norm, qh)
                && !cands.iter().any(|x: &Spec| x.raw == s.raw)
            {
                cands.push(s.clone());
            }
        }
    };
    if depth < 2 {
        if let Some(p) = r.pol_alias(&c.proxy_pol, &norm, qh, false, None) {
            add(p, false);
        }
        if let Some(p) = r.pol_alias(&c.pol, &norm, qh, false, None) {
            add(p, true);
        }
    }
    add(&c.def_ns, false);
    for srv in &cands {
        if let Ok((ips, _, ttl, _)) =
            Box::pin(query_one(r, c, qh, srv, Sc::Boot(depth), None)).await
        {
            if let Some(&first) = ips.first() {
                r.put_cached(
                    c.gen,
                    epoch0,
                    key,
                    Arc::from(ips),
                    NoError,
                    ttl.or(Some(300)),
                );
                return Ok(first);
            }
        }
    }
    let ips = system_lookup(qh, c.ipv6).await?;
    let f = *ips.first().ok_or_else(|| anyhow!("empty"))?;
    r.put_cached(c.gen, epoch0, key, Arc::from(ips), NoError, Some(120));
    Ok(f)
}
#[allow(clippy::too_many_arguments)]
pub(super) async fn doh_pooled<
    S: DnsStream,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<S>>,
>(
    r: &DnsResolver,
    view_gen: u64,
    key: String,
    h: &str,
    p: u16,
    path: &str,
    req: &[u8],
    dial: F,
) -> Result<(Vec<u8>, Message)> {
    let (bare, gen, now) = (strip_b(h), r.current_doh_gen(), Instant::now());
    let use_pool = view_gen == gen.1;
    let fresh = |e: &PooledDoh, n| !e.s.is_closed() && e.g == gen && n <= e.exp && n <= e.idle;
    let hh = match (bare.contains(':'), p == 443) {
        (true, true) => format!("[{bare}]"),
        (true, false) => format!("[{bare}]:{p}"),
        (false, true) => bare.into(),
        (false, false) => format!("{bare}:{p}"),
    };
    let pooled = use_pool
        .then(|| {
            r.doh_pool.lock().get_mut(&key).and_then(|e| {
                fresh(e, now).then(|| {
                    e.idle = now + DOH_IDLE;
                    e.s.clone()
                })
            })
        })
        .flatten();
    if let Some(mut s) = pooled {
        if let Ok(v) = doh_h2(&mut s, &hh, path, req).await {
            return Ok(v);
        }
        let mut p = r.doh_pool.lock();
        if p.get(&key).is_some_and(|e| e.g == gen || e.s.is_closed()) {
            p.remove(&key);
        }
    }
    let tls = tls_conn(&r.doh_tls, bare, dial().await?).await?;
    let (h2, io) = (
        tls.get_ref().1.alpn_protocol() == Some(b"h2"),
        TokioIo::new(tls),
    );
    if !h2 {
        let (mut s, c) = timed(3000, "DoH H1", http1::handshake(io)).await?;
        tokio::spawn(async move {
            let _ = c.await;
        });
        let q = doh_req(path, Some(&hh), req)?;
        return doh_resp(timed(3000, "DoH H1", s.send_request(q)).await?, req).await;
    }
    let (mut s, c) = timed(3000, "DoH H2", http2::handshake(TokioExecutor::new(), io)).await?;
    tokio::spawn(async move {
        let _ = c.await;
    });
    let resp = doh_h2(&mut s, &hh, path, req).await?;
    if use_pool && !s.is_closed() {
        let (n, mut p) = (Instant::now(), r.doh_pool.lock());
        let cur_gen = r.current_doh_gen();
        if gen == cur_gen && view_gen == cur_gen.1 {
            p.retain(|_, e| fresh(e, n));
            if p.len() >= DOH_MAX && !p.contains_key(&key) {
                if let Some(k) = p.iter().min_by_key(|x| x.1.idle).map(|x| x.0.clone()) {
                    p.remove(&k);
                }
            }
            p.insert(
                key,
                PooledDoh {
                    s,
                    exp: n + DOH_AGE,
                    idle: n + DOH_IDLE,
                    g: gen,
                },
            );
        }
    }
    Ok(resp)
}
pub(super) async fn wire_one(
    r: &DnsResolver,
    c: &Cfg,
    srv: &Spec,
    req: &[u8],
    sc: Sc,
) -> Result<(Vec<u8>, Message)> {
    let Some((net, h, p)) = srv.upstream_endpoint() else {
        bail!("no endpoint for system");
    };
    let dl = (!matches!(sc, Sc::Proxy | Sc::Boot(_)) && !in_dns_detour())
        .then(|| r.detour.read().as_ref().and_then(Weak::upgrade))
        .flatten();
    let det = dl.as_ref().and_then(|d| match srv.detour.as_deref() {
        Some(x) if x.eq_ignore_ascii_case("DIRECT") => None,
        Some(x) => Some(x.to_string()),
        None if c.respect_rules => d.resolve_dns_detour(net, h, p),
        None => None,
    });
    let is_udp = matches!(srv.kind, UK::Udp(..));
    if let (Some(nm), Some(dl)) = (det, dl) {
        return IN_DNS_DETOUR
            .scope(true, async move {
                let mut tr = None;
                if is_udp {
                    if let Ok(rel) = timed(3000, "detour UDP", dl.dial_dns_udp(&nm, h, p)).await {
                        let tgt = strip_b(h).parse().map_or_else(
                            |_| TargetAddr::Domain(h.into(), p),
                            |ip| TargetAddr::Ip(SocketAddr::new(ip, p)),
                        );
                        let v = udp_exch(UdpSrc::Det(&*rel, &tgt), req, &[400, 900, 1500]).await?;
                        if !is_trunc(&v.0) {
                            return Ok(v);
                        }
                        tr = Some(v);
                    }
                }
                stream_one(
                    r,
                    c.gen,
                    srv,
                    req,
                    || format!("detour:{nm}|{h}:{p}"),
                    tr,
                    || timed(3000, "detour TCP", dl.dial_dns_tcp(&nm, h, p)),
                )
                .await
            })
            .await;
    }
    let sa = SocketAddr::new(
        bootstrap(
            r,
            c,
            h,
            match sc {
                Sc::Boot(d) => d + 1,
                _ => 0,
            },
        )
        .await?,
        p,
    );
    let mut tr = None;
    if is_udp {
        let sock = create_udp_socket_for_ip(sa.is_ipv6(), sa.ip().is_loopback())?;
        let v = udp_exch(UdpSrc::Dir(&sock, sa), req, &[250, 750, 1500]).await?;
        if !is_trunc(&v.0) {
            return Ok(v);
        }
        tr = Some(v);
    }
    stream_one(
        r,
        c.gen,
        srv,
        req,
        || format!("direct|{sa}|{h}"),
        tr,
        || dial_physical_tcp(sa, Duration::from_millis(2500)),
    )
    .await
}
pub(super) fn is_dir(s: &Spec) -> bool {
    s.detour
        .as_deref()
        .is_none_or(|d| d.eq_ignore_ascii_case("DIRECT"))
}
pub(super) fn srv_eq(s: &Spec, a: &str, b: &str) -> bool {
    s.upstream_endpoint().is_some_and(|(_, h, _)| {
        let n = strip_b(h).trim_end_matches('.');
        n.eq_ignore_ascii_case(a) || n.eq_ignore_ascii_case(b)
    })
}
pub(super) fn srv_lbl(s: &[Spec]) -> String {
    match s.first() {
        None => "system".into(),
        Some(f) if s.len() > 1 => format!("{} (+{})", f.raw, s.len() - 1),
        Some(f) => f.raw.clone(),
    }
}
pub(super) async fn timed<T, E: Into<anyhow::Error>>(
    ms: u64,
    lbl: &str,
    f: impl Future<Output = std::result::Result<T, E>>,
) -> Result<T> {
    crate::common::timed(Duration::from_millis(ms), f, &format!("{lbl} timeout")).await
}
pub(super) async fn system_lookup(host: &str, ipv6: bool) -> Result<Vec<IpAddr>> {
    if TUN_IPV4_ACTIVE.load(Relaxed)
        || TUN_IPV6_ACTIVE.load(Relaxed)
        || EGRESS_IPV4_IF_INDEX.load(Relaxed) != 0
        || EGRESS_IPV6_IF_INDEX.load(Relaxed) != 0
    {
        bail!("skipping system DNS while TUN active for {host}");
    }
    let (mut v4, mut v6) = (vec![], vec![]);
    for sa in timed(4000, "system DNS", tokio::net::lookup_host((host, 0u16))).await? {
        match sa.ip() {
            ip @ V4(_) if !v4.contains(&ip) => v4.push(ip),
            ip @ V6(_) if ipv6 && !v6.contains(&ip) => v6.push(ip),
            _ => {}
        }
    }
    v4.extend(v6);
    if v4.is_empty() {
        bail!("system DNS empty for {host}");
    }
    Ok(v4)
}
pub fn bind_egress_socket_options(sock: &Socket, is_v6: bool) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::*;
        let (idx, lvl, uo, mo, val) = if !is_v6 {
            let i = EGRESS_IPV4_IF_INDEX.load(Relaxed);
            (i, IPPROTO_IP, IP_UNICAST_IF, IP_MULTICAST_IF, i.to_be())
        } else {
            let i = EGRESS_IPV6_IF_INDEX.load(Relaxed);
            (i, IPPROTO_IPV6, IPV6_UNICAST_IF, IPV6_MULTICAST_IF, i)
        };
        if idx != 0 {
            let (raw, p) = (
                sock.as_raw_socket() as usize,
                &val as *const u32 as *const u8,
            );
            unsafe {
                setsockopt(raw, lvl, uo, p, 4);
                setsockopt(raw, lvl, mo, p, 4);
            }
        }
    }
    #[cfg(not(windows))]
    let _ = (sock, is_v6);
}
pub(super) fn bind_physical_socket(v6: bool, lo: bool, tcp: bool) -> Result<Socket> {
    if !lo {
        let (tun, eg) = if v6 {
            (
                TUN_IPV6_ACTIVE.load(Relaxed),
                EGRESS_IPV6_IF_INDEX.load(Relaxed),
            )
        } else {
            (
                TUN_IPV4_ACTIVE.load(Relaxed),
                EGRESS_IPV4_IF_INDEX.load(Relaxed),
            )
        };
        if tun && eg == 0 {
            bail!("no physical egress while TUN active");
        }
    }
    let (dom, ty, pr) = (
        if v6 { Domain::IPV6 } else { Domain::IPV4 },
        if tcp { Type::STREAM } else { Type::DGRAM },
        if tcp { Protocol::TCP } else { Protocol::UDP },
    );
    let s = Socket::new(dom, ty, Some(pr))?;
    s.set_nonblocking(true)?;
    if tcp {
        cs::tune_tcp_socket(&s);
        if lo {
            let _ = s.set_send_buffer_size(1 << 20);
            let _ = s.set_recv_buffer_size(1 << 20);
        }
    } else {
        cs::tune_udp_socket(&s);
    }
    #[cfg(windows)]
    if !tcp {
        crate::dns::disable_udp_connreset_raw(s.as_raw_socket() as usize);
    }
    if !lo {
        bind_egress_socket_options(&s, v6);
    }
    let ip = match (v6, lo) {
        (true, true) => V6(Ipv6Addr::LOCALHOST),
        (true, false) => V6(Ipv6Addr::UNSPECIFIED),
        (false, true) => V4(Ipv4Addr::LOCALHOST),
        (false, false) => V4(Ipv4Addr::UNSPECIFIED),
    };
    s.bind(&SocketAddr::new(ip, 0).into())?;
    Ok(s)
}
pub async fn dial_physical_tcp(target: SocketAddr, to: Duration) -> Result<TcpStream> {
    let s = bind_physical_socket(target.is_ipv6(), target.ip().is_loopback(), true)?;
    let c = timeout(
        to,
        tokio::net::TcpSocket::from_std_stream(s.into()).connect(target),
    )
    .await
    .map_err(|_| anyhow!("TCP connect timeout {target}"))??;
    let _ = c.set_nodelay(true);
    Ok(c)
}
pub fn create_std_udp_socket_for_ip(v6: bool, lo: bool) -> Result<std::net::UdpSocket> {
    Ok(bind_physical_socket(v6, lo, false)?.into())
}
pub fn create_udp_socket_for_ip(v6: bool, lo: bool) -> Result<UdpSocket> {
    Ok(UdpSocket::from_std(create_std_udp_socket_for_ip(v6, lo)?)?)
}
#[derive(Clone, Copy)]
pub(super) enum UdpSrc<'a> {
    Dir(&'a UdpSocket, SocketAddr),
    Det(&'a dyn PacketRelay, &'a TargetAddr),
}
pub(super) async fn udp_exch(
    src: UdpSrc<'_>,
    q: &[u8],
    waits: &[u64],
) -> Result<(Vec<u8>, Message)> {
    use UdpSrc::*;
    let mut buf = vec![0u8; 4096];
    for &ms in waits {
        match src {
            Dir(s, a) => {
                s.send_to(q, a).await?;
            }
            Det(r, t) => {
                r.send_to(q, t).await?;
            }
        }
        let dl = Instant::now() + Duration::from_millis(ms);
        while let Some(rem) = dl
            .checked_duration_since(Instant::now())
            .filter(|r| !r.is_zero())
        {
            let Ok(r) = timeout(rem, async {
                match src {
                    Det(r, _) => r.recv_from(&mut buf).await.map(|(n, _)| Some(n)),
                    Dir(s, a) => match s.recv_from(&mut buf).await {
                        Ok((n, f)) => Ok((f == a).then_some(n)),
                        Err(e) if is_transient_udp_err(&e) => Ok(None),
                        Err(e) => Err(e.into()),
                    },
                }
            })
            .await
            else {
                break;
            };
            if let Some(n) = r? {
                if let Ok(msg) = validate_resp(q, &buf[..n]) {
                    buf.truncate(n);
                    return Ok((buf, msg));
                }
            }
        }
    }
    bail!("UDP DNS timeout")
}
pub(super) async fn framed<S: DnsStream>(
    mut s: S,
    req: &[u8],
    lbl: &str,
) -> Result<(Vec<u8>, Message)> {
    let n = u16::try_from(req.len()).map_err(|_| anyhow!("{lbl} >64KiB"))?;
    let mut f = Vec::with_capacity(2 + req.len());
    f.extend_from_slice(&n.to_be_bytes());
    f.extend_from_slice(req);
    timed(3000, lbl, async {
        s.write_all(&f).await?;
        s.flush().await
    })
    .await?;
    let mut buf = vec![0u8; timed(3000, lbl, s.read_u16()).await? as usize];
    timed(3000, lbl, s.read_exact(&mut buf)).await?;
    let msg = validate_resp(req, &buf)?;
    Ok((buf, msg))
}
pub(super) fn doh_req(uri: &str, hh: Option<&str>, req: &[u8]) -> Result<Request<Full<Bytes>>> {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(CONTENT_TYPE, DOH_CT)
        .header(ACCEPT, DOH_CT);
    if let Some(h) = hh {
        b = b.header("host", h);
    }
    Ok(b.body(Full::new(req.to_vec().into()))?)
}
pub(super) async fn doh_resp(
    resp: hyper::Response<hyper::body::Incoming>,
    req: &[u8],
) -> Result<(Vec<u8>, Message)> {
    if !resp.status().is_success() {
        bail!("DoH status {}", resp.status());
    }
    if resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .map(str::trim)
        .is_some_and(|c| !c.is_empty() && !c.eq_ignore_ascii_case(DOH_CT))
    {
        bail!("DoH bad CT");
    }
    let b = timed(3000, "DoH body", async {
        Limited::new(resp.into_body(), 65536)
            .collect()
            .await
            .map_err(|e| anyhow!("DoH body: {e}"))
    })
    .await?
    .to_bytes();
    let msg = validate_resp(req, &b)?;
    Ok((b.to_vec(), msg))
}
pub(super) async fn doh_h2(
    s: &mut DohH2,
    hh: &str,
    path: &str,
    req: &[u8],
) -> Result<(Vec<u8>, Message)> {
    timed(2000, "DoH H2 ready", s.ready()).await?;
    let r = doh_req(&format!("https://{hh}{path}"), None, req)?;
    doh_resp(timed(3000, "DoH H2", s.send_request(r)).await?, req).await
}
