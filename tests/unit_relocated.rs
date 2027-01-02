use anyhow::bail;
use async_trait::async_trait;
use bytes::Bytes;
use fletch::common::stream::BoxedStream;
use fletch::common::{Metadata, Network, TargetAddr};
use fletch::config::{DnsConfig, ProxyConfig, RawConfig, StringOrVec, TunConfig};
use fletch::dns::resolver::{in_dns_detour, DnsDetourDialer};
use fletch::dns::DnsResolver;
use fletch::geodata::GeoDatabase;
use fletch::inbound::tun::stack::{
    build_icmp_port_unreachable_packet, build_udp_ip_packet, internet_checksum, run_tun_stack,
};
use fletch::proxy::outbound::anytls::AnyTlsOutbound;
use fletch::proxy::{OutboundHandler, PacketRelay};
use fletch::transport::tls::{build_rustls_client_config, TlsOptions};
use fletch::tunnel::Tunnel;
use hickory_proto::op::{Message, MessageType, OpCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record};
use http::header::CONTENT_TYPE;
use http::Request;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

// =========================================================================
// Relocated DNS Resolver Unit Tests (4 tests)
// =========================================================================

fn make_a_response(req_bytes: &[u8], ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let req = Message::from_vec(req_bytes).expect("valid dns query");
    let q = req.queries()[0].clone();
    let mut resp = Message::new();
    resp.set_id(req.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(OpCode::Query);
    resp.set_recursion_desired(true);
    resp.set_recursion_available(true);
    resp.add_query(q.clone());
    resp.add_answer(Record::from_rdata(q.name().clone(), ttl, RData::A(A(ip))));
    resp.to_vec().expect("encode dns response")
}

async fn spawn_udp_dns_server(ip: Ipv4Addr, delay: Duration, hits: Arc<AtomicUsize>) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let req = buf[..n].to_vec();
            hits.fetch_add(1, Ordering::SeqCst);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let resp = make_a_response(&req, ip, 60);
            let _ = sock.send_to(&resp, peer).await;
        }
    });
    addr
}

async fn spawn_tcp_dns_server(ip: Ipv4Addr, delay: Duration, hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let hits_c = hits.clone();
            tokio::spawn(async move {
                if let Ok(len) = stream.read_u16().await {
                    let mut req = vec![0u8; len as usize];
                    if stream.read_exact(&mut req).await.is_ok() {
                        hits_c.fetch_add(1, Ordering::SeqCst);
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        let resp = make_a_response(&req, ip, 60);
                        let mut framed = Vec::with_capacity(2 + resp.len());
                        framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                        framed.extend_from_slice(&resp);
                        let _ = stream.write_all(&framed).await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        let mut drain = [0u8; 8];
                        let _ = tokio::time::timeout(
                            Duration::from_millis(50),
                            stream.read(&mut drain),
                        )
                        .await;
                    }
                }
            });
        }
    });
    addr
}

fn make_test_resolver(
    cfg: &DnsConfig,
    doh_tls_override: Option<Arc<rustls::ClientConfig>>,
) -> Arc<DnsResolver> {
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    DnsResolver::new_with_doh_tls(cfg, &HashMap::new(), geo, false, doh_tls_override)
}

struct MockRespectRulesDialer {
    tcp_target: SocketAddr,
    detour_calls: AtomicUsize,
    resolver_weak: RwLock<Weak<DnsResolver>>,
    trigger_nested_resolve: bool,
}

#[async_trait]
impl DnsDetourDialer for MockRespectRulesDialer {
    fn resolve_dns_detour(&self, _network: Network, host: &str, port: u16) -> Option<String> {
        if host == "1.1.1.1" || port == self.tcp_target.port() {
            Some("PROXY".to_string())
        } else {
            None
        }
    }

    async fn dial_dns_tcp(
        &self,
        _proxy_name: &str,
        _host: &str,
        _port: u16,
    ) -> anyhow::Result<BoxedStream> {
        self.detour_calls.fetch_add(1, Ordering::SeqCst);
        if self.trigger_nested_resolve {
            assert!(
                in_dns_detour(),
                "detour dial must execute inside IN_DNS_DETOUR guard"
            );
            let res_opt = self.resolver_weak.read().upgrade();
            if let Some(res) = res_opt {
                // Nested query on tcp_target must NOT re-enter dial_dns_tcp because IN_DNS_DETOUR is active.
                let nested_ips = res.resolve("nested.example").await?;
                assert_eq!(
                    nested_ips,
                    vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
                );
            }
        }
        let stream = TcpStream::connect(self.tcp_target).await?;
        Ok(Box::new(stream))
    }

    async fn dial_dns_udp(
        &self,
        _proxy_name: &str,
        _host: &str,
        _port: u16,
    ) -> anyhow::Result<Arc<dyn PacketRelay>> {
        bail!("use tcp fallback in mock")
    }
}

#[tokio::test]
async fn respect_rules_routes_via_detour_and_prevents_recursion() {
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                if let Ok(len) = stream.read_u16().await {
                    let mut req = vec![0u8; len as usize];
                    if stream.read_exact(&mut req).await.is_ok() {
                        let resp = make_a_response(&req, Ipv4Addr::new(93, 184, 216, 34), 60);
                        let mut framed = Vec::with_capacity(2 + resp.len());
                        framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                        framed.extend_from_slice(&resp);
                        let _ = stream.write_all(&framed).await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        let mut drain = [0u8; 8];
                        let _ = tokio::time::timeout(
                            Duration::from_millis(50),
                            stream.read(&mut drain),
                        )
                        .await;
                    }
                }
            });
        }
    });

    let direct_hits = Arc::new(AtomicUsize::new(0));
    let direct_udp = spawn_udp_dns_server(
        Ipv4Addr::new(114, 114, 114, 114),
        Duration::ZERO,
        direct_hits.clone(),
    )
    .await;

    let mut cfg = DnsConfig {
        enable: true,
        respect_rules: true,
        nameserver: vec![format!("udp://{direct_udp}")],
        ..Default::default()
    };
    cfg.nameserver_policy.insert(
        "overseas.example".to_string(),
        StringOrVec::One("tcp://1.1.1.1:53".to_string()),
    );
    cfg.nameserver_policy.insert(
        "nested.example".to_string(),
        StringOrVec::One(format!("tcp://{tcp_addr}")),
    );
    let resolver = make_test_resolver(&cfg, None);
    let dialer = Arc::new(MockRespectRulesDialer {
        tcp_target: tcp_addr,
        detour_calls: AtomicUsize::new(0),
        resolver_weak: RwLock::new(Arc::downgrade(&resolver)),
        trigger_nested_resolve: true,
    });
    resolver.set_detour_dialer(Arc::downgrade(&dialer) as Weak<dyn DnsDetourDialer>);

    let overseas_ips = resolver.resolve("overseas.example").await.unwrap();
    assert_eq!(
        overseas_ips,
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
    );
    assert_eq!(dialer.detour_calls.load(Ordering::SeqCst), 1);

    let direct_ips = resolver.resolve("local.example").await.unwrap();
    assert_eq!(
        direct_ips,
        vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]
    );
    assert_eq!(dialer.detour_calls.load(Ordering::SeqCst), 1);
    assert_eq!(direct_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn staggered_racing_beats_stalled_primary_and_promotes_fast_backup() {
    let slow_hits = Arc::new(AtomicUsize::new(0));
    let fast_hits = Arc::new(AtomicUsize::new(0));
    let slow_addr = spawn_tcp_dns_server(
        Ipv4Addr::new(1, 2, 3, 4),
        Duration::from_secs(3),
        slow_hits.clone(),
    )
    .await;
    let fast_addr = spawn_tcp_dns_server(
        Ipv4Addr::new(93, 184, 216, 34),
        Duration::from_millis(10),
        fast_hits.clone(),
    )
    .await;

    let cfg = DnsConfig {
        enable: true,
        nameserver: vec![format!("tcp://{slow_addr}"), format!("tcp://{fast_addr}")],
        ..Default::default()
    };
    let resolver = make_test_resolver(&cfg, None);

    let t1 = Instant::now();
    let ips1 = resolver.resolve("race-first.example").await.unwrap();
    let d1 = t1.elapsed();
    assert_eq!(ips1, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    assert!(
        d1 < Duration::from_millis(2200),
        "first staggered race took {d1:?}"
    );

    let t2 = Instant::now();
    let ips2 = resolver.resolve("race-second.example").await.unwrap();
    let d2 = t2.elapsed();
    assert_eq!(ips2, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    assert!(
        d2 < Duration::from_millis(1500),
        "promoted fast backup took {d2:?}"
    );
    assert_eq!(
        fast_hits.load(Ordering::SeqCst),
        2,
        "fast backup must serve both queries after promotion"
    );
    let _ = slow_hits.load(Ordering::SeqCst);
}

#[tokio::test]
async fn singleflight_deduplicates_concurrent_queries() {
    let hits = Arc::new(AtomicUsize::new(0));
    let udp_addr = spawn_udp_dns_server(
        Ipv4Addr::new(203, 0, 113, 7),
        Duration::from_millis(150),
        hits.clone(),
    )
    .await;

    let cfg = DnsConfig {
        enable: true,
        nameserver: vec![format!("udp://{udp_addr}")],
        ..Default::default()
    };
    let resolver = make_test_resolver(&cfg, None);

    let futs = (0..8).map(|_| resolver.resolve("coalesce.example"));
    let results = futures_util::future::join_all(futs).await;
    for r in results {
        assert_eq!(r.unwrap(), vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]);
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "8 concurrent lookups must coalesce into 1 upstream query"
    );
}

#[tokio::test]
async fn doh_h2_connection_reused_across_queries() {
    fletch::init_crypto_provider();
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
    );

    let mut server_tls = fletch::ring_server_config_builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    server_tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_tls));

    let client_tls = build_rustls_client_config(&TlsOptions {
        sni: String::new(),
        alpn: vec!["h2".to_string(), "http/1.1".to_string()],
        skip_cert_verify: true,
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_clone = accept_count.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            accept_clone.fetch_add(1, Ordering::SeqCst);
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acc.accept(tcp).await {
                    let io = TokioIo::new(tls);
                    let svc = hyper::service::service_fn(
                        |req: Request<hyper::body::Incoming>| async move {
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let resp_wire =
                                make_a_response(&body, Ipv4Addr::new(198, 51, 100, 42), 60);
                            Ok::<_, hyper::Error>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header(CONTENT_TYPE, "application/dns-message")
                                    .body(Full::new(Bytes::from(resp_wire)))
                                    .unwrap(),
                            )
                        },
                    );
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                }
            });
        }
    });

    let cfg = DnsConfig {
        enable: true,
        nameserver: vec![format!("https://127.0.0.1:{}/dns-query", addr.port())],
        ..Default::default()
    };
    let resolver = make_test_resolver(&cfg, Some(client_tls));

    for i in 0..4 {
        let ips = resolver
            .resolve(&format!("h2-reuse-{i}.example"))
            .await
            .unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))]);
    }
    assert_eq!(
        accept_count.load(Ordering::SeqCst),
        1,
        "4 sequential DoH queries should reuse a single TLS + HTTP/2 connection"
    );
}

fn make_wire_query(domain: &str, qtype: hickory_proto::rr::RecordType) -> Vec<u8> {
    use hickory_proto::op::Query;
    use hickory_proto::rr::Name;
    use std::str::FromStr;

    let mut qmsg = Message::new();
    qmsg.set_id(0x1337);
    qmsg.set_message_type(MessageType::Query);
    qmsg.set_op_code(OpCode::Query);
    qmsg.set_recursion_desired(true);
    let fqdn = if domain.ends_with('.') {
        domain.to_string()
    } else {
        format!("{domain}.")
    };
    qmsg.add_query(Query::query(Name::from_str(&fqdn).unwrap(), qtype));
    qmsg.to_vec().expect("encode dns query")
}

#[test]
fn dns_records_snapshot_clear_wraparound_and_long_domains() {
    use hickory_proto::rr::RecordType;

    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let cfg = DnsConfig {
        enable: true,
        enhanced_mode: "fake-ip".to_string(),
        ipv6: false,
        ..Default::default()
    };
    let mut hosts = HashMap::new();
    hosts.insert(
        "pinned.hosts.test".to_string(),
        StringOrVec::One("10.20.30.40".to_string()),
    );
    let resolver = DnsResolver::new(&cfg, &hosts, geo, false);
    let mut out = [0u8; 512];

    let q_host = make_wire_query("pinned.hosts.test", RecordType::A);
    assert!(resolver
        .try_handle_dns_wire_fast(&q_host, &mut out)
        .is_some());

    let q_short = make_wire_query("short.example.com", RecordType::A);
    assert!(resolver
        .try_handle_dns_wire_fast(&q_short, &mut out)
        .is_some());

    let long_domain =
        "label01.label02.label03.label04.label05.label06.label07.label08.long-domain.example.com";
    assert!(long_domain.len() > 64);
    let q_long = make_wire_query(long_domain, RecordType::A);
    assert!(resolver
        .try_handle_dns_wire_fast(&q_long, &mut out)
        .is_some());

    let snap = resolver.records_snapshot();
    assert_eq!(snap.total_queries, 3);
    assert_eq!(snap.fake_ip_hits, 2);
    assert_eq!(snap.cache_hits, 0);
    assert_eq!(snap.error_count, 0);
    assert_eq!(snap.records.len(), 3);
    assert_eq!(snap.records[0].id, 3);
    assert_eq!(snap.records[0].domain, long_domain);
    assert_eq!(snap.records[0].source, "fake-ip");
    assert_eq!(snap.records[0].qtype, "A");
    assert!(chrono::DateTime::parse_from_rfc3339(&snap.records[0].time).is_ok());
    assert_eq!(snap.records[1].id, 2);
    assert_eq!(snap.records[1].domain, "short.example.com");
    assert_eq!(snap.records[2].id, 1);
    assert_eq!(snap.records[2].domain, "pinned.hosts.test");
    assert_eq!(snap.records[2].source, "hosts");
    assert_eq!(snap.records[2].answers, vec!["10.20.30.40".to_string()]);

    // Wrap past MAX_REC (500) while mixing >64-byte and short domains so dom_heap slots get overwritten.
    for i in 0..550usize {
        let dom = if i % 50 == 0 {
            format!("seg01.seg02.seg03.seg04.seg05.seg06.seg07.seg08.wrap-{i:03}.example.com")
        } else {
            format!("wrap-{i:03}.example.com")
        };
        let q = make_wire_query(&dom, RecordType::A);
        assert!(resolver.try_handle_dns_wire_fast(&q, &mut out).is_some());
    }

    let wrapped = resolver.records_snapshot();
    assert_eq!(wrapped.total_queries, 553);
    assert_eq!(wrapped.fake_ip_hits, 552);
    assert_eq!(wrapped.records.len(), 500);
    assert_eq!(wrapped.records[0].id, 553);
    assert_eq!(wrapped.records[0].domain, "wrap-549.example.com");
    assert_eq!(wrapped.records[499].id, 54);
    assert_eq!(
        wrapped.records[499].domain,
        "wrap-050.example.com".replace(
            "wrap-050",
            "seg01.seg02.seg03.seg04.seg05.seg06.seg07.seg08.wrap-050"
        )
    );
    for pair in wrapped.records.windows(2) {
        assert_eq!(pair[0].id, pair[1].id + 1);
    }
    // Slot overwritten by wrap-500 (long) -> wrap-501 (short) must not retain stale dom_heap.
    assert_eq!(wrapped.records[48].domain, "wrap-501.example.com");
    assert_eq!(
        wrapped.records[49].domain,
        "seg01.seg02.seg03.seg04.seg05.seg06.seg07.seg08.wrap-500.example.com"
    );

    // clear_records resets ring contents while preserving cumulative counters and id sequence.
    resolver.clear_records();
    let cleared = resolver.records_snapshot();
    assert!(cleared.records.is_empty());
    assert_eq!(cleared.total_queries, 553);
    assert_eq!(cleared.fake_ip_hits, 552);

    let q_after_1 = make_wire_query("after-clear-1.example.com", RecordType::A);
    let q_after_2 = make_wire_query("after-clear-2.example.com", RecordType::A);
    assert!(resolver
        .try_handle_dns_wire_fast(&q_after_1, &mut out)
        .is_some());
    assert!(resolver
        .try_handle_dns_wire_fast(&q_after_2, &mut out)
        .is_some());

    let after = resolver.records_snapshot();
    assert_eq!(after.total_queries, 555);
    assert_eq!(after.records.len(), 2);
    assert_eq!(after.records[0].id, 555);
    assert_eq!(after.records[0].domain, "after-clear-2.example.com");
    assert_eq!(after.records[1].id, 554);
    assert_eq!(after.records[1].domain, "after-clear-1.example.com");
}

#[test]
fn dns_records_snapshot_concurrent_with_fast_path() {
    use hickory_proto::rr::RecordType;
    use std::sync::atomic::AtomicBool;

    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let cfg = DnsConfig {
        enable: true,
        enhanced_mode: "fake-ip".to_string(),
        ..Default::default()
    };
    let resolver = DnsResolver::new(&cfg, &HashMap::new(), geo, false);

    let short_q = Arc::new(make_wire_query(
        "concurrent-short.example.com",
        RecordType::A,
    ));
    let long_dom = "aa01.bb02.cc03.dd04.ee05.ff06.gg07.hh08.ii09.concurrent-long.example.com";
    assert!(long_dom.len() > 64);
    let long_q = Arc::new(make_wire_query(long_dom, RecordType::A));

    // Pre-fill ring to capacity (500).
    let mut out = [0u8; 512];
    for i in 0..500usize {
        let q = if i % 2 == 0 { &short_q } else { &long_q };
        assert!(resolver.try_handle_dns_wire_fast(q, &mut out).is_some());
    }

    let stop = Arc::new(AtomicBool::new(false));
    let mut reader_handles = Vec::new();
    for _ in 0..2 {
        let r = resolver.clone();
        let stop_c = stop.clone();
        reader_handles.push(std::thread::spawn(move || {
            let mut prev_total = 0u64;
            let mut snaps = 0usize;
            while !stop_c.load(Ordering::Relaxed) || snaps < 10 {
                let snap = r.records_snapshot();
                assert!(snap.records.len() <= 500);
                assert!(snap.total_queries >= prev_total);
                prev_total = snap.total_queries;
                for rec in &snap.records {
                    assert!(
                        rec.domain == "concurrent-short.example.com" || rec.domain == long_dom,
                        "unexpected domain in snapshot: {}",
                        rec.domain
                    );
                    assert!(chrono::DateTime::parse_from_rfc3339(&rec.time).is_ok());
                }
                snaps += 1;
            }
            snaps
        }));
    }

    const PER_WRITER: usize = 5_000;
    let mut writer_handles = Vec::new();
    for t in 0..2usize {
        let r = resolver.clone();
        let sq = short_q.clone();
        let lq = long_q.clone();
        writer_handles.push(std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            for i in 0..PER_WRITER {
                let q = if (i + t) % 4 == 0 { &lq } else { &sq };
                assert!(r.try_handle_dns_wire_fast(q, &mut buf).is_some());
            }
        }));
    }

    for h in writer_handles {
        h.join().unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    for h in reader_handles {
        assert!(h.join().unwrap() >= 10);
    }

    let final_snap = resolver.records_snapshot();
    assert_eq!(final_snap.total_queries, (500 + 2 * PER_WRITER) as u64);
    assert_eq!(final_snap.fake_ip_hits, (500 + 2 * PER_WRITER) as u64);
    assert_eq!(final_snap.records.len(), 500);
}

// =========================================================================
// Relocated AnyTLS Session-Liveness Unit Tests (3 tests)
// =========================================================================

const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;

fn encode_anytls_frame(cmd: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + payload.len());
    out.push(cmd);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn make_self_signed_acceptor() -> TlsAcceptor {
    fletch::init_crypto_provider();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let srv_cfg = Arc::new(
        fletch::ring_server_config_builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
                ),
            )
            .unwrap(),
    );
    TlsAcceptor::from(srv_cfg)
}

fn make_anytls_test_outbound(
    port: u16,
    idle_timeout_ms: u64,
    reused_timeout: Duration,
    fresh_timeout: Duration,
) -> Arc<AnyTlsOutbound> {
    let dir = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(dir.path()));
    let dns = DnsResolver::new(&Default::default(), &Default::default(), geo, false);
    let reused_ms = reused_timeout.as_millis().max(1) as u64;
    let fresh_ms = fresh_timeout.as_millis().max(1) as u64;
    let cfg: ProxyConfig = serde_yaml::from_str(&format!(
        "name: test-anytls\ntype: anytls\nserver: 127.0.0.1\nport: {port}\npassword: pw\nsni: localhost\nskip-cert-verify: true\nidle-session-timeout-ms: {idle_timeout_ms}\nreused-stream-timeout-ms: {reused_ms}\nfresh-stream-timeout-ms: {fresh_ms}"
    ))
    .unwrap();
    AnyTlsOutbound::from_config(&cfg, dns)
}

async fn spawn_mock_anytls_server(
    stall_second_stream_on_first_session: bool,
    send_synack: bool,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let acceptor = make_self_signed_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_c = accepted.clone();

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let sess_idx = accepted_c.fetch_add(1, Ordering::AcqRel);
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut pw = [0u8; 32];
                if tls.read_exact(&mut pw).await.is_err() {
                    return;
                }
                let Ok(pad_len) = tls.read_u16().await else {
                    return;
                };
                let mut pad = vec![0u8; pad_len as usize];
                if tls.read_exact(&mut pad).await.is_err() {
                    return;
                }

                let mut seen_addr: HashMap<u32, bool> = HashMap::new();
                let mut stream_opens = 0usize;
                let mut hdr = [0u8; 7];
                while tls.read_exact(&mut hdr).await.is_ok() {
                    let cmd = hdr[0];
                    let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                    let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                    let mut payload = vec![0u8; len];
                    if len > 0 && tls.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    match cmd {
                        CMD_SYN => {
                            stream_opens += 1;
                            seen_addr.insert(sid, false);
                            if stall_second_stream_on_first_session
                                && sess_idx == 0
                                && stream_opens >= 2
                            {
                                tokio::time::sleep(Duration::from_secs(30)).await;
                                break;
                            }
                            if send_synack {
                                let frame = encode_anytls_frame(CMD_SYNACK, sid, &[]);
                                if tls.write_all(&frame).await.is_err()
                                    || tls.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                        }
                        CMD_PSH => {
                            let got = seen_addr.entry(sid).or_insert(false);
                            if !*got {
                                *got = true;
                            } else {
                                let frame = encode_anytls_frame(CMD_PSH, sid, &payload);
                                if tls.write_all(&frame).await.is_err()
                                    || tls.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                        }
                        CMD_FIN => {
                            seen_addr.remove(&sid);
                        }
                        CMD_HEART_REQUEST => {
                            let frame = encode_anytls_frame(CMD_HEART_RESPONSE, sid, &[]);
                            if tls.write_all(&frame).await.is_err() || tls.flush().await.is_err() {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    (addr, accepted)
}

#[tokio::test]
async fn concurrent_streams_open_separate_sessions_beyond_eight() {
    let (addr, accepted) = spawn_mock_anytls_server(false, true).await;
    let ob = make_anytls_test_outbound(
        addr.port(),
        30_000,
        Duration::from_secs(5),
        Duration::from_secs(10),
    );
    let meta = Metadata::from_target(
        Network::Tcp,
        "test",
        None,
        TargetAddr::Domain("i.ytimg.com".to_string(), 443),
    );

    let mut streams = Vec::new();
    for i in 0..10u8 {
        let mut dialed = ob.dial_tcp(&meta).await.unwrap();
        assert!(
            dialed.needs_handshake_on_first_write,
            "AnyTLS dial_tcp must defer Smart success until first response byte"
        );
        let msg = [b'a' + i; 4];
        dialed.stream.write_all(&msg).await.unwrap();
        dialed.stream.flush().await.unwrap();
        let mut resp = [0u8; 4];
        dialed.stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, msg);
        streams.push(dialed);
        if i == 3 {
            assert_eq!(
                accepted.load(Ordering::Acquire),
                1,
                "first 4 concurrent streams must multiplex onto 1 TLS session"
            );
        }
    }

    assert_eq!(
        accepted.load(Ordering::Acquire),
        3,
        "10 concurrent active streams must pack 4-per-session across 3 TLS sessions"
    );

    // Verify on-demand growing read slab (8 KiB -> 128 KiB) handles a 96 KiB payload cleanly.
    let big_payload: Vec<u8> = (0..(96 * 1024usize))
        .map(|i| ((i * 31 + 7) & 0xff) as u8)
        .collect();
    let (mut rd, mut wr) = tokio::io::split(streams.pop().unwrap().stream);
    let big_tx = big_payload.clone();
    let wtask = tokio::spawn(async move {
        wr.write_all(&big_tx).await.unwrap();
        wr.flush().await.unwrap();
    });
    let mut big_rx = vec![0u8; big_payload.len()];
    rd.read_exact(&mut big_rx).await.unwrap();
    wtask.await.unwrap();
    assert_eq!(big_rx, big_payload);
    drop(streams);

    // Explicit max-streams-per-session: 1 still opens 10 dedicated sessions.
    let (addr1, accepted1) = spawn_mock_anytls_server(false, true).await;
    let dns = make_test_resolver(&DnsConfig::default(), None);
    let cfg1: ProxyConfig = serde_yaml::from_str(&format!(
        "name: test-anytls-nomux\ntype: anytls\nserver: 127.0.0.1\nport: {}\npassword: pw\nsni: localhost\nskip-cert-verify: true\nmax-streams-per-session: 1",
        addr1.port()
    ))
    .unwrap();
    let ob1 = AnyTlsOutbound::from_config(&cfg1, dns);
    let mut dedicated = Vec::new();
    for i in 0..10u8 {
        let mut d = ob1.dial_tcp(&meta).await.unwrap();
        let msg = [b'k' + i; 4];
        d.stream.write_all(&msg).await.unwrap();
        d.stream.flush().await.unwrap();
        let mut resp = [0u8; 4];
        d.stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, msg);
        dedicated.push(d);
    }
    assert_eq!(
        accepted1.load(Ordering::Acquire),
        10,
        "max-streams-per-session: 1 must allocate 10 dedicated TLS sessions"
    );
    drop(dedicated);
}

#[tokio::test]
async fn expired_idle_session_is_pruned_before_reuse() {
    let (addr, accepted) = spawn_mock_anytls_server(false, false).await;
    let ob = make_anytls_test_outbound(
        addr.port(),
        80,
        Duration::from_secs(5),
        Duration::from_secs(10),
    );
    let meta = Metadata::from_target(
        Network::Tcp,
        "test",
        None,
        TargetAddr::Domain("i.ytimg.com".to_string(), 443),
    );

    {
        let mut d1 = ob.dial_tcp(&meta).await.unwrap();
        d1.stream.write_all(b"one").await.unwrap();
        let mut r = [0u8; 3];
        d1.stream.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"one");
    }
    assert_eq!(accepted.load(Ordering::Acquire), 1);

    tokio::time::sleep(Duration::from_millis(140)).await;

    {
        let mut d2 = ob.dial_tcp(&meta).await.unwrap();
        d2.stream.write_all(b"two").await.unwrap();
        let mut r = [0u8; 3];
        d2.stream.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"two");
    }
    assert_eq!(
        accepted.load(Ordering::Acquire),
        2,
        "expired idle session must be pruned before reuse and replaced with a fresh session"
    );
}

#[tokio::test]
async fn stalled_reused_session_times_out_evicts_and_recovers() {
    let (addr, accepted) = spawn_mock_anytls_server(true, true).await;
    let ob = make_anytls_test_outbound(
        addr.port(),
        30_000,
        Duration::from_millis(180),
        Duration::from_secs(5),
    );
    let meta = Metadata::from_target(
        Network::Tcp,
        "test",
        None,
        TargetAddr::Domain("i.ytimg.com".to_string(), 443),
    );

    {
        let mut d1 = ob.dial_tcp(&meta).await.unwrap();
        d1.stream.write_all(b"ok1").await.unwrap();
        let mut r = [0u8; 3];
        d1.stream.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"ok1");
    }
    assert_eq!(accepted.load(Ordering::Acquire), 1);

    {
        let mut d2 = ob.dial_tcp(&meta).await.unwrap();
        d2.stream.write_all(b"bad").await.unwrap();
        let mut r = [0u8; 3];
        let err = d2.stream.read_exact(&mut r).await.unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::TimedOut,
            "stalled reused session must return TimedOut instead of hanging forever"
        );
    }

    {
        let mut d3 = ob.dial_tcp(&meta).await.unwrap();
        d3.stream.write_all(b"ok3").await.unwrap();
        let mut r = [0u8; 3];
        d3.stream.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"ok3");
    }
    assert_eq!(
        accepted.load(Ordering::Acquire),
        2,
        "dead session must be evicted so next dial opens a fresh session"
    );
}

// =========================================================================
// Relocated TUN Stack Unit Tests (2 tests)
// =========================================================================

#[test]
fn icmp_port_unreachable_ipv4_and_ipv6_have_valid_headers_and_checksums() {
    let v4_udp = build_udp_ip_packet(
        "198.18.0.1:54321".parse().unwrap(),
        "1.1.1.1:443".parse().unwrap(),
        b"quic-initial-payload",
    )
    .unwrap();
    let icmp4 = build_icmp_port_unreachable_packet(&v4_udp).unwrap();
    assert_eq!(icmp4[0] >> 4, 4);
    assert_eq!(icmp4[9], 1);
    assert_eq!(&icmp4[12..16], &[1, 1, 1, 1]);
    assert_eq!(&icmp4[16..20], &[198, 18, 0, 1]);
    assert_eq!(internet_checksum(0, &icmp4[0..20]), 0);
    assert_eq!(icmp4[20], 3);
    assert_eq!(icmp4[21], 3);
    assert_eq!(internet_checksum(0, &icmp4[20..]), 0);
    assert_eq!(&icmp4[28..], v4_udp.as_slice());
    assert!(build_icmp_port_unreachable_packet(&icmp4).is_none());

    let v6_udp = build_udp_ip_packet(
        "[fdfe:dcba:9876::1]:54321".parse().unwrap(),
        "[2606:4700:4700::1111]:443".parse().unwrap(),
        b"quic-v6-initial",
    )
    .unwrap();
    let icmp6 = build_icmp_port_unreachable_packet(&v6_udp).unwrap();
    assert_eq!(icmp6[0] >> 4, 6);
    assert_eq!(icmp6[6], 58);
    assert_eq!(icmp6[40], 1);
    assert_eq!(icmp6[41], 4);
    assert_eq!(&icmp6[48..], v6_udp.as_slice());
    let icmp_len = u16::from_be_bytes([icmp6[4], icmp6[5]]) as u32;
    let mut pseudo = 0u32;
    for c in icmp6[8..24].as_chunks::<2>().0 {
        pseudo += u16::from_be_bytes(*c) as u32;
    }
    for c in icmp6[24..40].as_chunks::<2>().0 {
        pseudo += u16::from_be_bytes(*c) as u32;
    }
    pseudo += icmp_len + 58;
    assert_eq!(internet_checksum(pseudo, &icmp6[40..]), 0);
    assert!(build_icmp_port_unreachable_packet(&icmp6).is_none());
}

#[tokio::test]
async fn tun_stack_udp_reject_sends_icmp_and_reject_drop_stays_silent() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = RawConfig {
        rules: vec![
            "DST-PORT,443,REJECT".to_string(),
            "DST-PORT,444,REJECT-DROP".to_string(),
            "MATCH,DIRECT".to_string(),
        ],
        ..Default::default()
    };
    let tun_cfg = TunConfig::default();
    let tunnel = Tunnel::from_config(cfg, dir.path()).unwrap();
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(32);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(32);
    let shutdown = CancellationToken::new();

    let stack_task = tokio::spawn(run_tun_stack(
        tun_cfg,
        tunnel,
        in_rx,
        out_tx,
        shutdown.clone(),
    ));

    let quic_pkt = build_udp_ip_packet(
        "198.18.0.1:50001".parse().unwrap(),
        "1.1.1.1:443".parse().unwrap(),
        b"quic-init",
    )
    .unwrap();
    in_tx.send(quic_pkt).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
        .await
        .expect("expected ICMP Port Unreachable within 2s")
        .expect("outbound channel closed");
    assert_eq!(reply[0] >> 4, 4);
    assert_eq!(reply[9], 1);
    assert_eq!(reply[20], 3);
    assert_eq!(reply[21], 3);
    assert_eq!(&reply[12..16], &[1, 1, 1, 1]);
    assert_eq!(&reply[16..20], &[198, 18, 0, 1]);

    let drop_pkt = build_udp_ip_packet(
        "198.18.0.1:50002".parse().unwrap(),
        "1.1.1.1:444".parse().unwrap(),
        b"drop-init",
    )
    .unwrap();
    in_tx.send(drop_pkt).await.unwrap();
    let silent = tokio::time::timeout(Duration::from_millis(200), out_rx.recv()).await;
    assert!(
        silent.is_err(),
        "REJECT-DROP must not inject ICMP Port Unreachable"
    );

    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), stack_task).await;
}

#[test]
fn fake_rev_slot_affinity_real_fake_coexistence_lru_and_v4_mapped() {
    use fletch::inbound::{canon_ip, FakeRev, UdpReturnMode, UdpSlotKey, MAX_FAKE_REV};
    use std::net::Ipv6Addr;

    let make_meta = |host: &str, ip: Option<IpAddr>, port: u16, is_fake: bool| {
        let mut m = Metadata::from_target(
            Network::Udp,
            "tun",
            Some("198.18.0.1:45000".parse().unwrap()),
            if !host.is_empty() {
                TargetAddr::Domain(host.to_string(), port)
            } else {
                TargetAddr::Ip(SocketAddr::new(
                    ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    port,
                ))
            },
        );
        m.dst_host = host.to_string();
        m.dst_ip = ip;
        m.is_fake_ip = is_fake;
        m
    };

    let fip_a = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10));
    let fip_b = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 11));
    let fip_c = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 12));
    let fip_d = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 13));
    let real_cdn = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
    let real_cdn_v6m = IpAddr::V6(Ipv4Addr::new(1, 2, 3, 4).to_ipv6_mapped());
    let fb = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));

    // 1. Same real IP, different ports (cold DNS -> warm DNS):
    //    Both stay on Shared("Proxy"), needs_post_dns_seed flips true -> false,
    //    and reverse translation stays exact per port and domain.
    {
        let mut rev = FakeRev::default();
        let m_a = make_meta("A.EXAMPLE", None, 443, true);
        let m_b = make_meta("b.example", None, 8443, true);

        let p_a0 = rev.plan_udp_slot("Proxy", &m_a, Some(fip_a), &[]);
        assert_eq!(p_a0.slot_key, UdpSlotKey::Shared(Arc::from("Proxy")));
        assert_eq!(p_a0.ret_mode, UdpReturnMode::Shared(Arc::from("Proxy")));
        assert!(p_a0.needs_post_dns_seed);

        // Cold-to-warm DNS population
        rev.record_cached_ips("Proxy", fip_a, 443, &[real_cdn]);
        let p_a1 = rev
            .try_plan_udp_slot_fast("Proxy", &m_a, Some(fip_a))
            .expect("warm fast hit for a.example");
        assert_eq!(p_a1.slot_key, p_a0.slot_key);
        assert!(!p_a1.needs_post_dns_seed);

        // Second domain on different port resolving to the exact same real IP
        let p_b0 = rev.plan_udp_slot("Proxy", &m_b, Some(fip_b), &[]);
        assert_eq!(p_b0.slot_key, UdpSlotKey::Shared(Arc::from("Proxy")));
        rev.record_cached_ips("Proxy", fip_b, 8443, &[real_cdn]);
        let p_b1 = rev.plan_udp_slot("Proxy", &m_b, Some(fip_b), &[real_cdn]);
        assert_eq!(p_b1.slot_key, UdpSlotKey::Shared(Arc::from("Proxy")));
        assert!(!p_b1.needs_post_dns_seed);

        assert_eq!(
            rev.rewrite_reply(
                TargetAddr::Ip(SocketAddr::new(real_cdn, 443)),
                &p_a0.ret_mode
            ),
            TargetAddr::Ip(SocketAddr::new(fip_a, 443))
        );
        assert_eq!(
            rev.rewrite_reply(
                TargetAddr::Ip(SocketAddr::new(real_cdn, 8443)),
                &p_b0.ret_mode
            ),
            TargetAddr::Ip(SocketAddr::new(fip_b, 8443))
        );
        assert_eq!(
            rev.rewrite_reply(TargetAddr::Domain("A.EXAMPLE".into(), 443), &p_a0.ret_mode),
            TargetAddr::Ip(SocketAddr::new(fip_a, 443))
        );
    }

    // 2. Same real IP, same port (:443), different Fake-IPs:
    //    First owns Shared("Proxy"); second is isolated on PinnedFake("Proxy", fip_c).
    {
        let mut rev = FakeRev::default();
        let m_a = make_meta("a.example", None, 443, true);
        let m_c = make_meta("c.example", None, 443, true);

        let p_a = rev.plan_udp_slot("Proxy", &m_a, Some(fip_a), &[real_cdn]);
        let p_c = rev.plan_udp_slot("Proxy", &m_c, Some(fip_c), &[real_cdn]);
        let p_c_fast = rev
            .try_plan_udp_slot_fast("Proxy", &m_c, Some(fip_c))
            .expect("pinned fast hit");
        assert_eq!(p_a.slot_key, UdpSlotKey::Shared(Arc::from("Proxy")));
        assert_eq!(
            p_c.slot_key,
            UdpSlotKey::PinnedFake(Arc::from("Proxy"), fip_c)
        );
        assert_eq!(p_c_fast.slot_key, p_c.slot_key);
        assert_eq!(p_c.ret_mode, UdpReturnMode::PinnedFake(fip_c));
        assert!(!p_c.needs_post_dns_seed);

        assert_eq!(
            rev.rewrite_reply(
                TargetAddr::Ip(SocketAddr::new(real_cdn, 443)),
                &p_a.ret_mode
            ),
            TargetAddr::Ip(SocketAddr::new(fip_a, 443))
        );
        assert_eq!(
            rev.rewrite_reply(
                TargetAddr::Ip(SocketAddr::new(real_cdn, 443)),
                &p_c.ret_mode
            ),
            TargetAddr::Ip(SocketAddr::new(fip_c, 443))
        );
    }

    // 3. Real-IP and Fake-IP coexistence (both orders & outbound isolation).
    {
        let mut rev = FakeRev::default();
        // (a) Real 1.2.3.4:8443 first, then Fake-IP a.example:443 (cold -> warm DNS [1.2.3.4])
        let m_real_8443 = make_meta("", Some(real_cdn), 8443, false);
        let p_real_8443 = rev.plan_udp_slot("Proxy", &m_real_8443, None, &[]);
        assert_eq!(p_real_8443.slot_key, UdpSlotKey::Shared(Arc::from("Proxy")));

        let m_a_443 = make_meta("a.example", None, 443, true);
        let p_a0 = rev.plan_udp_slot("Proxy", &m_a_443, Some(fip_a), &[]);
        assert_eq!(p_a0.slot_key, UdpSlotKey::Shared(Arc::from("Proxy")));
        // Reply rewritten correctly even BEFORE record_cached_ips runs
        assert_eq!(
            rev.rewrite_reply(
                TargetAddr::Ip(SocketAddr::new(real_cdn, 443)),
                &p_a0.ret_mode
            ),
            TargetAddr::Ip(SocketAddr::new(fip_a, 443))
        );
        rev.record_cached_ips("Proxy", fip_a, 443, &[real_cdn]);
        let p_a1 = rev.plan_udp_slot("Proxy", &m_a_443, Some(fip_a), &[real_cdn]);
        assert_eq!(p_a1.slot_key, UdpSlotKey::Shared(Arc::from("Proxy")));
        assert_eq!(
            rev.rewrite_reply(
                TargetAddr::Ip(SocketAddr::new(real_cdn, 8443)),
                &p_real_8443.ret_mode
            ),
            TargetAddr::Ip(SocketAddr::new(real_cdn, 8443))
        );

        // (b) Fake-IP fip_a:443 owns Shared("Proxy") port 443; subsequent Real 1.2.3.4:443
        //     gets RealBypass("Proxy") / PassThrough so reply is never rewritten to fip_a.
        let m_real_443 = make_meta("", Some(real_cdn), 443, false);
        let p_real_443 = rev.plan_udp_slot("Proxy", &m_real_443, None, &[]);
        assert_eq!(
            p_real_443.slot_key,
            UdpSlotKey::RealBypass(Arc::from("Proxy"))
        );
        assert_eq!(p_real_443.ret_mode, UdpReturnMode::PassThrough);
        let p_real_443_fast = rev
            .try_plan_udp_slot_fast("Proxy", &m_real_443, None)
            .expect("real bypass fast hit");
        assert_eq!(p_real_443_fast.slot_key, p_real_443.slot_key);
        assert_eq!(
            rev.rewrite_reply(
                TargetAddr::Ip(SocketAddr::new(real_cdn, 443)),
                &p_real_443.ret_mode
            ),
            TargetAddr::Ip(SocketAddr::new(real_cdn, 443))
        );

        // (c) Real 1.2.3.4:53 first:
        //     - upfront known same (1.2.3.4, 53) collision -> PinnedFake from pkt 1
        //     - cold-DNS / Full-Cone NAT1 on :5353 -> claims Shared on pkt 1 and stays sticky
        let m_real_53 = make_meta("", Some(real_cdn), 53, false);
        let p_real_53 = rev.plan_udp_slot("Proxy", &m_real_53, None, &[]);
        assert_eq!(p_real_53.slot_key, UdpSlotKey::Shared(Arc::from("Proxy")));
        let m_fake_53 = make_meta("dns.example", None, 53, true);
        let p_fake_53 = rev.plan_udp_slot("Proxy", &m_fake_53, Some(fip_d), &[real_cdn]);
        assert_eq!(
            p_fake_53.slot_key,
            UdpSlotKey::PinnedFake(Arc::from("Proxy"), fip_d)
        );
        let fip_e = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 14));
        let m_real_5353 = make_meta("", Some(real_cdn), 5353, false);
        assert_eq!(
            rev.plan_udp_slot("Proxy", &m_real_5353, None, &[]).slot_key,
            UdpSlotKey::Shared(Arc::from("Proxy"))
        );
        let m_fake_5353 = make_meta("fc-nat1.example", None, 5353, true);
        let p_fake_5353_cold = rev.plan_udp_slot("Proxy", &m_fake_5353, Some(fip_e), &[]);
        assert_eq!(
            p_fake_5353_cold.slot_key,
            UdpSlotKey::Shared(Arc::from("Proxy"))
        );
        rev.record_cached_ips("Proxy", fip_e, 5353, &[real_cdn]);
        let p_fake_5353_warm = rev.plan_udp_slot("Proxy", &m_fake_5353, Some(fip_e), &[real_cdn]);
        assert_eq!(
            p_fake_5353_warm.slot_key,
            UdpSlotKey::Shared(Arc::from("Proxy"))
        );
        assert_eq!(
            rev.rewrite_reply(
                TargetAddr::Ip(SocketAddr::new(real_cdn, 5353)),
                &p_fake_5353_cold.ret_mode
            ),
            TargetAddr::Ip(SocketAddr::new(fip_e, 5353))
        );

        // (d) Outbound isolation: DIRECT on :443 also gets Shared("DIRECT")
        let p_direct_443 = rev.plan_udp_slot("DIRECT", &m_fake_53, Some(fip_d), &[]);
        assert_eq!(
            p_direct_443.slot_key,
            UdpSlotKey::Shared(Arc::from("DIRECT"))
        );
        assert_eq!(
            rev.plan_udp_slot(
                "DIRECT",
                &make_meta("d.example", None, 443, true),
                Some(fip_d),
                &[]
            )
            .slot_key,
            UdpSlotKey::Shared(Arc::from("DIRECT"))
        );
    }

    // 4. Capacity bound (MAX_FAKE_REV = 512) non-destructive quarter-batch LRU:
    //    Active Fake-IP flow stays pinned to Shared("Proxy") and keeps reverse mappings.
    {
        let mut rev = FakeRev::default();
        let active_fip = IpAddr::V4(Ipv4Addr::new(198, 18, 1, 1));
        let active_real = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
        let m_active = make_meta("active.example", None, 443, true);
        let p_active = rev.plan_udp_slot("Proxy", &m_active, Some(active_fip), &[active_real]);
        assert_eq!(p_active.slot_key, UdpSlotKey::Shared(Arc::from("Proxy")));

        for i in 0..1500u32 {
            let fip = IpAddr::V4(Ipv4Addr::new(
                198,
                18,
                (2 + (i >> 8)) as u8,
                (i & 0xFF) as u8,
            ));
            let rip = IpAddr::V4(Ipv4Addr::new(10, (i >> 8) as u8, (i & 0xFF) as u8, 1));
            let mf = make_meta(&format!("flood-{i}.example"), None, 443, true);
            let _ = rev.plan_udp_slot("Proxy", &mf, Some(fip), &[rip]);

            let mr = make_meta(&format!("real-{i}.example"), Some(rip), 6881, false);
            let _ = rev.plan_udp_slot("Proxy", &mr, None, &[]);

            if i < 1000 {
                let mp = make_meta(&format!("port-{i}.example"), None, (10000 + i) as u16, true);
                let _ = rev.plan_udp_slot("Proxy", &mp, Some(fip), &[rip]);
            }

            if i % 64 == 0 {
                let hit = rev
                    .try_plan_udp_slot_fast("Proxy", &m_active, Some(active_fip))
                    .expect("active flow must remain intact during LRU flood");
                assert_eq!(hit.slot_key, UdpSlotKey::Shared(Arc::from("Proxy")));
            }
        }

        assert!(rev.shared_port_count("Proxy") <= MAX_FAKE_REV);
        assert!(rev.shared_host_count("Proxy") <= MAX_FAKE_REV);
        assert!(rev.shared_ip_count("Proxy") <= MAX_FAKE_REV);
        assert!(rev.real_host_fb_count() <= MAX_FAKE_REV);

        assert_eq!(
            rev.plan_udp_slot("Proxy", &m_active, Some(active_fip), &[active_real])
                .slot_key,
            UdpSlotKey::Shared(Arc::from("Proxy"))
        );
        assert_eq!(
            rev.rewrite_reply(
                TargetAddr::Ip(SocketAddr::new(active_real, 443)),
                &p_active.ret_mode
            ),
            TargetAddr::Ip(SocketAddr::new(active_fip, 443))
        );
        assert_eq!(
            rev.rewrite_reply(
                TargetAddr::Domain("active.example".into(), 443),
                &p_active.ret_mode
            ),
            TargetAddr::Ip(SocketAddr::new(active_fip, 443))
        );
    }

    // 5. IPv4 vs IPv4-mapped IPv6 canonicalization on TX planning and RX replies.
    {
        let mut rev = FakeRev::default();
        let fip_v4 = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 77));
        let fip_v6m = IpAddr::V6(Ipv4Addr::new(198, 18, 0, 77).to_ipv6_mapped());
        assert_eq!(canon_ip(fip_v6m), fip_v4);
        assert_eq!(
            canon_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );

        let m = make_meta("v4m.example", None, 443, true);
        let p1 = rev.plan_udp_slot("Proxy", &m, Some(fip_v4), &[real_cdn]);
        let p2 = rev
            .try_plan_udp_slot_fast("Proxy", &m, Some(fip_v6m))
            .expect("v4-mapped Fake-IP must match IPv4 owner");
        assert_eq!(p1.slot_key, UdpSlotKey::Shared(Arc::from("Proxy")));
        assert_eq!(p2.slot_key, p1.slot_key);
        assert_eq!(
            rev.rewrite_reply(
                TargetAddr::Ip(SocketAddr::new(real_cdn_v6m, 443)),
                &p1.ret_mode
            ),
            TargetAddr::Ip(SocketAddr::new(fip_v4, 443))
        );
        assert_eq!(
            rev.resolve_tun_src(
                TargetAddr::Ip(SocketAddr::new(real_cdn_v6m, 443)),
                &p1.ret_mode,
                false,
                fb
            ),
            Some(SocketAddr::new(fip_v4, 443))
        );

        let fip_other_v6m = IpAddr::V6(Ipv4Addr::new(198, 18, 0, 78).to_ipv6_mapped());
        let p3 = rev.plan_udp_slot("Proxy", &m, Some(fip_other_v6m), &[real_cdn_v6m]);
        assert_eq!(
            p3.slot_key,
            UdpSlotKey::PinnedFake(
                Arc::from("Proxy"),
                IpAddr::V4(Ipv4Addr::new(198, 18, 0, 78))
            )
        );
    }
}

#[tokio::test]
async fn anytls_min_idle_session_reuses_warm_session_past_idle_timeout() {
    let (addr, accepted) = spawn_mock_anytls_server(false, false).await;
    let dns = make_test_resolver(&DnsConfig::default(), None);
    let cfg: ProxyConfig = serde_yaml::from_str(&format!(
        "name: test-anytls-minidle\ntype: anytls\nserver: 127.0.0.1\nport: {}\npassword: pw\nsni: localhost\nskip-cert-verify: true\nmin-idle-session: 1\nidle-session-timeout-ms: 80",
        addr.port()
    ))
    .unwrap();
    let ob = AnyTlsOutbound::from_config(&cfg, dns);
    let meta = Metadata::from_target(
        Network::Tcp,
        "test",
        None,
        TargetAddr::Domain("i.ytimg.com".to_string(), 443),
    );

    {
        let mut d1 = ob.dial_tcp(&meta).await.unwrap();
        d1.stream.write_all(b"one").await.unwrap();
        let mut r = [0u8; 3];
        d1.stream.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"one");
    }
    assert_eq!(accepted.load(Ordering::Acquire), 1);

    tokio::time::sleep(Duration::from_millis(140)).await;

    {
        let mut d2 = ob.dial_tcp(&meta).await.unwrap();
        d2.stream.write_all(b"two").await.unwrap();
        let mut r = [0u8; 3];
        d2.stream.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"two");
    }
    assert_eq!(
        accepted.load(Ordering::Acquire),
        1,
        "min-idle-session: 1 must keep and reuse warm session past idle timeout"
    );
}

#[tokio::test]
async fn logical_rule_in_port_supports_multiple_ports() {
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(fletch::geodata::GeoDatabase::open(tmp.path()));
    let dns = make_test_resolver(&DnsConfig::default(), None);
    let rules = vec![
        "AND,((IN-PORT,7890,7891),(DOMAIN,a.test)),PROXY".to_string(),
        "MATCH,DIRECT".to_string(),
    ];
    let eng = fletch::rules::RuleEngine::compile(&rules, geo);

    for (port, want) in [(7890u16, "PROXY"), (7891, "PROXY"), (7892, "DIRECT")] {
        let mut m = Metadata::from_target(
            Network::Tcp,
            "mixed",
            None,
            TargetAddr::Domain("a.test".to_string(), 443),
        );
        m.inbound_port = port;
        let (target, _, _) = eng.match_rule(&mut m, &dns, None).await;
        assert_eq!(target, want, "port {port}");
    }
}

#[test]
fn dial_feedback_store_preserves_relay_error_class() {
    let store = fletch::feedback::DialFeedbackStore::new(16);
    store.add_legacy_signal(
        "Auto",
        "NodeA",
        "tcp",
        "tcp",
        false,
        Duration::from_millis(42),
        "relay",
    );
    let snap = store.snapshot_since(0, true);
    assert_eq!(snap.events.len(), 1);
    assert_eq!(snap.events[0].error_class, "relay");
}

// =========================================================================
// Concurrent DNS Fallback & Domain Short-Circuit Tests
// =========================================================================

#[derive(Clone)]
enum MockDnsReply {
    A(Ipv4Addr, u32),
    Cname { target: String, ttl: u32 },
    Empty(hickory_proto::op::ResponseCode),
    ServFail,
}

async fn spawn_custom_udp_dns<F>(delay: Duration, hits: Arc<AtomicUsize>, handler: F) -> SocketAddr
where
    F: Fn(&str) -> MockDnsReply + Send + Sync + 'static,
{
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let req_bytes = buf[..n].to_vec();
            let sock_c = sock.clone();
            let hits_c = hits.clone();
            let handler_c = handler.clone();
            tokio::spawn(async move {
                hits_c.fetch_add(1, Ordering::SeqCst);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let Ok(req) = Message::from_vec(&req_bytes) else {
                    return;
                };
                let Some(q) = req.queries().first().cloned() else {
                    return;
                };
                let qname = q
                    .name()
                    .to_utf8()
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                let mut resp = Message::new();
                resp.set_id(req.id());
                resp.set_message_type(MessageType::Response);
                resp.set_op_code(OpCode::Query);
                resp.set_recursion_desired(true);
                resp.set_recursion_available(true);
                resp.add_query(q.clone());
                match handler_c(&qname) {
                    MockDnsReply::A(ip, ttl) => {
                        resp.add_answer(Record::from_rdata(q.name().clone(), ttl, RData::A(A(ip))));
                    }
                    MockDnsReply::Cname { target, ttl } => {
                        let name = hickory_proto::rr::Name::from_ascii(&target).unwrap();
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            ttl,
                            RData::CNAME(hickory_proto::rr::rdata::CNAME(name)),
                        ));
                    }
                    MockDnsReply::Empty(rc) => {
                        resp.set_response_code(rc);
                    }
                    MockDnsReply::ServFail => {
                        resp.set_response_code(hickory_proto::op::ResponseCode::ServFail);
                    }
                }
                if let Ok(wire) = resp.to_vec() {
                    let _ = sock_c.send_to(&wire, peer).await;
                }
            });
        }
    });
    addr
}

fn build_test_geo_db(
    geosites: &[(&str, &[&str])],
    geoips: &[(&str, &[&str])],
) -> (tempfile::TempDir, Arc<GeoDatabase>) {
    use fletch::geodata::fgd::{compile_fgd_bytes, FgdGeoIpInput, FgdGeoSiteInput};
    let tmp = tempfile::tempdir().unwrap();
    let gs: Vec<(String, FgdGeoSiteInput)> = geosites
        .iter()
        .map(|(code, suffixes)| {
            (
                (*code).to_string(),
                FgdGeoSiteInput {
                    suffixes: suffixes.iter().map(|s| (*s).to_string()).collect(),
                    ..Default::default()
                },
            )
        })
        .collect();
    let gi: Vec<(String, FgdGeoIpInput)> = geoips
        .iter()
        .map(|(code, cidrs)| {
            let nets: Vec<ipnet::IpNet> = cidrs.iter().map(|c| c.parse().unwrap()).collect();
            ((*code).to_string(), FgdGeoIpInput::from_cidrs(&nets, false))
        })
        .collect();
    let (bytes, _, _) = compile_fgd_bytes(&gs, &gi);
    std::fs::write(tmp.path().join("fletch.fgd"), &bytes).unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    (tmp, geo)
}

fn build_a_query_packet(domain: &str) -> Vec<u8> {
    let mut msg = Message::new();
    msg.set_id(0x1234);
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);
    let name = hickory_proto::rr::Name::from_ascii(domain).unwrap();
    msg.add_query(hickory_proto::op::Query::query(
        name,
        hickory_proto::rr::RecordType::A,
    ));
    msg.to_vec().unwrap()
}

#[tokio::test]
async fn fallback_filter_parity_geoip_ipcidr_domain_failure_nxdomain_and_cname_via() {
    use fletch::config::FallbackFilterConfig;
    use hickory_proto::op::ResponseCode;

    let (_tmp, geo) = build_test_geo_db(
        &[("cn", &["policy-geosite.example"])],
        &[("cn", &["114.114.114.0/24"]), ("us", &["8.8.8.0/24"])],
    );

    let cn_ip = Ipv4Addr::new(114, 114, 114, 114);
    let us_ip = Ipv4Addr::new(8, 8, 8, 8);
    let cidr_ip = Ipv4Addr::new(198, 18, 0, 5);
    let fb_ip = Ipv4Addr::new(1, 1, 1, 1);
    let pol_ip = Ipv4Addr::new(223, 5, 5, 5);
    let cname_pol_ip = Ipv4Addr::new(9, 9, 9, 9);

    let prim_hits = Arc::new(AtomicUsize::new(0));
    let fb_hits = Arc::new(AtomicUsize::new(0));
    let pol_hits = Arc::new(AtomicUsize::new(0));

    let prim_addr = spawn_custom_udp_dns(Duration::ZERO, prim_hits.clone(), move |dom| match dom {
        "domestic.example" => MockDnsReply::A(cn_ip, 60),
        "overseas.example" => MockDnsReply::A(us_ip, 60),
        "cidr-hit.example" => MockDnsReply::A(cidr_ip, 60),
        "forced.fb-dom.example" => MockDnsReply::A(cn_ip, 60),
        "fb-fail.fb-dom.example" => MockDnsReply::A(cn_ip, 60),
        "prim-fail.example" => MockDnsReply::ServFail,
        "prim-nx-fb-ok.example" => MockDnsReply::Empty(ResponseCode::NXDomain),
        "prim-nx-fb-nx.example" => MockDnsReply::Empty(ResponseCode::NXDomain),
        "prim-nx-fb-fail.example" => MockDnsReply::Empty(ResponseCode::NXDomain),
        "cname-hosts.example" => MockDnsReply::Cname {
            target: "hosts-target.example.".into(),
            ttl: 60,
        },
        "cname-policy.example" => MockDnsReply::Cname {
            target: "policy-target.example.".into(),
            ttl: 60,
        },
        _ => MockDnsReply::A(cn_ip, 60),
    })
    .await;

    let fb_addr = spawn_custom_udp_dns(Duration::ZERO, fb_hits.clone(), move |dom| match dom {
        "fb-fail.fb-dom.example" => MockDnsReply::ServFail,
        "prim-nx-fb-nx.example" => MockDnsReply::Empty(ResponseCode::NXDomain),
        "prim-nx-fb-fail.example" => MockDnsReply::ServFail,
        _ => MockDnsReply::A(fb_ip, 60),
    })
    .await;

    let pol_addr = spawn_custom_udp_dns(Duration::ZERO, pol_hits.clone(), move |dom| match dom {
        "policy-target.example" => MockDnsReply::A(cname_pol_ip, 60),
        _ => MockDnsReply::A(pol_ip, 60),
    })
    .await;

    let mut hosts = HashMap::new();
    hosts.insert(
        "hosts-target.example".to_string(),
        StringOrVec::One(us_ip.to_string()),
    );

    let mut cfg = DnsConfig {
        enable: true,
        nameserver: vec![format!("udp://{prim_addr}")],
        fallback: vec![format!("udp://{fb_addr}")],
        fallback_filter: FallbackFilterConfig {
            geoip: true,
            geoip_code: "CN".to_string(),
            ipcidr: vec!["198.18.0.0/16".to_string()],
            domain: vec![
                "+.fb-dom.example".to_string(),
                "+.policy-geosite.example".to_string(),
            ],
        },
        ..Default::default()
    };
    cfg.nameserver_policy.insert(
        "geosite:cn".to_string(),
        StringOrVec::One(format!("udp://{pol_addr}")),
    );
    cfg.nameserver_policy.insert(
        "policy-target.example".to_string(),
        StringOrVec::One(format!("udp://{pol_addr}")),
    );

    let resolver = DnsResolver::new(&cfg, &hosts, geo.clone(), false);

    // 1. nameserver-policy (geosite:cn) takes precedence over fallback-filter.domain
    let ips = resolver
        .resolve("sub.policy-geosite.example")
        .await
        .unwrap();
    assert_eq!(ips, vec![IpAddr::V4(pol_ip)]);
    assert_eq!(pol_hits.load(Ordering::SeqCst), 1);

    // 2. Domestic IP passes geoip:CN -> accepted from primary
    let ips = resolver.resolve("domestic.example").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(cn_ip)]);

    // 3. Overseas IP fails geoip:CN -> uses fallback
    let ips = resolver.resolve("overseas.example").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(fb_ip)]);

    // 4. IP matching ipcidr -> uses fallback
    let ips = resolver.resolve("cidr-hit.example").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(fb_ip)]);

    // 5. fallback-filter.domain short-circuits directly to fallback without querying primary
    let prim_before = prim_hits.load(Ordering::SeqCst);
    let ips = resolver.resolve("forced.fb-dom.example").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(fb_ip)]);
    assert_eq!(
        prim_hits.load(Ordering::SeqCst),
        prim_before,
        "fallback-filter.domain match must short-circuit without querying primary"
    );

    // 6. fallback-filter.domain falls back to primary when fallback fails
    let ips = resolver.resolve("fb-fail.fb-dom.example").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(cn_ip)]);

    // 7. Primary failure -> uses fallback
    let ips = resolver.resolve("prim-fail.example").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(fb_ip)]);

    // 8. Empty primary NXDomain -> uses fallback when fallback returns IPs
    let ips = resolver.resolve("prim-nx-fb-ok.example").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(fb_ip)]);

    // 9. Empty primary NXDomain + fallback NXDomain -> returns NXDomain
    let wire_resp = resolver
        .handle_dns_packet(&build_a_query_packet("prim-nx-fb-nx.example"))
        .await
        .unwrap();
    let msg = Message::from_vec(&wire_resp).unwrap();
    assert_eq!(msg.response_code(), ResponseCode::NXDomain);

    // 10. Empty primary NXDomain + fallback failure -> returns primary NXDomain
    let wire_resp = resolver
        .handle_dns_packet(&build_a_query_packet("prim-nx-fb-fail.example"))
        .await
        .unwrap();
    let msg = Message::from_vec(&wire_resp).unwrap();
    assert_eq!(msg.response_code(), ResponseCode::NXDomain);

    // 11. CnameVia hosts override: primary CNAME -> hosts (overseas IP) must NOT trigger fallback
    let ips = resolver.resolve("cname-hosts.example").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(us_ip)]);

    // 12. CnameVia nameserver-policy override: primary CNAME -> policy (overseas IP) must NOT trigger fallback
    let ips = resolver.resolve("cname-policy.example").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(cname_pol_ip)]);

    // 13. Custom geoip-code (US): US IP accepted from primary, CN IP triggers fallback
    let cfg_us = DnsConfig {
        enable: true,
        nameserver: vec![format!("udp://{prim_addr}")],
        fallback: vec![format!("udp://{fb_addr}")],
        fallback_filter: FallbackFilterConfig {
            geoip: true,
            geoip_code: "US".to_string(),
            ipcidr: vec![],
            domain: vec![],
        },
        ..Default::default()
    };
    let resolver_us = DnsResolver::new(&cfg_us, &HashMap::new(), geo, false);
    assert_eq!(
        resolver_us.resolve("overseas.example").await.unwrap(),
        vec![IpAddr::V4(us_ip)]
    );
    assert_eq!(
        resolver_us.resolve("domestic.example").await.unwrap(),
        vec![IpAddr::V4(fb_ip)]
    );
}

#[tokio::test]
async fn concurrent_fallback_and_domain_short_circuit_latency() {
    use fletch::config::FallbackFilterConfig;

    let (_tmp, geo) = build_test_geo_db(&[], &[("cn", &["114.114.114.0/24"])]);
    let prim_hits = Arc::new(AtomicUsize::new(0));
    let fb_hits = Arc::new(AtomicUsize::new(0));

    let prim_addr = spawn_custom_udp_dns(
        Duration::from_millis(120),
        prim_hits.clone(),
        move |dom| match dom {
            "overseas-geoip.example" => MockDnsReply::A(Ipv4Addr::new(8, 8, 8, 8), 60),
            "overseas-cidr.example" => MockDnsReply::A(Ipv4Addr::new(198, 18, 0, 9), 60),
            _ => MockDnsReply::A(Ipv4Addr::new(114, 114, 114, 114), 60),
        },
    )
    .await;
    let fb_addr = spawn_custom_udp_dns(Duration::from_millis(120), fb_hits.clone(), |_| {
        MockDnsReply::A(Ipv4Addr::new(1, 1, 1, 1), 60)
    })
    .await;

    let cfg = DnsConfig {
        enable: true,
        nameserver: vec![format!("udp://{prim_addr}")],
        fallback: vec![format!("udp://{fb_addr}")],
        fallback_filter: FallbackFilterConfig {
            geoip: true,
            geoip_code: "CN".to_string(),
            ipcidr: vec!["198.18.0.0/16".to_string()],
            domain: vec!["+.fb-shortcircuit.example".to_string()],
        },
        ..Default::default()
    };
    let resolver = DnsResolver::new(&cfg, &HashMap::new(), geo, false);

    // 1. fallback-filter.domain short-circuit: ~120 ms, 0 primary hits
    let t_dom = Instant::now();
    let ips_dom = resolver
        .resolve("app.fb-shortcircuit.example")
        .await
        .unwrap();
    let d_dom = t_dom.elapsed();
    assert_eq!(ips_dom, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
    assert_eq!(
        prim_hits.load(Ordering::SeqCst),
        0,
        "domain short-circuit must not query primary"
    );
    assert!(
        d_dom < Duration::from_millis(210),
        "fallback-filter.domain cache miss took {d_dom:?} (expected < 210ms, sequential is >= 240ms)"
    );

    // 2. GeoIP-filtered cache miss: concurrent primary + fallback ~120 ms
    let t_geo = Instant::now();
    let ips_geo = resolver.resolve("overseas-geoip.example").await.unwrap();
    let d_geo = t_geo.elapsed();
    assert_eq!(ips_geo, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
    assert!(
        d_geo < Duration::from_millis(210),
        "GeoIP-filtered cache miss took {d_geo:?} (expected < 210ms, sequential is >= 240ms)"
    );

    // 3. CIDR-filtered cache miss: concurrent primary + fallback ~120 ms
    let t_cidr = Instant::now();
    let ips_cidr = resolver.resolve("overseas-cidr.example").await.unwrap();
    let d_cidr = t_cidr.elapsed();
    assert_eq!(ips_cidr, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
    assert!(
        d_cidr < Duration::from_millis(210),
        "CIDR-filtered cache miss took {d_cidr:?} (expected < 210ms, sequential is >= 240ms)"
    );
}

#[tokio::test]
async fn fast_domestic_primary_cancels_slow_fallback_without_health_penalty() {
    use fletch::config::FallbackFilterConfig;

    let (_tmp, geo) = build_test_geo_db(&[], &[("cn", &["114.114.114.0/24"])]);
    let prim_hits = Arc::new(AtomicUsize::new(0));
    let fb_hits = Arc::new(AtomicUsize::new(0));

    let prim_addr = spawn_custom_udp_dns(Duration::from_millis(10), prim_hits.clone(), |_| {
        MockDnsReply::A(Ipv4Addr::new(114, 114, 114, 114), 60)
    })
    .await;
    let fb_addr = spawn_custom_udp_dns(Duration::from_millis(300), fb_hits.clone(), |_| {
        MockDnsReply::A(Ipv4Addr::new(1, 1, 1, 1), 60)
    })
    .await;

    let cfg = DnsConfig {
        enable: true,
        nameserver: vec![format!("udp://{prim_addr}")],
        fallback: vec![format!("udp://{fb_addr}")],
        fallback_filter: FallbackFilterConfig {
            geoip: true,
            geoip_code: "CN".to_string(),
            ipcidr: vec![],
            domain: vec!["+.after-cancel.example".to_string()],
        },
        ..Default::default()
    };
    let resolver = DnsResolver::new(&cfg, &HashMap::new(), geo, false);

    // Domestic lookup must return in primary RTT (~10 ms) without waiting for 300 ms fallback
    let t0 = Instant::now();
    let ips = resolver.resolve("fast-domestic.example").await.unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]);
    assert!(
        elapsed < Duration::from_millis(100),
        "domestic primary waited for slow fallback: took {elapsed:?}"
    );

    // Dropped fallback future must not record false failure penalties; subsequent fallback query succeeds
    let ips_fb = resolver
        .resolve("check.after-cancel.example")
        .await
        .unwrap();
    assert_eq!(ips_fb, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
}

#[test]
fn fallback_domain_index_matches_wildcard_domain_match_parity() {
    use fletch::common::wildcard_domain_match;
    use fletch::dns::resolver::FallbackDomainIndex;

    let domains = [
        "",
        ".",
        "+",
        "single",
        "exact.example",
        "EXACT.EXAMPLE.",
        "sub.exact.example",
        "plus.example",
        "PLUS.EXAMPLE.",
        "a.plus.example",
        "a.b.c.plus.example.",
        "notplus.example",
        "dot.example",
        "a.dot.example",
        "a.b.dot.example",
        "DOT.EXAMPLE.",
        "star.example",
        "one.star.example",
        "ONE.STAR.EXAMPLE.",
        "two.one.star.example",
        "deep.example",
        "a.deep.example",
        "a.b.c.deep.example",
        "a.mid.b.example",
        "a.x.y.z.b.example",
        "a.b.example",
        "api-1.svc.example",
        "API-Z.SVC.EXAMPLE.",
        "api-12.svc.example",
        "foo-bar.glob.example",
        "sub.foo-bar.glob.example",
        "pref.a.glob2.example",
        "x.y.other.example",
        ".dot.example",
        ".star.example",
        "a..double.example",
    ];

    let pattern_sets: &[&[&str]] = &[
        &[],
        &["", ".", "..."],
        &[
            "exact.example",
            "  EXACT2.EXAMPLE.  ",
            "+.plus.example",
            "+.UPPER.PLUS.EXAMPLE.",
            ".dot.example",
            "*.star.example",
            "**.deep.example",
            "a.**.b.example",
            "api-?.svc.example",
            "+.foo-*.glob.example",
            "*a.glob2.example",
            "+..double.example",
        ],
        &["*"],
        &["+.*"],
        &[".*"],
        &["**"],
        &["+."],
        &["*."],
        &["*..double.example"],
    ];

    for pats in pattern_sets {
        let idx = FallbackDomainIndex::build(pats.iter().copied());
        for dom in &domains {
            let expected = pats.iter().any(|p| wildcard_domain_match(p, dom));
            let actual = idx.matches(dom);
            assert_eq!(
                actual, expected,
                "mismatch for patterns={pats:?} dom={dom:?}: index={actual}, wildcard_domain_match={expected}"
            );
        }
    }
}

#[test]
fn fallback_cidr_index_matches_ipnet_contains_parity() {
    use fletch::dns::resolver::FallbackCidrIndex;
    use ipnet::IpNet;

    let test_ips: Vec<IpAddr> = vec![
        "0.0.0.0".parse().unwrap(),
        "1.1.1.1".parse().unwrap(),
        "10.0.0.1".parse().unwrap(),
        "10.1.2.3".parse().unwrap(),
        "10.255.255.255".parse().unwrap(),
        "11.0.0.1".parse().unwrap(),
        "100.64.0.1".parse().unwrap(),
        "100.127.255.254".parse().unwrap(),
        "172.16.0.1".parse().unwrap(),
        "172.31.255.255".parse().unwrap(),
        "192.168.1.1".parse().unwrap(),
        "192.168.1.2".parse().unwrap(),
        "198.18.0.1".parse().unwrap(),
        "198.18.255.254".parse().unwrap(),
        "198.19.0.1".parse().unwrap(),
        "203.0.113.5".parse().unwrap(),
        "255.255.255.255".parse().unwrap(),
        "::".parse().unwrap(),
        "::1".parse().unwrap(),
        "2001:db8::1".parse().unwrap(),
        "2001:db8:1::1".parse().unwrap(),
        "2001:db9::1".parse().unwrap(),
        "2606:4700:4700::1111".parse().unwrap(),
        "fc00::1".parse().unwrap(),
        "fe80::1".parse().unwrap(),
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
    ];

    let cidr_sets: &[&[&str]] = &[
        // Empty list
        &[],
        // Small list (<= 8 v4 entries, non-L1 path) + overlapping + unmasked host bits
        &[
            "10.1.2.99/24",
            "10.1.2.3/32",
            "198.18.5.5/16",
            "2001:db8::1234/32",
            "2001:db8:1::1/128",
        ],
        // Large list (> 8 v4 entries, L1 4096-entry table path) + < /12, /12, > /12, /32
        &[
            "10.0.0.0/8",
            "10.1.0.0/16",
            "10.1.2.3/32",
            "100.64.0.0/10",
            "172.16.0.0/12",
            "192.168.1.1/32",
            "198.18.0.0/15",
            "203.0.113.0/24",
            "198.51.100.0/24",
            "192.0.2.0/24",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "2001:db8::/32",
            "2606:4700::/32",
            "fc00::/7",
            "::1/128",
        ],
        // IPv4 /0
        &["0.0.0.0/0"],
        // IPv6 /0
        &["::/0"],
        // Both /0
        &["0.0.0.0/0", "::/0"],
    ];

    for raw_cidrs in cidr_sets {
        let nets: Vec<IpNet> = raw_cidrs.iter().map(|s| s.parse().unwrap()).collect();
        let idx = FallbackCidrIndex::build(nets.iter().copied());
        for &ip in &test_ips {
            let expected = nets.iter().any(|n| n.contains(&ip));
            let actual = idx.contains(ip);
            assert_eq!(
                actual, expected,
                "mismatch for cidrs={raw_cidrs:?} ip={ip}: index={actual}, IpNet::contains={expected}"
            );
        }
    }
}

#[tokio::test]
async fn hedged_fallback_skips_fallback_for_fast_domestic_and_dispatches_fast_overseas() {
    use fletch::config::FallbackFilterConfig;

    let (_tmp, geo) = build_test_geo_db(&[], &[("cn", &["114.114.114.0/24"])]);
    let prim_hits = Arc::new(AtomicUsize::new(0));
    let fb_hits = Arc::new(AtomicUsize::new(0));

    let prim_addr = spawn_custom_udp_dns(
        Duration::from_millis(10),
        prim_hits.clone(),
        move |dom| match dom {
            "overseas-fast.example" => MockDnsReply::A(Ipv4Addr::new(8, 8, 8, 8), 60),
            "cidr-fast.example" => MockDnsReply::A(Ipv4Addr::new(198, 18, 0, 7), 60),
            _ => MockDnsReply::A(Ipv4Addr::new(114, 114, 114, 114), 60),
        },
    )
    .await;
    let fb_addr = spawn_custom_udp_dns(Duration::from_millis(10), fb_hits.clone(), |_| {
        MockDnsReply::A(Ipv4Addr::new(1, 1, 1, 1), 60)
    })
    .await;

    let cfg = DnsConfig {
        enable: true,
        nameserver: vec![format!("udp://{prim_addr}")],
        fallback: vec![format!("udp://{fb_addr}")],
        fallback_filter: FallbackFilterConfig {
            geoip: true,
            geoip_code: "CN".to_string(),
            ipcidr: vec!["198.18.0.0/16".to_string()],
            domain: vec![],
        },
        ..Default::default()
    };
    let resolver = DnsResolver::new(&cfg, &HashMap::new(), geo, false);

    // Fast domestic lookup (10 ms primary RTT) must complete without ever querying fallback
    let ips = resolver.resolve("domestic-1.example").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]);
    assert_eq!(
        fb_hits.load(Ordering::SeqCst),
        0,
        "fast domestic lookup must not query fallback upstream"
    );

    // Subsequent fast domestic lookup with warm UpHealth.ewma (~10 ms) also sends 0 fallback queries
    let ips = resolver.resolve("domestic-2.example").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]);
    assert_eq!(
        fb_hits.load(Ordering::SeqCst),
        0,
        "warm fast domestic lookup must not query fallback upstream"
    );

    // Fast overseas lookup triggers fallback immediately after primary returns
    let t0 = Instant::now();
    let ips = resolver.resolve("overseas-fast.example").await.unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
    assert_eq!(fb_hits.load(Ordering::SeqCst), 1);
    assert!(
        elapsed < Duration::from_millis(100),
        "fast overseas lookup should dispatch fallback immediately: took {elapsed:?}"
    );

    // Fast CIDR-filtered lookup also triggers fallback immediately
    let ips = resolver.resolve("cidr-fast.example").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
    assert_eq!(fb_hits.load(Ordering::SeqCst), 2);

    // Slow domestic primary (> max hedge delay) starts hedged fallback concurrently,
    // cancels it without waiting for slow fallback, and records no health penalty.
    let slow_prim_hits = Arc::new(AtomicUsize::new(0));
    let slow_fb_hits = Arc::new(AtomicUsize::new(0));
    let slow_prim_addr =
        spawn_custom_udp_dns(Duration::from_millis(80), slow_prim_hits.clone(), |_| {
            MockDnsReply::A(Ipv4Addr::new(114, 114, 114, 114), 60)
        })
        .await;
    let slow_fb_addr =
        spawn_custom_udp_dns(Duration::from_millis(300), slow_fb_hits.clone(), |_| {
            MockDnsReply::A(Ipv4Addr::new(1, 1, 1, 1), 60)
        })
        .await;
    let slow_cfg = DnsConfig {
        enable: true,
        nameserver: vec![format!("udp://{slow_prim_addr}")],
        fallback: vec![format!("udp://{slow_fb_addr}")],
        fallback_filter: FallbackFilterConfig {
            geoip: true,
            geoip_code: "CN".to_string(),
            ipcidr: vec![],
            domain: vec!["+.after-hedge-cancel.example".to_string()],
        },
        ..Default::default()
    };
    let (_tmp2, geo2) = build_test_geo_db(&[], &[("cn", &["114.114.114.0/24"])]);
    let slow_resolver = DnsResolver::new(&slow_cfg, &HashMap::new(), geo2, false);
    let t_slow = Instant::now();
    let ips = slow_resolver
        .resolve("slow-domestic.example")
        .await
        .unwrap();
    let d_slow = t_slow.elapsed();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]);
    assert!(
        slow_fb_hits.load(Ordering::SeqCst) >= 1,
        "slow primary exceeding hedge timer should launch hedged fallback"
    );
    assert!(
        d_slow < Duration::from_millis(200),
        "slow domestic primary waited for 300ms hedged fallback: took {d_slow:?}"
    );
    let ips_after = slow_resolver
        .resolve("ok.after-hedge-cancel.example")
        .await
        .unwrap();
    assert_eq!(ips_after, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
}

#[tokio::test]
async fn fallback_filter_regression_zero_wasted_queries_and_indexed_scaling() {
    use fletch::common::wildcard_domain_match;
    use fletch::config::FallbackFilterConfig;
    use fletch::dns::resolver::{FallbackCidrIndex, FallbackDomainIndex};
    use ipnet::IpNet;
    use std::hint::black_box;

    // Part 1: 1,000 uncached fast domestic lookups must produce 0 fallback upstream hits
    let (_tmp, geo) = build_test_geo_db(&[], &[("cn", &["114.114.114.0/24"])]);
    let prim_hits = Arc::new(AtomicUsize::new(0));
    let fb_hits = Arc::new(AtomicUsize::new(0));

    let prim_addr = spawn_custom_udp_dns(Duration::ZERO, prim_hits.clone(), |_| {
        MockDnsReply::A(Ipv4Addr::new(114, 114, 114, 114), 60)
    })
    .await;
    let fb_addr = spawn_custom_udp_dns(Duration::ZERO, fb_hits.clone(), |_| {
        MockDnsReply::A(Ipv4Addr::new(1, 1, 1, 1), 60)
    })
    .await;

    let raw_doms: Vec<String> = (0..1000)
        .map(|i| match i % 4 {
            0 => format!("+.blocked-{i}.example"),
            1 => format!(".sub-blocked-{i}.example"),
            2 => format!("*.star-blocked-{i}.example"),
            _ => format!("exact-blocked-{i}.example"),
        })
        .collect();
    let raw_cidrs: Vec<String> = (0..1000)
        .map(|i| {
            if i < 800 {
                let b = (i / 256) as u8;
                let c = (i % 256) as u8;
                format!("198.{}.{}.0/24", 18 + b, c)
            } else {
                format!("2001:db8:{:x}::/48", i)
            }
        })
        .collect();

    let cfg = DnsConfig {
        enable: true,
        nameserver: vec![format!("udp://{prim_addr}")],
        fallback: vec![format!("udp://{fb_addr}")],
        fallback_filter: FallbackFilterConfig {
            geoip: true,
            geoip_code: "CN".to_string(),
            ipcidr: raw_cidrs.clone(),
            domain: raw_doms.clone(),
        },
        ..Default::default()
    };
    let resolver = DnsResolver::new(&cfg, &HashMap::new(), geo, false);

    for i in 0..1000 {
        let host = format!("domestic-{i}.cn.example");
        let ips = resolver.resolve(&host).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]);
    }
    let fb_total = fb_hits.load(Ordering::SeqCst);
    assert_eq!(
        fb_total, 0,
        "regression: 1,000 uncached fast domestic lookups sent {fb_total} fallback queries (expected 0)"
    );

    // Part 2: 1,000-entry domain & CIDR filter matching latency (linear baseline vs indexed)
    let dom_idx = FallbackDomainIndex::build(raw_doms.iter().map(String::as_str));
    let nets: Vec<IpNet> = raw_cidrs.iter().map(|s| s.parse().unwrap()).collect();
    let cidr_idx = FallbackCidrIndex::build(nets.iter().copied());

    let sample_doms: Vec<String> = (0..100)
        .map(|i| {
            if i % 10 == 0 {
                format!("app.blocked-{}.example", (i * 8) % 1000)
            } else {
                format!("service-{i}.domestic.example")
            }
        })
        .collect();
    let sample_ips: Vec<IpAddr> = (0..100)
        .map(|i| {
            if i % 10 == 0 {
                IpAddr::V4(Ipv4Addr::new(198, 19, (i % 250) as u8, 5))
            } else if i % 10 == 5 {
                format!("2001:db8:{:x}::1", 800 + (i % 200))
                    .parse()
                    .unwrap()
            } else {
                IpAddr::V4(Ipv4Addr::new(114, 114, 114, (i % 250) as u8))
            }
        })
        .collect();

    let iters = 100usize; // 10,000 total lookups each
    let t_dom_lin = Instant::now();
    let mut dom_lin_hits = 0usize;
    for _ in 0..iters {
        for d in &sample_doms {
            if raw_doms
                .iter()
                .any(|p| wildcard_domain_match(p, black_box(d)))
            {
                dom_lin_hits += 1;
            }
        }
    }
    let dom_lin_dur = t_dom_lin.elapsed();

    let t_dom_idx = Instant::now();
    let mut dom_idx_hits = 0usize;
    for _ in 0..iters {
        for d in &sample_doms {
            if dom_idx.matches(black_box(d)) {
                dom_idx_hits += 1;
            }
        }
    }
    let dom_idx_dur = t_dom_idx.elapsed();
    assert_eq!(dom_idx_hits, dom_lin_hits);

    let t_cidr_lin = Instant::now();
    let mut cidr_lin_hits = 0usize;
    for _ in 0..iters {
        for &ip in &sample_ips {
            if nets.iter().any(|n| n.contains(&black_box(ip))) {
                cidr_lin_hits += 1;
            }
        }
    }
    let cidr_lin_dur = t_cidr_lin.elapsed();

    let t_cidr_idx = Instant::now();
    let mut cidr_idx_hits = 0usize;
    for _ in 0..iters {
        for &ip in &sample_ips {
            if cidr_idx.contains(black_box(ip)) {
                cidr_idx_hits += 1;
            }
        }
    }
    let cidr_idx_dur = t_cidr_idx.elapsed();
    assert_eq!(cidr_idx_hits, cidr_lin_hits);

    eprintln!(
        "BENCH 1000-entry fallback filters (10,000 lookups): dom linear={dom_lin_dur:?} indexed={dom_idx_dur:?}; cidr linear={cidr_lin_dur:?} indexed={cidr_idx_dur:?}; fb_hits/1000={fb_total}"
    );
    assert!(
        dom_idx_dur * 5 < dom_lin_dur,
        "indexed domain matcher should be >5x faster than linear scan: indexed={dom_idx_dur:?} linear={dom_lin_dur:?}"
    );
    assert!(
        cidr_idx_dur * 5 < cidr_lin_dur,
        "indexed CIDR matcher should be >5x faster than linear scan: indexed={cidr_idx_dur:?} linear={cidr_lin_dur:?}"
    );
}

async fn spawn_blackhole_udp_dns() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while sock.recv_from(&mut buf).await.is_ok() {}
    });
    addr
}

#[tokio::test]
async fn dns_bootstrap_race_group_failover_latency() {
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let upstream_addr = spawn_custom_udp_dns(Duration::ZERO, upstream_hits.clone(), |_| {
        MockDnsReply::A(Ipv4Addr::new(203, 0, 113, 10), 60)
    })
    .await;

    let blackhole_addr = spawn_blackhole_udp_dns().await;
    let boot_hits = Arc::new(AtomicUsize::new(0));
    let healthy_boot_addr = spawn_custom_udp_dns(Duration::ZERO, boot_hits.clone(), |_| {
        MockDnsReply::A(Ipv4Addr::LOCALHOST, 60)
    })
    .await;

    let cfg = DnsConfig {
        enable: true,
        ipv6: false,
        default_nameserver: vec![
            format!("udp://{blackhole_addr}"),
            format!("udp://{healthy_boot_addr}"),
        ],
        nameserver: vec![format!(
            "udp://upstream.boot-race.invalid:{}",
            upstream_addr.port()
        )],
        ..Default::default()
    };
    let resolver = DnsResolver::new(&cfg, &HashMap::new(), geo, false);

    let t0 = Instant::now();
    let ips = resolver.resolve("app.boot-race.invalid").await.unwrap();
    let elapsed = t0.elapsed();

    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]);
    assert_eq!(boot_hits.load(Ordering::SeqCst), 1);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
    eprintln!("bootstrap failover elapsed: {elapsed:?}");
    assert!(
        elapsed < Duration::from_millis(300),
        "bootstrap failover with dead primary took {elapsed:?} (expected < 300ms via race_group)"
    );
}

#[tokio::test]
async fn dns_cname_policy_race_group_failover_latency_and_cooldown() {
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    let primary_hits = Arc::new(AtomicUsize::new(0));
    let primary_addr =
        spawn_custom_udp_dns(Duration::ZERO, primary_hits.clone(), |qname| match qname {
            "a1.cname-race.invalid" => MockDnsReply::Cname {
                target: "t1.policy-race.invalid.".into(),
                ttl: 60,
            },
            "a2.cname-race.invalid" => MockDnsReply::Cname {
                target: "t2.policy-race.invalid.".into(),
                ttl: 60,
            },
            _ => MockDnsReply::Empty(hickory_proto::op::ResponseCode::NXDomain),
        })
        .await;

    let blackhole_hits = Arc::new(AtomicUsize::new(0));
    let blackhole_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let blackhole_addr = blackhole_sock.local_addr().unwrap();
    {
        let hits = blackhole_hits.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while blackhole_sock.recv_from(&mut buf).await.is_ok() {
                hits.fetch_add(1, Ordering::SeqCst);
            }
        });
    }

    let healthy_hits = Arc::new(AtomicUsize::new(0));
    let healthy_addr =
        spawn_custom_udp_dns(Duration::ZERO, healthy_hits.clone(), |qname| match qname {
            "t1.policy-race.invalid" => MockDnsReply::A(Ipv4Addr::new(203, 0, 113, 41), 60),
            "t2.policy-race.invalid" => MockDnsReply::A(Ipv4Addr::new(203, 0, 113, 42), 60),
            _ => MockDnsReply::Empty(hickory_proto::op::ResponseCode::NXDomain),
        })
        .await;

    let mut cfg = DnsConfig {
        enable: true,
        ipv6: false,
        nameserver: vec![format!("udp://{primary_addr}")],
        ..Default::default()
    };
    cfg.nameserver_policy.insert(
        "+.policy-race.invalid".into(),
        StringOrVec::Many(vec![
            format!("udp://{blackhole_addr}"),
            format!("udp://{healthy_addr}"),
        ]),
    );
    let resolver = DnsResolver::new(&cfg, &HashMap::new(), geo, false);

    let t0 = Instant::now();
    let ips1 = resolver.resolve("a1.cname-race.invalid").await.unwrap();
    let first_elapsed = t0.elapsed();

    assert_eq!(ips1, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 41))]);
    assert_eq!(healthy_hits.load(Ordering::SeqCst), 1);
    eprintln!("cname policy first failover elapsed: {first_elapsed:?}");
    assert!(
        first_elapsed < Duration::from_millis(300),
        "CNAME policy failover with dead primary took {first_elapsed:?} (expected < 300ms via race_group)"
    );

    let bh_after_first = blackhole_hits.load(Ordering::SeqCst);
    assert!(
        bh_after_first >= 1,
        "expected blackhole server to be queried on first lookup"
    );

    let t1 = Instant::now();
    let ips2 = resolver.resolve("a2.cname-race.invalid").await.unwrap();
    let second_elapsed = t1.elapsed();

    assert_eq!(ips2, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))]);
    assert_eq!(healthy_hits.load(Ordering::SeqCst), 2);
    eprintln!("cname policy second uncached elapsed: {second_elapsed:?}");
    assert!(
        second_elapsed < Duration::from_millis(120),
        "second uncached CNAME policy lookup took {second_elapsed:?} (expected < 120ms without waiting for RACE_STAG)"
    );
    assert_eq!(
        blackhole_hits.load(Ordering::SeqCst),
        bh_after_first,
        "second uncached CNAME policy lookup should hit healthy server first without querying demoted blackhole server"
    );
}

#[tokio::test]
async fn dns_cname_policy_race_group_servfail_fallback_and_system() {
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    let primary_hits = Arc::new(AtomicUsize::new(0));
    let primary_addr =
        spawn_custom_udp_dns(Duration::ZERO, primary_hits.clone(), |qname| match qname {
            "servfail-mix.cname-race.invalid" => MockDnsReply::Cname {
                target: "ok.servfail-policy.invalid.".into(),
                ttl: 60,
            },
            "servfail-all.cname-race.invalid" => MockDnsReply::Cname {
                target: "dead.all-servfail.invalid.".into(),
                ttl: 60,
            },
            "sys-hop.cname-race.invalid" => MockDnsReply::Cname {
                target: "localhost.".into(),
                ttl: 60,
            },
            _ => MockDnsReply::Empty(hickory_proto::op::ResponseCode::NXDomain),
        })
        .await;

    let servfail_hits = Arc::new(AtomicUsize::new(0));
    let servfail_addr = spawn_custom_udp_dns(Duration::ZERO, servfail_hits.clone(), |_| {
        MockDnsReply::ServFail
    })
    .await;

    let healthy_hits = Arc::new(AtomicUsize::new(0));
    let healthy_addr =
        spawn_custom_udp_dns(Duration::ZERO, healthy_hits.clone(), |qname| match qname {
            "ok.servfail-policy.invalid" => MockDnsReply::A(Ipv4Addr::new(203, 0, 113, 55), 60),
            _ => MockDnsReply::Empty(hickory_proto::op::ResponseCode::NXDomain),
        })
        .await;

    let blackhole_addr = spawn_blackhole_udp_dns().await;

    let mut cfg = DnsConfig {
        enable: true,
        ipv6: false,
        use_hosts: false,
        use_system_hosts: false,
        nameserver: vec![format!("udp://{primary_addr}")],
        ..Default::default()
    };
    cfg.nameserver_policy.insert(
        "+.servfail-policy.invalid".into(),
        StringOrVec::Many(vec![
            format!("udp://{servfail_addr}"),
            format!("udp://{healthy_addr}"),
        ]),
    );
    cfg.nameserver_policy.insert(
        "+.all-servfail.invalid".into(),
        StringOrVec::Many(vec![format!("udp://{servfail_addr}")]),
    );
    cfg.nameserver_policy.insert(
        "localhost".into(),
        StringOrVec::Many(vec![format!("udp://{blackhole_addr}"), "system".into()]),
    );
    let resolver = DnsResolver::new(&cfg, &HashMap::new(), geo, false);

    // 1. SERVFAIL + healthy upstream returns the healthy answer.
    let ips = resolver
        .resolve("servfail-mix.cname-race.invalid")
        .await
        .unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))]);
    assert_eq!(healthy_hits.load(Ordering::SeqCst), 1);

    // 2. All-SERVFAIL policy group fails (falling back through resolve_scope).
    let sf_before = servfail_hits.load(Ordering::SeqCst);
    assert!(
        resolver
            .resolve("servfail-all.cname-race.invalid")
            .await
            .is_err(),
        "expected all-SERVFAIL CNAME policy lookup to fail"
    );
    assert!(
        servfail_hits.load(Ordering::SeqCst) > sf_before,
        "expected all-SERVFAIL policy upstream to be queried"
    );

    // 3. Policy group containing `system` still resolves via system_lookup.
    let t0 = Instant::now();
    let sys_ips = resolver
        .resolve("sys-hop.cname-race.invalid")
        .await
        .unwrap();
    let sys_elapsed = t0.elapsed();
    assert_eq!(sys_ips, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    eprintln!("cname policy system hedge elapsed: {sys_elapsed:?}");
    assert!(
        sys_elapsed < Duration::from_millis(500),
        "CNAME policy hedge to system took {sys_elapsed:?}"
    );
}

#[tokio::test]
async fn dns_bootstrap_inflight_coalescing_deduplicates_concurrent_misses() {
    const CONCURRENCY: usize = 32;

    for (ipv6, expected_boot_queries) in [(false, 1usize), (true, 2usize)] {
        let tmp = tempfile::tempdir().unwrap();
        let geo = Arc::new(GeoDatabase::open(tmp.path()));

        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let upstream_addr = spawn_custom_udp_dns(Duration::ZERO, upstream_hits.clone(), |_| {
            MockDnsReply::A(Ipv4Addr::new(203, 0, 113, 20), 60)
        })
        .await;

        let boot_hits = Arc::new(AtomicUsize::new(0));
        let boot_addr = spawn_custom_udp_dns(Duration::from_millis(80), boot_hits.clone(), |_| {
            MockDnsReply::A(Ipv4Addr::LOCALHOST, 60)
        })
        .await;

        let cfg = DnsConfig {
            enable: true,
            ipv6,
            default_nameserver: vec![format!("udp://{boot_addr}")],
            nameserver: vec![format!(
                "udp://upstream.coalesce.invalid:{}",
                upstream_addr.port()
            )],
            ..Default::default()
        };
        let resolver = DnsResolver::new(&cfg, &HashMap::new(), geo, false);

        // Distinct query domains bypass resolve_scope coalescing so all callers enter bootstrap concurrently.
        let mut handles = Vec::with_capacity(CONCURRENCY);
        for i in 0..CONCURRENCY {
            let r = resolver.clone();
            handles.push(tokio::spawn(async move {
                r.resolve(&format!("q{i}.coalesce.invalid")).await
            }));
        }

        for h in handles {
            let ips = h.await.unwrap().unwrap();
            assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))]);
        }

        assert_eq!(
            boot_hits.load(Ordering::SeqCst),
            expected_boot_queries,
            "ipv6={ipv6}: expected {expected_boot_queries} coalesced bootstrap query/queries for {CONCURRENCY} concurrent misses"
        );
    }
}

#[tokio::test]
async fn dns_bootstrap_leader_cancellation_recovers_waiters() {
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let upstream_addr = spawn_custom_udp_dns(Duration::ZERO, upstream_hits.clone(), |_| {
        MockDnsReply::A(Ipv4Addr::new(203, 0, 113, 30), 60)
    })
    .await;

    let boot_hits = Arc::new(AtomicUsize::new(0));
    let first_hit = Arc::new(tokio::sync::Notify::new());
    let first_hit_srv = first_hit.clone();
    let boot_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let boot_addr = boot_sock.local_addr().unwrap();
    let boot_hits_srv = boot_hits.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = boot_sock.recv_from(&mut buf).await {
            let req_bytes = buf[..n].to_vec();
            let sock_c = boot_sock.clone();
            let hit_num = boot_hits_srv.fetch_add(1, Ordering::SeqCst) + 1;
            if hit_num == 1 {
                first_hit_srv.notify_waiters();
            }
            tokio::spawn(async move {
                // Delay the first (leader) request so waiters attach before the leader is dropped.
                if hit_num == 1 {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                let Ok(req) = Message::from_vec(&req_bytes) else {
                    return;
                };
                let Some(q) = req.queries().first().cloned() else {
                    return;
                };
                let mut resp = Message::new();
                resp.set_id(req.id());
                resp.set_message_type(MessageType::Response);
                resp.set_op_code(OpCode::Query);
                resp.set_recursion_desired(true);
                resp.set_recursion_available(true);
                resp.add_query(q.clone());
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::LOCALHOST)),
                ));
                if let Ok(wire) = resp.to_vec() {
                    let _ = sock_c.send_to(&wire, peer).await;
                }
            });
        }
    });

    let cfg = DnsConfig {
        enable: true,
        ipv6: false,
        default_nameserver: vec![format!("udp://{boot_addr}")],
        nameserver: vec![format!(
            "udp://upstream.cancel.invalid:{}",
            upstream_addr.port()
        )],
        ..Default::default()
    };
    let resolver = DnsResolver::new(&cfg, &HashMap::new(), geo, false);

    // Spawn leader and wait until its bootstrap query reaches the mock server.
    let first_hit_fut = first_hit.notified();
    tokio::pin!(first_hit_fut);
    first_hit_fut.as_mut().enable();
    let leader_r = resolver.clone();
    let leader = tokio::spawn(async move { leader_r.resolve("leader.cancel.invalid").await });
    tokio::time::timeout(Duration::from_secs(2), first_hit_fut)
        .await
        .expect("leader did not reach mock bootstrap server");

    // Spawn waiters targeting distinct domains so they attach to the leader's bootstrap inflight slot.
    let mut waiters = Vec::new();
    for i in 0..8 {
        let r = resolver.clone();
        waiters.push(tokio::spawn(async move {
            r.resolve(&format!("waiter-{i}.cancel.invalid")).await
        }));
    }
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Cancel the leader mid-flight; waiters must recover via Fg::drop and complete without hanging.
    leader.abort();
    let _ = leader.await;

    for w in waiters {
        let ips = tokio::time::timeout(Duration::from_secs(2), w)
            .await
            .expect("waiter hung after leader cancellation")
            .unwrap()
            .unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30))]);
    }
    assert_eq!(
        boot_hits.load(Ordering::SeqCst),
        2,
        "expected 1 cancelled leader query + 1 coalesced recovered leader query"
    );
}

#[tokio::test]
async fn dns_bootstrap_nested_recursion_and_depth_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    let p0_hits = Arc::new(AtomicUsize::new(0));
    let p0 = spawn_custom_udp_dns(Duration::ZERO, p0_hits.clone(), |_| {
        MockDnsReply::A(Ipv4Addr::new(203, 0, 113, 42), 60)
    })
    .await;

    let p1_hits = Arc::new(AtomicUsize::new(0));
    let p1 = spawn_custom_udp_dns(Duration::ZERO, p1_hits.clone(), |_| {
        MockDnsReply::A(Ipv4Addr::LOCALHOST, 60)
    })
    .await;

    let p2_hits = Arc::new(AtomicUsize::new(0));
    let p2 = spawn_custom_udp_dns(Duration::ZERO, p2_hits.clone(), |_| {
        MockDnsReply::A(Ipv4Addr::LOCALHOST, 60)
    })
    .await;

    let proot_hits = Arc::new(AtomicUsize::new(0));
    let proot = spawn_custom_udp_dns(Duration::ZERO, proot_hits.clone(), |_| {
        MockDnsReply::A(Ipv4Addr::LOCALHOST, 60)
    })
    .await;

    // Depth chain 0 -> 1 -> 2:
    // app.depth.invalid -> hop0 (depth 0) -> hop1 (depth 1) -> hop2 (depth 2) -> proot (IP literal)
    let mut pol = HashMap::new();
    pol.insert(
        "hop0.depth.invalid".to_string(),
        StringOrVec::One(format!("udp://hop1.depth.invalid:{}", p1.port())),
    );
    pol.insert(
        "hop1.depth.invalid".to_string(),
        StringOrVec::One(format!("udp://hop2.depth.invalid:{}", p2.port())),
    );
    let cfg_ok = DnsConfig {
        enable: true,
        ipv6: false,
        default_nameserver: vec![format!("udp://{proot}")],
        nameserver: vec![format!("udp://hop0.depth.invalid:{}", p0.port())],
        nameserver_policy: pol.clone(),
        ..Default::default()
    };
    let resolver_ok = DnsResolver::new(&cfg_ok, &HashMap::new(), geo.clone(), false);
    let resolve_fut = resolver_ok.resolve("app.depth.invalid");
    let fut_bytes = std::mem::size_of_val(&resolve_fut);
    assert!(
        fut_bytes < 32 * 1024,
        "DnsResolver::resolve future bloated to {fut_bytes} bytes"
    );
    let ips = tokio::time::timeout(Duration::from_secs(2), resolve_fut)
        .await
        .expect("nested bootstrap depth 0->1->2 deadlocked")
        .unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))]);
    assert_eq!(proot_hits.load(Ordering::SeqCst), 1);
    assert_eq!(p2_hits.load(Ordering::SeqCst), 1);
    assert_eq!(p1_hits.load(Ordering::SeqCst), 1);
    assert_eq!(p0_hits.load(Ordering::SeqCst), 1);

    // Depth > 2 must be rejected cleanly without deadlocking:
    // Making default-nameserver itself a hostname triggers depth 3 (> 2).
    let cfg_too_deep = DnsConfig {
        enable: true,
        ipv6: false,
        default_nameserver: vec![format!("udp://hop3.depth.invalid:{}", proot.port())],
        nameserver: vec![format!("udp://hop0.depth.invalid:{}", p0.port())],
        nameserver_policy: pol,
        ..Default::default()
    };
    let resolver_too_deep = DnsResolver::new(&cfg_too_deep, &HashMap::new(), geo, false);
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        resolver_too_deep.resolve("app.depth.invalid"),
    )
    .await
    .expect("depth > 2 check deadlocked");
    assert!(
        res.is_err(),
        "bootstrap chain exceeding depth 2 must fail, got {res:?}"
    );
}

#[test]
fn private_ip_and_egress_filter_cover_iana_special_use_and_ipv6_transition_ranges() {
    use fletch::geodata::is_private_ip;
    use fletch::proxy::outbound::direct::is_private_or_local;

    let blocked = [
        // IPv4 special-use ranges
        "0.0.0.0",
        "0.0.0.1",
        "0.255.255.255",
        "10.0.0.1",
        "100.64.0.1",
        "100.127.255.254",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "172.31.255.254",
        "192.0.0.1",
        "192.0.2.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.19.255.254",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
        // IPv6 special-use and transition bypasses
        "::",
        "::1",
        "::127.0.0.1",
        "::1.1.1.1",
        "::ffff:127.0.0.1",
        "::ffff:0.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:0:127.0.0.1",
        "::ffff:0:1.1.1.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b::127.0.0.1",
        "64:ff9b::10.0.0.1",
        "64:ff9b::0.0.0.1",
        "64:ff9b:1::10.0.0.1",
        "64:ff9b:1::1.1.1.1",
        "100::1",
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
        "2001:2::1",
        "2001:db8::1",
        "2002:7f00:1::",
        "2002:a9fe:a9fe::1",
        "2002:0a00:0001::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "fec0::1",
        "ff02::1",
    ];

    for raw in blocked {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(is_private_ip(ip), "is_private_ip must block {raw}");
        assert!(
            is_private_or_local(ip),
            "is_private_or_local must block {raw}"
        );
    }

    let allowed = [
        "1.1.1.1",
        "8.8.8.8",
        "9.255.255.255",
        "11.0.0.1",
        "100.63.255.255",
        "100.128.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.0.1.1",
        "198.17.255.255",
        "198.20.0.0",
        "223.255.255.255",
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
        "2001:2:1::1",
        "2001:db9::1",
        "100:0:0:1::1",
        "::ffff:1.1.1.1",
        "64:ff9b::1.1.1.1",
        "64:ff9b::8.8.8.8",
        "2002:0101:0101::1",
    ];

    for raw in allowed {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(!is_private_ip(ip), "is_private_ip must allow {raw}");
        assert!(
            !is_private_or_local(ip),
            "is_private_or_local must allow {raw}"
        );
    }
}

#[tokio::test]
async fn direct_outbound_blocks_nat64_and_special_use_egress_tcp_and_udp() {
    use fletch::proxy::outbound::direct::DirectOutbound;

    let dns = make_test_resolver(&DnsConfig::default(), None);
    let direct = DirectOutbound::new("DIRECT", dns, false);
    let targets = [
        "169.254.169.254",
        "64:ff9b::169.254.169.254",
        "64:ff9b:1::10.0.0.1",
        "::ffff:0:127.0.0.1",
        "::127.0.0.1",
        "fec0::1",
        "2002:7f00:1::",
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
        "0.0.0.1",
    ];

    for raw in targets {
        let ip: IpAddr = raw.parse().unwrap();
        let sa = SocketAddr::new(ip, 80);

        let mut tcp_meta = Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(sa));
        tcp_meta.block_private_egress = true;
        let tcp_err = match direct.dial_tcp(&tcp_meta).await {
            Ok(_) => panic!("TCP egress to {raw} must be blocked"),
            Err(e) => e.to_string(),
        };
        assert!(
            tcp_err.contains("blocked private/local egress"),
            "unexpected TCP error for {raw}: {tcp_err}"
        );

        let mut udp_meta = Metadata::from_target(Network::Udp, "Test", None, TargetAddr::Ip(sa));
        udp_meta.block_private_egress = true;
        if let Ok(dialed) = direct.dial_udp(&udp_meta).await {
            let udp_err = dialed
                .conn
                .send_to(b"probe", &TargetAddr::Ip(sa))
                .await
                .expect_err(&format!("UDP egress to {raw} must be blocked"))
                .to_string();
            assert!(
                udp_err.contains("blocked private/local UDP egress"),
                "unexpected UDP error for {raw}: {udp_err}"
            );
        }
    }
}

// =========================================================================
// Relocated SmartEngine, SmartGroup, Stream Observe, AuthGate & SS Replay Tests
// =========================================================================

#[test]
fn url_test_prior_seq_marks_sampled_member_offline_dedups_and_recovers() {
    use fletch::proxy::group::smart_engine::{Outcome, SmartEngine, SmartNetwork, SmartOptions};

    let eng = SmartEngine::new(
        &["dead-first".into(), "healthy-second".into()],
        SmartOptions::for_mode("balanced"),
    );
    eng.record_for(
        "example.com",
        SmartNetwork::Tcp,
        "dead-first",
        Outcome::Success,
        15.0,
    );
    eng.remember_host_for("example.com", SmartNetwork::Tcp, "dead-first");
    assert!(eng.has_active_selection("dead-first"));

    // Timeout probe (ms=0, seq=1) marks both TCP and UDP offline even with samples > 0
    eng.set_url_test_prior_seq("dead-first", 0, 1);
    let tcp = eng.snapshot(SmartNetwork::Tcp);
    let udp = eng.snapshot(SmartNetwork::Udp);
    assert!(!tcp[0].alive);
    assert!(tcp[0].consecutive_fails >= 3);
    assert!(!udp[0].alive);
    assert!(!eng.is_member_healthy("dead-first"));
    assert!(!eng.has_active_selection("dead-first"));
    assert_eq!(
        eng.select_for("example.com", SmartNetwork::Tcp)[0].tag,
        "healthy-second"
    );

    // Sticky host binding should have been evicted so healthy-second is picked
    let json = eng.inspect_json("Smart", "balanced", 8);
    assert!(json["buckets"].as_array().unwrap().is_empty());

    // Real-traffic success after seq=1 must NOT be clobbered when stale seq=1 is re-sent
    eng.record_for(
        "example.com",
        SmartNetwork::Tcp,
        "dead-first",
        Outcome::Success,
        20.0,
    );
    eng.set_url_test_prior_seq("dead-first", 0, 1);
    assert!(eng.is_member_healthy("dead-first"));

    // New timeout probe (seq=2) marks offline again, then positive probe (seq=3) recovers
    eng.set_url_test_prior_seq("dead-first", 0, 2);
    assert!(!eng.is_member_healthy("dead-first"));
    eng.set_url_test_prior_seq("dead-first", 32, 3);
    assert!(eng.is_member_healthy("dead-first"));
    assert!(eng.snapshot(SmartNetwork::Udp)[0].alive);
}

#[derive(Clone, Copy)]
enum SmartMockMode {
    EofAfterWrite,
    HangAfterWrite,
    StallDial,
    OkReply,
}

struct SmartMockNode {
    name: String,
    mode: SmartMockMode,
    defer: bool,
    history: fletch::proxy::DelayHistory,
}

impl SmartMockNode {
    fn new(name: &str, mode: SmartMockMode, defer: bool) -> Arc<Self> {
        Arc::new(Self {
            name: name.into(),
            mode,
            defer,
            history: fletch::proxy::DelayHistory::default(),
        })
    }
}

#[async_trait]
impl OutboundHandler for SmartMockNode {
    fn name(&self) -> &str {
        &self.name
    }
    fn proto_type(&self) -> &str {
        "Mock"
    }
    fn support_udp(&self) -> bool {
        false
    }
    fn delay_history(&self) -> Option<&fletch::proxy::DelayHistory> {
        Some(&self.history)
    }
    async fn dial_tcp(&self, _meta: &Metadata) -> anyhow::Result<fletch::proxy::DialedTcp> {
        let (local, mut peer) = tokio::io::duplex(256);
        match self.mode {
            SmartMockMode::EofAfterWrite => {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    let _ = peer.read(&mut buf).await;
                    drop(peer);
                });
            }
            SmartMockMode::HangAfterWrite => {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    let _ = peer.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    drop(peer);
                });
            }
            SmartMockMode::StallDial => {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            SmartMockMode::OkReply => {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    let _ = peer.read(&mut buf).await;
                    let _ = peer.write_all(b"OK").await;
                });
            }
        }
        Ok(fletch::proxy::DialedTcp {
            stream: Box::new(local),
            chain: vec![self.name.clone()],
            needs_handshake_on_first_write: self.defer,
        })
    }
    async fn dial_udp(&self, _meta: &Metadata) -> anyhow::Result<fletch::proxy::DialedUdp> {
        bail!("udp unsupported")
    }
}

fn make_smart_group(
    nodes: Vec<Arc<SmartMockNode>>,
) -> Arc<fletch::proxy::group::smart::SmartGroup> {
    use fletch::proxy::group::{smart::SmartGroup, DynamicProviderLookup, MemberSource};

    let mut map: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
    let mut names = Vec::new();
    let fallback: Arc<dyn OutboundHandler> = nodes[0].clone();
    for n in nodes {
        names.push(n.name.clone());
        map.insert(n.name.clone(), n);
    }
    let reg = Arc::new(RwLock::new(map));
    let prov: Arc<RwLock<Option<Arc<dyn DynamicProviderLookup>>>> = Arc::new(RwLock::new(None));
    let src = MemberSource::new(
        names.clone(),
        vec![],
        false,
        false,
        names,
        None,
        None,
        None,
        reg,
        prov,
    );
    SmartGroup::new(
        "Smart".into(),
        "balanced".into(),
        "http://test.invalid/204".into(),
        true,
        false,
        None,
        src,
        fallback,
    )
}

fn smart_meta_for(host: &str) -> Metadata {
    Metadata::from_target(
        Network::Tcp,
        "Test",
        None,
        TargetAddr::Domain(host.into(), 80),
    )
}

#[tokio::test]
async fn smart_eof_after_dial_fails_to_offline_for_non_defer_and_defer() {
    use fletch::proxy::group::smart_engine::SmartNetwork::Tcp;

    for defer in [false, true] {
        // 1. Single dead member: 3 consecutive EOFs must transition alive=false (no 0->1->0 reset)
        let solo_dead = SmartMockNode::new("solo-dead", SmartMockMode::EofAfterWrite, defer);
        let solo = make_smart_group(vec![solo_dead.clone()]);
        solo.engine().set_url_test_prior_seq("solo-dead", 10, 1);
        for _ in 0..3 {
            let mut d = solo.dial_tcp(&smart_meta_for("eof.example")).await.unwrap();
            d.stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            let mut buf = [0u8; 8];
            assert_eq!(d.stream.read(&mut buf).await.unwrap(), 0);
        }
        let solo_snap = solo.engine().snapshot(Tcp);
        let solo_st = solo_snap.iter().find(|m| m.tag == "solo-dead").unwrap();
        assert!(!solo_st.alive, "defer={defer}: dead node must turn offline");
        assert!(solo_st.consecutive_fails >= 3, "defer={defer}");

        // 2. Dead first + healthy second: 1st EOF penalizes dead node and 2nd request switches to good
        let dead = SmartMockNode::new("node-dead", SmartMockMode::EofAfterWrite, defer);
        let good = SmartMockNode::new("node-good", SmartMockMode::OkReply, defer);
        let grp = make_smart_group(vec![dead.clone(), good.clone()]);
        grp.engine().set_url_test_prior_seq("node-dead", 10, 1);
        grp.engine().set_url_test_prior_seq("node-good", 200, 1);

        let mut d1 = grp.dial_tcp(&smart_meta_for("eof.example")).await.unwrap();
        assert_eq!(d1.chain.first().map(String::as_str), Some("node-dead"));
        d1.stream
            .write_all(b"GET / HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(d1.stream.read(&mut buf).await.unwrap(), 0);

        let d2 = grp.dial_tcp(&smart_meta_for("eof.example")).await.unwrap();
        assert_eq!(
            d2.chain.first().map(String::as_str),
            Some("node-good"),
            "defer={defer}: second request must fail over to node-good"
        );
        let snap = grp.engine().snapshot(Tcp);
        let dead_st = snap.iter().find(|m| m.tag == "node-dead").unwrap();
        assert!(dead_st.consecutive_fails >= 1, "defer={defer}");
        assert!(dead_st.penalty > 0.0, "defer={defer}");
        assert_eq!(grp.current_selected().as_deref(), Some("node-good"));
    }
}

#[tokio::test]
async fn smart_hang_before_first_byte_records_failure_on_drop() {
    use fletch::proxy::group::smart_engine::SmartNetwork::Tcp;

    let dead = SmartMockNode::new("node-hang", SmartMockMode::HangAfterWrite, false);
    let good = SmartMockNode::new("node-good", SmartMockMode::OkReply, false);
    let grp = make_smart_group(vec![dead.clone(), good.clone()]);
    grp.engine().set_url_test_prior_seq("node-hang", 10, 1);
    grp.engine().set_url_test_prior_seq("node-good", 200, 1);

    let mut d = grp.dial_tcp(&smart_meta_for("hang.example")).await.unwrap();
    assert_eq!(d.chain.first().map(String::as_str), Some("node-hang"));
    d.stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    tokio::time::sleep(Duration::from_millis(550)).await;
    drop(d);

    let snap = grp.engine().snapshot(Tcp);
    let hang_st = snap.iter().find(|m| m.tag == "node-hang").unwrap();
    assert!(hang_st.consecutive_fails >= 1);
    assert!(hang_st.penalty > 0.0);
    assert_eq!(grp.current_selected().as_deref(), Some("node-good"));
}

#[tokio::test]
async fn smart_hedged_loser_is_penalized_and_inherit_skips_cold_fallback() {
    use fletch::proxy::group::smart_engine::SmartNetwork::Tcp;

    let slow = SmartMockNode::new("node-slow", SmartMockMode::StallDial, false);
    let fast = SmartMockNode::new("node-fast", SmartMockMode::OkReply, false);
    let grp = make_smart_group(vec![slow.clone(), fast.clone()]);

    // Before any traffic, inherit_runtime_state must NOT bake cold-start members[0] into sel
    let grp2 = make_smart_group(vec![slow.clone(), fast.clone()]);
    grp2.inherit_runtime_state(grp.as_ref());
    assert!(grp2.raw_selected_for_test().is_empty());

    // Set prior so node-slow starts as order[0]
    grp.engine().set_url_test_prior_seq("node-slow", 10, 1);
    grp.engine().set_url_test_prior_seq("node-fast", 40, 1);
    let d = grp
        .dial_tcp(&smart_meta_for("hedge.example"))
        .await
        .unwrap();
    assert_eq!(d.chain.first().map(String::as_str), Some("node-fast"));

    let snap = grp.engine().snapshot(Tcp);
    let slow_st = snap.iter().find(|m| m.tag == "node-slow").unwrap();
    assert!(slow_st.consecutive_fails >= 1);
    assert!(slow_st.penalty > 0.0);
    assert_eq!(grp.current_selected().as_deref(), Some("node-fast"));
}

#[tokio::test]
async fn smart_current_selected_skips_offline_first_member() {
    let dead = SmartMockNode::new("node-first-dead", SmartMockMode::EofAfterWrite, false);
    let good = SmartMockNode::new("node-second-good", SmartMockMode::OkReply, false);
    let grp = make_smart_group(vec![dead.clone(), good.clone()]);

    dead.record_delay("http://test.invalid/204", 0);
    good.record_delay("http://test.invalid/204", 25);
    assert_eq!(grp.current_selected().as_deref(), Some("node-second-good"));

    // Even if sel was stale on node-first-dead, current_selected skips unhealthy sel
    grp.set_raw_selected_for_test("node-first-dead");
    assert_eq!(grp.current_selected().as_deref(), Some("node-second-good"));
}

#[tokio::test]
async fn first_byte_observe_drop_fires_only_after_grace_when_armed() {
    use fletch::common::stream::{FirstByteObserveStream, StreamObserveHooks};

    let grace = Duration::from_millis(500);
    let fires = Arc::new(AtomicUsize::new(0));
    // 1. Idle (armed_at == None) drop after grace must not fire
    {
        let (s, _peer) = tokio::io::duplex(64);
        let f = fires.clone();
        let mut obs = FirstByteObserveStream::new(Box::new(s), move |_, _| {
            f.fetch_add(1, Ordering::SeqCst);
        });
        obs.backdate_for_test(Some(Duration::from_millis(600)), None, None);
        drop(obs);
    }
    assert_eq!(fires.load(Ordering::SeqCst), 0);

    // 2. Armed drop before grace must not fire
    {
        let (s, _peer) = tokio::io::duplex(64);
        let f = fires.clone();
        let mut obs = FirstByteObserveStream::new(Box::new(s), move |_, _| {
            f.fetch_add(1, Ordering::SeqCst);
        });
        obs.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        drop(obs);
    }
    assert_eq!(fires.load(Ordering::SeqCst), 0);

    // 3. Armed drop at or after grace fires TimedOut error
    let got_timeout = Arc::new(AtomicUsize::new(0));
    {
        let (s, _peer) = tokio::io::duplex(64);
        let f = fires.clone();
        let gt = got_timeout.clone();
        let mut obs = FirstByteObserveStream::new(Box::new(s), move |err, _| {
            f.fetch_add(1, Ordering::SeqCst);
            if err.is_some_and(|e| e.kind() == io::ErrorKind::TimedOut) {
                gt.fetch_add(1, Ordering::SeqCst);
            }
        });
        obs.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        obs.backdate_for_test(None, None, Some(grace));
        drop(obs);
    }
    assert_eq!(fires.load(Ordering::SeqCst), 1);
    assert_eq!(got_timeout.load(Ordering::SeqCst), 1);

    // 4. First-write callback stalled past grace fires TimedOut and clears on_first_byte
    let write_fires = Arc::new(AtomicUsize::new(0));
    let byte_fires = Arc::new(AtomicUsize::new(0));
    {
        let (s, _peer) = tokio::io::duplex(64);
        let wf = write_fires.clone();
        let bf = byte_fires.clone();
        let mut obs = FirstByteObserveStream::from_hooks(
            Box::new(s),
            StreamObserveHooks {
                on_first_write: Some(Box::new(move |err, _| {
                    if err.is_some_and(|e| e.kind() == io::ErrorKind::TimedOut) {
                        wf.fetch_add(1, Ordering::SeqCst);
                    }
                })),
                on_first_byte: Some(Box::new(move |_, _| {
                    bf.fetch_add(1, Ordering::SeqCst);
                })),
                on_close_throughput: None,
            },
        );
        obs.backdate_for_test(None, Some(grace), None);
        drop(obs);
    }
    assert_eq!(write_fires.load(Ordering::SeqCst), 1);
    assert_eq!(byte_fires.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn once_auth_gate_concurrent_set_and_wait_never_loses_wakeup() {
    use fletch::inbound::server::OnceAuthGate;

    for i in 0..200u32 {
        let gate = Arc::new(OnceAuthGate::<String>::new());
        let g_set = gate.clone();
        let g_w1 = gate.clone();
        let g_w2 = gate.clone();
        let s = tokio::spawn(async move {
            tokio::task::yield_now().await;
            g_set.set(format!("u{i}"));
        });
        let w1 = tokio::spawn(async move { g_w1.wait_timeout(Duration::from_secs(2)).await });
        let w2 =
            tokio::spawn(async move { g_w2.wait_while(|| false, Duration::from_secs(2)).await });
        s.await.unwrap();
        let want = format!("u{i}");
        assert_eq!(w1.await.unwrap().unwrap().as_deref(), Some(want.as_str()));
        assert_eq!(w2.await.unwrap().as_deref(), Some(want.as_str()));
    }
}

#[cfg(feature = "server")]
#[test]
fn classic_udp_salt_replay_rejects_duplicates_and_isolates_tcp_cache() {
    use fletch::config::ListenerConfig;
    use fletch::inbound::server::shadowsocks::check_ss_salt_replay_for_test;

    let cfg: ListenerConfig = serde_yaml::from_str(
        "name: test-ss\ntype: ss\nlisten: 127.0.0.1\nport: 1080\ncipher: aes-128-gcm\npassword: \"secret-pw\"\n",
    )
    .unwrap();
    let salt = [0x42u8; 16];
    let (udp_first, udp_dup, tcp_first, tcp_dup) =
        check_ss_salt_replay_for_test(&cfg, &salt).unwrap();
    assert!(udp_first);
    assert!(!udp_dup);
    // Recording a UDP salt must not pollute or collide with the TCP salt cache.
    assert!(tcp_first);
    assert!(!tcp_dup);
}

#[cfg(feature = "server")]
#[test]
fn ss2022_replay_cache_decouples_from_peer_and_respects_ttl_and_key_id() {
    use fletch::inbound::server::shadowsocks::{Ss2022ReplayCache, SS2022_UDP_REPLAY_TTL_SECS};

    let mut cache = Ss2022ReplayCache::new(64, SS2022_UDP_REPLAY_TTL_SECS);
    let (key_a, key_b) = (1usize, 2usize);
    let csid = 0xdead_beef_cafe_0001u64;

    // First packet accepted; duplicate rejected.
    assert!(cache.check_at(key_a, csid, 0, 1000));
    assert!(!cache.check_at(key_a, csid, 0, 1000));
    assert!(!cache.check_at(key_a, csid, 0, 1060));

    // Same csid under a different EIH user key is isolated.
    assert!(cache.check_at(key_b, csid, 0, 1005));
    assert!(!cache.check_at(key_b, csid, 0, 1005));

    // Higher pid accepted and advances window.
    assert!(cache.check_at(key_a, csid, 5, 1010));
    assert!(!cache.check_at(key_a, csid, 5, 1010));
    assert!(cache.check_at(key_a, csid, 3, 1010));
    assert!(!cache.check_at(key_a, csid, 3, 1010));

    // After TTL (> 65s) expires, sweep removes old entries and a fresh window starts.
    cache.sweep_expired(1010 + SS2022_UDP_REPLAY_TTL_SECS + 1);
    assert!(cache.check_at(key_a, csid, 0, 1010 + SS2022_UDP_REPLAY_TTL_SECS + 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_snapshot_cache_try_lookup_nonblocking_and_ttl_semantics() {
    use fletch::common::process_win::{
        ProcessInfo, ProcessLookup, ProcessSnapshotCache, SnapTables,
    };
    use std::net::Ipv6Addr;
    use std::sync::atomic::AtomicU64;

    let clock_ms = Arc::new(AtomicU64::new(1_000));
    let builds = Arc::new(AtomicUsize::new(0));
    let tcp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 40_001);
    let tcp_mapped_v6 = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped()),
        40_001,
    );
    let udp_wild_query = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 53_001);
    let missing_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 49_999);

    let clock_c = clock_ms.clone();
    let builds_c = builds.clone();
    let cache = ProcessSnapshotCache::new(
        move || clock_c.load(Ordering::Acquire),
        move |buf, _now| {
            let call = builds_c.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                buf.resize(64, 0xAA);
            } else {
                // Scratch buffer is reused across refreshes.
                assert!(buf.len() >= 64);
            }
            let mut t = SnapTables::default();
            t.insert_tcp4(
                Ipv4Addr::new(127, 0, 0, 1),
                40_001,
                Arc::new(ProcessInfo {
                    pid: 4242,
                    name: "browser.exe".to_string(),
                    path: r"C:\Apps\browser.exe".to_string(),
                }),
            );
            t.insert_udp4(
                Ipv4Addr::UNSPECIFIED,
                53_001,
                Arc::new(ProcessInfo {
                    pid: 5151,
                    name: "dns.exe".to_string(),
                    path: r"C:\Apps\dns.exe".to_string(),
                }),
            );
            t.insert_tcp6(
                Ipv6Addr::LOCALHOST,
                40_002,
                Arc::new(ProcessInfo {
                    pid: 6161,
                    name: "v6app.exe".to_string(),
                    path: r"C:\Apps\v6app.exe".to_string(),
                }),
            );
            t
        },
    );

    // Cold cache: try_lookup never blocks or invokes builder.
    assert!(matches!(
        cache.try_lookup(Network::Tcp, tcp_addr),
        ProcessLookup::NeedRefresh
    ));
    assert_eq!(builds.load(Ordering::SeqCst), 0);

    // Populate via async lookup.
    let info = cache
        .lookup_async(Network::Tcp, tcp_addr)
        .await
        .expect("tcp4 socket should resolve");
    assert_eq!(info.pid, 4242);
    assert_eq!(info.name, "browser.exe");
    assert_eq!(builds.load(Ordering::SeqCst), 1);

    // Positive hit via IPv4-mapped IPv6 fallback and UDP wildcard fallback.
    match cache.try_lookup(Network::Tcp, tcp_mapped_v6) {
        ProcessLookup::Ready(Some(p)) => assert_eq!(p.pid, 4242),
        other => panic!("expected ipv4-mapped v6 hit, got {other:?}"),
    }
    match cache.try_lookup(Network::Udp, udp_wild_query) {
        ProcessLookup::Ready(Some(p)) => assert_eq!(p.pid, 5151),
        other => panic!("expected udp wildcard hit, got {other:?}"),
    }

    // Negative miss within 2ms window returns Ready(None) without refresh.
    clock_ms.store(1_001, Ordering::Release);
    assert!(matches!(
        cache.try_lookup(Network::Tcp, missing_addr),
        ProcessLookup::Ready(None)
    ));
    assert_eq!(builds.load(Ordering::SeqCst), 1);

    // At age == 2ms: positive hit still valid (<= 50ms), negative miss needs refresh.
    clock_ms.store(1_002, Ordering::Release);
    assert!(matches!(
        cache.try_lookup(Network::Tcp, tcp_addr),
        ProcessLookup::Ready(Some(_))
    ));
    assert!(matches!(
        cache.try_lookup(Network::Tcp, missing_addr),
        ProcessLookup::NeedRefresh
    ));

    // At age == 50ms: positive hit still valid; at age == 51ms: expired -> NeedRefresh.
    clock_ms.store(1_050, Ordering::Release);
    assert!(matches!(
        cache.try_lookup(Network::Tcp, tcp_addr),
        ProcessLookup::Ready(Some(_))
    ));
    clock_ms.store(1_051, Ordering::Release);
    assert!(matches!(
        cache.try_lookup(Network::Tcp, tcp_addr),
        ProcessLookup::NeedRefresh
    ));

    // Triggering a second refresh reuses the scratch buffer.
    let info2 = cache
        .lookup_async(Network::Tcp, tcp_addr)
        .await
        .expect("second refresh should resolve");
    assert_eq!(info2.pid, 4242);
    assert_eq!(builds.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn process_snapshot_cache_async_single_flight_coalesces_concurrent_misses() {
    use fletch::common::process_win::{
        ProcessInfo, ProcessLookup, ProcessSnapshotCache, SnapTables,
    };

    let start = Instant::now();
    let builds = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(std::sync::Barrier::new(2));

    let builds_c = builds.clone();
    let entered_c = entered.clone();
    let release_c = release.clone();
    let cache = ProcessSnapshotCache::new(
        move || start.elapsed().as_millis() as u64 + 1,
        move |_buf, _now| {
            builds_c.fetch_add(1, Ordering::SeqCst);
            entered_c.notify_one();
            release_c.wait();
            let mut t = SnapTables::default();
            for i in 0..32u16 {
                t.insert_tcp4(
                    Ipv4Addr::new(127, 0, 0, 1),
                    50_000 + i,
                    Arc::new(ProcessInfo {
                        pid: 1000 + i as u32,
                        name: format!("app{i}.exe"),
                        path: format!(r"C:\Apps\app{i}.exe"),
                    }),
                );
            }
            t
        },
    );

    let mut handles = Vec::with_capacity(32);
    for i in 0..32u16 {
        let c = cache.clone();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 50_000 + i);
        handles.push(tokio::spawn(async move {
            (i, c.lookup_async(Network::Tcp, addr).await)
        }));
    }

    // Wait until the single-flight leader has entered the blocking builder.
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("leader should start refresh");

    // While refresh is blocked, try_lookup must return NeedRefresh immediately without blocking.
    let probe_t0 = Instant::now();
    let probe_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 50_000);
    assert!(matches!(
        cache.try_lookup(Network::Tcp, probe_addr),
        ProcessLookup::NeedRefresh
    ));
    assert!(
        probe_t0.elapsed() < Duration::from_millis(5),
        "try_lookup must never block while refresh is in flight"
    );

    // Give remaining tasks a moment to queue behind the single-flight watch channel.
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(builds.load(Ordering::SeqCst), 1);

    // Release the single blocking refresh; all 32 waiters should receive their ProcessInfo.
    release.wait();
    for h in handles {
        let (i, res) = tokio::time::timeout(Duration::from_secs(2), h)
            .await
            .expect("waiter should not hang")
            .unwrap();
        let info = res.expect("every coalesced waiter should resolve its port");
        assert_eq!(info.pid, 1000 + i as u32);
        assert_eq!(info.name, format!("app{i}.exe"));
    }
    assert_eq!(
        builds.load(Ordering::SeqCst),
        1,
        "all 32 concurrent misses must coalesce into exactly 1 refresh"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_snapshot_cache_panic_in_refresh_releases_in_flight_guard() {
    use fletch::common::process_win::{ProcessInfo, ProcessSnapshotCache, SnapTables};

    let start = Instant::now();
    let calls = Arc::new(AtomicUsize::new(0));
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 55_555);

    let calls_c = calls.clone();
    let cache = ProcessSnapshotCache::new(
        move || start.elapsed().as_millis() as u64 + 1,
        move |_buf, _now| {
            let n = calls_c.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                std::thread::sleep(Duration::from_millis(10));
                panic!("simulated Win32 scan panic");
            }
            let mut t = SnapTables::default();
            t.insert_tcp4(
                Ipv4Addr::new(127, 0, 0, 1),
                55_555,
                Arc::new(ProcessInfo {
                    pid: 7777,
                    name: "recovered.exe".to_string(),
                    path: r"C:\Apps\recovered.exe".to_string(),
                }),
            );
            t
        },
    );

    let mut waiters = Vec::new();
    for _ in 0..8 {
        let c = cache.clone();
        waiters.push(tokio::spawn(async move {
            c.lookup_async(Network::Tcp, addr).await
        }));
    }
    for w in waiters {
        let res = tokio::time::timeout(Duration::from_secs(2), w)
            .await
            .expect("waiters must not hang if refresh panics")
            .unwrap();
        assert!(res.is_none());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Subsequent lookup must succeed because InFlightGuard cleared in_flight on unwind.
    let recovered = tokio::time::timeout(
        Duration::from_secs(2),
        cache.lookup_async(Network::Tcp, addr),
    )
    .await
    .expect("subsequent lookup after panic should not hang")
    .expect("second refresh should succeed");
    assert_eq!(recovered.pid, 7777);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn nameserver_policy_index_precedence_exact_plus_dot_star_and_globs() {
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    let mut cfg = DnsConfig {
        enable: true,
        ..Default::default()
    };
    cfg.nameserver_policy.insert(
        "api.example.com".to_string(),
        StringOrVec::One("udp://10.0.0.1:53".to_string()),
    );
    cfg.nameserver_policy.insert(
        "+.sub.example.com".to_string(),
        StringOrVec::One("udp://10.0.0.2:53".to_string()),
    );
    cfg.nameserver_policy.insert(
        "+.example.com".to_string(),
        StringOrVec::One("udp://10.0.0.3:53".to_string()),
    );
    cfg.nameserver_policy.insert(
        ".dotonly.example".to_string(),
        StringOrVec::One("udp://10.0.0.4:53".to_string()),
    );
    cfg.nameserver_policy.insert(
        "*.staronly.example".to_string(),
        StringOrVec::One("udp://10.0.0.5:53".to_string()),
    );
    cfg.nameserver_policy.insert(
        "api-*.svc.example.com".to_string(),
        StringOrVec::One("udp://10.0.0.6:53".to_string()),
    );
    cfg.nameserver_policy.insert(
        "+.edge-*.cdn.example".to_string(),
        StringOrVec::One("udp://10.0.0.7:53".to_string()),
    );
    cfg.nameserver_policy.insert(
        "*.*.two.example".to_string(),
        StringOrVec::One("udp://10.0.0.8:53".to_string()),
    );

    let resolver = DnsResolver::new(&cfg, &HashMap::new(), geo, false);
    let pick =
        |dom: &str| resolver.match_nameserver_policy_with(dom, true, |srvs| srvs[0].raw.clone());

    // Exact beats +. / *. / complex globs, case-insensitive and trailing-dot normalized
    assert_eq!(
        pick("api.example.com").as_deref(),
        Some("udp://10.0.0.1:53")
    );
    assert_eq!(
        pick("API.Example.COM.").as_deref(),
        Some("udp://10.0.0.1:53")
    );

    // Longer +. suffix beats shorter +. suffix
    assert_eq!(
        pick("sub.example.com").as_deref(),
        Some("udp://10.0.0.2:53")
    );
    assert_eq!(
        pick("deep.sub.example.com").as_deref(),
        Some("udp://10.0.0.2:53")
    );

    // +. matches both apex and arbitrary subdomains
    assert_eq!(pick("example.com").as_deref(), Some("udp://10.0.0.3:53"));
    assert_eq!(
        pick("other.example.com").as_deref(),
        Some("udp://10.0.0.3:53")
    );
    assert_eq!(
        pick("a.b.other.example.com").as_deref(),
        Some("udp://10.0.0.3:53")
    );

    // . matches subdomains only, never apex
    assert_eq!(pick("dotonly.example"), None);
    assert_eq!(
        pick("a.dotonly.example").as_deref(),
        Some("udp://10.0.0.4:53")
    );
    assert_eq!(
        pick("a.b.dotonly.example").as_deref(),
        Some("udp://10.0.0.4:53")
    );

    // *. matches single-label subdomains only
    assert_eq!(pick("staronly.example"), None);
    assert_eq!(
        pick("one.staronly.example").as_deref(),
        Some("udp://10.0.0.5:53")
    );
    assert_eq!(pick("one.two.staronly.example"), None);

    // Longer complex glob beats shorter +.example.com
    assert_eq!(
        pick("api-v2.svc.example.com").as_deref(),
        Some("udp://10.0.0.6:53")
    );
    // +. glob matches both apex-glob and sub-glob
    assert_eq!(
        pick("edge-1.cdn.example").as_deref(),
        Some("udp://10.0.0.7:53")
    );
    assert_eq!(
        pick("a.edge-1.cdn.example").as_deref(),
        Some("udp://10.0.0.7:53")
    );
    // Multi-star glob matches exact 2-label prefix only
    assert_eq!(pick("a.two.example"), None);
    assert_eq!(
        pick("a.b.two.example").as_deref(),
        Some("udp://10.0.0.8:53")
    );
    assert_eq!(pick("a.b.c.two.example"), None);
}

#[test]
fn nameserver_policy_index_comma_separated_mixed_and_duplicate_patterns() {
    struct MockRuleSetLookup {
        calls: AtomicUsize,
        match_empty: bool,
    }
    impl fletch::rules::RuleSetLookup for MockRuleSetLookup {
        fn matches_rule_set(&self, name: &str, meta: &fletch::common::Metadata) -> bool {
            self.matches_rule_set_pre_dns(name, meta) == Some(true)
        }
        fn matches_rule_set_pre_dns(
            &self,
            name: &str,
            meta: &fletch::common::Metadata,
        ) -> Option<bool> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let host = meta.dst_host.as_str();
            Some(
                name == "custom"
                    && (host == "ruleset-hit.example" || (self.match_empty && host.is_empty())),
            )
        }
        fn needs_ip_resolution(&self, _name: &str) -> bool {
            false
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    let mut cfg = DnsConfig {
        enable: true,
        ..Default::default()
    };
    // Tier 0 (because of exact-anchor.example): shares priority across exact, +.shared.example, and rule-set:custom
    cfg.nameserver_policy.insert(
        "exact-anchor.example, +.shared.example, rule-set:custom".to_string(),
        StringOrVec::One("udp://10.1.0.1:53".to_string()),
    );
    // Duplicate pattern +.shared.example at lower priority (tier 1)
    cfg.nameserver_policy.insert(
        "+.shared.example".to_string(),
        StringOrVec::One("udp://10.1.0.2:53".to_string()),
    );
    // Standalone rule-set:custom at lower priority (tier 2)
    cfg.nameserver_policy.insert(
        "rule-set:custom".to_string(),
        StringOrVec::One("udp://10.1.0.3:53".to_string()),
    );

    let resolver = DnsResolver::new(&cfg, &HashMap::new(), geo, false);
    let rs = Arc::new(MockRuleSetLookup {
        calls: AtomicUsize::new(0),
        match_empty: true,
    });
    resolver.set_rule_sets(Some(rs.clone()));

    let pick = |dom: &str, allow_geo: bool| {
        resolver.match_nameserver_policy_with(dom, allow_geo, |srvs| srvs[0].raw.clone())
    };

    // Duplicate pattern +.shared.example must resolve to the higher-precedence (tier 0) policy
    assert_eq!(
        pick("sub.shared.example", true).as_deref(),
        Some("udp://10.1.0.1:53")
    );
    assert_eq!(
        pick("shared.example", true).as_deref(),
        Some("udp://10.1.0.1:53")
    );
    // Domain match already won at pol_idx=0, so rule_sets lookup must be completely skipped!
    assert_eq!(rs.calls.load(Ordering::SeqCst), 0);

    // Dynamic rule-set match works when allow_geo=true, and is suppressed when allow_geo=false
    assert_eq!(pick("ruleset-hit.example", false), None);
    assert_eq!(rs.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        pick("ruleset-hit.example", true).as_deref(),
        Some("udp://10.1.0.1:53")
    );
    assert!(rs.calls.load(Ordering::SeqCst) >= 1);

    // Empty domain skips domain/glob tables but preserves geo=true dynamic evaluation
    assert_eq!(pick("", false), None);
    assert_eq!(pick("", true).as_deref(), Some("udp://10.1.0.1:53"));
}

#[test]
fn nameserver_policy_index_geo_false_catchall_suppression_and_empty_domain() {
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    for catch_all in ["*", "+.*", ".*"] {
        let mut cfg = DnsConfig {
            enable: true,
            ..Default::default()
        };
        cfg.nameserver_policy.insert(
            catch_all.to_string(),
            StringOrVec::One("udp://10.2.0.1:53".to_string()),
        );
        cfg.nameserver_policy.insert(
            "exact.example".to_string(),
            StringOrVec::One("udp://10.2.0.2:53".to_string()),
        );
        cfg.nameserver_policy.insert(
            "+.sub.example".to_string(),
            StringOrVec::One("udp://10.2.0.3:53".to_string()),
        );

        let resolver = DnsResolver::new(&cfg, &HashMap::new(), geo.clone(), false);
        let pick = |dom: &str, allow_geo: bool| {
            resolver.match_nameserver_policy_with(dom, allow_geo, |srvs| srvs[0].raw.clone())
        };

        // Catch-all is suppressed when geo=false, active when geo=true
        let probe = if catch_all == "*" {
            "localhost"
        } else {
            "unmatched.example"
        };
        assert_eq!(
            pick(probe, false),
            None,
            "catch-all {catch_all} must be suppressed when geo=false"
        );
        assert_eq!(
            pick(probe, true).as_deref(),
            Some("udp://10.2.0.1:53"),
            "catch-all {catch_all} must match {probe} when geo=true"
        );
        if catch_all == "*" {
            assert_eq!(pick("unmatched.example", true), None);
        } else if catch_all == "+.*" {
            assert_eq!(
                pick("localhost", true).as_deref(),
                Some("udp://10.2.0.1:53")
            );
        } else {
            assert_eq!(pick("localhost", true), None);
        }

        // Non-catch-all rules still match when geo=false and beat catch-all when geo=true
        assert_eq!(
            pick("exact.example", false).as_deref(),
            Some("udp://10.2.0.2:53")
        );
        assert_eq!(
            pick("a.sub.example", false).as_deref(),
            Some("udp://10.2.0.3:53")
        );
        assert_eq!(
            pick("a.sub.example", true).as_deref(),
            Some("udp://10.2.0.3:53")
        );

        // Empty domain and lone dot return None even with catch-all and geo=true
        assert_eq!(pick("", true), None);
        assert_eq!(pick(".", true), None);
        assert_eq!(pick("", false), None);
    }
}

#[test]
fn proxy_ip_version_parsing_and_filtering() {
    use fletch::config::ProxyIpVersion;
    use std::net::Ipv6Addr;

    assert_eq!(ProxyIpVersion::parse(None), ProxyIpVersion::Dual);
    assert_eq!(ProxyIpVersion::parse(Some("")), ProxyIpVersion::Dual);
    assert_eq!(ProxyIpVersion::parse(Some("dual")), ProxyIpVersion::Dual);
    assert_eq!(
        ProxyIpVersion::parse(Some("ipv4")),
        ProxyIpVersion::Ipv4Only
    );
    assert_eq!(
        ProxyIpVersion::parse(Some("ipv4_only")),
        ProxyIpVersion::Ipv4Only
    );
    assert_eq!(
        ProxyIpVersion::parse(Some("ipv6")),
        ProxyIpVersion::Ipv6Only
    );
    assert_eq!(
        ProxyIpVersion::parse(Some("ipv6_only")),
        ProxyIpVersion::Ipv6Only
    );
    assert_eq!(
        ProxyIpVersion::parse(Some("ipv4-prefer")),
        ProxyIpVersion::PreferIpv4
    );
    assert_eq!(
        ProxyIpVersion::parse(Some("prefer_ipv4")),
        ProxyIpVersion::PreferIpv4
    );
    assert_eq!(
        ProxyIpVersion::parse(Some("ipv6-prefer")),
        ProxyIpVersion::PreferIpv6
    );
    assert_eq!(
        ProxyIpVersion::parse(Some("prefer_ipv6")),
        ProxyIpVersion::PreferIpv6
    );

    let v4_a = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    let v4_b = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let v6_a = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));
    let v6_b = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));
    let mixed = vec![v6_a, v4_a, v6_b, v4_b];

    assert_eq!(ProxyIpVersion::Dual.apply(mixed.clone()), mixed);
    assert_eq!(
        ProxyIpVersion::Ipv4Only.apply(mixed.clone()),
        vec![v4_a, v4_b]
    );
    assert_eq!(
        ProxyIpVersion::Ipv6Only.apply(mixed.clone()),
        vec![v6_a, v6_b]
    );
    assert_eq!(
        ProxyIpVersion::PreferIpv4.apply(mixed.clone()),
        vec![v4_a, v4_b, v6_a, v6_b]
    );
    assert_eq!(
        ProxyIpVersion::PreferIpv6.apply(mixed),
        vec![v6_a, v6_b, v4_a, v4_b]
    );

    let yaml = r#"
name: v6-pref-node
type: socks5
server: proxy.example.com
port: 1080
ip-version: ipv6-prefer
"#;
    let parsed: ProxyConfig = serde_yaml::from_str(yaml).expect("valid proxy yaml");
    assert_eq!(parsed.ip_version.as_deref(), Some("ipv6-prefer"));
    assert_eq!(parsed.effective_ip_version(), ProxyIpVersion::PreferIpv6);
    assert!(!parsed.extra.contains_key("ip-version"));
}

#[tokio::test]
async fn dial_proxy_tcp_with_ip_version_filters_and_orders_resolved_ips() {
    use fletch::config::ProxyIpVersion;
    use fletch::transport::dial_proxy_tcp_with_ip_version;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accept_task = tokio::spawn(async move {
        let mut accepted = 0usize;
        while let Ok((_s, _)) = listener.accept().await {
            accepted += 1;
            if accepted >= 2 {
                break;
            }
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let mut hosts = HashMap::new();
    hosts.insert(
        "dual.proxy.test".to_string(),
        StringOrVec::Many(vec!["::1".to_string(), "127.0.0.1".to_string()]),
    );
    hosts.insert(
        "v4only.proxy.test".to_string(),
        StringOrVec::One("127.0.0.1".to_string()),
    );
    hosts.insert(
        "v6only.proxy.test".to_string(),
        StringOrVec::One("::1".to_string()),
    );
    let dns = DnsResolver::new(&DnsConfig::default(), &hosts, geo, true);

    // Ipv6Only against a v4-only host must fail with no matching IPv6 address.
    let err_v6 = dial_proxy_tcp_with_ip_version(
        &dns,
        "v4only.proxy.test",
        port,
        false,
        Duration::from_secs(2),
        ProxyIpVersion::Ipv6Only,
    )
    .await
    .unwrap_err();
    assert!(
        err_v6.to_string().contains("no ipv6 IP address"),
        "unexpected error: {err_v6:#}"
    );

    // Ipv4Only against a v6-only host must fail with no matching IPv4 address.
    let err_v4 = dial_proxy_tcp_with_ip_version(
        &dns,
        "v6only.proxy.test",
        port,
        false,
        Duration::from_secs(2),
        ProxyIpVersion::Ipv4Only,
    )
    .await
    .unwrap_err();
    assert!(
        err_v4.to_string().contains("no ipv4 IP address"),
        "unexpected error: {err_v4:#}"
    );

    // Ipv4Only against dual-stack host connects directly to 127.0.0.1.
    let s1 = dial_proxy_tcp_with_ip_version(
        &dns,
        "dual.proxy.test",
        port,
        false,
        Duration::from_secs(2),
        ProxyIpVersion::Ipv4Only,
    )
    .await
    .expect("ipv4-only dial should succeed");
    assert!(s1.peer_addr().unwrap().is_ipv4());

    // PreferIpv4 against dual-stack host tries 127.0.0.1 first even though ::1 came first in hosts.
    let s2 = dial_proxy_tcp_with_ip_version(
        &dns,
        "dual.proxy.test",
        port,
        false,
        Duration::from_secs(2),
        ProxyIpVersion::PreferIpv4,
    )
    .await
    .expect("prefer-ipv4 dial should succeed");
    assert!(s2.peer_addr().unwrap().is_ipv4());

    let _ = tokio::time::timeout(Duration::from_secs(2), accept_task).await;
}

#[test]
fn win_tun_route_plan_respects_strict_route_and_auto_detect_interface() {
    use fletch::inbound::tun::win_route::plan_win_tun_routes;
    use std::net::Ipv6Addr;

    // 1. Default strict_route=true, auto_detect_interface=true -> /1 split routes + watcher
    let strict = plan_win_tun_routes(true, true, true, true);
    assert_eq!(strict.interface_metric, Some(5));
    assert_eq!(strict.v4_routes.len(), 2);
    assert_eq!(
        strict.v4_routes[0].prefix,
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    );
    assert_eq!(strict.v4_routes[0].prefix_len, 1);
    assert_eq!(
        strict.v4_routes[1].prefix,
        IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0))
    );
    assert_eq!(strict.v4_routes[1].prefix_len, 1);
    assert_eq!(strict.v6_routes.len(), 2);
    assert_eq!(
        strict.v6_routes[0].prefix,
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    );
    assert_eq!(strict.v6_routes[0].prefix_len, 1);
    assert_eq!(strict.v6_routes[1].prefix_len, 1);
    assert!(strict.detect_egress);
    assert!(strict.start_watcher);
    assert!(!strict.warn_no_auto_detect_with_auto_route);

    // 2. strict_route=false -> relaxed /0 default routes instead of /1 split takeover
    let relaxed = plan_win_tun_routes(true, false, true, true);
    assert_eq!(relaxed.interface_metric, Some(5));
    assert_eq!(relaxed.v4_routes.len(), 1);
    assert_eq!(
        relaxed.v4_routes[0].prefix,
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    );
    assert_eq!(relaxed.v4_routes[0].prefix_len, 0);
    assert_eq!(relaxed.v6_routes.len(), 1);
    assert_eq!(
        relaxed.v6_routes[0].prefix,
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    );
    assert_eq!(relaxed.v6_routes[0].prefix_len, 0);
    assert!(relaxed.detect_egress);
    assert!(relaxed.start_watcher);
    assert!(!relaxed.warn_no_auto_detect_with_auto_route);

    // 3. auto_detect_interface=false with auto_route=true -> skips egress detection/watcher & warns
    let no_detect = plan_win_tun_routes(true, true, false, false);
    assert_eq!(no_detect.v4_routes.len(), 2);
    assert!(no_detect.v6_routes.is_empty());
    assert!(!no_detect.detect_egress);
    assert!(!no_detect.start_watcher);
    assert!(no_detect.warn_no_auto_detect_with_auto_route);

    // 4. auto_route=false -> no routes, no metric, no loop warning
    let manual = plan_win_tun_routes(false, false, false, true);
    assert_eq!(manual.interface_metric, None);
    assert!(manual.v4_routes.is_empty());
    assert!(manual.v6_routes.is_empty());
    assert!(!manual.detect_egress);
    assert!(!manual.start_watcher);
    assert!(!manual.warn_no_auto_detect_with_auto_route);
}

#[test]
fn win_route_egress_row_scoring_and_tie_breaking() {
    use fletch::inbound::tun::win_route::{
        score_best_if_row, score_physical_gateway_row, update_best_if,
    };

    // Physical gateway scoring: loopback (24), propVirtual (53), and tunnel (131) are excluded
    for skipped_type in [24, 53, 131] {
        assert_eq!(
            score_physical_gateway_row(skipped_type, true, 10, 5),
            None,
            "interface type {skipped_type} must be rejected"
        );
    }
    // Non-gateway rows are excluded unless PPP (23)
    assert_eq!(score_physical_gateway_row(6, false, 10, 5), None);
    assert_eq!(score_physical_gateway_row(23, false, 10, 5), Some(100_015));
    // Gateway row on Ethernet (6) scores without penalty
    assert_eq!(score_physical_gateway_row(6, true, 25, 10), Some(35));

    // Best-interface fallback scoring: /0 vs /1 penalty (500_000) and non-gateway penalty (1_000_000)
    assert_eq!(score_best_if_row(0, true, 25, 10), 35);
    assert_eq!(score_best_if_row(1, true, 25, 10), 500_035);
    assert_eq!(score_best_if_row(0, false, 25, 10), 1_000_035);
    assert_eq!(score_best_if_row(1, false, 25, 10), 1_500_035);

    // Strict `<` tie-breaking preserves the first minimum interface index
    let (mut best_if, mut best_sc) = (0u32, u64::MAX);
    update_best_if(&mut best_if, &mut best_sc, 12, 50);
    assert_eq!((best_if, best_sc), (12, 50));
    // Equal score must keep first interface (12)
    update_best_if(&mut best_if, &mut best_sc, 7, 50);
    assert_eq!((best_if, best_sc), (12, 50));
    // Higher score must keep current best
    update_best_if(&mut best_if, &mut best_sc, 3, 60);
    assert_eq!((best_if, best_sc), (12, 50));
    // Strictly lower score replaces current best
    update_best_if(&mut best_if, &mut best_sc, 9, 49);
    assert_eq!((best_if, best_sc), (9, 49));
}

#[test]
fn dry_run_outbound_protocols_match_runtime_and_reject_dns() {
    use fletch::config::{parse_and_validate_yaml_with_report, ValidationOptions};

    // reject-drop, direct, and reject are valid local pseudo-types without server/port
    let ok_yaml = r#"
proxies:
  - name: local-direct
    type: direct
  - name: local-reject
    type: reject
  - name: local-drop
    type: reject-drop
rules:
  - MATCH,local-drop
"#;
    let res = parse_and_validate_yaml_with_report(ok_yaml, &ValidationOptions::default());
    assert!(
        res.is_ok(),
        "direct/reject/reject-drop must pass validation: {:?}",
        res.err()
    );

    // type: dns, unknown protocol, and invalid protocol fields must all fail in one report
    let bad_yaml = r#"
proxies:
  - name: bad-dns
    type: dns
  - name: bad-unknown
    type: nonexistent-proto
    server: 1.2.3.4
    port: 443
  - name: bad-vless
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: not-a-uuid
  - name: bad-halo
    type: halo
    server: 1.2.3.4
    port: 443
"#;
    let err = parse_and_validate_yaml_with_report(bad_yaml, &ValidationOptions::default())
        .expect_err(
            "dns, unknown protocol, invalid vless uuid, and halo without password must fail",
        );
    let text = err.format_human();
    assert!(
        text.contains("unsupported protocol type 'dns'"),
        "expected dns protocol error, got:\n{text}"
    );
    assert!(
        text.contains("unsupported protocol type 'nonexistent-proto'"),
        "expected unknown protocol error, got:\n{text}"
    );
    assert!(
        text.contains("invalid VLESS UUID"),
        "expected VLESS UUID error, got:\n{text}"
    );
    assert!(
        text.contains("requires password"),
        "expected HALO password error, got:\n{text}"
    );
    assert!(
        err.error_count() >= 4,
        "must collect all 4 outbound errors in one run, got {}:\n{text}",
        err.error_count()
    );
}

#[test]
fn dry_run_addresses_reject_invalid_and_normalize_colon_port() {
    use fletch::config::{
        parse_and_validate_yaml_with_report, parse_bind_ip_address, parse_listen_socket_addr,
        ValidationOptions,
    };
    use fletch::inbound::mixed::try_resolve_inbound_bind_ips;

    // :port normalization is consistent for both external-controller and dns.listen
    assert_eq!(
        parse_listen_socket_addr(":9090").unwrap(),
        "0.0.0.0:9090".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        parse_listen_socket_addr(":53").unwrap(),
        "0.0.0.0:53".parse::<SocketAddr>().unwrap()
    );
    assert!(parse_listen_socket_addr("localhost:9090").is_err());
    assert!(parse_bind_ip_address("localhost").is_err());
    assert!(parse_bind_ip_address("127.0.0.999").is_err());
    assert!(parse_bind_ip_address("[]").is_err());
    assert!(parse_bind_ip_address("[*]").is_err());
    assert!(parse_bind_ip_address("*").unwrap().is_none());
    assert!(parse_bind_ip_address("[::1]").unwrap().is_some());

    // try_resolve_inbound_bind_ips rejects invalid bind-address when allow-lan is true (no 0.0.0.0 fallback)
    assert!(try_resolve_inbound_bind_ips(true, "localhost", false).is_err());

    // Valid :port in both external-controller and dns.listen passes
    let colon_yaml = r#"
external-controller: ":9090"
dns:
  enable: true
  listen: ":5353"
"#;
    assert!(parse_and_validate_yaml_with_report(colon_yaml, &ValidationOptions::default()).is_ok());

    // Invalid bind-address, listeners[].listen, dns.listen, and --controller override all fail together
    let bad_yaml = r#"
bind-address: "not-an-ip"
dns:
  enable: true
  listen: "localhost:53"
listeners:
  - name: l1
    type: mixed
    listen: "typo-host"
    port: 7890
"#;
    let opts = ValidationOptions::default().with_controller_override(Some("bad-controller:9090"));
    let err = parse_and_validate_yaml_with_report(bad_yaml, &opts)
        .expect_err("invalid addresses must fail validation");
    let text = err.format_human();
    assert!(
        text.contains("bind-address"),
        "missing bind-address error:\n{text}"
    );
    assert!(
        text.contains("external-controller"),
        "missing external-controller error:\n{text}"
    );
    assert!(
        text.contains("dns.listen"),
        "missing dns.listen error:\n{text}"
    );
    assert!(
        text.contains("listeners[0].listen"),
        "missing listeners[0].listen error:\n{text}"
    );
}

#[test]
fn dry_run_listener_tls_pem_checks_missing_corrupt_and_valid_files() {
    use fletch::config::{parse_and_validate_yaml_with_report, ValidationOptions};

    let dir = tempfile::tempdir().unwrap();
    let opts = ValidationOptions::for_workdir(dir.path());

    // 1. Missing PEM files fail with file path
    let missing_yaml = r#"
listeners:
  - name: tls-missing
    type: trojan
    listen: 127.0.0.1
    port: 8443
    password: secret
    certificate: missing-cert.pem
    private-key: missing-key.pem
"#;
    let err = parse_and_validate_yaml_with_report(missing_yaml, &opts)
        .expect_err("missing PEM files must fail dry-run validation");
    let text = err.format_human();
    assert!(
        text.contains("missing-cert.pem"),
        "error should name missing cert path:\n{text}"
    );

    // 2. Corrupt PEM files fail with file path and parse reason
    let bad_cert = dir.path().join("corrupt.crt");
    let bad_key = dir.path().join("corrupt.key");
    std::fs::write(&bad_cert, "not a valid pem certificate").unwrap();
    std::fs::write(&bad_key, "not a valid pem key").unwrap();
    let corrupt_yaml = r#"
listeners:
  - name: tls-corrupt
    type: trojan
    listen: 127.0.0.1
    port: 8443
    password: secret
    certificate: corrupt.crt
    private-key: corrupt.key
"#;
    let err = parse_and_validate_yaml_with_report(corrupt_yaml, &opts)
        .expect_err("corrupt PEM files must fail dry-run validation");
    let text = err.format_human();
    assert!(
        text.contains("corrupt.crt"),
        "error should name corrupt cert path:\n{text}"
    );
    assert!(
        text.contains("PEM") || text.contains("certificate"),
        "error should include parse reason:\n{text}"
    );

    // 3. Valid PEM files succeed
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(dir.path().join("ok.crt"), cert.cert.pem()).unwrap();
    std::fs::write(dir.path().join("ok.key"), cert.key_pair.serialize_pem()).unwrap();
    let ok_yaml = r#"
listeners:
  - name: tls-ok
    type: trojan
    listen: 127.0.0.1
    port: 8443
    password: secret
    certificate: ok.crt
    private-key: ok.key
"#;
    let res = parse_and_validate_yaml_with_report(ok_yaml, &opts);
    assert!(res.is_ok(), "valid PEM files must pass: {:?}", res.err());
}

#[test]
fn dry_run_references_validate_rule_targets_rule_sets_and_dialer_proxy() {
    use fletch::config::{parse_and_validate_yaml_with_report, ValidationOptions};

    let bad_yaml = r#"
proxies:
  - name: hop-a
    type: socks5
    server: 127.0.0.1
    port: 1080
    dialer-proxy: missing-dialer
rules:
  - DOMAIN,example.com,MISSING_TARGET
  - RULE-SET,missing-provider,DIRECT
  - AND,((DOMAIN,foo.com),(RULE-SET,nested-missing-provider)),DIRECT
  - MATCH,DIRECT
"#;
    let err = parse_and_validate_yaml_with_report(bad_yaml, &ValidationOptions::strict())
        .expect_err("missing references must fail validation");
    let text = err.format_human();
    assert!(
        text.contains("missing-dialer"),
        "missing dialer-proxy error:\n{text}"
    );
    assert!(
        text.contains("MISSING_TARGET"),
        "missing rule target error:\n{text}"
    );
    assert!(
        text.contains("missing-provider"),
        "missing RULE-SET provider error:\n{text}"
    );
    assert!(
        text.contains("nested-missing-provider"),
        "missing nested RULE-SET provider error:\n{text}"
    );
    assert!(
        err.error_count() >= 4,
        "expected all 4 reference errors in one report, got {}:\n{text}",
        err.error_count()
    );
}

#[test]
fn dry_run_yaml_errors_preserve_location_and_lenient_fields_emit_warnings() {
    use fletch::config::{
        parse_and_validate_yaml_with_report, DiagnosticSeverity, ValidationOptions,
    };

    // 1. YAML type error includes field path and line/column
    let type_err_yaml = "mixed-port: 7890\nproxies:\n  - name: p1\n    type: socks5\n    server: 127.0.0.1\n    port: not-a-port\n";
    let err = parse_and_validate_yaml_with_report(type_err_yaml, &ValidationOptions::default())
        .expect_err("invalid port must fail");
    let first = err.errors().next().unwrap();
    assert_eq!(first.path.as_deref(), Some("proxies[0].port"));
    assert!(
        first.line.is_some() && first.column.is_some(),
        "diagnostic must carry YAML line and column: {first:?}"
    );

    // 2. Top-level type error includes field path and line/column
    let top_err_yaml = "mode: rule\nmixed-port: \"bad-port\"\n";
    let err2 = parse_and_validate_yaml_with_report(top_err_yaml, &ValidationOptions::default())
        .expect_err("invalid mixed-port must fail");
    let d2 = err2.errors().next().unwrap();
    assert_eq!(d2.path.as_deref(), Some("mixed-port"));
    assert_eq!(d2.line, Some(2));

    // 3. Invalid optional lenient fields emit warnings instead of disappearing silently
    let warn_yaml = r#"
proxies:
  - name: p1
    type: socks5
    server: 127.0.0.1
    port: 1080
    udp: "maybe"
    alterId: "not-a-number"
listeners:
  - name: l1
    type: mixed
    listen: 127.0.0.1
    port: 7891
    tls: "invalid-bool"
"#;
    let validated = parse_and_validate_yaml_with_report(warn_yaml, &ValidationOptions::default())
        .expect("config with only invalid optional lenient fields should succeed with warnings");
    let warnings: Vec<_> = validated.report.warnings().collect();
    assert_eq!(
        warnings.len(),
        3,
        "expected exactly 3 lenient warnings (no duplicates), got {:?}",
        warnings
    );
    assert!(warnings
        .iter()
        .all(|w| w.severity == DiagnosticSeverity::Warning));
    let warn_text = validated.report.format_human();
    assert!(
        warn_text.contains("proxies[0].udp"),
        "expected warning for proxies[0].udp:\n{warn_text}"
    );
    assert!(
        warn_text.contains("proxies[0].alterId"),
        "expected warning for proxies[0].alterId:\n{warn_text}"
    );
    assert!(
        warn_text.contains("listeners[0].tls"),
        "expected warning for listeners[0].tls:\n{warn_text}"
    );
}

#[test]
fn dry_run_cli_test_flag_prints_regardless_of_silent_log_level() {
    let bin = env!("CARGO_BIN_EXE_fletch");
    let dir = tempfile::tempdir().unwrap();

    // 1. Valid config with log-level: silent prints Config OK to stdout and exits 0
    let ok_path = dir.path().join("ok.yaml");
    std::fs::write(
        &ok_path,
        "log-level: silent\nproxies:\n  - name: drop\n    type: reject-drop\nrules:\n  - MATCH,drop\n",
    )
    .unwrap();
    let out = std::process::Command::new(bin)
        .args(["-t", "-f", ok_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "fletch -t should succeed on valid silent config; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Config OK"),
        "fletch -t must print Config OK even under log-level: silent, got stdout={stdout:?}"
    );

    // 2. Invalid config with log-level: silent and --controller override prints all diagnostics to stderr
    let bad_path = dir.path().join("bad.yaml");
    std::fs::write(
        &bad_path,
        "log-level: silent\nbind-address: bad-host\nproxies:\n  - name: p1\n    type: dns\n",
    )
    .unwrap();
    let out_bad = std::process::Command::new(bin)
        .args([
            "-t",
            "-f",
            bad_path.to_str().unwrap(),
            "--controller",
            "localhost:9090",
        ])
        .output()
        .unwrap();
    assert!(
        !out_bad.status.success(),
        "fletch -t must exit non-zero on invalid config"
    );
    let stderr = String::from_utf8_lossy(&out_bad.stderr);
    assert!(
        stderr.contains("bind-address"),
        "missing bind-address:\n{stderr}"
    );
    assert!(
        stderr.contains("external-controller"),
        "missing external-controller:\n{stderr}"
    );
    assert!(
        stderr.contains("unsupported protocol type 'dns'"),
        "missing dns protocol error:\n{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dry_run_http_put_configs_returns_400_with_actionable_diagnostics() {
    use fletch::config::parse_and_validate_yaml;
    use fletch::hub::start_controller;
    use fletch::tunnel::Tunnel;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_util::sync::CancellationToken;

    let dir = tempfile::tempdir().unwrap();
    let init_cfg =
        parse_and_validate_yaml("mode: rule\nlog-level: silent\nrules:\n  - MATCH,DIRECT\n")
            .unwrap();
    let tun = Tunnel::from_config(init_cfg, dir.path()).unwrap();
    let cancel = CancellationToken::new();
    let addr = start_controller(
        "127.0.0.1:0",
        String::new(),
        None,
        tun,
        None,
        cancel.clone(),
    )
    .await
    .unwrap();

    let bad_payload = serde_json::json!({
        "payload": "bind-address: bad-ip\nproxies:\n  - name: x\n    type: dns\nrules:\n  - DOMAIN,example.com,NO_SUCH_PROXY\n"
    })
    .to_string();
    let req = format!(
        "PUT /configs HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_payload}",
        bad_payload.len()
    );
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    cancel.cancel();

    assert!(
        resp.starts_with("HTTP/1.1 400"),
        "expected HTTP 400 on invalid PUT /configs payload, got:\n{resp}"
    );
    assert!(
        resp.contains("bind-address"),
        "HTTP 400 body should include bind-address diagnostic:\n{resp}"
    );
    assert!(
        resp.contains("unsupported protocol type 'dns'"),
        "HTTP 400 body should include protocol diagnostic:\n{resp}"
    );
    assert!(
        resp.contains("NO_SUCH_PROXY"),
        "HTTP 400 body should include missing rule target diagnostic:\n{resp}"
    );
}

// ============================================================================
// PolicyGroup Version-Gated Lazy Selection Cache Tests
// ============================================================================

#[tokio::test]
async fn policy_group_selection_cache_avoids_repeated_delay_reads_and_invalidates_on_mutations() {
    use fletch::common::{Metadata, Network, TargetAddr};
    use fletch::config::parse_and_validate_yaml;
    use fletch::proxy::group::DynamicProviderLookup;
    use fletch::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
    use fletch::rules::RuleSetLookup;
    use fletch::tunnel::Tunnel;
    use parking_lot::RwLock;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};

    struct NoopRelay;
    #[async_trait::async_trait]
    impl PacketRelay for NoopRelay {
        async fn send_to(&self, data: &[u8], _target: &TargetAddr) -> anyhow::Result<usize> {
            Ok(data.len())
        }
        async fn recv_from(&self, _buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
            anyhow::bail!("noop")
        }
    }
    struct NoopRuleSet;
    impl RuleSetLookup for NoopRuleSet {
        fn matches_rule_set(&self, _name: &str, _meta: &Metadata) -> bool {
            false
        }
        fn needs_ip_resolution(&self, _name: &str) -> bool {
            false
        }
    }

    struct CountingProxy {
        name: String,
        udp: bool,
        history: DelayHistory,
        delay_reads: Arc<AtomicUsize>,
        udp_checks: Arc<AtomicUsize>,
        fail_tcp: AtomicBool,
        relay: Arc<dyn PacketRelay>,
    }
    impl CountingProxy {
        fn new(
            name: &str,
            udp: bool,
            url: &str,
            delay: Option<u16>,
            delay_reads: Arc<AtomicUsize>,
            udp_checks: Arc<AtomicUsize>,
        ) -> Arc<Self> {
            let history = DelayHistory::default();
            if let Some(d) = delay {
                history.record(url, d);
            }
            Arc::new(Self {
                name: name.to_string(),
                udp,
                history,
                delay_reads,
                udp_checks,
                fail_tcp: AtomicBool::new(false),
                relay: Arc::new(NoopRelay),
            })
        }
    }
    #[async_trait::async_trait]
    impl OutboundHandler for CountingProxy {
        fn name(&self) -> &str {
            &self.name
        }
        fn proto_type(&self) -> &str {
            "Direct"
        }
        fn support_udp(&self) -> bool {
            self.udp_checks.fetch_add(1, Ordering::Relaxed);
            self.udp
        }
        fn delay_history(&self) -> Option<&DelayHistory> {
            Some(&self.history)
        }
        fn last_delay(&self, u: &str) -> Option<u16> {
            self.delay_reads.fetch_add(1, Ordering::Relaxed);
            self.history.last_delay(u)
        }
        async fn dial_tcp(&self, _meta: &Metadata) -> anyhow::Result<DialedTcp> {
            if self.fail_tcp.load(Ordering::Acquire) {
                anyhow::bail!("simulated tcp dial failure on {}", self.name);
            }
            let (s, _peer) = tokio::io::duplex(64);
            Ok(DialedTcp::simple(Box::new(s), &self.name))
        }
        async fn dial_udp(&self, _meta: &Metadata) -> anyhow::Result<DialedUdp> {
            Ok(DialedUdp::simple(self.relay.clone(), &self.name))
        }
    }

    struct DynamicMockProvider {
        groups: RwLock<HashMap<String, Vec<Arc<dyn OutboundHandler>>>>,
        gen: AtomicU64,
    }
    impl DynamicProviderLookup for DynamicMockProvider {
        fn provider_proxies(&self, name: &str) -> Vec<Arc<dyn OutboundHandler>> {
            self.groups.read().get(name).cloned().unwrap_or_default()
        }
        fn all_provider_proxies(&self) -> Vec<Arc<dyn OutboundHandler>> {
            self.groups.read().values().flatten().cloned().collect()
        }
        fn generation(&self) -> u64 {
            self.gen.load(Ordering::Acquire)
        }
    }

    let test_url = "http://www.gstatic.com/generate_204";
    let delay_reads = Arc::new(AtomicUsize::new(0));
    let udp_checks = Arc::new(AtomicUsize::new(0));

    let p_a = CountingProxy::new(
        "P_A",
        true,
        test_url,
        Some(120),
        delay_reads.clone(),
        udp_checks.clone(),
    );
    let p_b = CountingProxy::new(
        "P_B",
        true,
        test_url,
        Some(40),
        delay_reads.clone(),
        udp_checks.clone(),
    );
    let p_c = CountingProxy::new(
        "P_C",
        false,
        test_url,
        Some(200),
        delay_reads.clone(),
        udp_checks.clone(),
    );

    let mut map: HashMap<String, Vec<Arc<dyn OutboundHandler>>> = HashMap::new();
    map.insert(
        "prov".to_string(),
        vec![p_a.clone(), p_b.clone(), p_c.clone()],
    );
    let prov = Arc::new(DynamicMockProvider {
        groups: RwLock::new(map),
        gen: AtomicU64::new(1),
    });

    let yaml = format!(
        concat!(
            "mode: rule\n",
            "log-level: silent\n",
            "proxy-providers:\n",
            "  prov:\n",
            "    type: file\n",
            "    path: ./prov.yaml\n",
            "proxy-groups:\n",
            "  - name: SEL_CHILD\n",
            "    type: select\n",
            "    use: [prov]\n",
            "  - name: UT_FLAT\n",
            "    type: url-test\n",
            "    url: {url}\n",
            "    tolerance: 20\n",
            "    use: [prov]\n",
            "  - name: FB_FLAT\n",
            "    type: fallback\n",
            "    url: {url}\n",
            "    use: [prov]\n",
            "  - name: UT_PARENT\n",
            "    type: url-test\n",
            "    url: {url}\n",
            "    tolerance: 20\n",
            "    proxies:\n",
            "      - SEL_CHILD\n",
            "      - UT_FLAT\n",
            "  - name: LB_WITH_SEL\n",
            "    type: load-balance\n",
            "    strategy: round-robin\n",
            "    proxies:\n",
            "      - SEL_CHILD\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        ),
        url = test_url
    );

    let tmp = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(&yaml).unwrap();
    let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
    tun.set_providers(prov.clone(), Arc::new(NoopRuleSet));
    let snap = tun.routing_snapshot();

    let ut_flat = snap.get_proxy("UT_FLAT").unwrap();
    let fb_flat = snap.get_proxy("FB_FLAT").unwrap();
    let sel_child = snap.get_proxy("SEL_CHILD").unwrap();
    let ut_parent = snap.get_proxy("UT_PARENT").unwrap();
    let lb_with_sel = snap.get_proxy("LB_WITH_SEL").unwrap();

    let meta_tcp = Metadata::from_target(
        Network::Tcp,
        "Test",
        None,
        TargetAddr::Domain("example.com".into(), 443),
    );
    let meta_udp = Metadata::from_target(
        Network::Udp,
        "Test",
        None,
        TargetAddr::Domain("example.com".into(), 53),
    );

    // 1. Warm up UT_FLAT and verify steady-state calls perform ZERO delay reads.
    let d = ut_flat.dial_tcp(&meta_tcp).await.unwrap();
    assert_eq!(d.chain[0], "P_B");
    assert_eq!(ut_flat.current_selected().as_deref(), Some("P_B"));
    assert_eq!(ut_flat.last_delay(test_url), Some(40));

    let reads_after_warm = delay_reads.load(Ordering::Relaxed);
    for _ in 0..50 {
        let d = ut_flat.dial_tcp(&meta_tcp).await.unwrap();
        assert_eq!(d.chain[0], "P_B");
        let u = ut_flat.dial_udp(&meta_udp).await.unwrap();
        assert_eq!(u.chain[0], "P_B");
        assert_eq!(ut_flat.current_selected().as_deref(), Some("P_B"));
        assert_eq!(ut_flat.last_delay(test_url), Some(40));
    }
    assert_eq!(
        delay_reads.load(Ordering::Relaxed),
        reads_after_warm,
        "steady-state UrlTest pick/dial/current_selected/last_delay must do 0 member delay reads"
    );

    // 2. record_delay invalidates cache; switching current does NOT cause a redundant miss on next dial.
    p_a.record_delay(test_url, 10);
    let d = ut_flat.dial_tcp(&meta_tcp).await.unwrap();
    assert_eq!(d.chain[0], "P_A");
    let reads_after_switch = delay_reads.load(Ordering::Relaxed);
    assert!(reads_after_switch > reads_after_warm);

    for _ in 0..20 {
        let d = ut_flat.dial_tcp(&meta_tcp).await.unwrap();
        assert_eq!(d.chain[0], "P_A");
        assert_eq!(ut_flat.current_selected().as_deref(), Some("P_A"));
    }
    assert_eq!(
        delay_reads.load(Ordering::Relaxed),
        reads_after_switch,
        "updating UrlTest current must not cause a redundant cache miss on the next dial"
    );

    // 3. Warm up FB_FLAT and verify steady-state dial_tcp/dial_udp/current_selected/last_delay do 0 delay reads.
    let d = fb_flat.dial_tcp(&meta_tcp).await.unwrap();
    assert_eq!(d.chain[0], "P_A");
    // Second call warms cache at the post-current-update version.
    let _ = fb_flat.dial_tcp(&meta_tcp).await.unwrap();
    let fb_reads = delay_reads.load(Ordering::Relaxed);
    for _ in 0..50 {
        let d = fb_flat.dial_tcp(&meta_tcp).await.unwrap();
        assert_eq!(d.chain[0], "P_A");
        let u = fb_flat.dial_udp(&meta_udp).await.unwrap();
        assert_eq!(u.chain[0], "P_A");
        assert_eq!(fb_flat.current_selected().as_deref(), Some("P_A"));
        assert_eq!(fb_flat.last_delay(test_url), Some(10));
    }
    assert_eq!(
        delay_reads.load(Ordering::Relaxed),
        fb_reads,
        "steady-state Fallback dial/current_selected/last_delay must do 0 member delay reads"
    );

    // 4. Nested Selector mutation (select_member) invalidates parent UrlTest & LoadBalance UDP cache.
    sel_child.select_member("P_C").unwrap(); // P_C has delay 200 and udp=false
    assert_eq!(ut_parent.current_selected().as_deref(), Some("UT_FLAT"));
    // LB_WITH_SEL has only SEL_CHILD (currently P_C with udp=false) -> falls back to MissingOutbound error.
    assert!(
        lb_with_sel.dial_udp(&meta_udp).await.is_err(),
        "LoadBalance with no UDP-capable members must fall back to MissingOutbound error"
    );

    // Warm UT_PARENT and verify 0 delay reads in steady state.
    let parent_reads = delay_reads.load(Ordering::Relaxed);
    for _ in 0..25 {
        assert_eq!(ut_parent.current_selected().as_deref(), Some("UT_FLAT"));
        assert_eq!(ut_parent.last_delay(test_url), Some(10));
    }
    assert_eq!(delay_reads.load(Ordering::Relaxed), parent_reads);

    // Switch SEL_CHILD to P_B (udp=true) and make P_B fastest (5ms) -> invalidates both UT_PARENT and LB_WITH_SEL.
    p_b.record_delay(test_url, 5);
    sel_child.select_member("P_B").unwrap();
    assert_eq!(ut_parent.current_selected().as_deref(), Some("UT_FLAT")); // UT_FLAT also picked P_B (5ms), hysteresis keeps UT_FLAT
    let lb_u2 = lb_with_sel.dial_udp(&meta_udp).await.unwrap();
    assert_eq!(lb_u2.chain[0], "P_B");

    // 5. Provider generation bump invalidates cache.
    let p_new = CountingProxy::new(
        "P_NEW",
        true,
        test_url,
        Some(1),
        delay_reads.clone(),
        udp_checks.clone(),
    );
    prov.groups
        .write()
        .insert("prov".to_string(), vec![p_new.clone()]);
    prov.gen.fetch_add(1, Ordering::AcqRel);
    assert_eq!(ut_flat.current_selected().as_deref(), Some("P_NEW"));
    assert_eq!(fb_flat.current_selected().as_deref(), Some("P_NEW"));
}

#[tokio::test]
async fn policy_group_selection_cache_url_test_hysteresis_and_udp_isolation() {
    use fletch::common::{Metadata, Network, TargetAddr};
    use fletch::config::parse_and_validate_yaml;
    use fletch::proxy::group::DynamicProviderLookup;
    use fletch::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
    use fletch::rules::RuleSetLookup;
    use fletch::tunnel::Tunnel;
    use std::sync::atomic::AtomicUsize;

    struct NoopRelay;
    #[async_trait::async_trait]
    impl PacketRelay for NoopRelay {
        async fn send_to(&self, data: &[u8], _target: &TargetAddr) -> anyhow::Result<usize> {
            Ok(data.len())
        }
        async fn recv_from(&self, _buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
            anyhow::bail!("noop")
        }
    }
    struct NoopRuleSet;
    impl RuleSetLookup for NoopRuleSet {
        fn matches_rule_set(&self, _name: &str, _meta: &Metadata) -> bool {
            false
        }
        fn needs_ip_resolution(&self, _name: &str) -> bool {
            false
        }
    }
    struct MockNode {
        name: String,
        udp: bool,
        history: DelayHistory,
        delay_reads: Arc<AtomicUsize>,
        relay: Arc<dyn PacketRelay>,
    }
    #[async_trait::async_trait]
    impl OutboundHandler for MockNode {
        fn name(&self) -> &str {
            &self.name
        }
        fn proto_type(&self) -> &str {
            "Direct"
        }
        fn support_udp(&self) -> bool {
            self.udp
        }
        fn delay_history(&self) -> Option<&DelayHistory> {
            Some(&self.history)
        }
        fn last_delay(&self, u: &str) -> Option<u16> {
            self.delay_reads.fetch_add(1, Ordering::Relaxed);
            self.history.last_delay(u)
        }
        async fn dial_tcp(&self, _meta: &Metadata) -> anyhow::Result<DialedTcp> {
            let (s, _peer) = tokio::io::duplex(64);
            Ok(DialedTcp::simple(Box::new(s), &self.name))
        }
        async fn dial_udp(&self, _meta: &Metadata) -> anyhow::Result<DialedUdp> {
            Ok(DialedUdp::simple(self.relay.clone(), &self.name))
        }
    }
    struct StaticProv(Vec<Arc<dyn OutboundHandler>>);
    impl DynamicProviderLookup for StaticProv {
        fn provider_proxies(&self, _name: &str) -> Vec<Arc<dyn OutboundHandler>> {
            self.0.clone()
        }
        fn all_provider_proxies(&self) -> Vec<Arc<dyn OutboundHandler>> {
            self.0.clone()
        }
    }

    let url = "http://www.gstatic.com/generate_204";
    let reads = Arc::new(AtomicUsize::new(0));
    let mk = |name: &str, udp: bool, delay: u16| {
        let h = DelayHistory::default();
        h.record(url, delay);
        Arc::new(MockNode {
            name: name.to_string(),
            udp,
            history: h,
            delay_reads: reads.clone(),
            relay: Arc::new(NoopRelay),
        })
    };

    // Initially A is fastest so current becomes A.
    let a = mk("NODE_A", true, 100);
    let b = mk("NODE_B", false, 200);
    let c = mk("NODE_C", true, 200);

    let yaml = format!(
        "mode: rule\nlog-level: silent\nproxy-providers:\n  p:\n    type: file\n    path: ./p.yaml\nproxy-groups:\n  - name: UT\n    type: url-test\n    url: {url}\n    tolerance: 50\n    use: [p]\nrules:\n  - MATCH,DIRECT\n"
    );
    let tmp = tempfile::tempdir().unwrap();
    let tun = Tunnel::from_config(parse_and_validate_yaml(&yaml).unwrap(), tmp.path()).unwrap();
    tun.set_providers(
        Arc::new(StaticProv(vec![a.clone(), b.clone(), c.clone()])),
        Arc::new(NoopRuleSet),
    );
    let ut = tun.routing_snapshot().get_proxy("UT").unwrap();

    let meta_tcp = Metadata::from_target(
        Network::Tcp,
        "Test",
        None,
        TargetAddr::Domain("hysteresis.example".into(), 443),
    );
    let meta_udp = Metadata::from_target(
        Network::Udp,
        "Test",
        None,
        TargetAddr::Domain("hysteresis.example".into(), 53),
    );

    // Establish current = NODE_A.
    assert_eq!(ut.dial_tcp(&meta_tcp).await.unwrap().chain[0], "NODE_A");

    // Now B (TCP-only) becomes 10ms and C (UDP) becomes 60ms.
    // For UDP: A(100) <= C(60) + tol(50) => hysteresis keeps A, and UDP must NOT update current.
    // For TCP: A(100) > B(10) + tol(50) => TCP switches to B and updates current = B.
    b.record_delay(url, 10);
    c.record_delay(url, 60);

    // 1. UDP pick first: keeps A via hysteresis, does NOT mutate current.
    assert_eq!(ut.dial_udp(&meta_udp).await.unwrap().chain[0], "NODE_A");
    let r_after_udp = reads.load(Ordering::Relaxed);
    // Repeated UDP picks hit cache with 0 delay reads and still keep A.
    for _ in 0..10 {
        assert_eq!(ut.dial_udp(&meta_udp).await.unwrap().chain[0], "NODE_A");
    }
    assert_eq!(reads.load(Ordering::Relaxed), r_after_udp);

    // 2. TCP pick now switches to B and updates current = NODE_B.
    assert_eq!(ut.dial_tcp(&meta_tcp).await.unwrap().chain[0], "NODE_B");
    let r_after_tcp = reads.load(Ordering::Relaxed);

    // 3. Subsequent UDP pick sees current = NODE_B (TCP-only), so it selects NODE_C with 0 delay reads!
    assert_eq!(ut.dial_udp(&meta_udp).await.unwrap().chain[0], "NODE_C");
    assert_eq!(reads.load(Ordering::Relaxed), r_after_tcp);
}

#[tokio::test]
async fn policy_group_selection_cache_fallback_load_balance_fork_and_cycle_guard() {
    use fletch::common::{Metadata, Network, TargetAddr};
    use fletch::proxy::group::DynamicProviderLookup;
    use fletch::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
    use fletch::rules::RuleSetLookup;
    use fletch::tunnel::Tunnel;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    struct NoopRelay;
    #[async_trait::async_trait]
    impl PacketRelay for NoopRelay {
        async fn send_to(&self, data: &[u8], _target: &TargetAddr) -> anyhow::Result<usize> {
            Ok(data.len())
        }
        async fn recv_from(&self, _buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
            anyhow::bail!("noop")
        }
    }
    struct NoopRuleSet;
    impl RuleSetLookup for NoopRuleSet {
        fn matches_rule_set(&self, _name: &str, _meta: &Metadata) -> bool {
            false
        }
        fn needs_ip_resolution(&self, _name: &str) -> bool {
            false
        }
    }
    struct MockMember {
        name: String,
        udp: bool,
        history: DelayHistory,
        fail_tcp: AtomicBool,
        udp_checks: Arc<AtomicUsize>,
        dial_order: Arc<parking_lot::Mutex<Vec<String>>>,
        relay: Arc<dyn PacketRelay>,
    }
    #[async_trait::async_trait]
    impl OutboundHandler for MockMember {
        fn name(&self) -> &str {
            &self.name
        }
        fn proto_type(&self) -> &str {
            "Direct"
        }
        fn support_udp(&self) -> bool {
            self.udp_checks.fetch_add(1, Ordering::Relaxed);
            self.udp
        }
        fn delay_history(&self) -> Option<&DelayHistory> {
            Some(&self.history)
        }
        async fn dial_tcp(&self, _meta: &Metadata) -> anyhow::Result<DialedTcp> {
            self.dial_order.lock().push(self.name.clone());
            if self.fail_tcp.load(Ordering::Acquire) {
                anyhow::bail!("fail {}", self.name);
            }
            let (s, _peer) = tokio::io::duplex(64);
            Ok(DialedTcp::simple(Box::new(s), &self.name))
        }
        async fn dial_udp(&self, _meta: &Metadata) -> anyhow::Result<DialedUdp> {
            Ok(DialedUdp::simple(self.relay.clone(), &self.name))
        }
    }
    struct StaticProv {
        gen: u64,
        members: Vec<Arc<dyn OutboundHandler>>,
    }
    impl DynamicProviderLookup for StaticProv {
        fn provider_proxies(&self, _name: &str) -> Vec<Arc<dyn OutboundHandler>> {
            self.members.clone()
        }
        fn all_provider_proxies(&self) -> Vec<Arc<dyn OutboundHandler>> {
            self.members.clone()
        }
        fn generation(&self) -> u64 {
            self.gen
        }
    }

    let url = "http://www.gstatic.com/generate_204";
    let udp_checks = Arc::new(AtomicUsize::new(0));
    let dial_order = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mk = |name: &str, udp: bool, delay: u16, fail: bool| {
        let h = DelayHistory::default();
        h.record(url, delay);
        Arc::new(MockMember {
            name: name.to_string(),
            udp,
            history: h,
            fail_tcp: AtomicBool::new(fail),
            udp_checks: udp_checks.clone(),
            dial_order: dial_order.clone(),
            relay: Arc::new(NoopRelay),
        })
    };

    // M0 is dead (delay=0), M1 is live (udp=false, fails dial), M2 is live (udp=true, succeeds), M3 is live (udp=true).
    let m0 = mk("M0_DEAD", true, 0, false);
    let m1 = mk("M1_LIVE_FAIL", false, 50, true);
    let m2 = mk("M2_LIVE_OK", true, 80, false);
    let m3 = mk("M3_LIVE_OK", true, 90, false);

    let yaml = format!(
        concat!(
            "mode: rule\n",
            "log-level: silent\n",
            "proxy-providers:\n",
            "  p:\n",
            "    type: file\n",
            "    path: ./p.yaml\n",
            "proxy-groups:\n",
            "  - name: FB\n",
            "    type: fallback\n",
            "    url: {url}\n",
            "    use: [p]\n",
            "  - name: LB_RR\n",
            "    type: load-balance\n",
            "    strategy: round-robin\n",
            "    use: [p]\n",
            "  - name: LB_HASH\n",
            "    type: load-balance\n",
            "    strategy: consistent-hashing\n",
            "    use: [p]\n",
            "  - name: CYC_A\n",
            "    type: url-test\n",
            "    url: {url}\n",
            "    proxies: [CYC_B]\n",
            "  - name: CYC_B\n",
            "    type: fallback\n",
            "    url: {url}\n",
            "    proxies: [CYC_A]\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        ),
        url = url
    );

    let tmp = tempfile::tempdir().unwrap();
    let raw_cfg: fletch::config::RawConfig = serde_yaml::from_str(&yaml).unwrap();
    let tun = Tunnel::from_config(raw_cfg, tmp.path()).unwrap();
    tun.set_providers(
        Arc::new(StaticProv {
            gen: 1,
            members: vec![m0.clone(), m1.clone(), m2.clone(), m3.clone()],
        }),
        Arc::new(NoopRuleSet),
    );
    let snap_a = tun.routing_snapshot();

    let fb = snap_a.get_proxy("FB").unwrap();
    let lb_rr = snap_a.get_proxy("LB_RR").unwrap();
    let lb_hash = snap_a.get_proxy("LB_HASH").unwrap();
    let cyc_a = snap_a.get_proxy("CYC_A").unwrap();

    let meta_tcp = Metadata::from_target(
        Network::Tcp,
        "Test",
        None,
        TargetAddr::Domain("failover.example".into(), 443),
    );
    let meta_udp = Metadata::from_target(
        Network::Udp,
        "Test",
        None,
        TargetAddr::Domain("hash-target.example".into(), 53),
    );

    // 1. Fallback tries live members (M1, M2) before dead (M0) and updates current = M2_LIVE_OK.
    let res = fb.dial_tcp(&meta_tcp).await.unwrap();
    assert_eq!(res.chain[0], "M2_LIVE_OK");
    assert_eq!(
        *dial_order.lock(),
        vec!["M1_LIVE_FAIL".to_string(), "M2_LIVE_OK".to_string()]
    );
    assert_eq!(fb.current_selected().as_deref(), Some("M2_LIVE_OK"));

    // When all live members fail dial, Fallback falls through to M0_DEAD.
    m2.fail_tcp.store(true, Ordering::Release);
    m3.fail_tcp.store(true, Ordering::Release);
    dial_order.lock().clear();
    let res2 = fb.dial_tcp(&meta_tcp).await.unwrap();
    assert_eq!(res2.chain[0], "M0_DEAD");
    assert_eq!(
        *dial_order.lock(),
        vec![
            "M1_LIVE_FAIL".to_string(),
            "M2_LIVE_OK".to_string(),
            "M3_LIVE_OK".to_string(),
            "M0_DEAD".to_string()
        ]
    );

    // 2. LoadBalance UDP round-robin cycles only over UDP-capable members [M0_DEAD, M2_LIVE_OK, M3_LIVE_OK]
    // and performs 0 support_udp() checks after warmup.
    let first = lb_rr.dial_udp(&meta_udp).await.unwrap().chain[0].clone();
    let checks_after_warm = udp_checks.load(Ordering::Relaxed);
    let second = lb_rr.dial_udp(&meta_udp).await.unwrap().chain[0].clone();
    let third = lb_rr.dial_udp(&meta_udp).await.unwrap().chain[0].clone();
    let fourth = lb_rr.dial_udp(&meta_udp).await.unwrap().chain[0].clone();
    assert_eq!(
        [
            first.as_str(),
            second.as_str(),
            third.as_str(),
            fourth.as_str()
        ],
        ["M0_DEAD", "M2_LIVE_OK", "M3_LIVE_OK", "M0_DEAD"]
    );
    assert_eq!(
        udp_checks.load(Ordering::Relaxed),
        checks_after_warm,
        "steady-state LoadBalance UDP dials must reuse cached udp_members slice"
    );

    // Consistent-hashing is deterministic for the same host_key.
    let h1 = lb_hash.dial_udp(&meta_udp).await.unwrap().chain[0].clone();
    let h2 = lb_hash.dial_udp(&meta_udp).await.unwrap().chain[0].clone();
    assert_eq!(h1, h2);
    assert_ne!(h1, "M1_LIVE_FAIL");

    // 3. fork_for_snapshot isolation: switching providers forks PolicyGroup with an empty cache.
    let new_m = mk("M_FORK_NEW", true, 5, false);
    tun.set_providers(
        Arc::new(StaticProv {
            gen: 2,
            members: vec![new_m],
        }),
        Arc::new(NoopRuleSet),
    );
    let snap_b = tun.routing_snapshot();
    // Held snap_a stays bound to gen 1 members; snap_b resolves M_FORK_NEW.
    assert_eq!(
        snap_a
            .get_proxy("LB_RR")
            .unwrap()
            .dial_udp(&meta_udp)
            .await
            .unwrap()
            .chain[0],
        "M2_LIVE_OK"
    );
    assert_eq!(
        snap_b
            .get_proxy("LB_RR")
            .unwrap()
            .dial_udp(&meta_udp)
            .await
            .unwrap()
            .chain[0],
        "M_FORK_NEW"
    );
    assert_eq!(
        snap_b
            .get_proxy("FB")
            .unwrap()
            .dial_tcp(&meta_tcp)
            .await
            .unwrap()
            .chain[0],
        "M_FORK_NEW"
    );

    // 4. Cycle guard: CYC_A <-> CYC_B must not overflow stack on last_delay or dial_tcp.
    assert_eq!(cyc_a.last_delay(url), None);
    let cyc_err = cyc_a.dial_tcp(&meta_tcp).await;
    assert!(cyc_err.is_err());
}

#[test]
fn ring_tls_builders_negotiate_x25519_in_single_flight_without_p384_hrr() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
    );
    let server_cfg = Arc::new(
        fletch::ring_server_config_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap(),
    );
    let client_cfg = build_rustls_client_config(&TlsOptions {
        sni: "localhost".to_string(),
        alpn: Vec::new(),
        skip_cert_verify: true,
    });

    let mut client = rustls::ClientConnection::new(
        client_cfg,
        rustls::pki_types::ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut server = rustls::ServerConnection::new(server_cfg).unwrap();

    let mut ch_flight = Vec::new();
    client.write_tls(&mut ch_flight).unwrap();
    assert!(
        ch_flight.windows(4).any(|w| w == [0x00, 0x1d, 0x00, 0x20]),
        "ClientHello must send 32-byte X25519 initial key_share"
    );
    assert!(
        !ch_flight.windows(4).any(|w| w == [0x00, 0x18, 0x00, 0x61]),
        "ClientHello must not send 97-byte secp384r1 initial key_share"
    );

    server
        .read_tls(&mut std::io::Cursor::new(&ch_flight))
        .unwrap();
    server.process_new_packets().unwrap();
    let mut sh_flight = Vec::new();
    server.write_tls(&mut sh_flight).unwrap();

    client
        .read_tls(&mut std::io::Cursor::new(&sh_flight))
        .unwrap();
    client.process_new_packets().unwrap();
    assert!(
        !client.is_handshaking(),
        "Server must complete TLS 1.3 handshake in 1-RTT without HelloRetryRequest"
    );
    assert_eq!(
        client.negotiated_key_exchange_group().unwrap().name(),
        rustls::NamedGroup::X25519
    );
}

// =========================================================================
// LogHub Async Writer Thread, Drop Accounting & Bounded Flush Tests
// =========================================================================

struct SharedCapture {
    buf: parking_lot::Mutex<Vec<u8>>,
    writes: AtomicUsize,
}

impl SharedCapture {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            buf: parking_lot::Mutex::new(Vec::new()),
            writes: AtomicUsize::new(0),
        })
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.buf.lock()).into_owned()
    }

    fn clear(&self) {
        self.buf.lock().clear();
    }

    fn write_calls(&self) -> usize {
        self.writes.load(Ordering::Relaxed)
    }
}

struct CaptureWriter(Arc<SharedCapture>);

impl io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.writes.fetch_add(1, Ordering::Relaxed);
        self.0.buf.lock().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct GatedState {
    gate: std::sync::Mutex<bool>,
    cv: std::sync::Condvar,
    entered: std::sync::atomic::AtomicBool,
    capture: Arc<SharedCapture>,
}

impl GatedState {
    fn new(paused: bool) -> Arc<Self> {
        Arc::new(Self {
            gate: std::sync::Mutex::new(paused),
            cv: std::sync::Condvar::new(),
            entered: std::sync::atomic::AtomicBool::new(false),
            capture: SharedCapture::new(),
        })
    }

    fn set_paused(&self, paused: bool) {
        let mut g = self.gate.lock().unwrap();
        *g = paused;
        if !paused {
            self.cv.notify_all();
        }
    }

    fn wait_entered(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while !self.entered.load(Ordering::Acquire) {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        true
    }
}

struct GatedWriter(Arc<GatedState>);

impl io::Write for GatedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.entered.store(true, Ordering::Release);
        let mut paused = self.0.gate.lock().unwrap();
        while *paused {
            paused = self.0.cv.wait(paused).unwrap();
        }
        drop(paused);
        self.0.capture.writes.fetch_add(1, Ordering::Relaxed);
        self.0.capture.buf.lock().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn log_hub_formats_text_json_and_silent_fatal() {
    use fletch::log_store::{LogFormat, LogHub, LogLevel};

    let cap = SharedCapture::new();
    let hub = LogHub::with_writer(CaptureWriter(cap.clone()), 64);
    hub.set_level(LogLevel::Info);
    hub.set_format(LogFormat::Text);

    hub.emit(LogLevel::Info, "tunnel", "dial", "  connected to target  ");
    hub.emit(LogLevel::Warning, "", "", "[dns] cache miss");
    hub.emit(LogLevel::Info, "", "", "plain message");
    assert!(hub.flush(Duration::from_secs(2)));

    let text_out = cap.text();
    let lines: Vec<&str> = text_out.lines().collect();
    assert_eq!(lines.len(), 3, "unexpected text lines: {lines:?}");
    assert!(lines[0].contains("INFO  [tunnel] connected to target"));
    assert!(lines[1].contains("WARN  [dns] cache miss"));
    assert!(lines[2].ends_with("INFO  plain message"));

    cap.clear();
    hub.set_format(LogFormat::Json);
    hub.emit(LogLevel::Error, "config", "bad_yaml", "parse error");
    assert!(hub.flush(Duration::from_secs(2)));
    let json_line = cap.text();
    let v: serde_json::Value = serde_json::from_str(json_line.trim()).expect("valid json log");
    assert_eq!(v["level"], "error");
    assert_eq!(v["component"], "config");
    assert_eq!(v["event"], "bad_yaml");
    assert_eq!(v["msg"], "parse error");
    assert!(v["ts"].as_i64().is_some());

    // LogLevel::Silent drops normal logs, passes fatal, and delivers broadcast immediately.
    hub.set_level(LogLevel::Silent);
    let mut rx = hub.subscribe();
    hub.emit(LogLevel::Error, "test", "normal_err", "dropped");
    hub.emit(LogLevel::Info, "test", "normal_info", "dropped");
    hub.emit(LogLevel::Error, "runtime", "fatal", "fatal crash");
    let ev = rx
        .try_recv()
        .expect("fatal event must arrive synchronously");
    assert_eq!(ev.level, "error");
    assert_eq!(ev.payload, "[runtime] fatal crash");
    assert!(rx.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn log_hub_slow_sink_does_not_block_tokio_and_reports_drops() {
    use fletch::log_store::{LogFormat, LogHub, LogLevel};

    let state = GatedState::new(true);
    let hub = Arc::new(LogHub::with_writer(GatedWriter(state.clone()), 16));
    hub.set_level(LogLevel::Info);
    hub.set_format(LogFormat::Text);

    // Trigger one line so the writer thread enters and blocks inside GatedWriter::write.
    hub.emit(LogLevel::Info, "test", "warmup", "block writer");
    assert!(
        state.wait_entered(Duration::from_secs(2)),
        "writer thread did not reach GatedWriter::write"
    );

    let mut rx = hub.subscribe();
    let t0 = Instant::now();
    let mut handles = Vec::new();
    for worker in 0..8usize {
        let h = Arc::clone(&hub);
        handles.push(tokio::spawn(async move {
            for seq in 0..50usize {
                h.emit(
                    LogLevel::Info,
                    "burst",
                    "line",
                    format!("w={worker} seq={seq}"),
                );
            }
        }));
    }
    for handle in handles {
        handle.await.unwrap();
    }
    let burst_elapsed = t0.elapsed();
    assert!(
        burst_elapsed < Duration::from_millis(500),
        "Tokio callers stalled on blocked log sink: {burst_elapsed:?}"
    );

    // Broadcast subscribers still receive events synchronously even while stdout is stalled.
    assert!(rx.try_recv().is_ok());

    let dropped_text = hub.dropped_stdout_lines();
    assert!(
        dropped_text > 0,
        "expected dropped lines when burst exceeds queue capacity"
    );

    // Unblock sink and verify drop notice is emitted in Text format.
    state.set_paused(false);
    assert!(hub.flush(Duration::from_secs(2)));
    let out_text = state.capture.text();
    let expected_text_notice = format!("WARN  [log] dropped {dropped_text} stdout log");
    assert!(
        out_text.contains(&expected_text_notice),
        "missing text drop notice '{expected_text_notice}' in output"
    );

    // Repeat drop accounting verification in Json format.
    state.capture.clear();
    state.entered.store(false, Ordering::Release);
    state.set_paused(true);
    hub.set_format(LogFormat::Json);
    hub.emit(LogLevel::Info, "test", "warmup_json", "block writer json");
    assert!(state.wait_entered(Duration::from_secs(2)));

    for i in 0..100usize {
        hub.emit(LogLevel::Info, "burst", "json", format!("json-{i}"));
    }
    let dropped_json = hub.dropped_stdout_lines() - dropped_text;
    assert!(dropped_json > 0);

    state.set_paused(false);
    assert!(hub.flush(Duration::from_secs(2)));
    let out_json = state.capture.text();
    let drop_json_line = out_json
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|v| v["event"] == "stdout_dropped")
        .expect("missing JSON stdout_dropped notice");
    assert_eq!(drop_json_line["level"], "warning");
    assert_eq!(drop_json_line["component"], "log");
    assert!(
        drop_json_line["msg"]
            .as_str()
            .unwrap_or("")
            .contains(&format!("dropped {dropped_json} stdout log")),
        "unexpected json drop msg: {drop_json_line}"
    );
}

#[test]
fn log_hub_flush_drains_and_respects_timeout_when_stalled() {
    use fletch::log_store::{LogFormat, LogHub, LogLevel};

    // 1. Healthy sink: flush drains all queued lines and batches write calls.
    let cap = SharedCapture::new();
    let hub = LogHub::with_writer(CaptureWriter(cap.clone()), 512);
    hub.set_level(LogLevel::Info);
    hub.set_format(LogFormat::Text);
    for i in 0..300usize {
        hub.emit(LogLevel::Info, "shutdown", "msg", format!("line-{i}"));
    }
    assert!(hub.flush(Duration::from_secs(2)));
    let text = cap.text();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 300);
    assert!(lines[299].contains("line-299"));
    assert!(
        cap.write_calls() < 300,
        "expected batched writes, got {} write calls for 300 lines",
        cap.write_calls()
    );

    // 2. Stalled sink: flush returns false within bounded timeout (both partially full and full queue).
    let state = GatedState::new(true);
    let stalled_hub = LogHub::with_writer(GatedWriter(state.clone()), 16);
    stalled_hub.set_level(LogLevel::Info);
    stalled_hub.emit(LogLevel::Info, "test", "stall", "hold writer");
    assert!(state.wait_entered(Duration::from_secs(2)));

    // Partially full queue
    for i in 0..4usize {
        stalled_hub.emit(LogLevel::Info, "test", "queued", format!("q-{i}"));
    }
    let t1 = Instant::now();
    let ok_partial = stalled_hub.flush(Duration::from_millis(60));
    let elapsed_partial = t1.elapsed();
    assert!(!ok_partial, "flush must report timeout on stalled sink");
    assert!(
        elapsed_partial >= Duration::from_millis(45)
            && elapsed_partial < Duration::from_millis(500),
        "partial-queue flush timeout out of bounds: {elapsed_partial:?}"
    );

    // Completely full queue
    for i in 0..64usize {
        stalled_hub.emit(LogLevel::Info, "test", "overflow", format!("o-{i}"));
    }
    let t2 = Instant::now();
    let ok_full = stalled_hub.flush(Duration::from_millis(60));
    let elapsed_full = t2.elapsed();
    assert!(
        !ok_full,
        "flush must report timeout when queue is full and sink is stalled"
    );
    assert!(
        elapsed_full >= Duration::from_millis(45) && elapsed_full < Duration::from_millis(500),
        "full-queue flush timeout out of bounds: {elapsed_full:?}"
    );

    // Unblock so writer thread exits cleanly on drop.
    state.set_paused(false);
    assert!(stalled_hub.flush(Duration::from_secs(2)));
}

#[cfg(target_os = "linux")]
mod tproxy_reply_pool_tests {
    use fletch::egress::{set_linux_egress_options, EgressContext};
    use fletch::inbound::tproxy::{
        send_tproxy_udp_reply_with, TproxyReplySocketPool, MAX_TPROXY_REPLY_SOCKS,
        TPROXY_REPLY_SOCK_IDLE_TTL_MS,
    };
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::time::Duration;
    use tokio::io::Interest;
    use tokio::net::UdpSocket;

    struct RoutingMarkGuard(u32, String);
    impl RoutingMarkGuard {
        fn set(mark: u32) -> Self {
            let snap = EgressContext::global().snapshot();
            let prev_iface = snap.iface_str().to_owned();
            set_linux_egress_options(mark, &prev_iface);
            Self(snap.routing_mark, prev_iface)
        }
    }
    impl Drop for RoutingMarkGuard {
        fn drop(&mut self) {
            set_linux_egress_options(self.0, &self.1);
        }
    }

    fn open_loopback_udp(_from_sa: SocketAddr, _mark: u32) -> io::Result<std::net::UdpSocket> {
        let sock = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        sock.set_nonblocking(true)?;
        Ok(sock)
    }

    #[tokio::test]
    async fn tproxy_reply_pool_reuses_cached_socket_for_same_key() {
        let _mark_guard = RoutingMarkGuard::set(0);
        let pool = TproxyReplySocketPool::new(16, TPROXY_REPLY_SOCK_IDLE_TTL_MS);
        let rx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer = rx.local_addr().unwrap();
        let from_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);

        let opens = Arc::new(AtomicUsize::new(0));
        let mut first_src = None;
        for i in 0..32u32 {
            let opens_c = opens.clone();
            let payload = format!("pkt-{i}");
            let ok =
                send_tproxy_udp_reply_with(&pool, from_sa, peer, payload.as_bytes(), |sa, m| {
                    opens_c.fetch_add(1, Ordering::SeqCst);
                    open_loopback_udp(sa, m)
                })
                .await;
            assert!(ok, "send_tproxy_udp_reply_with must keep relay loop alive");

            let mut buf = [0u8; 64];
            let (n, src) = tokio::time::timeout(Duration::from_secs(2), rx.recv_from(&mut buf))
                .await
                .expect("timed out waiting for UDP reply")
                .unwrap();
            assert_eq!(&buf[..n], payload.as_bytes());
            match first_src {
                None => first_src = Some(src),
                Some(expected) => assert_eq!(
                    src, expected,
                    "all replies for same (from_sa, mark) must reuse the exact same socket"
                ),
            }
        }

        // Regression assertion: fails if send_tproxy_udp_reply reverts to opening a socket per datagram.
        assert_eq!(
            opens.load(Ordering::SeqCst),
            1,
            "expected exactly 1 socket open for 32 replies on the same (from_sa, mark) key"
        );
        assert_eq!(pool.len(), 1);
    }

    #[tokio::test]
    async fn tproxy_reply_pool_lru_eviction_at_capacity() {
        let pool = TproxyReplySocketPool::new(2, TPROXY_REPLY_SOCK_IDLE_TTL_MS);
        let a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        let b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
        let c = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 53);

        let opens = AtomicUsize::new(0);
        let mut open = |sa, m| {
            opens.fetch_add(1, Ordering::SeqCst);
            open_loopback_udp(sa, m)
        };

        let sock_a = pool.get_or_open_with(a, 0, 1_000, &mut open).unwrap();
        let sock_b = pool.get_or_open_with(b, 0, 1_001, &mut open).unwrap();
        assert_eq!(pool.len(), 2);
        assert_eq!(opens.load(Ordering::SeqCst), 2);

        // Touch A so B becomes least-recently-used.
        let sock_a2 = pool.get_or_open_with(a, 0, 1_002, &mut open).unwrap();
        assert!(Arc::ptr_eq(&sock_a, &sock_a2));
        assert_eq!(opens.load(Ordering::SeqCst), 2);

        // Insert C -> B must be evicted while pool stays strictly bounded at capacity 2.
        let sock_c = pool.get_or_open_with(c, 0, 1_003, &mut open).unwrap();
        assert_eq!(pool.len(), 2);
        assert_eq!(opens.load(Ordering::SeqCst), 3);

        // A and C are still cached (no new opens).
        assert!(Arc::ptr_eq(
            &sock_a,
            &pool.get_or_open_with(a, 0, 1_004, &mut open).unwrap()
        ));
        assert!(Arc::ptr_eq(
            &sock_c,
            &pool.get_or_open_with(c, 0, 1_005, &mut open).unwrap()
        ));
        assert_eq!(opens.load(Ordering::SeqCst), 3);

        // B was evicted so requesting B opens a new socket.
        let sock_b2 = pool.get_or_open_with(b, 0, 1_006, &mut open).unwrap();
        assert!(!Arc::ptr_eq(&sock_b, &sock_b2));
        assert_eq!(opens.load(Ordering::SeqCst), 4);
        assert_eq!(pool.len(), 2);
        const { assert!(MAX_TPROXY_REPLY_SOCKS <= 2048) };
    }

    #[tokio::test]
    async fn tproxy_reply_pool_invalidates_on_routing_mark_change() {
        let _mark_guard = RoutingMarkGuard::set(0x11);
        let pool = TproxyReplySocketPool::new(16, TPROXY_REPLY_SOCK_IDLE_TTL_MS);
        let rx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer = rx.local_addr().unwrap();
        let from_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)), 443);

        let seen_marks = Arc::new(parking_lot::Mutex::new(Vec::<u32>::new()));
        for msg in [b"m1-a".as_slice(), b"m1-b".as_slice()] {
            let marks = seen_marks.clone();
            assert!(
                send_tproxy_udp_reply_with(&pool, from_sa, peer, msg, |sa, m| {
                    marks.lock().push(m);
                    open_loopback_udp(sa, m)
                })
                .await
            );
        }
        assert_eq!(*seen_marks.lock(), vec![0x11]);

        // Change routing mark at runtime: must open a fresh socket with the new mark.
        set_linux_egress_options(0x22, "");
        for msg in [b"m2-a".as_slice(), b"m2-b".as_slice()] {
            let marks = seen_marks.clone();
            assert!(
                send_tproxy_udp_reply_with(&pool, from_sa, peer, msg, |sa, m| {
                    marks.lock().push(m);
                    open_loopback_udp(sa, m)
                })
                .await
            );
        }
        assert_eq!(*seen_marks.lock(), vec![0x11, 0x22]);
        assert_eq!(pool.len(), 2);

        // GC sweep with current mark 0x22 evicts the outdated 0x11 socket immediately.
        let evicted = pool.sweep(0, 0x22);
        assert_eq!(evicted, 1);
        assert_eq!(pool.len(), 1);
    }

    #[tokio::test]
    async fn tproxy_reply_pool_gc_sweep_evicts_idle_entries() {
        let pool = TproxyReplySocketPool::new(16, 30_000);
        let old_ep = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        let active_ep = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);

        let _s1 = pool
            .get_or_open_with(old_ep, 0, 10_000, open_loopback_udp)
            .unwrap();
        let s2 = pool
            .get_or_open_with(active_ep, 0, 25_000, open_loopback_udp)
            .unwrap();
        assert_eq!(pool.len(), 2);

        // At t = 45_000: old_ep idle for 35_000ms (>= 30_000ms) -> evicted; active_ep idle 20_000ms -> kept.
        let evicted = pool.sweep(45_000, 0);
        assert_eq!(evicted, 1);
        assert_eq!(pool.len(), 1);

        let opens = AtomicUsize::new(0);
        let s2_again = pool
            .get_or_open_with(active_ep, 0, 45_500, |sa, m| {
                opens.fetch_add(1, Ordering::SeqCst);
                open_loopback_udp(sa, m)
            })
            .unwrap();
        assert!(Arc::ptr_eq(&s2, &s2_again));
        assert_eq!(opens.load(Ordering::SeqCst), 0);

        // Clearing the pool releases all remaining entries.
        pool.clear();
        assert!(pool.is_empty());
    }

    #[tokio::test]
    async fn tproxy_reply_pool_emfile_evicts_oldest_and_retries_once() {
        let _mark_guard = RoutingMarkGuard::set(0);
        let pool = TproxyReplySocketPool::new(8, TPROXY_REPLY_SOCK_IDLE_TTL_MS);
        for port in 5000..5004u16 {
            let ep = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), port);
            pool.get_or_open_with(ep, 0, 1_000 + u64::from(port), open_loopback_udp)
                .unwrap();
        }
        assert_eq!(pool.len(), 4);

        // Simulate EMFILE on first attempt, then succeed on retry after oldest eviction.
        let attempts = AtomicUsize::new(0);
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 443);
        let sock = pool
            .get_or_open_with(target, 0, 10_000, |sa, m| {
                let n = attempts.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Err(io::Error::from_raw_os_error(libc::EMFILE))
                } else {
                    open_loopback_udp(sa, m)
                }
            })
            .expect("EMFILE should evict oldest entry and succeed on single retry");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(sock.as_raw_fd() >= 0);
        // 4 entries - 1 evicted + 1 newly inserted = 4.
        assert_eq!(pool.len(), 4);

        // Persistent ENFILE must not panic and send_tproxy_udp_reply_with must drop cleanly.
        let rx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer = rx.local_addr().unwrap();
        let fail_ep = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)), 443);
        let ok = send_tproxy_udp_reply_with(&pool, fail_ep, peer, b"drop-me", |_, _| {
            Err(io::Error::from_raw_os_error(libc::ENFILE))
        })
        .await;
        assert!(
            ok,
            "persistent ENFILE must drop reply cleanly without panicking"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tproxy_reply_pool_concurrent_miss_shares_single_entry() {
        let pool = Arc::new(TproxyReplySocketPool::new(8, TPROXY_REPLY_SOCK_IDLE_TTL_MS));
        let ep = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
        // Barrier inside open_fn proves the pool mutex is NOT held across open_fn (otherwise deadlock).
        let barrier = Arc::new(Barrier::new(2));
        let p1 = pool.clone();
        let p2 = pool.clone();
        let b1 = barrier.clone();
        let b2 = barrier.clone();

        let h1 = tokio::spawn(async move {
            p1.get_or_open_with(ep, 0, 1_000, |sa, m| {
                b1.wait();
                open_loopback_udp(sa, m)
            })
            .unwrap()
        });
        let h2 = tokio::spawn(async move {
            p2.get_or_open_with(ep, 0, 1_000, |sa, m| {
                b2.wait();
                open_loopback_udp(sa, m)
            })
            .unwrap()
        });

        let (s1, s2) = tokio::join!(h1, h2);
        let (s1, s2) = (s1.unwrap(), s2.unwrap());
        assert!(
            Arc::ptr_eq(&s1, &s2),
            "concurrent misses must converge on the same cached Arc<UdpSocket>"
        );
        assert_eq!(pool.len(), 1);
    }

    #[tokio::test]
    async fn tproxy_reply_pool_wouldblock_async_send_fallback() {
        let _mark_guard = RoutingMarkGuard::set(0);
        let pool = TproxyReplySocketPool::new(8, TPROXY_REPLY_SOCK_IDLE_TTL_MS);
        let rx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer = rx.local_addr().unwrap();
        let from_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)), 53);

        // Pre-populate the cached socket and clear Tokio's WRITABLE readiness bit so
        // `try_send_to` returns `ErrorKind::WouldBlock`, forcing the `send_to().await` fallback.
        let cached = pool
            .get_or_open_with(from_sa, 0, 1_000, open_loopback_udp)
            .unwrap();
        let err = cached
            .try_io(Interest::WRITABLE, || {
                Err::<(), _>(io::Error::from(io::ErrorKind::WouldBlock))
            })
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        // Confirm try_send_to would indeed return WouldBlock right now, then run the full reply path.
        let opens = AtomicUsize::new(0);
        let ok = send_tproxy_udp_reply_with(&pool, from_sa, peer, b"after-wouldblock", |sa, m| {
            opens.fetch_add(1, Ordering::SeqCst);
            open_loopback_udp(sa, m)
        })
        .await;
        assert!(ok);
        assert_eq!(opens.load(Ordering::SeqCst), 0);

        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), rx.recv_from(&mut buf))
            .await
            .expect("WouldBlock async fallback must deliver datagram")
            .unwrap();
        assert_eq!(&buf[..n], b"after-wouldblock");
    }
}

// =========================================================================
// Multiplexed UDP DNS Pool Unit Tests
// =========================================================================

fn make_dns_response_for_query(
    req_bytes: &[u8],
    v4: Ipv4Addr,
    v6: std::net::Ipv6Addr,
    truncated: bool,
) -> Vec<u8> {
    use hickory_proto::rr::rdata::AAAA;
    use hickory_proto::rr::RecordType as RT;

    let req = Message::from_vec(req_bytes).expect("valid dns query");
    let q = req.queries()[0].clone();
    let mut resp = Message::new();
    resp.set_id(req.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(OpCode::Query);
    resp.set_recursion_desired(true);
    resp.set_recursion_available(true);
    resp.set_truncated(truncated);
    resp.add_query(q.clone());
    if !truncated {
        match q.query_type() {
            RT::A => {
                resp.add_answer(Record::from_rdata(q.name().clone(), 60, RData::A(A(v4))));
            }
            RT::AAAA => {
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    60,
                    RData::AAAA(AAAA(v6)),
                ));
            }
            _ => {}
        }
    }
    resp.to_vec().expect("encode dns response")
}

struct MockDnsUdpRelay {
    resp_tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
    resp_rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
    fail_send: Arc<std::sync::atomic::AtomicBool>,
    fail_recv: Arc<std::sync::atomic::AtomicBool>,
    close_notify: Arc<tokio::sync::Notify>,
    out_of_order: bool,
    held_first: tokio::sync::Mutex<Option<(Vec<u8>, TargetAddr)>>,
}

#[derive(Clone)]
struct MockRelayControls {
    fail_send: Arc<std::sync::atomic::AtomicBool>,
    fail_recv: Arc<std::sync::atomic::AtomicBool>,
    close_notify: Arc<tokio::sync::Notify>,
}

impl MockDnsUdpRelay {
    fn new(out_of_order: bool) -> (Arc<Self>, MockRelayControls) {
        let (resp_tx, resp_rx) = mpsc::channel(256);
        let fail_send = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fail_recv = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let close_notify = Arc::new(tokio::sync::Notify::new());
        let relay = Arc::new(Self {
            resp_tx,
            resp_rx: tokio::sync::Mutex::new(resp_rx),
            fail_send: fail_send.clone(),
            fail_recv: fail_recv.clone(),
            close_notify: close_notify.clone(),
            out_of_order,
            held_first: tokio::sync::Mutex::new(None),
        });
        (
            relay,
            MockRelayControls {
                fail_send,
                fail_recv,
                close_notify,
            },
        )
    }
}

#[async_trait]
impl PacketRelay for MockDnsUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> anyhow::Result<usize> {
        if self.fail_send.load(Ordering::Acquire) {
            bail!("mock relay send failed");
        }
        let req = Message::from_vec(data)?;
        let qname = req.queries()[0].name().to_utf8();
        // Derive a deterministic last octet from the first label's digits so every domain gets a unique IP.
        let octet = qname
            .split('.')
            .next()
            .and_then(|lbl| {
                lbl.chars()
                    .filter(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse::<u8>()
                    .ok()
            })
            .unwrap_or(1);
        let v4 = Ipv4Addr::new(10, 42, 0, octet.max(1));
        let v6 = std::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, (octet as u16).max(1));
        let resp = make_dns_response_for_query(data, v4, v6, false);

        if self.out_of_order {
            let mut held = self.held_first.lock().await;
            if held.is_none() {
                *held = Some((resp, target.clone()));
                return Ok(data.len());
            }
            // Send current response FIRST, then flush the previously held response (out of order).
            let _ = self.resp_tx.send((resp, target.clone())).await;
            if let Some(prev) = held.take() {
                let _ = self.resp_tx.send(prev).await;
            }
        } else {
            let _ = self.resp_tx.send((resp, target.clone())).await;
        }
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
        if self.fail_recv.load(Ordering::Acquire) {
            bail!("mock relay recv failed");
        }
        let mut rx = self.resp_rx.lock().await;
        tokio::select! {
            biased;
            _ = self.close_notify.notified() => bail!("mock relay closed"),
            item = rx.recv() => {
                let Some((pkt, src)) = item else {
                    bail!("mock relay channel closed");
                };
                if self.fail_recv.load(Ordering::Acquire) {
                    bail!("mock relay recv failed");
                }
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                Ok((n, src))
            }
        }
    }
}

struct MockUdpDetourDialer {
    udp_dials: AtomicUsize,
    tcp_dials: AtomicUsize,
    out_of_order: bool,
    last_controls: parking_lot::Mutex<Option<MockRelayControls>>,
}

impl MockUdpDetourDialer {
    fn new(out_of_order: bool) -> Arc<Self> {
        Arc::new(Self {
            udp_dials: AtomicUsize::new(0),
            tcp_dials: AtomicUsize::new(0),
            out_of_order,
            last_controls: parking_lot::Mutex::new(None),
        })
    }
}

#[async_trait]
impl DnsDetourDialer for MockUdpDetourDialer {
    fn resolve_dns_detour(&self, _network: Network, _host: &str, _port: u16) -> Option<String> {
        Some("PROXY".to_string())
    }

    async fn dial_dns_tcp(
        &self,
        _proxy_name: &str,
        _host: &str,
        _port: u16,
    ) -> anyhow::Result<BoxedStream> {
        self.tcp_dials.fetch_add(1, Ordering::SeqCst);
        bail!("unexpected TCP dial in UDP detour test")
    }

    async fn dial_dns_udp(
        &self,
        _proxy_name: &str,
        _host: &str,
        _port: u16,
    ) -> anyhow::Result<Arc<dyn PacketRelay>> {
        self.udp_dials.fetch_add(1, Ordering::SeqCst);
        let (relay, controls) = MockDnsUdpRelay::new(self.out_of_order);
        *self.last_controls.lock() = Some(controls);
        Ok(relay)
    }
}

#[tokio::test]
async fn dns_udp_pool_detour_reuses_relay_and_multiplexes_dual_stack() {
    let cfg = DnsConfig {
        enable: true,
        ipv6: true,
        respect_rules: true,
        nameserver: vec!["udp://1.1.1.1:53".to_string()],
        ..Default::default()
    };
    let resolver = make_test_resolver(&cfg, None);
    let dialer = MockUdpDetourDialer::new(true);
    resolver.set_detour_dialer(Arc::downgrade(&dialer) as Weak<dyn DnsDetourDialer>);

    // Concurrent dual-stack burst (8 domains = 16 A+AAAA queries) with out-of-order responses.
    let mut handles = Vec::new();
    for i in 1u8..=8 {
        let r = resolver.clone();
        handles.push(tokio::spawn(async move {
            let ips = r
                .resolve(&format!("host{i}.detour.pool.test"))
                .await
                .unwrap();
            (i, ips)
        }));
    }
    for h in handles {
        let (i, ips) = h.await.unwrap();
        let expected_v4 = IpAddr::V4(Ipv4Addr::new(10, 42, 0, i));
        let expected_v6 = IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0x0db8, 0, 0, 0, 0, 0, i as u16,
        ));
        assert!(
            ips.contains(&expected_v4) && ips.contains(&expected_v6),
            "domain host{i} got mismatched TXID response: {ips:?}"
        );
    }

    // Sequential dual-stack lookups must continue reusing the same pooled relay.
    for i in 10u8..=13 {
        let ips = resolver
            .resolve(&format!("seq{i}.detour.pool.test"))
            .await
            .unwrap();
        let expected_v4 = IpAddr::V4(Ipv4Addr::new(10, 42, 0, i));
        let expected_v6 = IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0x0db8, 0, 0, 0, 0, 0, i as u16,
        ));
        assert!(
            ips.contains(&expected_v4) && ips.contains(&expected_v6),
            "sequential host{i} got mismatched response: {ips:?}"
        );
    }

    assert_eq!(
        dialer.udp_dials.load(Ordering::SeqCst),
        1,
        "concurrent + sequential detoured UDP queries must invoke dial_dns_udp once"
    );
    assert_eq!(dialer.tcp_dials.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn dns_udp_pool_direct_reuses_socket_rejects_spoofs_and_tc_falls_back_to_tcp() {
    use hickory_proto::op::Query;
    use hickory_proto::rr::{Name, RecordType as RT};
    use std::collections::HashSet;

    // Bind TCP + UDP on the same loopback port so TC=1 fallback hits the TCP listener.
    let (tcp_listener, udp_sock, port) = {
        let mut bound = None;
        for _ in 0..16 {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p = tcp.local_addr().unwrap().port();
            if let Ok(udp) = UdpSocket::bind(("127.0.0.1", p)).await {
                bound = Some((tcp, udp, p));
                break;
            }
        }
        bound.expect("bind matching TCP and UDP loopback port")
    };

    let tcp_hits = Arc::new(AtomicUsize::new(0));
    let tcp_hits_srv = tcp_hits.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp_listener.accept().await {
            let hits = tcp_hits_srv.clone();
            tokio::spawn(async move {
                while let Ok(len) = stream.read_u16().await {
                    let mut req = vec![0u8; len as usize];
                    if stream.read_exact(&mut req).await.is_err() {
                        break;
                    }
                    hits.fetch_add(1, Ordering::SeqCst);
                    let resp = make_a_response(&req, Ipv4Addr::new(203, 0, 113, 77), 60);
                    let mut framed = Vec::with_capacity(2 + resp.len());
                    framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                    framed.extend_from_slice(&resp);
                    if stream.write_all(&framed).await.is_err() {
                        break;
                    }
                    let _ = stream.flush().await;
                }
            });
        }
    });

    let spoof_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let seen_client_ports = Arc::new(parking_lot::Mutex::new(HashSet::<u16>::new()));
    let seen_ports_srv = seen_client_ports.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            seen_ports_srv.lock().insert(peer.port());
            let req_bytes = buf[..n].to_vec();
            let req = Message::from_vec(&req_bytes).unwrap();
            let q = req.queries()[0].clone();
            let qname = q.name().to_utf8();

            if qname.starts_with("spoof.") {
                // 1. Wrong source port with valid TXID + QNAME + QTYPE -> must be ignored.
                let wrong_src_resp =
                    make_a_response(&req_bytes, Ipv4Addr::new(198, 51, 100, 99), 60);
                let _ = spoof_sock.send_to(&wrong_src_resp, peer).await;

                // 2. Right source port + right TXID, but mismatched QNAME -> must be ignored.
                let mut bad_qname = Message::new();
                bad_qname.set_id(req.id());
                bad_qname.set_message_type(MessageType::Response);
                bad_qname.set_op_code(OpCode::Query);
                let evil_name = Name::from_ascii("evil.direct.test.").unwrap();
                bad_qname.add_query(Query::query(evil_name.clone(), RT::A));
                bad_qname.add_answer(Record::from_rdata(
                    evil_name,
                    60,
                    RData::A(A(Ipv4Addr::new(198, 51, 100, 98))),
                ));
                let _ = udp_sock.send_to(&bad_qname.to_vec().unwrap(), peer).await;

                // 3. Right source port + right TXID + right QNAME, but mismatched QTYPE -> must be ignored.
                let mut bad_qtype = Message::new();
                bad_qtype.set_id(req.id());
                bad_qtype.set_message_type(MessageType::Response);
                bad_qtype.set_op_code(OpCode::Query);
                bad_qtype.add_query(Query::query(q.name().clone(), RT::AAAA));
                let _ = udp_sock.send_to(&bad_qtype.to_vec().unwrap(), peer).await;

                // 4. Finally send the genuine valid response; waiter must still be registered!
                tokio::time::sleep(Duration::from_millis(15)).await;
                let good_resp = make_a_response(&req_bytes, Ipv4Addr::new(203, 0, 113, 42), 60);
                let _ = udp_sock.send_to(&good_resp, peer).await;
            } else if qname.starts_with("trunc.") {
                let tc_resp = make_dns_response_for_query(
                    &req_bytes,
                    Ipv4Addr::new(203, 0, 113, 1),
                    std::net::Ipv6Addr::LOCALHOST,
                    true,
                );
                let _ = udp_sock.send_to(&tc_resp, peer).await;
            } else {
                let ok_resp = make_a_response(&req_bytes, Ipv4Addr::new(203, 0, 113, 10), 60);
                let _ = udp_sock.send_to(&ok_resp, peer).await;
            }
        }
    });

    let cfg = DnsConfig {
        enable: true,
        ipv6: false,
        nameserver: vec![format!("udp://127.0.0.1:{port}")],
        ..Default::default()
    };
    let resolver = make_test_resolver(&cfg, None);

    // Sequential + concurrent reuse of a single pooled socket.
    for i in 0..4 {
        let ips = resolver
            .resolve(&format!("reuse-{i}.direct.test"))
            .await
            .unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]);
    }
    let mut handles = Vec::new();
    for i in 0..4 {
        let r = resolver.clone();
        handles.push(tokio::spawn(async move {
            r.resolve(&format!("conc-{i}.direct.test")).await.unwrap()
        }));
    }
    for h in handles {
        assert_eq!(
            h.await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]
        );
    }

    // Wrong-source, wrong-QNAME, and wrong-QTYPE packets must all be rejected without cancelling the waiter.
    let spoof_ips = resolver.resolve("spoof.direct.test").await.unwrap();
    assert_eq!(
        spoof_ips,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))],
        "waiter must reject spoofed packets and complete with the genuine response"
    );

    // TC=1 response must fall back to TCP on the same upstream.
    let tc_ips = resolver.resolve("trunc.direct.test").await.unwrap();
    assert_eq!(
        tc_ips,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))],
        "TC=1 must fall back to TCP"
    );
    assert_eq!(tcp_hits.load(Ordering::SeqCst), 1);

    assert_eq!(
        seen_client_ports.lock().len(),
        1,
        "all direct UDP queries to the same upstream must reuse one pooled socket"
    );
}

#[tokio::test]
async fn dns_udp_pool_invalidation_on_egress_bump_and_config_reload() {
    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = udp_sock.local_addr().unwrap().port();
    let last_client_port = Arc::new(AtomicUsize::new(0));
    let last_port_srv = last_client_port.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            last_port_srv.store(peer.port() as usize, Ordering::SeqCst);
            let resp = make_a_response(&buf[..n], Ipv4Addr::new(192, 0, 2, 1), 60);
            let _ = udp_sock.send_to(&resp, peer).await;
        }
    });

    // 1. Direct UDP socket invalidation
    let direct_cfg = DnsConfig {
        enable: true,
        ipv6: false,
        nameserver: vec![format!("udp://127.0.0.1:{port}")],
        ..Default::default()
    };
    let direct_resolver = make_test_resolver(&direct_cfg, None);
    direct_resolver.resolve("gen1-a.inv.test").await.unwrap();
    let p1 = last_client_port.load(Ordering::SeqCst);
    direct_resolver.resolve("gen1-b.inv.test").await.unwrap();
    assert_eq!(last_client_port.load(Ordering::SeqCst), p1);

    fletch::dns::bump_egress_generation();
    direct_resolver.resolve("gen2.inv.test").await.unwrap();
    let p2 = last_client_port.load(Ordering::SeqCst);
    assert_ne!(
        p2, p1,
        "bump_egress_generation must force a fresh direct UDP socket"
    );

    direct_resolver.reload_from_config(&direct_cfg, &HashMap::new(), false);
    direct_resolver.resolve("gen3.inv.test").await.unwrap();
    let p3 = last_client_port.load(Ordering::SeqCst);
    assert_ne!(
        p3, p2,
        "reload_from_config must drain udp_pool and force a fresh direct UDP socket"
    );

    // 2. Detoured UDP relay invalidation
    let detour_cfg = DnsConfig {
        enable: true,
        ipv6: false,
        respect_rules: true,
        nameserver: vec!["udp://1.1.1.1:53".to_string()],
        ..Default::default()
    };
    let detour_resolver = make_test_resolver(&detour_cfg, None);
    let dialer = MockUdpDetourDialer::new(false);
    detour_resolver.set_detour_dialer(Arc::downgrade(&dialer) as Weak<dyn DnsDetourDialer>);

    detour_resolver.resolve("det1.inv.test").await.unwrap();
    assert_eq!(dialer.udp_dials.load(Ordering::SeqCst), 1);

    fletch::dns::bump_egress_generation();
    detour_resolver.resolve("det2.inv.test").await.unwrap();
    assert_eq!(
        dialer.udp_dials.load(Ordering::SeqCst),
        2,
        "bump_egress_generation must force a fresh detoured UDP relay"
    );

    detour_resolver.reload_from_config(&detour_cfg, &HashMap::new(), false);
    detour_resolver.resolve("det3.inv.test").await.unwrap();
    assert_eq!(
        dialer.udp_dials.load(Ordering::SeqCst),
        3,
        "reload_from_config must drain udp_pool and force a fresh detoured UDP relay"
    );
}

#[tokio::test]
async fn dns_udp_pool_evicts_broken_relay_and_recovers_on_single_redial() {
    let cfg = DnsConfig {
        enable: true,
        ipv6: false,
        respect_rules: true,
        nameserver: vec!["udp://1.1.1.1:53".to_string()],
        ..Default::default()
    };
    let resolver = make_test_resolver(&cfg, None);
    let dialer = MockUdpDetourDialer::new(false);
    resolver.set_detour_dialer(Arc::downgrade(&dialer) as Weak<dyn DnsDetourDialer>);

    // Initial query dials relay #1.
    let ips1 = resolver.resolve("q1.evict.test").await.unwrap();
    assert_eq!(ips1, vec![IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1))]);
    assert_eq!(dialer.udp_dials.load(Ordering::SeqCst), 1);

    // Case A: Pooled relay closes via recv error while idle -> next query re-dials once (#2).
    {
        let ctrl = dialer.last_controls.lock().clone().unwrap();
        ctrl.fail_recv.store(true, Ordering::Release);
        ctrl.close_notify.notify_waiters();
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    let ips2 = resolver.resolve("q2.evict.test").await.unwrap();
    assert_eq!(ips2, vec![IpAddr::V4(Ipv4Addr::new(10, 42, 0, 2))]);
    assert_eq!(
        dialer.udp_dials.load(Ordering::SeqCst),
        2,
        "closed pooled relay must be evicted and re-dialed once"
    );

    // Case B: Pooled relay errors on send_to during exchange -> evicted and retried once (#3).
    {
        let ctrl = dialer.last_controls.lock().clone().unwrap();
        ctrl.fail_send.store(true, Ordering::Release);
    }
    let ips3 = resolver.resolve("q3.evict.test").await.unwrap();
    assert_eq!(ips3, vec![IpAddr::V4(Ipv4Addr::new(10, 42, 0, 3))]);
    assert_eq!(
        dialer.udp_dials.load(Ordering::SeqCst),
        3,
        "errored pooled relay must be evicted and transparently retried once on a fresh dial"
    );
    assert_eq!(dialer.tcp_dials.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn dns_udp_pool_handles_oversized_queries_and_fallback_validation() {
    use hickory_proto::op::Query;
    use hickory_proto::rr::rdata::TXT;
    use hickory_proto::rr::{Name, RecordType as RT};

    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = udp_sock.local_addr().unwrap().port();
    let seen_max_len = Arc::new(AtomicUsize::new(0));
    let seen_max_len_srv = seen_max_len.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            seen_max_len_srv.fetch_max(n, Ordering::SeqCst);
            let req = Message::from_vec(&buf[..n]).unwrap();
            let q = req.queries()[0].clone();
            let qname = q.name().to_utf8();

            if qname.eq_ignore_ascii_case("fallback.") {
                // 1. Spoofed QNAME with valid TXID -> must be rejected by fallback validator.
                let mut bad_qname = Message::new();
                bad_qname
                    .set_id(req.id())
                    .set_message_type(MessageType::Response)
                    .set_op_code(OpCode::Query);
                let evil = Name::from_ascii("evil.").unwrap();
                bad_qname.add_query(Query::query(evil.clone(), RT::TXT));
                bad_qname.add_answer(Record::from_rdata(
                    evil,
                    60,
                    RData::TXT(TXT::new(vec!["spoofed-qname".into()])),
                ));
                let _ = udp_sock.send_to(&bad_qname.to_vec().unwrap(), peer).await;

                // 2. Spoofed QTYPE with valid TXID + QNAME -> must be rejected by fallback validator.
                let mut bad_qtype = Message::new();
                bad_qtype
                    .set_id(req.id())
                    .set_message_type(MessageType::Response)
                    .set_op_code(OpCode::Query);
                bad_qtype.add_query(Query::query(q.name().clone(), RT::A));
                let _ = udp_sock.send_to(&bad_qtype.to_vec().unwrap(), peer).await;

                // 3. Genuine TXT response -> must be accepted.
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            let mut resp = Message::new();
            resp.set_id(req.id())
                .set_message_type(MessageType::Response)
                .set_op_code(OpCode::Query)
                .set_recursion_desired(true)
                .set_recursion_available(true);
            resp.add_query(q.clone());
            resp.add_answer(Record::from_rdata(
                q.name().clone(),
                60,
                RData::TXT(TXT::new(vec![format!("len={n}")])),
            ));
            let _ = udp_sock.send_to(&resp.to_vec().unwrap(), peer).await;
        }
    });

    let cfg = DnsConfig {
        enable: true,
        ipv6: false,
        nameserver: vec![format!("udp://127.0.0.1:{port}")],
        ..Default::default()
    };
    let resolver = make_test_resolver(&cfg, None);

    // 1. Oversized (> 512 bytes) UDP query: TXT query with a large additional TXT record
    //    so wire length exceeds the 512-byte stack buffer and exercises heap fallback.
    let mut big_req = Message::new();
    big_req
        .set_id(0x4242)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true);
    let big_name = Name::from_ascii("oversized.udp.test.").unwrap();
    big_req.add_query(Query::query(big_name.clone(), RT::TXT));
    big_req.add_additional(Record::from_rdata(
        big_name,
        0,
        RData::TXT(TXT::new(vec![
            "A".repeat(200),
            "B".repeat(200),
            "C".repeat(160),
        ])),
    ));
    let big_wire = big_req.to_vec().unwrap();
    assert!(
        big_wire.len() > 512,
        "test query must exceed 512 bytes, got {}",
        big_wire.len()
    );

    let big_resp_wire = resolver.handle_dns_packet(&big_wire).await.unwrap();
    let big_resp = Message::from_vec(&big_resp_wire).unwrap();
    assert_eq!(big_resp.id(), 0x4242);
    assert_eq!(
        seen_max_len.load(Ordering::SeqCst),
        big_wire.len(),
        "oversized UDP query must be transmitted without truncation"
    );
    let txt_val = big_resp.answers()[0].data().unwrap().to_string();
    assert_eq!(txt_val, format!("len={}", big_wire.len()));

    // 2. Fallback validation query: QNAME uses a backward compression pointer to byte 11
    //    (0x00 root label in ARCOUNT), which causes parse_wire_req_head to return None
    //    while Message::from_vec parses "fallback." normally.
    let fallback_wire = vec![
        0x51, 0x52, // ID = 0x5152
        0x01, 0x00, // Flags: standard query, RD=1
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, // ANCOUNT = 0
        0x00, 0x00, // NSCOUNT = 0
        0x00, 0x00, // ARCOUNT = 0 (byte 11 == 0x00)
        0x08, b'f', b'a', b'l', b'l', b'b', b'a', b'c', b'k', 0xC0,
        0x0B, // "fallback." via pointer
        0x00, 0x10, // QTYPE = TXT (16)
        0x00, 0x01, // QCLASS = IN (1)
    ];
    let parsed_fallback = Message::from_vec(&fallback_wire).unwrap();
    assert_eq!(parsed_fallback.queries()[0].name().to_utf8(), "fallback.");

    let fb_resp_wire = resolver.handle_dns_packet(&fallback_wire).await.unwrap();
    let fb_resp = Message::from_vec(&fb_resp_wire).unwrap();
    assert_eq!(fb_resp.id(), 0x5152);
    assert_eq!(fb_resp.queries()[0].name().to_utf8(), "fallback.");
    assert_eq!(fb_resp.queries()[0].query_type(), RT::TXT);
    assert_eq!(
        fb_resp.answers()[0].data().unwrap().to_string(),
        format!("len={}", fallback_wire.len())
    );
}

#[tokio::test]
async fn dns_doq_wire_framing_zeroes_id_and_restores_orig_id() {
    use hickory_proto::op::Query;
    use hickory_proto::rr::rdata::TXT;
    use hickory_proto::rr::{Name, RecordType as RT};
    use quinn::{
        crypto::rustls::QuicServerConfig, Endpoint, EndpointConfig,
        ServerConfig as QuinnServerConfig,
    };

    fletch::init_crypto_provider();

    let captured_frames = Arc::new(parking_lot::Mutex::new(Vec::<Vec<u8>>::new()));
    let captured_srv = captured_frames.clone();
    let ck =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let cert = rustls::pki_types::CertificateDer::from(ck.cert.der().to_vec());
    let key = rustls::pki_types::PrivateKeyDer::try_from(ck.key_pair.serialize_der()).unwrap();
    let mut srv_tls = fletch::ring_server_config_builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    srv_tls.alpn_protocols = vec![b"doq".to_vec()];
    let qsrv =
        QuinnServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(srv_tls).unwrap()));
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let doq_addr = udp.local_addr().unwrap();
    let ep = Endpoint::new(
        EndpointConfig::default(),
        Some(qsrv),
        udp,
        quinn::default_runtime().unwrap(),
    )
    .unwrap();
    tokio::spawn(async move {
        while let Some(inc) = ep.accept().await {
            let cap = captured_srv.clone();
            tokio::spawn(async move {
                let Ok(conn) = inc.await else {
                    return;
                };
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let cap = cap.clone();
                    tokio::spawn(async move {
                        let Ok(raw_stream) = recv.read_to_end(65536).await else {
                            return;
                        };
                        cap.lock().push(raw_stream.clone());
                        if raw_stream.len() < 14 {
                            return;
                        }
                        let q = &raw_stream[2..];
                        let req = Message::from_vec(q).unwrap();
                        let q0 = req.queries()[0].clone();
                        let mut resp = Message::new();
                        resp.set_id(0)
                            .set_message_type(MessageType::Response)
                            .set_op_code(OpCode::Query)
                            .set_recursion_desired(true)
                            .set_recursion_available(true);
                        resp.add_query(q0.clone());
                        resp.add_answer(Record::from_rdata(
                            q0.name().clone(),
                            60,
                            RData::TXT(TXT::new(vec!["doq-ok".into()])),
                        ));
                        let resp_wire = resp.to_vec().unwrap();
                        let mut frame = Vec::with_capacity(2 + resp_wire.len());
                        frame.extend_from_slice(&(resp_wire.len() as u16).to_be_bytes());
                        frame.extend_from_slice(&resp_wire);
                        let _ = send.write_all(&frame).await;
                        let _ = send.finish();
                    });
                }
            });
        }
    });

    let cfg = DnsConfig {
        enable: true,
        ipv6: false,
        nameserver: vec![format!("quic://{doq_addr}#skip-cert-verify=true")],
        ..Default::default()
    };
    let resolver = make_test_resolver(&cfg, None);

    let mut req = Message::new();
    req.set_id(0xBEEF)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true);
    req.add_query(Query::query(
        Name::from_ascii("framing.doq.test.").unwrap(),
        RT::TXT,
    ));
    let req_wire = req.to_vec().unwrap();

    let resp_wire = resolver.handle_dns_packet(&req_wire).await.unwrap();
    let resp = Message::from_vec(&resp_wire).unwrap();
    assert_eq!(resp.id(), 0xBEEF, "DoQ response must restore original TXID");
    assert_eq!(resp.answers()[0].data().unwrap().to_string(), "doq-ok");

    let frames = captured_frames.lock();
    assert_eq!(frames.len(), 1);
    let raw = &frames[0];
    assert_eq!(raw.len(), 2 + req_wire.len());
    assert_eq!(
        u16::from_be_bytes([raw[0], raw[1]]) as usize,
        req_wire.len()
    );
    assert_eq!(&raw[2..4], &[0, 0], "RFC 9250 DoQ message ID must be 0");
    assert_eq!(
        &raw[4..],
        &req_wire[2..],
        "DoQ payload after zeroed ID must match original query bytes"
    );
}

// =========================================================================
// Stream-Framed UDP Parser Unit Tests & Counting-Stream Regression Tests
// =========================================================================

#[test]
fn udp_frame_parsers_partial_multiframe_invalid_and_oversized() {
    use bytes::{Buf, BytesMut};
    use fletch::common::udp_frame::{
        encode_anytls_uot_frame, encode_trojan_udp_frame, encode_vless_udp_frame,
        parse_anytls_uot_frame, parse_trojan_udp_frame, parse_vless_udp_frame, FrameParse,
    };

    let v4 = TargetAddr::Ip("1.2.3.4:5353".parse().unwrap());
    let v6 = TargetAddr::Ip("[2001:db8::1]:443".parse().unwrap());
    let dom = TargetAddr::Domain("udp.example.com".to_string(), 8080);

    // 1. Trojan: partial reads, multi-frame chunk, zero-length payload, invalid headers, oversized drop
    {
        let cases: Vec<(TargetAddr, &[u8])> = vec![
            (v4.clone(), b"trojan-v4"),
            (v6.clone(), b"trojan-v6-payload"),
            (dom.clone(), b""),
        ];
        let mut combined = BytesMut::new();
        for (addr, payload) in &cases {
            let mut one = BytesMut::new();
            encode_trojan_udp_frame(&mut one, addr, payload).unwrap();
            for cut in 0..one.len() {
                assert_eq!(
                    parse_trojan_udp_frame(&one[..cut]),
                    FrameParse::Incomplete,
                    "Trojan partial cut {cut}/{}",
                    one.len()
                );
            }
            match parse_trojan_udp_frame(&one) {
                FrameParse::Complete(f) => {
                    assert_eq!(f.addr.as_ref(), Some(addr));
                    assert_eq!(&one[f.payload_range.0..f.payload_range.1], *payload);
                    assert_eq!(f.total, one.len());
                }
                other => panic!("expected Complete Trojan frame, got {other:?}"),
            }
            combined.extend_from_slice(&one);
        }
        // Multi-frame chunk parsing
        for (addr, payload) in &cases {
            match parse_trojan_udp_frame(&combined) {
                FrameParse::Complete(f) => {
                    assert_eq!(f.addr.as_ref(), Some(addr));
                    assert_eq!(&combined[f.payload_range.0..f.payload_range.1], *payload);
                    combined.advance(f.total);
                }
                other => panic!("expected multi-frame Trojan Complete, got {other:?}"),
            }
        }
        assert!(combined.is_empty());
        assert_eq!(parse_trojan_udp_frame(&combined), FrameParse::Incomplete);

        // Invalid headers
        assert!(matches!(
            parse_trojan_udp_frame(&[0x05, 1, 2, 3, 4]),
            FrameParse::Malformed(_)
        ));
        assert!(matches!(
            parse_trojan_udp_frame(&[0x03, 0x00, 0x00, 0x50]),
            FrameParse::Malformed(_)
        ));
        assert!(matches!(
            parse_trojan_udp_frame(&[0x03, 0x02, b' ', b' ', 0x00, 0x50]),
            FrameParse::Malformed(_)
        ));
        assert!(matches!(
            parse_trojan_udp_frame(&[0x03, 0x02, 0xff, 0xfe, 0x00, 0x50]),
            FrameParse::Malformed(_)
        ));
        // Bad CRLF
        let mut bad_crlf = BytesMut::new();
        encode_trojan_udp_frame(&mut bad_crlf, &v4, b"abc").unwrap();
        bad_crlf[9] = 0x00;
        bad_crlf[10] = 0x00;
        assert!(matches!(
            parse_trojan_udp_frame(&bad_crlf),
            FrameParse::Malformed(_)
        ));

        // Oversized payload rejected without mutating buffer
        let mut dst = BytesMut::from(&b"keep"[..]);
        let oversized = vec![0xAAu8; u16::MAX as usize + 1];
        assert!(encode_trojan_udp_frame(&mut dst, &v4, &oversized).is_err());
        assert_eq!(&dst[..], b"keep");
    }

    // 2. VLESS standard UDP: partial reads, multi-frame chunk, zero-length payload, oversized drop
    {
        let payloads: &[&[u8]] = &[b"vless-one", b"", b"vless-three-payload"];
        let mut combined = BytesMut::new();
        for payload in payloads {
            let mut one = BytesMut::new();
            encode_vless_udp_frame(&mut one, payload).unwrap();
            for cut in 0..one.len() {
                assert_eq!(
                    parse_vless_udp_frame(&one[..cut]),
                    FrameParse::Incomplete,
                    "VLESS partial cut {cut}/{}",
                    one.len()
                );
            }
            match parse_vless_udp_frame(&one) {
                FrameParse::Complete(f) => {
                    assert_eq!(f.addr, None);
                    assert_eq!(&one[f.payload_range.0..f.payload_range.1], *payload);
                    assert_eq!(f.total, one.len());
                }
                other => panic!("expected Complete VLESS frame, got {other:?}"),
            }
            combined.extend_from_slice(&one);
        }
        for payload in payloads {
            match parse_vless_udp_frame(&combined) {
                FrameParse::Complete(f) => {
                    assert_eq!(&combined[f.payload_range.0..f.payload_range.1], *payload);
                    combined.advance(f.total);
                }
                other => panic!("expected multi-frame VLESS Complete, got {other:?}"),
            }
        }
        assert!(combined.is_empty());

        let mut dst = BytesMut::from(&b"keep"[..]);
        let oversized = vec![0xBBu8; u16::MAX as usize + 1];
        assert!(encode_vless_udp_frame(&mut dst, &oversized).is_err());
        assert_eq!(&dst[..], b"keep");
    }

    // 3. AnyTLS UoT: with_addr true & false, partial reads, multi-frame chunks, invalid headers, oversized drop
    {
        let cases: Vec<(TargetAddr, &[u8])> = vec![
            (v4.clone(), b"uot-v4"),
            (v6.clone(), b"uot-v6-data"),
            (dom.clone(), b"uot-dom"),
            (TargetAddr::Domain(String::new(), 53), b""),
        ];
        let mut combined = BytesMut::new();
        for (addr, payload) in &cases {
            let mut one = BytesMut::new();
            encode_anytls_uot_frame(&mut one, Some(addr), payload).unwrap();
            for cut in 0..one.len() {
                assert_eq!(
                    parse_anytls_uot_frame(&one[..cut], true),
                    FrameParse::Incomplete,
                    "UoT partial cut {cut}/{}",
                    one.len()
                );
            }
            match parse_anytls_uot_frame(&one, true) {
                FrameParse::Complete(f) => {
                    assert_eq!(f.addr.as_ref(), Some(addr));
                    assert_eq!(&one[f.payload_range.0..f.payload_range.1], *payload);
                    assert_eq!(f.total, one.len());
                }
                other => panic!("expected Complete UoT frame, got {other:?}"),
            }
            combined.extend_from_slice(&one);
        }
        for (addr, payload) in &cases {
            match parse_anytls_uot_frame(&combined, true) {
                FrameParse::Complete(f) => {
                    assert_eq!(f.addr.as_ref(), Some(addr));
                    assert_eq!(&combined[f.payload_range.0..f.payload_range.1], *payload);
                    combined.advance(f.total);
                }
                other => panic!("expected multi-frame UoT Complete, got {other:?}"),
            }
        }
        assert!(combined.is_empty());

        // Fixed/connect mode (with_addr = false)
        let mut fixed_buf = BytesMut::new();
        encode_anytls_uot_frame(&mut fixed_buf, None, b"connect-mode").unwrap();
        assert_eq!(
            parse_anytls_uot_frame(&fixed_buf[..1], false),
            FrameParse::Incomplete
        );
        match parse_anytls_uot_frame(&fixed_buf, false) {
            FrameParse::Complete(f) => {
                assert_eq!(f.addr, None);
                assert_eq!(
                    &fixed_buf[f.payload_range.0..f.payload_range.1],
                    b"connect-mode"
                );
            }
            other => panic!("expected Complete UoT connect frame, got {other:?}"),
        }

        // Invalid UoT headers
        assert!(matches!(
            parse_anytls_uot_frame(&[0x09, 1, 2, 3, 4], true),
            FrameParse::Malformed(_)
        ));
        assert!(matches!(
            parse_anytls_uot_frame(&[0x02, 0x02, 0xff, 0xfe, 0x00, 0x50], true),
            FrameParse::Malformed(_)
        ));

        // Oversized payload rejected without mutating buffer
        let mut dst = BytesMut::from(&b"keep"[..]);
        let oversized = vec![0xCCu8; u16::MAX as usize + 1];
        assert!(encode_anytls_uot_frame(&mut dst, Some(&v4), &oversized).is_err());
        assert_eq!(&dst[..], b"keep");
    }
}

#[tokio::test]
async fn udp_relays_counting_stream_burst_reads_flushes_and_errors() {
    use bytes::{Buf, BytesMut};
    use fletch::common::udp_frame::{
        encode_anytls_uot_frame, encode_trojan_udp_frame, encode_vless_udp_frame,
        parse_anytls_uot_frame, parse_trojan_udp_frame, parse_vless_udp_frame, FrameParse,
    };
    use fletch::proxy::outbound::{
        FramedStreamUdpRelay, PerTargetStreamUdpRelay, SubstreamDialer, UdpStreamCodec,
    };
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

    #[derive(Clone, Default)]
    struct IoCounts {
        reads: Arc<AtomicUsize>,
        writes: Arc<AtomicUsize>,
        flushes: Arc<AtomicUsize>,
    }

    impl IoCounts {
        fn reset(&self) {
            self.reads.store(0, Ordering::SeqCst);
            self.writes.store(0, Ordering::SeqCst);
            self.flushes.store(0, Ordering::SeqCst);
        }
    }

    struct CountingStream {
        inner: DuplexStream,
        counts: IoCounts,
    }

    impl CountingStream {
        fn pair(max_buf: usize) -> (Self, DuplexStream, IoCounts) {
            let (a, b) = tokio::io::duplex(max_buf);
            let counts = IoCounts::default();
            (
                Self {
                    inner: a,
                    counts: counts.clone(),
                },
                b,
                counts,
            )
        }
    }

    impl AsyncRead for CountingStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
            if matches!(poll, Poll::Ready(Ok(()))) && buf.filled().len() > before {
                self.counts.reads.fetch_add(1, Ordering::SeqCst);
            }
            poll
        }
    }

    impl AsyncWrite for CountingStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = poll {
                if n > 0 {
                    self.counts.writes.fetch_add(1, Ordering::SeqCst);
                }
            }
            poll
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let poll = Pin::new(&mut self.inner).poll_flush(cx);
            if matches!(poll, Poll::Ready(Ok(()))) {
                self.counts.flushes.fetch_add(1, Ordering::SeqCst);
            }
            poll
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    const BURST: usize = 16;
    let target = TargetAddr::Ip("127.0.0.1:9999".parse().unwrap());

    // 1. Client FramedStreamUdpRelay (Trojan & AnyTLS UoT)
    for (name, codec) in [
        ("Trojan", UdpStreamCodec::Trojan),
        ("AnyTlsUot", UdpStreamCodec::AnyTlsUot),
    ] {
        let (counted, mut peer, counts) = CountingStream::pair(128 * 1024);
        let relay = FramedStreamUdpRelay::spawn(Box::new(counted), codec);

        // Read burst: write 16 frames in one chunk on peer, verify < 16 reads
        let mut wire = BytesMut::new();
        for i in 0..BURST {
            let msg = format!("rx-{name}-{i:02}");
            match codec {
                UdpStreamCodec::Trojan => {
                    encode_trojan_udp_frame(&mut wire, &target, msg.as_bytes()).unwrap()
                }
                UdpStreamCodec::AnyTlsUot => {
                    encode_anytls_uot_frame(&mut wire, Some(&target), msg.as_bytes()).unwrap()
                }
            }
        }
        peer.write_all(&wire).await.unwrap();
        peer.flush().await.unwrap();

        let mut rbuf = [0u8; 256];
        for i in 0..BURST {
            let (n, src) = relay.recv_from(&mut rbuf).await.unwrap();
            assert_eq!(src, target);
            assert_eq!(&rbuf[..n], format!("rx-{name}-{i:02}").as_bytes());
        }
        let rd_cnt = counts.reads.load(Ordering::SeqCst);
        assert!(
            rd_cnt < BURST,
            "{name} client reader expected < {BURST} reads for {BURST}-packet burst, got {rd_cnt}"
        );

        // Write burst: enqueue 16 packets tightly, verify < 16 writes and < 16 flushes
        counts.reset();
        for i in 0..BURST {
            let msg = format!("tx-{name}-{i:02}");
            relay.send_to(msg.as_bytes(), &target).await.unwrap();
        }
        let mut peer_rx = BytesMut::with_capacity(8192);
        let mut got = 0usize;
        while got < BURST {
            loop {
                let parsed = match codec {
                    UdpStreamCodec::Trojan => parse_trojan_udp_frame(&peer_rx),
                    UdpStreamCodec::AnyTlsUot => parse_anytls_uot_frame(&peer_rx, true),
                };
                match parsed {
                    FrameParse::Complete(f) => {
                        assert_eq!(f.addr.as_ref(), Some(&target));
                        assert_eq!(
                            &peer_rx[f.payload_range.0..f.payload_range.1],
                            format!("tx-{name}-{got:02}").as_bytes()
                        );
                        peer_rx.advance(f.total);
                        got += 1;
                    }
                    FrameParse::Incomplete => break,
                    FrameParse::Malformed(e) => panic!("malformed {name} frame: {e}"),
                }
            }
            if got < BURST {
                let n = peer.read_buf(&mut peer_rx).await.unwrap();
                assert!(n > 0, "unexpected EOF on {name} peer");
            }
        }
        let wr_cnt = counts.writes.load(Ordering::SeqCst);
        let fl_cnt = counts.flushes.load(Ordering::SeqCst);
        assert!(
            wr_cnt < BURST && fl_cnt < BURST,
            "{name} client writer expected < {BURST} writes/flushes, got writes={wr_cnt}, flushes={fl_cnt}"
        );

        // Writer error surfacing: drop peer and verify subsequent send_to fails
        drop(peer);
        let mut saw_err = false;
        for _ in 0..16 {
            if relay.send_to(b"after-close", &target).await.is_err() {
                saw_err = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            saw_err,
            "{name} client writer error was not surfaced to send_to"
        );
    }

    // 2. Client PerTargetStreamUdpRelay with lp = true (VLESS standard UDP)
    {
        let (counted, mut peer, counts) = CountingStream::pair(128 * 1024);
        let redials = Arc::new(AtomicUsize::new(0));
        let redials_c = redials.clone();
        let dialer: SubstreamDialer<CountingStream> = Box::new(move |_| {
            redials_c.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                let (c, _p, _) = CountingStream::pair(64 * 1024);
                Ok(c)
            })
        });
        let relay = PerTargetStreamUdpRelay::new_with_initial(
            dialer,
            target.clone(),
            counted,
            true,
            u16::MAX as usize,
            "VLESS",
        );

        // 16-packet read burst
        let mut wire = BytesMut::new();
        for i in 0..BURST {
            encode_vless_udp_frame(&mut wire, format!("vless-rx-{i:02}").as_bytes()).unwrap();
        }
        peer.write_all(&wire).await.unwrap();
        peer.flush().await.unwrap();
        let mut rbuf = [0u8; 256];
        for i in 0..BURST {
            let (n, src) = relay.recv_from(&mut rbuf).await.unwrap();
            assert_eq!(src, target);
            assert_eq!(&rbuf[..n], format!("vless-rx-{i:02}").as_bytes());
        }
        let rd_cnt = counts.reads.load(Ordering::SeqCst);
        assert!(
            rd_cnt < BURST,
            "VLESS reader expected < {BURST} reads, got {rd_cnt}"
        );

        // 16-packet write burst
        counts.reset();
        for i in 0..BURST {
            relay
                .send_to(format!("vless-tx-{i:02}").as_bytes(), &target)
                .await
                .unwrap();
        }
        let mut peer_rx = BytesMut::with_capacity(8192);
        let mut got = 0usize;
        while got < BURST {
            loop {
                match parse_vless_udp_frame(&peer_rx) {
                    FrameParse::Complete(f) => {
                        assert_eq!(
                            &peer_rx[f.payload_range.0..f.payload_range.1],
                            format!("vless-tx-{got:02}").as_bytes()
                        );
                        peer_rx.advance(f.total);
                        got += 1;
                    }
                    FrameParse::Incomplete => break,
                    FrameParse::Malformed(e) => panic!("malformed VLESS frame: {e}"),
                }
            }
            if got < BURST {
                let n = peer.read_buf(&mut peer_rx).await.unwrap();
                assert!(n > 0);
            }
        }
        let wr_cnt = counts.writes.load(Ordering::SeqCst);
        let fl_cnt = counts.flushes.load(Ordering::SeqCst);
        assert!(
            wr_cnt < BURST && fl_cnt < BURST,
            "VLESS writer expected < {BURST} writes/flushes, got writes={wr_cnt}, flushes={fl_cnt}"
        );

        // Dead writer eviction: drop peer, wait briefly for reader EOF eviction, next send_to redials
        drop(peer);
        tokio::time::sleep(Duration::from_millis(20)).await;
        relay.send_to(b"after-evict", &target).await.unwrap();
        assert_eq!(
            redials.load(Ordering::SeqCst),
            1,
            "dead per-target writer should be evicted and redialed"
        );
    }

    // 3. Client PerTargetStreamUdpRelay with lp = false (VMess raw UDP boundary preservation)
    {
        let (counted, mut peer, counts) = CountingStream::pair(128 * 1024);
        let dialer: SubstreamDialer<CountingStream> =
            Box::new(|_| Box::pin(async { bail!("unexpected redial") }));
        let relay = PerTargetStreamUdpRelay::new_with_initial(
            dialer,
            target.clone(),
            counted,
            false,
            1400,
            "VMess",
        );

        for i in 0..BURST {
            relay.send_to(&[i as u8; 16], &target).await.unwrap();
        }
        let mut got = vec![0u8; BURST * 16];
        peer.read_exact(&mut got).await.unwrap();
        for i in 0..BURST {
            assert_eq!(&got[i * 16..(i + 1) * 16], &[i as u8; 16]);
        }
        let wr_cnt = counts.writes.load(Ordering::SeqCst);
        let fl_cnt = counts.flushes.load(Ordering::SeqCst);
        assert_eq!(
            wr_cnt, BURST,
            "VMess lp=false must preserve 1-to-1 write_all boundaries per datagram"
        );
        assert!(
            fl_cnt < BURST,
            "VMess lp=false should batch flushes across queued burst, got flushes={fl_cnt}"
        );
    }

    // 4. Server run_server_udp_stream over CountingStream (Trojan, VLESS std, AnyTLS UoT)
    #[cfg(feature = "server")]
    {
        use fletch::config::{parse_and_validate_yaml, ListenerConfig};
        use fletch::inbound::server::{run_server_udp_stream, ServerUdpStreamMode};
        let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_sock.local_addr().unwrap();
        let echo_cancel = CancellationToken::new();
        let echo_cancel_c = echo_cancel.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                tokio::select! {
                    biased;
                    _ = echo_cancel_c.cancelled() => break,
                    r = echo_sock.recv_from(&mut buf) => {
                        let Ok((n, peer)) = r else { break };
                        let _ = echo_sock.send_to(&buf[..n], peer).await;
                    }
                }
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let cfg =
            parse_and_validate_yaml("mode: rule\nlog-level: silent\nrules:\n  - MATCH,DIRECT\n")
                .unwrap();
        let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let lcfg: ListenerConfig = serde_yaml::from_str(
            "name: test-udp\ntype: trojan\nport: 0\nudp: true\nblock-private-egress: false\n",
        )
        .unwrap();
        let echo_target = TargetAddr::Ip(echo_addr);

        for (name, mode) in [
            ("Trojan", ServerUdpStreamMode::Trojan),
            (
                "VlessStd",
                ServerUdpStreamMode::VlessStd(echo_target.clone()),
            ),
            ("AnyTlsUot", ServerUdpStreamMode::AnyTlsUot(None)),
        ] {
            let (counted, mut cli, counts) = CountingStream::pair(128 * 1024);
            let cancel = CancellationToken::new();
            let srv_task = tokio::spawn(run_server_udp_stream(
                Box::new(counted),
                mode.clone(),
                "Test",
                "127.0.0.1:40000".parse().unwrap(),
                None,
                lcfg.clone(),
                tun.clone(),
                cancel.clone(),
            ));

            // Prime 1 packet so the UDP session is warm
            let mut prime = BytesMut::new();
            match &mode {
                ServerUdpStreamMode::Trojan => {
                    encode_trojan_udp_frame(&mut prime, &echo_target, b"prime").unwrap()
                }
                ServerUdpStreamMode::VlessStd(_) => {
                    encode_vless_udp_frame(&mut prime, b"prime").unwrap()
                }
                ServerUdpStreamMode::AnyTlsUot(_) => {
                    encode_anytls_uot_frame(&mut prime, Some(&echo_target), b"prime").unwrap()
                }
                ServerUdpStreamMode::VmessRaw(..) => unreachable!(),
            }
            cli.write_all(&prime).await.unwrap();
            cli.flush().await.unwrap();

            let mut cli_rx = BytesMut::with_capacity(8192);
            loop {
                let parsed = match &mode {
                    ServerUdpStreamMode::Trojan => parse_trojan_udp_frame(&cli_rx),
                    ServerUdpStreamMode::VlessStd(_) => parse_vless_udp_frame(&cli_rx),
                    ServerUdpStreamMode::AnyTlsUot(_) => parse_anytls_uot_frame(&cli_rx, true),
                    ServerUdpStreamMode::VmessRaw(..) => unreachable!(),
                };
                if let FrameParse::Complete(f) = parsed {
                    assert_eq!(&cli_rx[f.payload_range.0..f.payload_range.1], b"prime");
                    cli_rx.advance(f.total);
                    break;
                }
                let n = cli.read_buf(&mut cli_rx).await.unwrap();
                assert!(n > 0);
            }

            // Burst 16 packets in a single write to the server
            counts.reset();
            let mut burst = BytesMut::new();
            for i in 0..BURST {
                let msg = format!("srv-{name}-{i:02}");
                match &mode {
                    ServerUdpStreamMode::Trojan => {
                        encode_trojan_udp_frame(&mut burst, &echo_target, msg.as_bytes()).unwrap()
                    }
                    ServerUdpStreamMode::VlessStd(_) => {
                        encode_vless_udp_frame(&mut burst, msg.as_bytes()).unwrap()
                    }
                    ServerUdpStreamMode::AnyTlsUot(_) => {
                        encode_anytls_uot_frame(&mut burst, Some(&echo_target), msg.as_bytes())
                            .unwrap()
                    }
                    ServerUdpStreamMode::VmessRaw(..) => unreachable!(),
                }
            }
            cli.write_all(&burst).await.unwrap();
            cli.flush().await.unwrap();

            let mut got = 0usize;
            while got < BURST {
                loop {
                    let parsed = match &mode {
                        ServerUdpStreamMode::Trojan => parse_trojan_udp_frame(&cli_rx),
                        ServerUdpStreamMode::VlessStd(_) => parse_vless_udp_frame(&cli_rx),
                        ServerUdpStreamMode::AnyTlsUot(_) => parse_anytls_uot_frame(&cli_rx, true),
                        ServerUdpStreamMode::VmessRaw(..) => unreachable!(),
                    };
                    match parsed {
                        FrameParse::Complete(f) => {
                            assert_eq!(
                                &cli_rx[f.payload_range.0..f.payload_range.1],
                                format!("srv-{name}-{got:02}").as_bytes()
                            );
                            cli_rx.advance(f.total);
                            got += 1;
                        }
                        FrameParse::Incomplete => break,
                        FrameParse::Malformed(e) => panic!("malformed server reply {name}: {e}"),
                    }
                }
                if got < BURST {
                    let n = cli.read_buf(&mut cli_rx).await.unwrap();
                    assert!(n > 0, "unexpected EOF from server {name}");
                }
            }
            let srv_reads = counts.reads.load(Ordering::SeqCst);
            let srv_flushes = counts.flushes.load(Ordering::SeqCst);
            assert!(
                srv_reads < BURST,
                "{name} server expected < {BURST} reads for {BURST}-packet burst, got {srv_reads}"
            );
            assert!(
                srv_flushes < BURST,
                "{name} server expected < {BURST} flushes for {BURST}-packet burst, got {srv_flushes}"
            );

            cancel.cancel();
            drop(cli);
            let _ = srv_task.await;
        }
        echo_cancel.cancel();
    }
}

#[cfg(feature = "server")]
#[tokio::test]
async fn halo_parse_fast_stream_header_sync_tcp_with_leftovers() {
    use bytes::{BufMut, BytesMut};
    use fletch::inbound::server::halo::{parse_fast_stream_header, FastStreamHeader};
    use fletch::transport::halo::{FAST_STREAM_MAGIC, FRAME_OPEN_TCP, HINT_LOW_LATENCY};

    // IPv4 target + pipelined payload
    let target_ip = TargetAddr::Ip("198.51.100.7:443".parse().unwrap());
    let mut buf = BytesMut::new();
    buf.put_u8(FAST_STREAM_MAGIC);
    buf.put_u8(FRAME_OPEN_TCP);
    buf.put_u8(HINT_LOW_LATENCY);
    target_ip.write_socks5(&mut buf).unwrap();
    buf.extend_from_slice(b"pipelined-hello");

    let (hdr, rem, mut reader) = parse_fast_stream_header(buf, &b"stream-tail"[..])
        .await
        .unwrap();
    assert_eq!(
        hdr,
        FastStreamHeader::Tcp {
            hints: HINT_LOW_LATENCY,
            target: target_ip,
        }
    );
    assert_eq!(&rem[..], b"pipelined-hello");
    let mut tail = Vec::new();
    reader.read_to_end(&mut tail).await.unwrap();
    assert_eq!(tail, b"stream-tail");

    // Domain target + pipelined payload
    let target_dom = TargetAddr::Domain("example.com".to_string(), 8443);
    let mut buf = BytesMut::new();
    buf.put_u8(FAST_STREAM_MAGIC);
    buf.put_u8(FRAME_OPEN_TCP);
    buf.put_u8(0);
    target_dom.write_socks5(&mut buf).unwrap();
    buf.extend_from_slice(b"GET / HTTP/1.1\r\n");

    let (hdr, rem, _) = parse_fast_stream_header(buf, &b""[..]).await.unwrap();
    assert_eq!(
        hdr,
        FastStreamHeader::Tcp {
            hints: 0,
            target: target_dom,
        }
    );
    assert_eq!(&rem[..], b"GET / HTTP/1.1\r\n");
}

#[cfg(feature = "server")]
#[tokio::test]
async fn halo_parse_fast_stream_header_split_async_tcp_reads() {
    use bytes::{BufMut, BytesMut};
    use fletch::inbound::server::halo::{parse_fast_stream_header, FastStreamHeader};
    use fletch::transport::halo::{FAST_STREAM_MAGIC, FRAME_OPEN_TCP, HINT_LOW_LATENCY};

    let target = TargetAddr::Domain("api.example.org".to_string(), 443);
    let mut wire = BytesMut::new();
    wire.put_u8(FAST_STREAM_MAGIC);
    wire.put_u8(FRAME_OPEN_TCP);
    wire.put_u8(HINT_LOW_LATENCY);
    target.write_socks5(&mut wire).unwrap();
    wire.extend_from_slice(b"after-header-bytes");

    // Split at every boundary inside the header (1 byte = magic only, 2 bytes, 3 bytes, mid-domain)
    let hdr_len = wire.len() - b"after-header-bytes".len();
    for split_at in [1usize, 2, 3, 4, 6, hdr_len - 1] {
        let initial = BytesMut::from(&wire[..split_at]);
        let rest = wire[split_at..].to_vec();
        let (mut tx, rx) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            // Drip-feed in small chunks to exercise multi-read async fallback
            for chunk in rest.chunks(3) {
                tx.write_all(chunk).await.unwrap();
                tokio::task::yield_now().await;
            }
            tx.shutdown().await.unwrap();
        });

        let (hdr, rem, mut reader) = parse_fast_stream_header(initial, rx).await.unwrap();
        assert_eq!(
            hdr,
            FastStreamHeader::Tcp {
                hints: HINT_LOW_LATENCY,
                target: target.clone(),
            },
            "split_at={split_at}"
        );
        let mut combined = rem.to_vec();
        reader.read_to_end(&mut combined).await.unwrap();
        writer.await.unwrap();
        assert_eq!(combined, b"after-header-bytes", "split_at={split_at}");
    }
}

#[cfg(feature = "server")]
#[tokio::test]
async fn halo_parse_fast_stream_header_udp_and_unknown_frames() {
    use bytes::BytesMut;
    use fletch::inbound::server::halo::{parse_fast_stream_header, FastStreamHeader};
    use fletch::transport::halo::{FAST_STREAM_MAGIC, FRAME_OPEN_UDP};

    // Sync UDP with leftover bytes
    let buf = BytesMut::from(&[FAST_STREAM_MAGIC, FRAME_OPEN_UDP, 0xAA, 0xBB][..]);
    let (hdr, rem, _) = parse_fast_stream_header(buf, &b""[..]).await.unwrap();
    assert_eq!(hdr, FastStreamHeader::Udp);
    assert_eq!(&rem[..], &[0xAA, 0xBB]);

    // Async split UDP (only magic in initial buffer)
    let buf = BytesMut::from(&[FAST_STREAM_MAGIC][..]);
    let (hdr, rem, mut reader) = parse_fast_stream_header(buf, &[FRAME_OPEN_UDP, 0xCC][..])
        .await
        .unwrap();
    assert_eq!(hdr, FastStreamHeader::Udp);
    let mut combined = rem.to_vec();
    reader.read_to_end(&mut combined).await.unwrap();
    assert_eq!(combined, &[0xCC]);

    // Sync unknown frame with leftover bytes
    let buf = BytesMut::from(&[FAST_STREAM_MAGIC, 0x7F, 0x01, 0x02][..]);
    let (hdr, rem, _) = parse_fast_stream_header(buf, &b""[..]).await.unwrap();
    assert_eq!(hdr, FastStreamHeader::Unknown(0x7F));
    assert_eq!(&rem[..], &[0x01, 0x02]);

    // Async split unknown frame (only magic in initial buffer)
    let buf = BytesMut::from(&[FAST_STREAM_MAGIC][..]);
    let (hdr, rem, mut reader) = parse_fast_stream_header(buf, &[0x5A, 0x99][..])
        .await
        .unwrap();
    assert_eq!(hdr, FastStreamHeader::Unknown(0x5A));
    let mut combined = rem.to_vec();
    reader.read_to_end(&mut combined).await.unwrap();
    assert_eq!(combined, &[0x99]);
}

#[cfg(any(feature = "client", target_os = "linux"))]
mod udp_nat_table_tests {
    use fletch::common::{Metadata, Network, TargetAddr};
    use fletch::config::parse_and_validate_yaml;
    use fletch::inbound::{UdpNatBackend, UdpNatTable, MAX_UDP_NAT_SESSIONS};
    use fletch::tunnel::Tunnel;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    #[derive(Clone, Default)]
    struct DummyUdpNatBackend;

    impl UdpNatBackend for DummyUdpNatBackend {
        type SessionExtra = ();
        type DialContext = ();

        fn make_meta(&self, peer: SocketAddr, dst: SocketAddr) -> Metadata {
            Metadata::from_target(Network::Udp, "test", Some(peer), TargetAddr::Ip(dst))
        }

        fn prepare_dial(
            &self,
            _extra: &mut Self::SessionExtra,
            _dst: SocketAddr,
            _raw_packet: &[u8],
        ) -> Self::DialContext {
        }

        async fn send_reply(
            &self,
            _tun: &Tunnel,
            _from_sa: SocketAddr,
            _peer: SocketAddr,
            _payload: &[u8],
        ) -> bool {
            true
        }
    }

    fn peer_addr(idx: u32) -> SocketAddr {
        let port = 10_000 + (idx % 50_000) as u16;
        let octet3 = ((idx / 50_000) & 0xff) as u8;
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, octet3, 1)), port)
    }

    fn make_test_tunnel() -> (tempfile::TempDir, Arc<Tunnel>) {
        let tmp = tempfile::tempdir().unwrap();
        let cfg =
            parse_and_validate_yaml("mode: rule\nlog-level: silent\nrules:\n  - MATCH,DIRECT\n")
                .unwrap();
        let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
        (tmp, tun)
    }

    #[tokio::test]
    async fn udp_nat_table_capacity_evicts_stale_entries_over_15s() {
        let (_tmp, tun) = make_test_tunnel();
        // Pre-cancel so slow-path dial jobs are dropped immediately without opening sockets.
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut table = UdpNatTable::new(DummyUdpNatBackend, cancel);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);

        for i in 0..100u32 {
            table.dispatch_at(&tun, peer_addr(i), dst, b"hi", &[], 1_000);
        }
        // Boundary: at now=20_000, age=15_000 -> evicted; age=14_999 -> retained.
        table.dispatch_at(&tun, peer_addr(100), dst, b"hi", &[], 5_000);
        table.dispatch_at(&tun, peer_addr(101), dst, b"hi", &[], 5_001);
        for i in 102..(MAX_UDP_NAT_SESSIONS as u32) {
            table.dispatch_at(&tun, peer_addr(i), dst, b"hi", &[], 10_000);
        }
        assert_eq!(table.len(), MAX_UDP_NAT_SESSIONS);

        let newcomer = peer_addr(MAX_UDP_NAT_SESSIONS as u32);
        table.dispatch_at(&tun, newcomer, dst, b"hi", &[], 20_000);

        for i in 0..=100u32 {
            assert!(
                !table.contains_peer(&peer_addr(i)),
                "stale peer {i} (>= 15_000 ms old) must be evicted at capacity"
            );
        }
        assert!(
            table.contains_peer(&peer_addr(101)),
            "peer at 14_999 ms age must be retained"
        );
        assert!(table.contains_peer(&newcomer));
        assert_eq!(table.len(), MAX_UDP_NAT_SESSIONS - 101 + 1);
    }

    #[tokio::test]
    async fn udp_nat_table_capacity_evicts_oldest_by_min_by_key_when_all_fresh() {
        let (_tmp, tun) = make_test_tunnel();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut table = UdpNatTable::new(DummyUdpNatBackend, cancel);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);

        for i in 0..(MAX_UDP_NAT_SESSIONS as u32) {
            table.dispatch_at(&tun, peer_addr(i), dst, b"hi", &[], 10_000 + u64::from(i));
        }
        assert_eq!(table.len(), MAX_UDP_NAT_SESSIONS);

        // Refresh peer 0 so peer 1 (last_active_ms = 10_001) becomes the oldest entry.
        table.dispatch_at(&tun, peer_addr(0), dst, b"hi", &[], 14_500);

        let newcomer = peer_addr(MAX_UDP_NAT_SESSIONS as u32);
        table.dispatch_at(&tun, newcomer, dst, b"hi", &[], 15_000);

        assert_eq!(table.len(), MAX_UDP_NAT_SESSIONS);
        assert!(
            !table.contains_peer(&peer_addr(1)),
            "oldest fresh entry must be evicted via min_by_key"
        );
        assert!(
            table.contains_peer(&peer_addr(0)),
            "refreshed entry must not be evicted"
        );
        assert!(table.contains_peer(&peer_addr(2)));
        assert!(table.contains_peer(&newcomer));
    }

    #[tokio::test]
    async fn udp_nat_table_gc_60s_and_teardown() {
        let (_tmp, tun) = make_test_tunnel();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut table = UdpNatTable::new(DummyUdpNatBackend, cancel);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 53);

        table.dispatch_at(&tun, peer_addr(0), dst, b"hi", &[], 1_000);
        table.dispatch_at(&tun, peer_addr(1), dst, b"hi", &[], 40_000);
        table.dispatch_at(&tun, peer_addr(2), dst, b"hi", &[], 40_001);
        table.dispatch_at(&tun, peer_addr(3), dst, b"hi", &[], 90_000);
        assert_eq!(table.len(), 4);

        table.gc_at(100_000, 60_000);
        assert!(!table.contains_peer(&peer_addr(0)));
        assert!(
            !table.contains_peer(&peer_addr(1)),
            "entry at exact 60_000 ms age must be removed by gc"
        );
        assert!(
            table.contains_peer(&peer_addr(2)),
            "entry at 59_999 ms age must be retained by gc"
        );
        assert!(table.contains_peer(&peer_addr(3)));
        assert_eq!(table.len(), 2);

        table.teardown();
        assert!(table.is_empty());
        assert_eq!(table.len(), 0);
    }
}

#[tokio::test]
async fn halo_quic_pool_fast_lane_clean_dead_and_poisoned() {
    fletch::proxy::outbound::halo::verify_quic_pool_fast_lane_for_test().await;
}

#[tokio::test]
async fn halo_h2_pool_fast_lane_clean_dead_and_poisoned() {
    fletch::proxy::outbound::halo::verify_h2_pool_fast_lane_for_test().await;
}

#[test]
fn vless_xudp_frame_encoder_batch_and_truncation() {
    use bytes::{Buf, BytesMut};
    use fletch::common::udp_frame::encode_vless_xudp_frame;
    use fletch::common::TargetAddr;

    let addr1 = TargetAddr::Ip("127.0.0.1:5353".parse().unwrap());
    let addr2 = TargetAddr::Domain("example.com".to_string(), 8080);
    let gid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    let mut batch = BytesMut::new();
    encode_vless_xudp_frame(&mut batch, 1, 1, &addr1, Some(&gid), b"first-pkt").unwrap();
    let after_first = batch.len();
    encode_vless_xudp_frame(&mut batch, 7, 2, &addr2, None, b"second-pkt").unwrap();
    let after_second = batch.len();

    // Invalid addresses and oversized payloads must fail and truncate back to previous offset
    let bad_empty = TargetAddr::Domain("   ".to_string(), 53);
    assert!(encode_vless_xudp_frame(&mut batch, 1, 2, &bad_empty, None, b"bad").is_err());
    assert_eq!(batch.len(), after_second);

    let bad_long = TargetAddr::Domain("a".repeat(256), 53);
    assert!(encode_vless_xudp_frame(&mut batch, 1, 2, &bad_long, None, b"bad").is_err());
    assert_eq!(batch.len(), after_second);

    let oversize = vec![0xAAu8; u16::MAX as usize + 1];
    assert!(encode_vless_xudp_frame(&mut batch, 1, 2, &addr1, None, &oversize).is_err());
    assert_eq!(batch.len(), after_second);

    // Independently parse both frames from the batch buffer
    // Frame 1
    let ml1 = u16::from_be_bytes([batch[0], batch[1]]) as usize;
    assert_eq!(u16::from_be_bytes([batch[2], batch[3]]), 1); // sid
    assert_eq!(batch[4], 1); // status = New
    assert_eq!(batch[5], 1); // opt = Data
    assert_eq!(batch[6], 2); // net = UDP
    let (parsed_a1, consumed1) = TargetAddr::parse_vless_slice(&batch[7..2 + ml1]).unwrap();
    assert_eq!(parsed_a1, addr1);
    assert_eq!(&batch[7 + consumed1..2 + ml1], &gid);
    let pl1 = u16::from_be_bytes([batch[2 + ml1], batch[3 + ml1]]) as usize;
    assert_eq!(&batch[4 + ml1..4 + ml1 + pl1], b"first-pkt");
    assert_eq!(4 + ml1 + pl1, after_first);
    batch.advance(after_first);

    // Frame 2
    let ml2 = u16::from_be_bytes([batch[0], batch[1]]) as usize;
    assert_eq!(u16::from_be_bytes([batch[2], batch[3]]), 7); // sid
    assert_eq!(batch[4], 2); // status = Keep
    assert_eq!(batch[5], 1); // opt = Data
    assert_eq!(batch[6], 2); // net = UDP
    let (parsed_a2, consumed2) = TargetAddr::parse_vless_slice(&batch[7..2 + ml2]).unwrap();
    assert_eq!(parsed_a2, addr2);
    assert_eq!(7 + consumed2, 2 + ml2, "Keep frame must not include gid");
    let pl2 = u16::from_be_bytes([batch[2 + ml2], batch[3 + ml2]]) as usize;
    assert_eq!(&batch[4 + ml2..4 + ml2 + pl2], b"second-pkt");
    assert_eq!(4 + ml2 + pl2, batch.len());
}

#[tokio::test]
async fn vless_xudp_client_relay_batching_ordering_errors_and_drop() {
    use bytes::{Buf, BytesMut};
    use fletch::common::TargetAddr;
    use fletch::proxy::outbound::XudpStreamRelay;
    use fletch::proxy::PacketRelay;
    use std::collections::HashSet;
    use std::pin::Pin;
    use std::sync::atomic::AtomicBool;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf};

    #[derive(Clone, Default)]
    struct Counts {
        writes: Arc<AtomicUsize>,
        flushes: Arc<AtomicUsize>,
    }

    struct TrackedStream {
        inner: DuplexStream,
        counts: Counts,
        dropped: Arc<AtomicBool>,
    }

    impl Drop for TrackedStream {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    impl AsyncRead for TrackedStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for TrackedStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = poll {
                if n > 0 {
                    self.counts.writes.fetch_add(1, Ordering::SeqCst);
                }
            }
            poll
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let poll = Pin::new(&mut self.inner).poll_flush(cx);
            if matches!(poll, Poll::Ready(Ok(()))) {
                self.counts.flushes.fetch_add(1, Ordering::SeqCst);
            }
            poll
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    fn tracked_pair() -> (TrackedStream, DuplexStream, Counts, Arc<AtomicBool>) {
        let (a, b) = tokio::io::duplex(128 * 1024);
        let counts = Counts::default();
        let dropped = Arc::new(AtomicBool::new(false));
        (
            TrackedStream {
                inner: a,
                counts: counts.clone(),
                dropped: dropped.clone(),
            },
            b,
            counts,
            dropped,
        )
    }

    #[allow(clippy::type_complexity)]
    fn parse_next_xudp(
        buf: &mut BytesMut,
    ) -> Option<(u16, u8, TargetAddr, Option<[u8; 8]>, Vec<u8>)> {
        if buf.len() < 2 {
            return None;
        }
        let ml = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        if buf.len() < 4 + ml {
            return None;
        }
        let pl = u16::from_be_bytes([buf[2 + ml], buf[3 + ml]]) as usize;
        if buf.len() < 4 + ml + pl {
            return None;
        }
        let sid = u16::from_be_bytes([buf[2], buf[3]]);
        let status = buf[4];
        assert_eq!(buf[5], 1, "expected Opt Data");
        assert_eq!(buf[6], 2, "expected UDP network");
        let (addr, consumed) = TargetAddr::parse_vless_slice(&buf[7..2 + ml]).unwrap();
        let tail = &buf[7 + consumed..2 + ml];
        let gid = match tail.len() {
            0 => None,
            8 => Some(<[u8; 8]>::try_from(tail).unwrap()),
            n => panic!("unexpected XUDP metadata tail length {n}"),
        };
        let payload = buf[4 + ml..4 + ml + pl].to_vec();
        buf.advance(4 + ml + pl);
        Some((sid, status, addr, gid, payload))
    }

    const BURST: usize = 16;
    let target = TargetAddr::Ip("127.0.0.1:9999".parse().unwrap());

    // 1. Direct zero-spawn burst of 16 packets preserves strict status=1+gid on frame 0
    //    and status=2 without gid on frames 1..16, propagates write errors immediately,
    //    and drops the underlying stream synchronously on drop(relay).
    {
        let (stream, mut peer, counts, dropped) = tracked_pair();
        let relay = XudpStreamRelay::new(Box::new(stream), target.clone(), true);

        // Upfront validation: block_443, oversized payload, invalid domain
        assert!(relay
            .send_to(b"blocked", &TargetAddr::Ip("1.1.1.1:443".parse().unwrap()))
            .await
            .is_err());
        assert!(relay
            .send_to(&vec![0u8; u16::MAX as usize + 1], &target)
            .await
            .is_err());
        assert!(relay
            .send_to(b"bad-dom", &TargetAddr::Domain("".to_string(), 53))
            .await
            .is_err());
        assert_eq!(counts.writes.load(Ordering::SeqCst), 0);
        assert_eq!(counts.flushes.load(Ordering::SeqCst), 0);

        for i in 0..BURST {
            let msg = format!("burst-{i:02}");
            relay.send_to(msg.as_bytes(), &target).await.unwrap();
        }

        let mut peer_rx = BytesMut::with_capacity(8192);
        let mut decoded = Vec::with_capacity(BURST);
        while decoded.len() < BURST {
            while let Some(f) = parse_next_xudp(&mut peer_rx) {
                decoded.push(f);
            }
            if decoded.len() < BURST {
                let n = peer.read_buf(&mut peer_rx).await.unwrap();
                assert!(n > 0, "unexpected EOF on peer");
            }
        }

        for (i, (sid, status, addr, gid, payload)) in decoded.iter().enumerate() {
            assert_eq!(*sid, 1);
            assert_eq!(addr, &target);
            assert_eq!(payload, format!("burst-{i:02}").as_bytes());
            if i == 0 {
                assert_eq!(*status, 1, "first frame must have status 1 (New)");
                assert!(gid.is_some(), "first frame must carry 8-byte gid");
            } else {
                assert_eq!(*status, 2, "subsequent frame {i} must have status 2 (Keep)");
                assert!(gid.is_none(), "subsequent frame {i} must not carry gid");
            }
        }
        assert!(
            counts.writes.load(Ordering::SeqCst) >= BURST,
            "zero-spawn XUDP relay writes each frame directly"
        );
        assert_eq!(
            counts.flushes.load(Ordering::SeqCst),
            BURST,
            "zero-spawn XUDP relay flushes each send_to directly"
        );

        // Immediate write error propagation when peer closes
        drop(peer);
        assert!(
            relay.send_to(b"after-close", &target).await.is_err(),
            "write failure must propagate directly"
        );

        // Dropping relay releases the stream synchronously with zero background tasks
        drop(relay);
        assert!(
            dropped.load(Ordering::SeqCst),
            "dropping zero-spawn XudpStreamRelay must drop stream synchronously"
        );
    }

    // 2. Concurrent send_to callers preserve strict first-frame New+gid ordering
    //    and drop synchronously even while idle.
    {
        let (stream, mut peer, counts, dropped) = tracked_pair();
        let relay = Arc::new(XudpStreamRelay::new(
            Box::new(stream),
            target.clone(),
            false,
        ));

        let mut tasks = Vec::with_capacity(BURST);
        for i in 0..BURST {
            let r = relay.clone();
            let dst = TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], 10000 + i as u16)));
            tasks.push(tokio::spawn(async move {
                r.send_to(format!("conc-{i:02}").as_bytes(), &dst)
                    .await
                    .unwrap();
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }

        let mut peer_rx = BytesMut::with_capacity(8192);
        let mut decoded = Vec::with_capacity(BURST);
        while decoded.len() < BURST {
            while let Some(f) = parse_next_xudp(&mut peer_rx) {
                decoded.push(f);
            }
            if decoded.len() < BURST {
                let n = peer.read_buf(&mut peer_rx).await.unwrap();
                assert!(n > 0);
            }
        }

        let mut seen = HashSet::new();
        for (i, (sid, status, _addr, gid, payload)) in decoded.iter().enumerate() {
            assert_eq!(*sid, 1);
            if i == 0 {
                assert_eq!(*status, 1, "first concurrent wire frame must be New");
                assert!(gid.is_some(), "first concurrent wire frame must carry gid");
            } else {
                assert_eq!(*status, 2, "frame {i} must be Keep");
                assert!(gid.is_none(), "frame {i} must not carry gid");
            }
            seen.insert(String::from_utf8(payload.clone()).unwrap());
        }
        assert_eq!(seen.len(), BURST);
        assert_eq!(counts.flushes.load(Ordering::SeqCst), BURST);

        drop(relay);
        assert!(
            dropped.load(Ordering::SeqCst),
            "dropping idle zero-spawn XudpStreamRelay must drop stream synchronously"
        );
    }

    // 3. Cancel-safety mid-write: cancelling send_to while blocked on a small buffer preserves
    //    the partial frame and drains it cleanly before the next frame with zero corruption.
    {
        let (a, mut peer) = tokio::io::duplex(64);
        let relay = Arc::new(XudpStreamRelay::new(Box::new(a), target.clone(), false));
        let big_payload = vec![0xABu8; 256];
        let timed_out = tokio::time::timeout(
            Duration::from_millis(20),
            relay.send_to(&big_payload, &target),
        )
        .await;
        assert!(
            timed_out.is_err(),
            "256B frame must suspend on 64B duplex buffer so cancellation occurs mid-drain"
        );

        let reader = tokio::spawn(async move {
            let mut peer_rx = BytesMut::with_capacity(1024);
            let mut decoded = Vec::with_capacity(2);
            while decoded.len() < 2 {
                while let Some(f) = parse_next_xudp(&mut peer_rx) {
                    decoded.push(f);
                }
                if decoded.len() < 2 {
                    let n = peer.read_buf(&mut peer_rx).await.unwrap();
                    assert!(n > 0, "unexpected EOF while draining cancel-safe frames");
                }
            }
            decoded
        });

        relay.send_to(b"after-cancel", &target).await.unwrap();
        let decoded = tokio::time::timeout(Duration::from_secs(2), reader)
            .await
            .expect("peer drain timeout")
            .unwrap();
        assert_eq!(decoded[0].1, 1, "cancelled first frame must keep status=1");
        assert!(
            decoded[0].3.is_some(),
            "cancelled first frame must keep gid"
        );
        assert_eq!(decoded[0].4, big_payload);
        assert_eq!(decoded[1].1, 2, "follow-up frame must have status=2");
        assert!(decoded[1].3.is_none(), "follow-up frame must not carry gid");
        assert_eq!(decoded[1].4, b"after-cancel");
    }
}

#[cfg(feature = "server")]
#[tokio::test]
async fn vless_xudp_server_handle_batches_queued_replies() {
    use fletch::common::TargetAddr;
    use fletch::config::{parse_and_validate_yaml, ListenerConfig};
    use fletch::inbound::server::vless::handle_vless_xudp;
    use fletch::proxy::outbound::XudpStreamRelay;
    use fletch::proxy::PacketRelay;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::AtomicBool;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
    use tokio::sync::Notify;

    #[derive(Clone)]
    struct GatedCounts {
        writes: Arc<AtomicUsize>,
        flushes: Arc<AtomicUsize>,
        gate_open: Arc<AtomicBool>,
        gate_notify: Arc<Notify>,
    }

    impl GatedCounts {
        fn new() -> Self {
            Self {
                writes: Arc::new(AtomicUsize::new(0)),
                flushes: Arc::new(AtomicUsize::new(0)),
                gate_open: Arc::new(AtomicBool::new(true)),
                gate_notify: Arc::new(Notify::new()),
            }
        }
        fn reset(&self) {
            self.writes.store(0, Ordering::SeqCst);
            self.flushes.store(0, Ordering::SeqCst);
        }
        fn close_gate(&self) {
            self.gate_open.store(false, Ordering::SeqCst);
        }
        fn open_gate(&self) {
            self.gate_open.store(true, Ordering::SeqCst);
            self.gate_notify.notify_waiters();
        }
    }

    struct GatedCountingStream {
        inner: DuplexStream,
        state: GatedCounts,
        waker: Option<Pin<Box<tokio::sync::futures::OwnedNotified>>>,
    }

    impl AsyncRead for GatedCountingStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for GatedCountingStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if !self.state.gate_open.load(Ordering::SeqCst) {
                if self.waker.is_none() {
                    let n = self.state.gate_notify.clone();
                    self.waker = Some(Box::pin(n.notified_owned()));
                }
                if let Some(w) = self.waker.as_mut() {
                    let _ = w.as_mut().poll(cx);
                }
                if !self.state.gate_open.load(Ordering::SeqCst) {
                    return Poll::Pending;
                }
            }
            self.waker = None;
            let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = poll {
                if n > 0 {
                    self.state.writes.fetch_add(1, Ordering::SeqCst);
                }
            }
            poll
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let poll = Pin::new(&mut self.inner).poll_flush(cx);
            if matches!(poll, Poll::Ready(Ok(()))) {
                self.state.flushes.fetch_add(1, Ordering::SeqCst);
            }
            poll
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_sock.local_addr().unwrap();
    let echo_cancel = CancellationToken::new();
    let echo_cancel_c = echo_cancel.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                biased;
                _ = echo_cancel_c.cancelled() => break,
                r = echo_sock.recv_from(&mut buf) => {
                    let Ok((n, peer)) = r else { break };
                    let _ = echo_sock.send_to(&buf[..n], peer).await;
                }
            }
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml("mode: rule\nlog-level: silent\nrules:\n  - MATCH,DIRECT\n")
        .unwrap();
    let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
    let lcfg: ListenerConfig = serde_yaml::from_str(
        "name: test-xudp\ntype: vless\nport: 0\nudp: true\nblock-private-egress: false\n",
    )
    .unwrap();
    let target = TargetAddr::Ip(echo_addr);

    let (srv_duplex, cli_duplex) = tokio::io::duplex(128 * 1024);
    let srv_state = GatedCounts::new();
    let srv_stream = GatedCountingStream {
        inner: srv_duplex,
        state: srv_state.clone(),
        waker: None,
    };

    let cancel = CancellationToken::new();
    let srv_task = tokio::spawn(handle_vless_xudp(
        Box::new(srv_stream),
        "127.0.0.1:41000".parse().unwrap(),
        "test-user".to_string(),
        false,
        lcfg,
        tun,
        cancel.clone(),
    ));
    let client = XudpStreamRelay::new(Box::new(cli_duplex), target.clone(), false);

    // Prime the UDP session
    let mut rbuf = [0u8; 2048];
    client.send_to(b"prime", &target).await.unwrap();
    let (n, src) = client.recv_from(&mut rbuf).await.unwrap();
    assert_eq!(src, target);
    assert_eq!(&rbuf[..n], b"prime");

    // Queue 1 trigger packet while the server write gate is closed, then send a 16-packet
    // burst so all 16 replies accumulate in resp_rx before opening the gate.
    const BURST: usize = 16;
    srv_state.reset();
    srv_state.close_gate();
    client.send_to(b"gate-trigger", &target).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    for i in 0..BURST {
        client
            .send_to(format!("srv-xudp-{i:02}").as_bytes(), &target)
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    srv_state.open_gate();

    let (n, src) = client.recv_from(&mut rbuf).await.unwrap();
    assert_eq!(src, target);
    assert_eq!(&rbuf[..n], b"gate-trigger");

    for i in 0..BURST {
        let (n, src) = client.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(src, target);
        assert_eq!(&rbuf[..n], format!("srv-xudp-{i:02}").as_bytes());
    }

    // 1 write/flush for gate-trigger + 1 batched write/flush for all 16 queued replies = 2 total
    let srv_writes = srv_state.writes.load(Ordering::SeqCst);
    let srv_flushes = srv_state.flushes.load(Ordering::SeqCst);
    assert_eq!(
        srv_writes, 2,
        "expected 1 trigger write + 1 batched write for 16 queued replies, got {srv_writes}"
    );
    assert_eq!(
        srv_flushes, 2,
        "expected 1 trigger flush + 1 batched flush for 16 queued replies, got {srv_flushes}"
    );

    drop(client);
    cancel.cancel();
    echo_cancel.cancel();
    let _ = srv_task.await;
}

mod halo_config_validation_tests {
    use super::*;
    use fletch::proxy::outbound::halo::HaloOutbound;
    use fletch::proxy::outbound::validate_outbound_dry_run;
    use fletch::transport::halo::HaloTelemetry;

    fn make_halo_dns() -> (tempfile::TempDir, Arc<DnsResolver>) {
        let dir = tempfile::tempdir().unwrap();
        let geo = Arc::new(GeoDatabase::open(dir.path()));
        let dns = DnsResolver::new(&Default::default(), &Default::default(), geo, false);
        (dir, dns)
    }

    fn parse_halo_cfg(extra_yaml: &str) -> ProxyConfig {
        let yaml =
            format!("name: halo-test\ntype: halo\nserver: 127.0.0.1\nport: 443\n{extra_yaml}");
        serde_yaml::from_str(&yaml).expect("valid halo yaml")
    }

    fn find_pool_snapshot(name: &str) -> serde_json::Value {
        let pools = HaloTelemetry::global().pools_json();
        pools["pools"]
            .as_array()
            .expect("pools array")
            .iter()
            .find(|p| p["name"].as_str() == Some(name))
            .cloned()
            .unwrap_or_else(|| panic!("pool snapshot not found for '{name}'"))
    }

    fn assert_dry_and_build_err(dns: &Arc<DnsResolver>, extra_yaml: &str, expected: &str) {
        let cfg = parse_halo_cfg(extra_yaml);
        let dry_err = validate_outbound_dry_run(&cfg, false)
            .expect_err("dry-run should reject invalid halo config")
            .to_string();
        let build_err = HaloOutbound::from_config_with_concurrency(&cfg, dns.clone(), false)
            .err()
            .expect("constructor should reject invalid halo config")
            .to_string();
        assert_eq!(dry_err, expected);
        assert_eq!(build_err, expected);
    }

    #[test]
    fn halo_config_validation_parity_on_missing_or_blank_password() {
        let (_dir, dns) = make_halo_dns();
        for yaml in [
            "",
            "password: \"   \"\n",
            // Missing password must take precedence over invalid flow and network.
            "flow: bogus-flow\nnetwork: bogus-net\n",
        ] {
            assert_dry_and_build_err(&dns, yaml, "HALO 'halo-test' requires password");
        }
    }

    #[test]
    fn halo_config_validation_parity_on_invalid_flow_and_network() {
        let (_dir, dns) = make_halo_dns();

        // Invalid flow (also checks flow precedence over invalid network).
        for yaml in [
            "password: secret\nflow: invalid-flow\n",
            "password: secret\nflow: Invalid-Flow\nnetwork: invalid-net\n",
        ] {
            assert_dry_and_build_err(
                &dns,
                yaml,
                "HALO 'halo-test' unsupported flow 'invalid-flow'",
            );
        }

        // Invalid network with valid flow.
        assert_dry_and_build_err(
            &dns,
            "password: secret\nflow: halo-cdn\nnetwork: ws\n",
            "HALO 'halo-test' unsupported network 'ws'",
        );
    }

    #[test]
    fn halo_config_validation_parity_for_cdn_and_splice_configs() {
        let (_dir, dns) = make_halo_dns();
        let cases = [
            (
                "halo-cdn-default",
                "password: \"  secret  \"\nflow: halo-cdn\n",
                "halo-cdn",
                "h2",
            ),
            (
                "halo-cdn-auto",
                "password: secret\nflow: cdn\nnetwork: auto\n",
                "halo-cdn",
                "h2",
            ),
            (
                "halo-cdn-explicit-quic",
                "password: secret\nflow: halo-cdn\nnetwork: quic\n",
                "halo-cdn",
                "quic",
            ),
            (
                "halo-splice-default",
                "password: secret\nflow: halo-splice\n",
                "halo-splice",
                "auto",
            ),
            (
                "halo-splice-tcp",
                "password: secret\nflow: splice\nnetwork: tcp\n",
                "halo-splice",
                "tcp",
            ),
            (
                "halo-auto-h3",
                "password: secret\nnetwork: h3\n",
                "auto",
                "quic",
            ),
        ];

        for (name, extra, expected_flow, expected_carrier) in cases {
            let yaml = format!("name: {name}\ntype: halo\nserver: example.com\nport: 443\n{extra}");
            let cfg: ProxyConfig = serde_yaml::from_str(&yaml).expect("valid halo yaml");
            validate_outbound_dry_run(&cfg, false)
                .unwrap_or_else(|e| panic!("dry-run failed for {name}: {e}"));
            let outbound = HaloOutbound::from_config_with_concurrency(&cfg, dns.clone(), false)
                .unwrap_or_else(|e| panic!("constructor failed for {name}: {e}"));
            let snap = find_pool_snapshot(name);
            assert_eq!(
                snap["flow"].as_str(),
                Some(expected_flow),
                "flow for {name}"
            );
            assert_eq!(
                snap["carrier"].as_str(),
                Some(expected_carrier),
                "carrier for {name}"
            );
            drop(outbound);
        }
    }

    #[test]
    fn halo_config_validation_parity_for_custom_alpn_salamander_and_congestion() {
        let (_dir, dns) = make_halo_dns();
        let cases = [
            (
                "halo-custom-cubic",
                "password: secret\nsni: edge.example.com\nskip-cert-verify: true\nalpn:\n  - h3\n  - halo-v2\nobfs: salamander\nobfs-password: sal-secret\ncongestion-controller: CUBIC\n",
                "cubic",
            ),
            (
                "halo-custom-newreno",
                "password: secret\nalpn: []\ncongestion-controller: newreno\n",
                "newreno",
            ),
            (
                "halo-default-cc",
                "password: secret\n",
                "bbr",
            ),
        ];

        for (name, extra, expected_cc) in cases {
            let yaml = format!("name: {name}\ntype: halo\nserver: example.com\nport: 443\n{extra}");
            let cfg: ProxyConfig = serde_yaml::from_str(&yaml).expect("valid halo yaml");
            validate_outbound_dry_run(&cfg, true)
                .unwrap_or_else(|e| panic!("dry-run failed for {name}: {e}"));
            let outbound = HaloOutbound::from_config_with_concurrency(&cfg, dns.clone(), true)
                .unwrap_or_else(|e| panic!("constructor failed for {name}: {e}"));
            let snap = find_pool_snapshot(name);
            assert_eq!(
                snap["congestionController"].as_str(),
                Some(expected_cc),
                "congestionController for {name}"
            );
            drop(outbound);
        }
    }
}

// =========================================================================
// Windows 1 ms timer resolution guard
// =========================================================================

#[cfg(windows)]
#[tokio::test]
async fn high_res_timer_guard_shortens_sub_tick_tokio_sleeps() {
    let guard = fletch::common::HighResTimerGuard::acquire();
    if !guard.is_active() {
        eprintln!("skipping: FLETCH_HIGH_RES_TIMER opt-out or timeBeginPeriod unavailable");
        return;
    }
    let mut samples = Vec::with_capacity(21);
    for _ in 0..21 {
        let t = Instant::now();
        tokio::time::sleep(Duration::from_millis(1)).await;
        samples.push(t.elapsed());
    }
    samples.sort_unstable();
    let p50 = samples[samples.len() / 2];
    // Without the guard the default 15.625 ms tick rounds sleep(1ms) up to ~15.5 ms.
    assert!(
        p50 < Duration::from_millis(8),
        "sleep(1ms) p50 {p50:?} still quantized to the 15.6 ms system tick"
    );
    drop(guard);
}

/// Server-first protocols (SSH/SMTP banners) make the first-write lazy protocol header wait
/// on `ReadFlushTimer` (5 ms). Measures time-to-banner through a Trojan (plain TCP) outbound
/// with and without the 1 ms timer guard.
#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_first_lazy_header_flush_uses_high_res_timer() {
    async fn banner_p50(ob: &Arc<dyn OutboundHandler>, dst: SocketAddr) -> Duration {
        let mut samples = Vec::with_capacity(15);
        for _ in 0..15 {
            let meta = Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(dst));
            let t = Instant::now();
            let mut s = ob.dial_tcp(&meta).await.expect("dial").stream;
            let mut b = [0u8; 8];
            s.read_exact(&mut b).await.expect("banner");
            samples.push(t.elapsed());
            assert_eq!(&b, b"BANNER!\n");
        }
        samples.sort_unstable();
        samples[samples.len() / 2]
    }
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv = ln.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = ln.accept().await {
            tokio::spawn(async move {
                // sha224-hex(56) + CRLF + cmd + ATYP 0x01 + IPv4 + port + CRLF
                let mut hdr = [0u8; 56 + 2 + 1 + 1 + 4 + 2 + 2];
                if s.read_exact(&mut hdr).await.is_ok() {
                    let _ = s.write_all(b"BANNER!\n").await;
                    let mut sink = [0u8; 64];
                    let _ = s.read(&mut sink).await;
                }
            });
        }
    });
    let cfg: ProxyConfig = serde_yaml::from_str(&format!(
        "name: trojan-plain\ntype: trojan\nserver: 127.0.0.1\nport: {}\npassword: pw\ntls: false\n",
        srv.port()
    ))
    .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let dns = DnsResolver::new(&DnsConfig::default(), &HashMap::new(), geo, false);
    let ob = fletch::proxy::outbound::build_outbound(&cfg, dns, false).unwrap();
    let dst: SocketAddr = "127.0.0.1:22".parse().unwrap();
    let coarse = banner_p50(&ob, dst).await;
    let guard = fletch::common::HighResTimerGuard::acquire();
    if !guard.is_active() {
        return;
    }
    let fine = banner_p50(&ob, dst).await;
    eprintln!("server-first time-to-banner p50: default tick {coarse:?} -> 1 ms timer {fine:?}");
    assert!(
        fine < Duration::from_millis(12),
        "server-first banner p50 {fine:?} still quantized to the 15.6 ms tick"
    );
}

// =========================================================================
// DNS optimistic cache: prefetch + serve-stale with background refresh
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_optimistic_cache_prefetches_and_serves_stale_in_background() {
    async fn wait_hits(hits: &AtomicUsize, want: usize) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while hits.load(Ordering::SeqCst) < want && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            want,
            "background refresh count"
        );
        // The mock counts a query on receipt; let the delayed answer land in the cache.
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    let hits = Arc::new(AtomicUsize::new(0));
    let ip = Ipv4Addr::new(203, 0, 113, 7);
    let upstream_delay = Duration::from_millis(40);
    let up = spawn_udp_dns_server(ip, upstream_delay, hits.clone()).await;
    let cfg = DnsConfig {
        enable: true,
        nameserver: vec![format!("udp://{up}")],
        ..Default::default()
    };
    let r = make_test_resolver(&cfg, None);
    let want = vec![IpAddr::V4(ip)];

    let t = Instant::now();
    assert_eq!(r.resolve("opt.example").await.unwrap(), want);
    let cold = t.elapsed();
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Fresh hit far from expiry: no upstream traffic.
    let t = Instant::now();
    assert_eq!(r.resolve("opt.example").await.unwrap(), want);
    let fresh = t.elapsed();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Inside the last 10% of the 60 s TTL: answer from cache and prefetch once.
    r.debug_age_cache(Duration::from_secs(55));
    let t = Instant::now();
    assert_eq!(r.resolve("opt.example").await.unwrap(), want);
    let prefetch = t.elapsed();
    assert_eq!(r.resolve("opt.example").await.unwrap(), want);
    wait_hits(&hits, 2).await;

    // Expired but within the serve-stale window: instant stale answer + one refresh.
    r.debug_age_cache(Duration::from_secs(90));
    let t = Instant::now();
    assert_eq!(r.resolve("opt.example").await.unwrap(), want);
    let stale = t.elapsed();
    wait_hits(&hits, 3).await;

    // Wire path: a stale entry is answered with TTL 1 so clients re-ask after the refresh.
    r.debug_age_cache(Duration::from_secs(90));
    let mut q = Message::new();
    q.set_id(7)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true);
    q.add_query(hickory_proto::op::Query::query(
        hickory_proto::rr::Name::from_ascii("opt.example.").unwrap(),
        hickory_proto::rr::RecordType::A,
    ));
    let t = Instant::now();
    let resp =
        Message::from_vec(&r.handle_dns_packet(&q.to_vec().unwrap()).await.unwrap()).unwrap();
    let stale_wire = t.elapsed();
    assert_eq!(resp.answers().len(), 1);
    assert_eq!(resp.answers()[0].ttl(), 1);
    wait_hits(&hits, 4).await;

    // Beyond the serve-stale window the entry is gone and the lookup pays the upstream RTT.
    r.debug_age_cache(Duration::from_secs(60 + 301));
    let t = Instant::now();
    assert_eq!(r.resolve("opt.example").await.unwrap(), want);
    let expired_miss = t.elapsed();
    assert_eq!(hits.load(Ordering::SeqCst), 5);

    eprintln!(
        "[DNS optimistic cache] upstream delay {upstream_delay:?} | cold miss {cold:?} | fresh hit {fresh:?} | prefetch-window hit {prefetch:?} | stale hit {stale:?} | stale wire {stale_wire:?} | past-stale miss {expired_miss:?}"
    );
    for (label, d) in [
        ("prefetch-window hit", prefetch),
        ("stale hit", stale),
        ("stale wire", stale_wire),
    ] {
        assert!(d < Duration::from_millis(20), "{label} took {d:?}");
    }
    assert!(expired_miss >= upstream_delay);
}

// =========================================================================
// DNS HTTP/3 cooldown helper and cached resolution paths
// =========================================================================

#[test]
fn dns_h3_cooldown_generation_pruning_and_stale_gen_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let resolver = DnsResolver::new(&DnsConfig::default(), &HashMap::new(), geo, false);

    let gen1 = resolver.debug_current_doh_gen();
    resolver.debug_note_h3_slow_race("slow-a", gen1);
    resolver.debug_record_h3_failure("fail-a", gen1);
    assert!(resolver.debug_h3_in_cooldown("slow-a", gen1));
    assert!(resolver.debug_h3_in_cooldown("fail-a", gen1));
    assert_eq!(resolver.debug_h3_cooldown_snapshot().len(), 2);

    // Bump egress generation (changes gen.0 without clearing h3_cooldown directly).
    fletch::dns::bump_egress_generation();
    let gen2 = resolver.debug_current_doh_gen();
    assert_ne!(gen1, gen2);

    // Calls with stale generation are ignored and do not insert new entries.
    resolver.debug_note_h3_slow_race("ignored-slow", gen1);
    resolver.debug_record_h3_failure("ignored-fail", gen1);
    let snap = resolver.debug_h3_cooldown_snapshot();
    assert_eq!(snap.len(), 2);
    assert!(!snap.iter().any(|(k, ..)| k.starts_with("ignored-")));

    // Updating with the current generation prunes all stale-generation entries.
    resolver.debug_note_h3_slow_race("fresh-b", gen2);
    let snap = resolver.debug_h3_cooldown_snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].0, "fresh-b");
    assert_eq!(snap[0].1, 0);
    assert!(snap[0].2);
    assert!(resolver.debug_h3_in_cooldown("fresh-b", gen2));

    // Also verify stale-generation pruning via record_h3_failure.
    fletch::dns::bump_egress_generation();
    let gen3 = resolver.debug_current_doh_gen();
    resolver.debug_record_h3_failure("fresh-c", gen3);
    let snap = resolver.debug_h3_cooldown_snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].0, "fresh-c");
    assert_eq!(snap[0].1, 1);
    assert!(!snap[0].2);
}

#[test]
fn dns_h3_cooldown_doh_max_eviction_and_existing_key_update() {
    const DOH_MAX: usize = 32;

    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let resolver = DnsResolver::new(&DnsConfig::default(), &HashMap::new(), geo, false);
    let gen = resolver.debug_current_doh_gen();

    // Fill to DOH_MAX with active failure cooldowns (30s each).
    for i in 0..DOH_MAX {
        resolver.debug_record_h3_failure(&format!("k-{i:02}"), gen);
    }
    assert_eq!(resolver.debug_h3_cooldown_snapshot().len(), DOH_MAX);

    // Updating an existing key at capacity must NOT evict any entries.
    resolver.debug_backdate_h3_cooldown("k-05", Duration::from_secs(35));
    assert!(!resolver.debug_h3_in_cooldown("k-05", gen));
    resolver.debug_note_h3_slow_race("k-05", gen);
    let snap = resolver.debug_h3_cooldown_snapshot();
    assert_eq!(snap.len(), DOH_MAX);
    let k05 = snap.iter().find(|(k, ..)| k == "k-05").unwrap();
    assert_eq!(k05.1, 1);
    assert!(k05.2);

    // Inserting a new key at capacity first prunes expired entries before evicting active ones.
    resolver.debug_backdate_h3_cooldown("k-03", Duration::from_secs(35));
    resolver.debug_backdate_h3_cooldown("k-04", Duration::from_secs(35));
    resolver.debug_note_h3_slow_race("new-after-expired", gen);
    let snap = resolver.debug_h3_cooldown_snapshot();
    assert_eq!(snap.len(), DOH_MAX - 1);
    assert!(!snap.iter().any(|(k, ..)| k == "k-03" || k == "k-04"));
    assert!(snap.iter().any(|(k, ..)| k == "new-after-expired"));

    // Refill back to DOH_MAX with all entries active.
    resolver.debug_record_h3_failure("refill", gen);
    assert_eq!(resolver.debug_h3_cooldown_snapshot().len(), DOH_MAX);

    // Make k-07 have the earliest (but still active) until timestamp, and make sure k-05 and
    // new-after-expired (which had 2s probe windows) are not earlier by converting them to
    // 30s failure cooldowns first.
    resolver.debug_record_h3_failure("k-05", gen);
    resolver.debug_record_h3_failure("new-after-expired", gen);
    resolver.debug_backdate_h3_cooldown("k-07", Duration::from_secs(20));
    assert!(resolver.debug_h3_in_cooldown("k-07", gen));

    // Inserting a new key when all DOH_MAX entries are active evicts the earliest-until entry (k-07).
    resolver.debug_record_h3_failure("evictor-fail", gen);
    let snap = resolver.debug_h3_cooldown_snapshot();
    assert_eq!(snap.len(), DOH_MAX);
    assert!(!snap.iter().any(|(k, ..)| k == "k-07"));
    assert!(snap.iter().any(|(k, ..)| k == "evictor-fail"));
}

#[test]
fn dns_h3_cooldown_probing_and_failure_backoff_transitions() {
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let resolver = DnsResolver::new(&DnsConfig::default(), &HashMap::new(), geo, false);
    let gen = resolver.debug_current_doh_gen();

    let entry_of = |key: &str| {
        resolver
            .debug_h3_cooldown_snapshot()
            .into_iter()
            .find(|(k, ..)| k == key)
            .unwrap()
    };

    // Slow race on fresh key creates a probing entry with fails=0 and ~2s window.
    resolver.debug_note_h3_slow_race("ep", gen);
    let (_, fails, probing, rem) = entry_of("ep");
    assert_eq!(fails, 0);
    assert!(probing);
    assert!(rem > Duration::ZERO && rem <= Duration::from_secs(2));

    // Another slow race while still within cooldown is a no-op.
    resolver.debug_backdate_h3_cooldown("ep", Duration::from_millis(800));
    let before = entry_of("ep").3;
    resolver.debug_note_h3_slow_race("ep", gen);
    let after = entry_of("ep").3;
    assert!(after <= before);

    // Failure while probing MUST NOT return early: clears probing, increments fails to 1, sets 30s.
    resolver.debug_record_h3_failure("ep", gen);
    let (_, fails, probing, rem) = entry_of("ep");
    assert_eq!(fails, 1);
    assert!(!probing);
    assert!(rem > Duration::from_secs(25) && rem <= Duration::from_secs(30));

    // Repeated failure while active and not probing is a no-op (fails stays 1).
    resolver.debug_record_h3_failure("ep", gen);
    let (_, fails, probing, _) = entry_of("ep");
    assert_eq!(fails, 1);
    assert!(!probing);

    // Once expired, slow race sets probing=true while preserving fails=1.
    resolver.debug_backdate_h3_cooldown("ep", Duration::from_secs(35));
    resolver.debug_note_h3_slow_race("ep", gen);
    let (_, fails, probing, rem) = entry_of("ep");
    assert_eq!(fails, 1);
    assert!(probing);
    assert!(rem > Duration::ZERO && rem <= Duration::from_secs(2));

    // Failure during that probe advances fails to 2 and doubles backoff to 60s.
    resolver.debug_record_h3_failure("ep", gen);
    let (_, fails, probing, rem) = entry_of("ep");
    assert_eq!(fails, 2);
    assert!(!probing);
    assert!(rem > Duration::from_secs(55) && rem <= Duration::from_secs(60));
}

#[test]
fn dns_try_resolve_cached_and_direct_cached_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let mut hosts = HashMap::new();
    hosts.insert(
        "hosts.example.test".to_string(),
        StringOrVec::One("10.1.2.3".to_string()),
    );
    let resolver = DnsResolver::new(&DnsConfig::default(), &hosts, geo, false);

    // IP literals (IPv4, trailing dot, bracketed IPv6) resolve on both paths without cache entries.
    let v4: IpAddr = "192.0.2.10".parse().unwrap();
    let v6: IpAddr = "2001:db8::1".parse().unwrap();
    assert_eq!(resolver.try_resolve_cached("192.0.2.10"), Some(vec![v4]));
    assert_eq!(
        resolver.try_resolve_direct_cached("192.0.2.10."),
        Some(vec![v4])
    );
    assert_eq!(resolver.try_resolve_cached("[2001:db8::1]"), Some(vec![v6]));
    assert_eq!(
        resolver.try_resolve_direct_cached("[2001:db8::1]"),
        Some(vec![v6])
    );

    // Empty and dot-only hostnames return None on both paths.
    for empty in ["", ".", "..."] {
        assert_eq!(resolver.try_resolve_cached(empty), None);
        assert_eq!(resolver.try_resolve_direct_cached(empty), None);
    }

    // Hosts entries resolve on both paths with case and trailing-dot normalization.
    let host_ip: IpAddr = "10.1.2.3".parse().unwrap();
    assert_eq!(
        resolver.try_resolve_cached("HOSTS.EXAMPLE.TEST."),
        Some(vec![host_ip])
    );
    assert_eq!(
        resolver.try_resolve_direct_cached("HOSTS.EXAMPLE.TEST."),
        Some(vec![host_ip])
    );

    // Standard and direct cache keys are isolated from each other.
    let std_ip: IpAddr = "198.51.100.1".parse().unwrap();
    let dir_ip: IpAddr = "198.51.100.2".parse().unwrap();
    resolver.debug_put_cached("std.example.test", vec![std_ip], 120);
    resolver.debug_put_cached("direct:dir.example.test", vec![dir_ip], 120);

    assert_eq!(
        resolver.try_resolve_cached("STD.EXAMPLE.TEST."),
        Some(vec![std_ip])
    );
    assert_eq!(resolver.try_resolve_direct_cached("std.example.test"), None);

    assert_eq!(
        resolver.try_resolve_direct_cached("DIR.EXAMPLE.TEST."),
        Some(vec![dir_ip])
    );
    assert_eq!(resolver.try_resolve_cached("dir.example.test"), None);

    // Negative / empty IP list cache entries return None on both paths.
    resolver.debug_put_cached("neg.example.test", vec![], 30);
    resolver.debug_put_cached("direct:neg.example.test", vec![], 30);
    assert_eq!(resolver.try_resolve_cached("neg.example.test"), None);
    assert_eq!(resolver.try_resolve_direct_cached("neg.example.test"), None);

    // Flushing cache invalidates both standard and direct cached entries.
    resolver.flush_cache();
    assert_eq!(resolver.try_resolve_cached("std.example.test"), None);
    assert_eq!(resolver.try_resolve_direct_cached("dir.example.test"), None);
}

#[tokio::test]
async fn relay_candidate_retry_feedback_empty_err_and_chain_dedup() {
    use fletch::proxy::group::DynamicProviderLookup;
    use fletch::proxy::{DialedTcp, DialedUdp, OutboundHandler};
    use fletch::rules::RuleSetLookup;
    use fletch::tunnel::Tunnel;

    struct NoopRuleSet;
    impl RuleSetLookup for NoopRuleSet {
        fn matches_rule_set(&self, _name: &str, _meta: &Metadata) -> bool {
            false
        }
        fn needs_ip_resolution(&self, _name: &str) -> bool {
            false
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct FeedbackEntry {
        tag: String,
        ok: bool,
        has_err: bool,
    }

    #[derive(Clone)]
    enum CandBehavior {
        FailDial(String),
        CloseImmediately,
        Socks5Ok,
        DuplexOk,
    }

    struct MockCandidate {
        name: String,
        behavior: CandBehavior,
        chain: Vec<String>,
        hits: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl OutboundHandler for MockCandidate {
        fn name(&self) -> &str {
            &self.name
        }
        fn proto_type(&self) -> &str {
            "MockCand"
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(&self, _meta: &Metadata) -> anyhow::Result<DialedTcp> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            match &self.behavior {
                CandBehavior::FailDial(msg) => bail!("{msg}"),
                CandBehavior::CloseImmediately => {
                    let (client, server) = tokio::io::duplex(64);
                    drop(server);
                    Ok(DialedTcp {
                        stream: Box::new(client),
                        chain: self.chain.clone(),
                        needs_handshake_on_first_write: false,
                    })
                }
                CandBehavior::Socks5Ok => {
                    let (client, mut server) = tokio::io::duplex(256);
                    tokio::spawn(async move {
                        let mut greet = [0u8; 3];
                        if server.read_exact(&mut greet).await.is_err() {
                            return;
                        }
                        if server.write_all(&[0x05, 0x00]).await.is_err() {
                            return;
                        }
                        let mut hdr = [0u8; 4];
                        if server.read_exact(&mut hdr).await.is_err() {
                            return;
                        }
                        let rem = match hdr[3] {
                            0x01 => 4 + 2,
                            0x04 => 16 + 2,
                            0x03 => {
                                let mut len = [0u8; 1];
                                if server.read_exact(&mut len).await.is_err() {
                                    return;
                                }
                                len[0] as usize + 2
                            }
                            _ => return,
                        };
                        let mut addr_buf = vec![0u8; rem];
                        if server.read_exact(&mut addr_buf).await.is_err() {
                            return;
                        }
                        let _ = server
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .await;
                        let _ = server.flush().await;
                        // Keep stream alive briefly while caller inspects DialedTcp
                        let mut drain = [0u8; 16];
                        let _ = server.read(&mut drain).await;
                    });
                    Ok(DialedTcp {
                        stream: Box::new(client),
                        chain: self.chain.clone(),
                        needs_handshake_on_first_write: false,
                    })
                }
                CandBehavior::DuplexOk => {
                    let (client, mut server) = tokio::io::duplex(64);
                    tokio::spawn(async move {
                        let _ = server.write_all(b"OK").await;
                        let _ = server.flush().await;
                    });
                    Ok(DialedTcp {
                        stream: Box::new(client),
                        chain: self.chain.clone(),
                        needs_handshake_on_first_write: false,
                    })
                }
            }
        }
        async fn dial_udp(&self, _meta: &Metadata) -> anyhow::Result<DialedUdp> {
            bail!("udp unsupported")
        }
    }

    struct MockEntryGroup {
        name: String,
        candidates: RwLock<Vec<Arc<dyn OutboundHandler>>>,
        feedback: RwLock<Vec<FeedbackEntry>>,
    }

    impl MockEntryGroup {
        fn new(name: &str) -> Self {
            Self {
                name: name.into(),
                candidates: RwLock::new(Vec::new()),
                feedback: RwLock::new(Vec::new()),
            }
        }
        fn set_candidates(&self, cands: Vec<Arc<dyn OutboundHandler>>) {
            *self.candidates.write() = cands;
        }
        fn take_feedback(&self) -> Vec<FeedbackEntry> {
            std::mem::take(&mut *self.feedback.write())
        }
    }

    #[async_trait]
    impl OutboundHandler for MockEntryGroup {
        fn name(&self) -> &str {
            &self.name
        }
        fn proto_type(&self) -> &str {
            "Smart"
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(&self, _meta: &Metadata) -> anyhow::Result<DialedTcp> {
            bail!("direct dial_tcp should not be called when relay_candidates is Some")
        }
        async fn dial_udp(&self, _meta: &Metadata) -> anyhow::Result<DialedUdp> {
            bail!("udp unsupported")
        }
        fn relay_candidates(&self, _m: &Metadata) -> Option<Vec<Arc<dyn OutboundHandler>>> {
            Some(self.candidates.read().clone())
        }
        fn record_relay_feedback(
            &self,
            _m: &Metadata,
            tag: &str,
            ok: bool,
            _el: Duration,
            err: Option<&anyhow::Error>,
        ) {
            self.feedback.write().push(FeedbackEntry {
                tag: tag.into(),
                ok,
                has_err: err.is_some(),
            });
        }
    }

    struct MockRelayExit {
        name: String,
    }

    #[async_trait]
    impl OutboundHandler for MockRelayExit {
        fn name(&self) -> &str {
            &self.name
        }
        fn proto_type(&self) -> &str {
            "MockExit"
        }
        fn support_udp(&self) -> bool {
            false
        }
        fn relay_endpoint(&self, _m: &Metadata) -> Option<(String, u16)> {
            Some(("127.0.0.1".into(), 1080))
        }
        async fn dial_tcp(&self, _meta: &Metadata) -> anyhow::Result<DialedTcp> {
            bail!("mock exit only supports dial_tcp_over")
        }
        async fn dial_tcp_over(
            &self,
            mut stream: BoxedStream,
            _meta: &Metadata,
        ) -> anyhow::Result<DialedTcp> {
            let mut buf = [0u8; 2];
            stream
                .read_exact(&mut buf)
                .await
                .map_err(|e| anyhow::anyhow!("continuation handshake failed: {e}"))?;
            Ok(DialedTcp::simple(stream, &self.name))
        }
        async fn dial_udp(&self, _meta: &Metadata) -> anyhow::Result<DialedUdp> {
            bail!("udp unsupported")
        }
    }

    struct StaticProv {
        relay: Vec<Arc<dyn OutboundHandler>>,
        all: Vec<Arc<dyn OutboundHandler>>,
    }
    impl DynamicProviderLookup for StaticProv {
        fn provider_proxies(&self, name: &str) -> Vec<Arc<dyn OutboundHandler>> {
            if name == "relay-p" {
                self.relay.clone()
            } else {
                self.all.clone()
            }
        }
        fn all_provider_proxies(&self) -> Vec<Arc<dyn OutboundHandler>> {
            self.all.clone()
        }
    }

    let mk_cand = |name: &str, behavior: CandBehavior, chain: Vec<&str>| {
        let hits = Arc::new(AtomicUsize::new(0));
        let cand: Arc<dyn OutboundHandler> = Arc::new(MockCandidate {
            name: name.into(),
            behavior,
            chain: chain.into_iter().map(String::from).collect(),
            hits: hits.clone(),
        });
        (cand, hits)
    };

    let relay_entry = Arc::new(MockEntryGroup::new("Mock-Relay-Entry"));
    let relay_exit = Arc::new(MockRelayExit {
        name: "Mock-Relay-Exit".into(),
    });
    let dialer_entry = Arc::new(MockEntryGroup::new("Mock-Dialer-Entry"));

    let yaml = r#"
mode: rule
log-level: silent
proxy-providers:
  relay-p:
    type: file
    path: ./relay-p.yaml
  dialer-p:
    type: file
    path: ./dialer-p.yaml
proxies:
  - { name: Exit-Via-Dialer, type: socks5, server: 127.0.0.1, port: 1080, dialer-proxy: Mock-Dialer-Entry }
proxy-groups:
  - name: Relay-Test
    type: relay
    use: [relay-p]
rules:
  - MATCH,DIRECT
"#;
    let tmp = tempfile::tempdir().unwrap();
    let cfg: RawConfig = serde_yaml::from_str(yaml).unwrap();
    let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
    tun.set_providers(
        Arc::new(StaticProv {
            relay: vec![relay_entry.clone(), relay_exit.clone()],
            all: vec![
                relay_entry.clone(),
                relay_exit.clone(),
                dialer_entry.clone(),
            ],
        }),
        Arc::new(NoopRuleSet),
    );

    let meta = Metadata::from_target(
        Network::Tcp,
        "test",
        None,
        TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80)),
    );
    let relay_ob = tun.get_proxy("Relay-Test").unwrap();
    let dialer_ob = tun.get_proxy("Exit-Via-Dialer").unwrap();

    // 1) Empty candidates: exact fallback error formatting for both relay and dialer-proxy.
    relay_entry.set_candidates(vec![]);
    let err = match relay_ob.dial_tcp(&meta).await {
        Ok(_) => panic!("expected empty-candidate error for relay"),
        Err(e) => e,
    };
    assert_eq!(
        err.to_string(),
        "all relay candidates failed on 'Mock-Relay-Entry' in relay 'Relay-Test'"
    );
    assert!(relay_entry.take_feedback().is_empty());

    dialer_entry.set_candidates(vec![]);
    let err = match dialer_ob.dial_tcp(&meta).await {
        Ok(_) => panic!("expected empty-candidate error for dialer-proxy"),
        Err(e) => e,
    };
    assert_eq!(
        err.to_string(),
        "all dialer-proxy 'Mock-Dialer-Entry' candidates failed for 'Exit-Via-Dialer'"
    );
    assert!(dialer_entry.take_feedback().is_empty());

    // 2) Retry across hop dial failure + continuation failure + success on 3rd candidate,
    //    verifying feedback order and chain attribution when hop name is absent at tail.
    let (r1, r1_hits) = mk_cand(
        "R1",
        CandBehavior::FailDial("r1 dial err".into()),
        vec!["R1"],
    );
    let (r2, r2_hits) = mk_cand("R2", CandBehavior::CloseImmediately, vec!["R2"]);
    let (r3, r3_hits) = mk_cand("R3", CandBehavior::DuplexOk, vec!["R3"]);
    relay_entry.set_candidates(vec![r1, r2, r3]);
    let dialed = relay_ob.dial_tcp(&meta).await.expect("relay 3rd cand ok");
    assert_eq!(r1_hits.load(Ordering::SeqCst), 1);
    assert_eq!(r2_hits.load(Ordering::SeqCst), 1);
    assert_eq!(r3_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        dialed.chain,
        vec!["Mock-Relay-Exit", "R3", "Mock-Relay-Entry", "Relay-Test"]
    );
    assert_eq!(
        relay_entry.take_feedback(),
        vec![
            FeedbackEntry {
                tag: "R1".into(),
                ok: false,
                has_err: true
            },
            FeedbackEntry {
                tag: "R2".into(),
                ok: false,
                has_err: true
            },
            FeedbackEntry {
                tag: "R3".into(),
                ok: true,
                has_err: false
            },
        ]
    );

    let (d1, d1_hits) = mk_cand(
        "D1",
        CandBehavior::FailDial("d1 dial err".into()),
        vec!["D1"],
    );
    let (d2, d2_hits) = mk_cand("D2", CandBehavior::CloseImmediately, vec!["D2"]);
    let (d3, d3_hits) = mk_cand("D3", CandBehavior::Socks5Ok, vec!["D3"]);
    dialer_entry.set_candidates(vec![d1, d2, d3]);
    let dialed = dialer_ob
        .dial_tcp(&meta)
        .await
        .expect("dialer-proxy 3rd cand ok");
    assert_eq!(d1_hits.load(Ordering::SeqCst), 1);
    assert_eq!(d2_hits.load(Ordering::SeqCst), 1);
    assert_eq!(d3_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        dialed.chain,
        vec!["Exit-Via-Dialer", "D3", "Mock-Dialer-Entry"]
    );
    assert_eq!(
        dialer_entry.take_feedback(),
        vec![
            FeedbackEntry {
                tag: "D1".into(),
                ok: false,
                has_err: true
            },
            FeedbackEntry {
                tag: "D2".into(),
                ok: false,
                has_err: true
            },
            FeedbackEntry {
                tag: "D3".into(),
                ok: true,
                has_err: false
            },
        ]
    );

    // 3) Tail chain deduplication: when candidate chain already ends with hop.name(),
    //    hop.name() must not be appended a second time.
    let (r_dedup, _) = mk_cand(
        "R-Dedup",
        CandBehavior::DuplexOk,
        vec!["R-Dedup", "Mock-Relay-Entry"],
    );
    relay_entry.set_candidates(vec![r_dedup]);
    let dialed = relay_ob.dial_tcp(&meta).await.expect("relay dedup ok");
    assert_eq!(
        dialed.chain,
        vec![
            "Mock-Relay-Exit",
            "R-Dedup",
            "Mock-Relay-Entry",
            "Relay-Test"
        ]
    );
    relay_entry.take_feedback();

    let (d_dedup, _) = mk_cand(
        "D-Dedup",
        CandBehavior::Socks5Ok,
        vec!["D-Dedup", "Mock-Dialer-Entry"],
    );
    dialer_entry.set_candidates(vec![d_dedup]);
    let dialed = dialer_ob
        .dial_tcp(&meta)
        .await
        .expect("dialer-proxy dedup ok");
    assert_eq!(
        dialed.chain,
        vec!["Exit-Via-Dialer", "D-Dedup", "Mock-Dialer-Entry"]
    );
    dialer_entry.take_feedback();

    // 4) Candidate cap (MAX_RELAY_CANDIDATES = 3): 4th candidate is never dialed
    //    and the last error from the 3rd candidate is returned.
    let (rc1, _) = mk_cand("RC1", CandBehavior::FailDial("err-1".into()), vec!["RC1"]);
    let (rc2, _) = mk_cand("RC2", CandBehavior::FailDial("err-2".into()), vec!["RC2"]);
    let (rc3, _) = mk_cand("RC3", CandBehavior::FailDial("err-3".into()), vec!["RC3"]);
    let (rc4, rc4_hits) = mk_cand("RC4", CandBehavior::DuplexOk, vec!["RC4"]);
    relay_entry.set_candidates(vec![rc1, rc2, rc3, rc4]);
    let err = match relay_ob.dial_tcp(&meta).await {
        Ok(_) => panic!("expected relay to stop after 3 candidates"),
        Err(e) => e,
    };
    assert_eq!(err.to_string(), "err-3");
    assert_eq!(rc4_hits.load(Ordering::SeqCst), 0);
    assert_eq!(relay_entry.take_feedback().len(), 3);

    let (dc1, _) = mk_cand("DC1", CandBehavior::FailDial("derr-1".into()), vec!["DC1"]);
    let (dc2, _) = mk_cand("DC2", CandBehavior::FailDial("derr-2".into()), vec!["DC2"]);
    let (dc3, _) = mk_cand("DC3", CandBehavior::FailDial("derr-3".into()), vec!["DC3"]);
    let (dc4, dc4_hits) = mk_cand("DC4", CandBehavior::Socks5Ok, vec!["DC4"]);
    dialer_entry.set_candidates(vec![dc1, dc2, dc3, dc4]);
    let err = match dialer_ob.dial_tcp(&meta).await {
        Ok(_) => panic!("expected dialer-proxy to stop after 3 candidates"),
        Err(e) => e,
    };
    assert_eq!(err.to_string(), "derr-3");
    assert_eq!(dc4_hits.load(Ordering::SeqCst), 0);
    assert_eq!(dialer_entry.take_feedback().len(), 3);
}

#[tokio::test]
async fn halo_stream_udp_write_batching_and_framing() {
    use bytes::{Buf, BytesMut};
    use fletch::common::TargetAddr;
    use fletch::proxy::outbound::halo::HaloStreamUdpRelay;
    use fletch::transport::halo::{
        decode_halo_stream_udp, FLAG_UDP_COMPACT, FRAME_HDR_LEN, FRAME_OPEN_UDP, FRAME_UDP_DGRAM,
        MAX_STREAM_UDP_PAYLOAD,
    };
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf};

    #[derive(Clone, Default)]
    struct IoCounts {
        writes: Arc<AtomicUsize>,
        flushes: Arc<AtomicUsize>,
    }

    struct CountingStream {
        inner: DuplexStream,
        counts: IoCounts,
    }

    impl CountingStream {
        fn pair(max_buf: usize) -> (Self, DuplexStream, IoCounts) {
            let (a, b) = tokio::io::duplex(max_buf);
            let counts = IoCounts::default();
            (
                Self {
                    inner: a,
                    counts: counts.clone(),
                },
                b,
                counts,
            )
        }
    }

    impl AsyncRead for CountingStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for CountingStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = poll {
                if n > 0 {
                    self.counts.writes.fetch_add(1, Ordering::SeqCst);
                }
            }
            poll
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let poll = Pin::new(&mut self.inner).poll_flush(cx);
            if matches!(poll, Poll::Ready(Ok(()))) {
                self.counts.flushes.fetch_add(1, Ordering::SeqCst);
            }
            poll
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    const BURST: usize = 16;
    let target1 = TargetAddr::Ip("127.0.0.1:9991".parse().unwrap());
    let target2 = TargetAddr::Ip("127.0.0.1:9992".parse().unwrap());
    let pre_hdr = b"GET /halo HTTP/1.1\r\nHost: example.com\r\n\r\n";

    let (counted, mut peer, counts) = CountingStream::pair(128 * 1024);
    let relay = HaloStreamUdpRelay::into_relay_with_opts(
        Box::new(counted),
        BytesMut::from(&pre_hdr[..]),
        false,
        false,
        15_000,
        None,
    );

    // 1. 16-packet burst across 2 targets: verifies pre_hdr + FRAME_OPEN_UDP coalescing,
    //    assoc_id compact encoding, and < 16 writes/flushes.
    for i in 0..BURST {
        let tgt = if i < 12 { &target1 } else { &target2 };
        let msg = format!("halo-tx-{i:02}");
        relay.send_to(msg.as_bytes(), tgt).await.unwrap();
    }

    let mut peer_rx = BytesMut::with_capacity(8192);
    while peer_rx.len() < pre_hdr.len() {
        let n = peer.read_buf(&mut peer_rx).await.unwrap();
        assert!(n > 0, "unexpected EOF before pre_hdr");
    }
    assert_eq!(&peer_rx[..pre_hdr.len()], pre_hdr);
    peer_rx.advance(pre_hdr.len());

    let mut saw_open = false;
    let mut aid1: Option<u16> = None;
    let mut aid2: Option<u16> = None;
    let mut got = 0usize;
    while got < BURST {
        while peer_rx.len() >= FRAME_HDR_LEN {
            let flags = peer_rx[0];
            let ftype = peer_rx[1];
            let plen = u16::from_be_bytes([peer_rx[2], peer_rx[3]]) as usize;
            let sid = u32::from_be_bytes([peer_rx[4], peer_rx[5], peer_rx[6], peer_rx[7]]);
            let total = FRAME_HDR_LEN + plen;
            if peer_rx.len() < total {
                break;
            }
            if ftype == FRAME_OPEN_UDP {
                assert!(!saw_open, "duplicate FRAME_OPEN_UDP");
                assert_eq!(got, 0, "FRAME_OPEN_UDP must precede first datagram");
                saw_open = true;
            } else if ftype == FRAME_UDP_DGRAM {
                assert!(saw_open, "datagram arrived before FRAME_OPEN_UDP");
                let (opt_addr, payload) =
                    decode_halo_stream_udp(flags, &peer_rx[FRAME_HDR_LEN..total])
                        .expect("valid halo stream UDP frame");
                assert_eq!(payload, format!("halo-tx-{got:02}").as_bytes());
                let aid = sid as u16;
                if got == 0 {
                    assert_eq!(flags & FLAG_UDP_COMPACT, 0);
                    assert_eq!(opt_addr.as_ref(), Some(&target1));
                    aid1 = Some(aid);
                } else if got < 12 {
                    assert_ne!(flags & FLAG_UDP_COMPACT, 0);
                    assert_eq!(opt_addr, None);
                    assert_eq!(Some(aid), aid1);
                } else if got == 12 {
                    assert_eq!(flags & FLAG_UDP_COMPACT, 0);
                    assert_eq!(opt_addr.as_ref(), Some(&target2));
                    assert_ne!(Some(aid), aid1);
                    aid2 = Some(aid);
                } else {
                    assert_ne!(flags & FLAG_UDP_COMPACT, 0);
                    assert_eq!(opt_addr, None);
                    assert_eq!(Some(aid), aid2);
                }
                got += 1;
            } else {
                panic!("unexpected frame type {ftype}");
            }
            peer_rx.advance(total);
        }
        if got < BURST {
            let n = peer.read_buf(&mut peer_rx).await.unwrap();
            assert!(n > 0, "unexpected EOF on peer");
        }
    }
    let wr_cnt = counts.writes.load(Ordering::SeqCst);
    let fl_cnt = counts.flushes.load(Ordering::SeqCst);
    assert!(
        wr_cnt < BURST && fl_cnt < BURST,
        "HaloStreamUdpRelay expected < {BURST} writes/flushes, got writes={wr_cnt}, flushes={fl_cnt}"
    );

    // 2. Pre-enqueue validation rejects oversize payload and oversize domain without breaking stream
    let oversize_payload = vec![0xABu8; MAX_STREAM_UDP_PAYLOAD + 1];
    assert!(relay.send_to(&oversize_payload, &target1).await.is_err());
    let oversize_domain = TargetAddr::Domain("a".repeat(256), 53);
    assert!(relay.send_to(b"dns", &oversize_domain).await.is_err());

    relay.send_to(b"after-invalid", &target1).await.unwrap();
    loop {
        if peer_rx.len() >= FRAME_HDR_LEN {
            let flags = peer_rx[0];
            let ftype = peer_rx[1];
            let plen = u16::from_be_bytes([peer_rx[2], peer_rx[3]]) as usize;
            let total = FRAME_HDR_LEN + plen;
            if peer_rx.len() >= total {
                assert_eq!(ftype, FRAME_UDP_DGRAM);
                let (_, payload) =
                    decode_halo_stream_udp(flags, &peer_rx[FRAME_HDR_LEN..total]).unwrap();
                assert_eq!(payload, b"after-invalid");
                peer_rx.advance(total);
                break;
            }
        }
        let n = peer.read_buf(&mut peer_rx).await.unwrap();
        assert!(n > 0);
    }

    // 3. Error propagation after peer close
    drop(peer);
    let mut saw_err = false;
    for _ in 0..16 {
        if relay.send_to(b"after-close", &target1).await.is_err() {
            saw_err = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        saw_err,
        "HaloStreamUdpRelay writer error was not surfaced to send_to after peer close"
    );
}

#[tokio::test]
async fn halo_stream_udp_mid_send_cancel_and_drop_shutdown() {
    use bytes::{Buf, BytesMut};
    use fletch::common::udp_frame::UDP_STREAM_WRITER_QUEUE_CAP;
    use fletch::common::TargetAddr;
    use fletch::proxy::outbound::halo::HaloStreamUdpRelay;
    use fletch::transport::halo::{
        decode_halo_stream_udp, FRAME_HDR_LEN, FRAME_OPEN_UDP, FRAME_UDP_DGRAM,
    };
    use parking_lot::Mutex as SyncMutex;
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf};

    struct GatedStream {
        inner: DuplexStream,
        allow_write: Arc<AtomicBool>,
        waker: Arc<SyncMutex<Option<Waker>>>,
        dropped: Arc<AtomicBool>,
    }

    impl Drop for GatedStream {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    impl AsyncRead for GatedStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for GatedStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if !self.allow_write.load(Ordering::Acquire) {
                *self.waker.lock() = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if !self.allow_write.load(Ordering::Acquire) {
                *self.waker.lock() = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    let target = TargetAddr::Ip("127.0.0.1:9993".parse().unwrap());

    // 1. Mid-send caller cancellation while writer channel is full leaves framing intact
    {
        let (a, mut peer) = tokio::io::duplex(256 * 1024);
        let allow_write = Arc::new(AtomicBool::new(false));
        let waker: Arc<SyncMutex<Option<Waker>>> = Arc::new(SyncMutex::new(None));
        let dropped = Arc::new(AtomicBool::new(false));
        let stream = GatedStream {
            inner: a,
            allow_write: allow_write.clone(),
            waker: waker.clone(),
            dropped,
        };
        let relay = HaloStreamUdpRelay::into_relay(Box::new(stream), 15_000);

        let mut committed = 0usize;
        let mut saw_cancel = false;
        for i in 0..(UDP_STREAM_WRITER_QUEUE_CAP + 32) {
            let msg = format!("pkt-{i:04}");
            match tokio::time::timeout(
                Duration::from_millis(20),
                relay.send_to(msg.as_bytes(), &target),
            )
            .await
            {
                Ok(Ok(_)) => committed += 1,
                Ok(Err(e)) => panic!("unexpected send_to error: {e}"),
                Err(_) => {
                    saw_cancel = true;
                    break;
                }
            }
        }
        assert!(saw_cancel, "expected send_to to block when queue is full");

        // Unblock writer and send a post-cancel sentinel packet
        allow_write.store(true, Ordering::Release);
        if let Some(w) = waker.lock().take() {
            w.wake();
        }
        relay.send_to(b"post-cancel", &target).await.unwrap();

        let expected = committed + 1;
        let mut rx = BytesMut::with_capacity(64 * 1024);
        let mut got = 0usize;
        let mut saw_open = false;
        let mut saw_sentinel = false;
        while got < expected {
            while rx.len() >= FRAME_HDR_LEN {
                let flags = rx[0];
                let ftype = rx[1];
                let plen = u16::from_be_bytes([rx[2], rx[3]]) as usize;
                let total = FRAME_HDR_LEN + plen;
                if rx.len() < total {
                    break;
                }
                if ftype == FRAME_OPEN_UDP {
                    saw_open = true;
                } else if ftype == FRAME_UDP_DGRAM {
                    let (_, payload) =
                        decode_halo_stream_udp(flags, &rx[FRAME_HDR_LEN..total]).unwrap();
                    if got < committed {
                        assert_eq!(payload, format!("pkt-{got:04}").as_bytes());
                    } else {
                        assert_eq!(payload, b"post-cancel");
                        saw_sentinel = true;
                    }
                    got += 1;
                }
                rx.advance(total);
            }
            if got < expected {
                let n = peer.read_buf(&mut rx).await.unwrap();
                assert!(n > 0, "unexpected EOF while draining post-cancel frames");
            }
        }
        assert!(saw_open);
        assert!(saw_sentinel);
    }

    // 2. Clean writer shutdown on drop bounds stalled write teardown via 500 ms drain timeout
    {
        let (a, _peer) = tokio::io::duplex(4096);
        let allow_write = Arc::new(AtomicBool::new(false));
        let waker: Arc<SyncMutex<Option<Waker>>> = Arc::new(SyncMutex::new(None));
        let dropped = Arc::new(AtomicBool::new(false));
        let stream = GatedStream {
            inner: a,
            allow_write,
            waker,
            dropped: dropped.clone(),
        };
        let relay = HaloStreamUdpRelay::into_relay(Box::new(stream), 15_000);
        relay.send_to(b"stall-me", &target).await.unwrap();
        // Give writer task a moment to pull the packet and stall in poll_write
        tokio::time::sleep(Duration::from_millis(20)).await;

        let t0 = Instant::now();
        drop(relay);
        while !dropped.load(Ordering::SeqCst) && t0.elapsed() < Duration::from_secs(2) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            dropped.load(Ordering::SeqCst),
            "writer task did not exit and drop stalled stream within drain timeout"
        );
    }
}

#[tokio::test]
async fn vmess_udp_direct_buffer_copy_edge_cases() {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes128Gcm, Nonce};
    use fletch::proxy::outbound::vmess::{vmess_kdf, VmessSecurity, VmessStream};
    use md5::{Digest as _, Md5};
    use sha2::Sha256;

    let uid = uuid::Uuid::new_v4();
    let mut md5 = Md5::new();
    md5.update(uid.as_bytes());
    md5.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    let cmd_key: [u8; 16] = md5.finalize().into();

    let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
    let srv = tokio::spawn(async move {
        let mut auth_id = [0u8; 16];
        server_io.read_exact(&mut auth_id).await.unwrap();
        let mut enc_len = [0u8; 18];
        server_io.read_exact(&mut enc_len).await.unwrap();
        let mut conn_nonce = [0u8; 8];
        server_io.read_exact(&mut conn_nonce).await.unwrap();
        let lkey = vmess_kdf(
            &cmd_key,
            &[b"VMess Header AEAD Key_Length", &auth_id, &conn_nonce],
        );
        let liv = vmess_kdf(
            &cmd_key,
            &[b"VMess Header AEAD Nonce_Length", &auth_id, &conn_nonce],
        );
        let plen = Aes128Gcm::new_from_slice(&lkey[..16])
            .unwrap()
            .decrypt(
                Nonce::from_slice(&liv[..12]),
                Payload {
                    msg: &enc_len,
                    aad: &auth_id,
                },
            )
            .unwrap();
        let hlen = u16::from_be_bytes([plen[0], plen[1]]) as usize;
        let mut enc_hdr = vec![0u8; hlen + 16];
        server_io.read_exact(&mut enc_hdr).await.unwrap();
        let hkey = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key", &auth_id, &conn_nonce]);
        let hiv = vmess_kdf(
            &cmd_key,
            &[b"VMess Header AEAD Nonce", &auth_id, &conn_nonce],
        );
        let hdr = Aes128Gcm::new_from_slice(&hkey[..16])
            .unwrap()
            .decrypt(
                Nonce::from_slice(&hiv[..12]),
                Payload {
                    msg: &enc_hdr,
                    aad: &auth_id,
                },
            )
            .unwrap();
        let req_iv: [u8; 16] = hdr[1..17].try_into().unwrap();
        let req_key: [u8; 16] = hdr[17..33].try_into().unwrap();
        let resp_v = hdr[33];
        let rkey_full: [u8; 32] = Sha256::digest(req_key).into();
        let riv_full: [u8; 32] = Sha256::digest(req_iv).into();
        let rkey = &rkey_full[..16];
        let riv = &riv_full[..16];

        let mut wire = Vec::new();
        let rlkey = vmess_kdf(rkey, &[b"AEAD Resp Header Len Key"]);
        let rliv = vmess_kdf(riv, &[b"AEAD Resp Header Len IV"]);
        wire.extend_from_slice(
            &Aes128Gcm::new_from_slice(&rlkey[..16])
                .unwrap()
                .encrypt(Nonce::from_slice(&rliv[..12]), &4u16.to_be_bytes()[..])
                .unwrap(),
        );
        let rhkey = vmess_kdf(rkey, &[b"AEAD Resp Header Key"]);
        let rhiv = vmess_kdf(riv, &[b"AEAD Resp Header IV"]);
        wire.extend_from_slice(
            &Aes128Gcm::new_from_slice(&rhkey[..16])
                .unwrap()
                .encrypt(
                    Nonce::from_slice(&rhiv[..12]),
                    &[resp_v, 0x01, 0x00, 0x00][..],
                )
                .unwrap(),
        );

        let cipher = Aes128Gcm::new_from_slice(rkey).unwrap();
        let mut push_chunk = |cnt: u16, payload: &[u8]| {
            let mut nonce = [0u8; 12];
            nonce[..2].copy_from_slice(&cnt.to_be_bytes());
            nonce[2..12].copy_from_slice(&riv[2..12]);
            let ct = cipher.encrypt(Nonce::from_slice(&nonce), payload).unwrap();
            wire.extend_from_slice(&(ct.len() as u16).to_be_bytes());
            wire.extend_from_slice(&ct);
        };

        // 1) Single datagram, 2-3) back-to-back datagrams in one buffer,
        // 4) datagram larger than caller buffer, 5) datagram after truncation, 6) empty-chunk EOF
        push_chunk(0, b"single-dgram");
        push_chunk(1, b"back-to-back-1");
        push_chunk(2, b"back-to-back-2");
        push_chunk(3, b"0123456789abcdef");
        push_chunk(4, b"after-truncation");
        push_chunk(5, b"");

        server_io.write_all(&wire).await.unwrap();
        server_io.flush().await.unwrap();
    });

    let mut vs = VmessStream::connect(
        Box::new(client_io),
        &cmd_key,
        VmessSecurity::Aes128Gcm,
        &TargetAddr::Domain("udp-direct.local".to_string(), 53),
        true,
    )
    .await
    .unwrap();

    let mut buf = [0u8; 64];
    let n = vs.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"single-dgram");

    let n = vs.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"back-to-back-1");

    let n = vs.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"back-to-back-2");

    let mut small = [0u8; 6];
    let n = vs.read(&mut small).await.unwrap();
    assert_eq!(&small[..n], b"012345");

    let n = vs.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"after-truncation");

    let n = vs.read(&mut buf).await.unwrap();
    assert_eq!(n, 0, "empty chunk must signal EOF");

    srv.await.unwrap();
}

#[tokio::test]
async fn socks5_udp_framing_buffer_reuse_regression() {
    use bytes::{BufMut, BytesMut};
    use fletch::config::parse_and_validate_yaml;
    use fletch::inbound::mixed::start_mixed_listener;
    use fletch::proxy::outbound::socks5::Socks5Outbound;
    use std::net::Ipv6Addr;

    // 1. Outbound Socks5UdpRelay::send_to buffer reuse, truncation across shrinking packets,
    //    and clean recovery after a failed TargetAddr::write_socks5 validation.
    {
        let ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctrl_addr = ctrl_listener.local_addr().unwrap();
        let relay_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay_udp.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut s, _) = ctrl_listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [5, 1, 0]);
            s.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[..4], &[5, 3, 0, 1]);
            let mut resp = BytesMut::new();
            resp.put_slice(&[5, 0, 0]);
            TargetAddr::Ip(relay_addr).write_socks5(&mut resp).unwrap();
            s.write_all(&resp).await.unwrap();
            s.flush().await.unwrap();
            // Keep control TCP connection alive until test drops relay
            let mut drain = [0u8; 16];
            let _ = s.read(&mut drain).await;
        });

        let cfg = ProxyConfig {
            name: "s5-reuse".to_string(),
            proto: "socks5".to_string(),
            server: "127.0.0.1".to_string(),
            port: ctrl_addr.port(),
            udp: Some(true),
            ..Default::default()
        };

        let dns = make_test_resolver(&DnsConfig::default(), None);
        let ob = Socks5Outbound::from_config_with_concurrency(&cfg, dns, false);
        let meta = Metadata::from_target(
            Network::Udp,
            "Test",
            None,
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999)),
        );
        let dialed = ob.dial_udp(&meta).await.unwrap();

        let cases: Vec<(TargetAddr, Vec<u8>)> = vec![
            (
                TargetAddr::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                    5353,
                )),
                vec![0xAA; 1024],
            ),
            (
                TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8443)),
                b"small-v6".to_vec(),
            ),
            (
                TargetAddr::Domain("reuse.example.com".to_string(), 443),
                vec![0x55; 128],
            ),
        ];

        let mut raw = vec![0u8; 2048];
        let mut client_udp_peer = None;
        for (target, payload) in &cases {
            let sent = dialed.conn.send_to(payload, target).await.unwrap();
            assert_eq!(sent, payload.len());
            let (n, peer) =
                tokio::time::timeout(Duration::from_secs(2), relay_udp.recv_from(&mut raw))
                    .await
                    .unwrap()
                    .unwrap();
            client_udp_peer = Some(peer);
            assert_eq!(&raw[..3], &[0, 0, 0]);
            let (parsed_target, consumed) = TargetAddr::parse_socks5_slice(&raw[3..n]).unwrap();
            assert_eq!(&parsed_target, target);
            assert_eq!(&raw[3 + consumed..n], payload.as_slice());
        }

        // Trigger write_socks5 errors (empty domain and >255-byte domain), then confirm next valid
        // send does not leak stale prefix bytes from the failed writes.
        let bad_empty = TargetAddr::Domain(String::new(), 53);
        assert!(dialed.conn.send_to(b"ignored", &bad_empty).await.is_err());
        let bad_long = TargetAddr::Domain("a".repeat(256), 53);
        assert!(dialed.conn.send_to(b"ignored", &bad_long).await.is_err());

        let post_err_target = TargetAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            53,
        ));
        let post_err_payload = b"clean-after-error";
        dialed
            .conn
            .send_to(post_err_payload, &post_err_target)
            .await
            .unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay_udp.recv_from(&mut raw))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&raw[..3], &[0, 0, 0]);
        let (parsed_target, consumed) = TargetAddr::parse_socks5_slice(&raw[3..n]).unwrap();
        assert_eq!(parsed_target, post_err_target);
        assert_eq!(&raw[3 + consumed..n], post_err_payload);

        // Verify recv_from still frames inbound replies cleanly on the same relay.
        let mut reply = BytesMut::new();
        reply.put_slice(&[0, 0, 0]);
        post_err_target.write_socks5(&mut reply).unwrap();
        reply.put_slice(b"relay-reply");
        relay_udp
            .send_to(&reply, client_udp_peer.unwrap())
            .await
            .unwrap();
        let mut out = [0u8; 64];
        let (rn, rsrc) =
            tokio::time::timeout(Duration::from_secs(2), dialed.conn.recv_from(&mut out))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(rsrc, post_err_target);
        assert_eq!(&out[..rn], b"relay-reply");

        drop(dialed);
        let _ = srv.await;
    }

    // 2. Inbound mixed SOCKS5 UDP ASSOCIATE reply path (socks5_dial_and_send_udp) buffer reuse
    //    across multiple datagrams of varying sizes.
    {
        let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_sock.local_addr().unwrap();
        let echo_cancel = CancellationToken::new();
        let echo_cancel_c = echo_cancel.clone();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                tokio::select! {
                    _ = echo_cancel_c.cancelled() => break,
                    r = echo_sock.recv_from(&mut buf) => {
                        let Ok((n, peer)) = r else { break };
                        let _ = echo_sock.send_to(&buf[..n], peer).await;
                    }
                }
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml("mode: direct\n").unwrap();
        let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let sd = CancellationToken::new();
        let mixed_addr = start_mixed_listener(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tun,
            sd.clone(),
        )
        .await
        .unwrap();

        let mut ctrl = TcpStream::connect(mixed_addr).await.unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        ctrl.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x00]);
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut head = [0u8; 3];
        ctrl.read_exact(&mut head).await.unwrap();
        assert_eq!(head[1], 0x00);
        let relay = match TargetAddr::read_socks5(&mut ctrl).await.unwrap() {
            TargetAddr::Ip(sa) => sa,
            other => panic!("expected IP relay addr, got {other:?}"),
        };

        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payloads: Vec<Vec<u8>> = vec![
            vec![0x11; 1200],
            b"tiny".to_vec(),
            vec![0x22; 512],
            vec![0x33; 19],
            vec![0x44; 1400],
            b"done".to_vec(),
        ];

        let mut pkt = BytesMut::new();
        let mut rbuf = [0u8; 2048];
        for (idx, payload) in payloads.iter().enumerate() {
            pkt.clear();
            pkt.put_slice(&[0, 0, 0]);
            TargetAddr::Ip(echo_addr).write_socks5(&mut pkt).unwrap();
            pkt.put_slice(payload);
            let mut got = None;
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                cli_udp.send_to(&pkt, relay).await.unwrap();
                if let Ok(Ok((n, _))) =
                    tokio::time::timeout(Duration::from_millis(250), cli_udp.recv_from(&mut rbuf))
                        .await
                {
                    got = Some(n);
                    break;
                }
            }
            let rn = got.unwrap_or_else(|| panic!("timed out waiting for reply #{idx}"));
            assert_eq!(&rbuf[..3], &[0, 0, 0]);
            let (src, consumed) = TargetAddr::parse_socks5_slice(&rbuf[3..rn]).unwrap();
            assert_eq!(src, TargetAddr::Ip(echo_addr));
            assert_eq!(
                &rbuf[3 + consumed..rn],
                payload.as_slice(),
                "reply #{idx} payload mismatch"
            );
        }

        drop(ctrl);
        sd.cancel();
        echo_cancel.cancel();
        let _ = echo_task.await;
    }
}

#[test]
fn linux_auto_route_guard_ownership_collision_and_ipv6_rollback() {
    use fletch::inbound::tun::linux_route::{
        IpCmdRunner, LinuxAutoRouteGuard, LINUX_AUTO_ROUTE_MAIN_PREF, LINUX_AUTO_ROUTE_PREF,
    };

    #[derive(Default)]
    struct MockState {
        rules: HashMap<String, Vec<String>>,
        tables: HashMap<(String, String), Vec<String>>,
        fail_run_tokens: Option<Vec<String>>,
        commands: Vec<Vec<String>>,
    }

    struct MockIpRunner(parking_lot::Mutex<MockState>);

    impl MockIpRunner {
        fn new() -> Self {
            Self(parking_lot::Mutex::new(MockState::default()))
        }

        fn apply_delete(st: &mut MockState, args: &[&str]) -> bool {
            match args {
                [fam, "rule", "del", "not", "fwmark", mark, "table", tbl, "pref", pref] => {
                    let Some(list) = st.rules.get_mut(*fam) else {
                        return false;
                    };
                    let pref_colon = format!("{pref}:");
                    if let Some(pos) = list.iter().position(|line| {
                        let toks: Vec<&str> = line.split_whitespace().collect();
                        toks.first() == Some(&pref_colon.as_str())
                            && toks.contains(&"not")
                            && toks.windows(2).any(|w| w[0] == "fwmark" && w[1] == *mark)
                            && toks.windows(2).any(|w| w[0] == "lookup" && w[1] == *tbl)
                    }) {
                        list.remove(pos);
                        true
                    } else {
                        false
                    }
                }
                [fam, "rule", "del", "table", "main", "suppress_prefixlength", "0", "pref", pref] =>
                {
                    let Some(list) = st.rules.get_mut(*fam) else {
                        return false;
                    };
                    let want = format!("{pref}:\tfrom all lookup main suppress_prefixlength 0");
                    if let Some(pos) = list.iter().position(|line| line == &want) {
                        list.remove(pos);
                        true
                    } else {
                        false
                    }
                }
                [fam, "route", "del", "default", "dev", dev, "table", tbl] => {
                    let Some(list) = st.tables.get_mut(&((*fam).to_string(), (*tbl).to_string()))
                    else {
                        return false;
                    };
                    let want = format!("default dev {dev}");
                    if let Some(pos) = list.iter().position(|line| line == &want) {
                        list.remove(pos);
                        true
                    } else {
                        false
                    }
                }
                ["link", "set", "dev", _, "down"] => true,
                _ => false,
            }
        }
    }

    impl IpCmdRunner for MockIpRunner {
        fn query(&self, args: &[&str]) -> anyhow::Result<Option<String>> {
            let st = self.0.lock();
            match args {
                [fam, "rule", "show"] => {
                    let joined = st.rules.get(*fam).map(|v| v.join("\n")).unwrap_or_default();
                    Ok(Some(joined))
                }
                [fam, "route", "show", "table", tbl] => {
                    let lines = st.tables.get(&((*fam).to_string(), (*tbl).to_string()));
                    match lines {
                        Some(v) if !v.is_empty() => Ok(Some(v.join("\n"))),
                        _ => Ok(None),
                    }
                }
                other => bail!("unexpected mock ip query: {other:?}"),
            }
        }

        fn run(&self, args: &[&str]) -> anyhow::Result<()> {
            let mut st = self.0.lock();
            st.commands
                .push(args.iter().map(|s| (*s).to_string()).collect());
            if let Some(toks) = &st.fail_run_tokens {
                if toks.iter().all(|t| args.contains(&t.as_str())) {
                    bail!("injected ip failure for {:?}", args);
                }
            }
            match args {
                [fam, "route", "replace", "default", "dev", dev, "table", tbl] => {
                    let entry = st
                        .tables
                        .entry(((*fam).to_string(), (*tbl).to_string()))
                        .or_default();
                    entry.retain(|l| !l.starts_with("default "));
                    entry.push(format!("default dev {dev}"));
                    Ok(())
                }
                [fam, "rule", "add", "table", "main", "suppress_prefixlength", "0", "pref", pref] =>
                {
                    st.rules
                        .entry((*fam).to_string())
                        .or_default()
                        .push(format!(
                            "{pref}:\tfrom all lookup main suppress_prefixlength 0"
                        ));
                    Ok(())
                }
                [fam, "rule", "add", "not", "fwmark", mark, "table", tbl, "pref", pref] => {
                    st.rules
                        .entry((*fam).to_string())
                        .or_default()
                        .push(format!("{pref}:\tnot from all fwmark {mark} lookup {tbl}"));
                    Ok(())
                }
                other => bail!("unexpected mock ip run: {other:?}"),
            }
        }

        fn run_ok(&self, args: &[&str]) -> bool {
            let mut st = self.0.lock();
            st.commands
                .push(args.iter().map(|s| (*s).to_string()).collect());
            Self::apply_delete(&mut st, args)
        }
    }

    // 1. Table collision, rule-referenced empty table, conditional 8999, foreign 9000 preservation,
    //    crash-recovery stale rule cleanup on owned table, and non-destructive cleanup.
    {
        let runner = MockIpRunner::new();
        {
            let mut st = runner.0.lock();
            st.rules.insert(
                "-4".into(),
                vec![
                    format!("{LINUX_AUTO_ROUTE_MAIN_PREF}:\tfrom 10.0.0.0/8 lookup main suppress_prefixlength 0"),
                    format!("{LINUX_AUTO_ROUTE_PREF}:\tfrom 192.168.1.0/24 lookup 100"),
                    "9001:\tfrom all fwmark 0x99 lookup 2023".into(),
                ],
            );
            st.tables.insert(
                ("-4".into(), "2022".into()),
                vec!["default via 10.0.0.1 dev wg0".into()],
            );
            // IPv6 already has an unconditional 8999 suppress rule + a foreign 9000 rule
            // + a crashed-Fletch leftover route/rule on table 2022 owned by fletch0.
            st.rules.insert(
                "-6".into(),
                vec![
                    format!("{LINUX_AUTO_ROUTE_MAIN_PREF}:\tfrom all lookup main suppress_prefixlength 0"),
                    format!("{LINUX_AUTO_ROUTE_PREF}:\tfrom 2001:db8::/32 lookup 200"),
                    format!("{LINUX_AUTO_ROUTE_PREF}:\tnot from all fwmark 0x64 lookup 2022"),
                ],
            );
            st.tables.insert(
                ("-6".into(), "2022".into()),
                vec!["default dev fletch0".into()],
            );
        }

        let mut guard = LinuxAutoRouteGuard::new("fletch0".into());
        guard.install_family("-4", "6666", &runner).unwrap();
        guard.install_family("-6", "6666", &runner).unwrap();

        assert_eq!(guard.families().len(), 2);
        assert_eq!(guard.families()[0].table, "2024");
        assert!(guard.families()[0].added_default_route);
        assert!(guard.families()[0].added_main_suppress_rule);
        assert!(guard.families()[0].added_fwmark_rule);
        assert_eq!(guard.families()[1].table, "2022");
        assert!(guard.families()[1].added_default_route);
        assert!(
            !guard.families()[1].added_main_suppress_rule,
            "existing unconditional 8999 rule must be reused without taking ownership"
        );
        assert!(guard.families()[1].added_fwmark_rule);

        guard.cleanup_with(&runner);

        let st = runner.0.lock();
        assert!(
            !st.commands
                .iter()
                .any(|c| c.iter().any(|tok| tok == "flush")),
            "cleanup must never flush whole routing tables: {:?}",
            st.commands
        );
        for cmd in &st.commands {
            if cmd.len() >= 3 && cmd[1] == "rule" && cmd[2] == "del" {
                assert!(
                    cmd.iter().any(|t| t == "table"),
                    "every `ip rule del` must carry full selectors including table, got: {cmd:?}"
                );
            }
        }
        assert!(
            st.commands
                .iter()
                .any(|c| c
                    == &vec!["-4", "route", "del", "default", "dev", "fletch0", "table", "2024"]),
            "must delete exact owned v4 default route"
        );
        assert!(
            st.commands
                .iter()
                .any(|c| c
                    == &vec!["-6", "route", "del", "default", "dev", "fletch0", "table", "2022"]),
            "must delete exact owned v6 default route"
        );
        assert!(
            st.commands
                .iter()
                .any(|c| c == &vec!["link", "set", "dev", "fletch0", "down"]),
            "cleanup must bring TUN link down"
        );
        assert_eq!(
            st.rules.get("-4").unwrap(),
            &vec![
                format!("{LINUX_AUTO_ROUTE_MAIN_PREF}:\tfrom 10.0.0.0/8 lookup main suppress_prefixlength 0"),
                format!("{LINUX_AUTO_ROUTE_PREF}:\tfrom 192.168.1.0/24 lookup 100"),
                "9001:\tfrom all fwmark 0x99 lookup 2023".to_string(),
            ],
            "all foreign IPv4 rules must survive cleanup untouched"
        );
        assert_eq!(
            st.tables.get(&("-4".into(), "2022".into())).unwrap(),
            &vec!["default via 10.0.0.1 dev wg0".to_string()],
            "foreign route in table 2022 must survive untouched"
        );
        assert!(
            st.tables
                .get(&("-4".into(), "2024".into()))
                .is_none_or(Vec::is_empty),
            "owned v4 table 2024 must be empty after cleanup"
        );
        assert_eq!(
            st.rules.get("-6").unwrap(),
            &vec![
                format!("{LINUX_AUTO_ROUTE_MAIN_PREF}:\tfrom all lookup main suppress_prefixlength 0"),
                format!("{LINUX_AUTO_ROUTE_PREF}:\tfrom 2001:db8::/32 lookup 200"),
            ],
            "pre-existing unconditional 8999 and foreign 9000 IPv6 rules must remain, stale 0x64 removed"
        );
        assert!(
            st.tables
                .get(&("-6".into(), "2022".into()))
                .is_none_or(Vec::is_empty),
            "owned v6 table 2022 must be empty after cleanup"
        );
    }

    // 2. Failure on `suppress_prefixlength 0` must propagate and roll back the installed route.
    {
        let runner = MockIpRunner::new();
        runner.0.lock().fail_run_tokens = Some(vec![
            "-4".into(),
            "rule".into(),
            "add".into(),
            "suppress_prefixlength".into(),
        ]);
        let mut guard = LinuxAutoRouteGuard::new("fletch0".into());
        assert!(
            guard.install_family("-4", "6666", &runner).is_err(),
            "suppress_prefixlength 0 failure must not be ignored"
        );
        guard.cleanup_with(&runner);
        let st = runner.0.lock();
        assert!(
            st.tables
                .get(&("-4".into(), "2022".into()))
                .is_none_or(Vec::is_empty),
            "partial v4 default route must be rolled back"
        );
        assert!(
            !st.commands
                .iter()
                .any(|c| c.len() >= 3 && c[1] == "rule" && c[2] == "del"),
            "must not attempt deleting rules that were never installed"
        );
        assert!(st
            .commands
            .iter()
            .any(|c| c == &vec!["link", "set", "dev", "fletch0", "down"]));
    }

    // 3. Partial IPv6 install failure must propagate and roll back both partial IPv6 and full IPv4.
    {
        let runner = MockIpRunner::new();
        let mut guard = LinuxAutoRouteGuard::new("fletch0".into());
        guard.install_family("-4", "6666", &runner).unwrap();
        runner.0.lock().fail_run_tokens = Some(vec![
            "-6".into(),
            "rule".into(),
            "add".into(),
            "fwmark".into(),
        ]);
        assert!(
            guard.install_family("-6", "6666", &runner).is_err(),
            "IPv6 auto-route failure must propagate"
        );
        guard.cleanup_with(&runner);
        let st = runner.0.lock();
        assert!(
            st.rules.get("-4").is_none_or(Vec::is_empty),
            "IPv4 rules must be rolled back when IPv6 install fails"
        );
        assert!(
            st.rules.get("-6").is_none_or(Vec::is_empty),
            "partial IPv6 8999 rule must be rolled back when IPv6 fwmark rule fails"
        );
        assert!(
            st.tables
                .get(&("-4".into(), "2022".into()))
                .is_none_or(Vec::is_empty),
            "IPv4 default route must be rolled back"
        );
        assert!(
            st.tables
                .get(&("-6".into(), "2022".into()))
                .is_none_or(Vec::is_empty),
            "partial IPv6 default route must be rolled back"
        );
    }
}

#[tokio::test]
async fn tun_reload_failure_restores_egress_mark_before_reopening_old_tun() {
    use fletch::inbound::LiveInboundRebinder;

    struct EgressRestoreGuard(u32, String);
    impl Drop for EgressRestoreGuard {
        fn drop(&mut self) {
            fletch::dns::set_linux_egress_options(self.0, &self.1);
        }
    }

    let _restore = EgressRestoreGuard(
        fletch::dns::ROUTING_MARK.load(Ordering::Acquire),
        fletch::dns::current_egress_iface().unwrap_or_default(),
    );

    let tmp = tempfile::tempdir().unwrap();
    let base_cfg = fletch::config::parse_and_validate_yaml(
        "mode: rule\nrouting-mark: 100\ninterface-name: eth0\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    let tun = Tunnel::from_config(base_cfg, tmp.path()).unwrap();
    fletch::dns::set_linux_egress_options(100, "eth0");
    let sd = CancellationToken::new();
    let rb = LiveInboundRebinder::new(&tun, tmp.path().to_path_buf(), sd.clone(), true);

    let cfg_old = TunConfig {
        enable: true,
        device: "fletch-old0".into(),
        auto_route: true,
        ..Default::default()
    };
    let mut initial_seen = Vec::new();
    rb.sync_tun_mock_for_test(&cfg_old, false, Some((100, "eth0")), |cfg, _v6, mark| {
        initial_seen.push((
            cfg.device.clone(),
            mark,
            fletch::dns::ROUTING_MARK.load(Ordering::Acquire),
            fletch::dns::current_egress_iface(),
        ));
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(
        initial_seen,
        vec![(
            "fletch-old0".to_string(),
            100,
            100,
            Some("eth0".to_string())
        )]
    );

    let cfg_new = TunConfig {
        enable: true,
        device: "fletch-new0".into(),
        auto_route: true,
        ..Default::default()
    };
    let mut reload_events = Vec::new();
    let err = rb
        .sync_tun_mock_for_test(&cfg_new, false, Some((200, "eth1")), |cfg, _v6, mark| {
            reload_events.push((
                cfg.device.clone(),
                mark,
                fletch::dns::ROUTING_MARK.load(Ordering::Acquire),
                fletch::dns::current_egress_iface(),
            ));
            if cfg.device == "fletch-new0" {
                bail!("simulated TUN open failure");
            }
            Ok(())
        })
        .await;
    assert!(err.is_err(), "simulated TUN reload failure must return Err");
    assert_eq!(
        reload_events,
        vec![
            (
                "fletch-new0".to_string(),
                200,
                200,
                Some("eth1".to_string())
            ),
            (
                "fletch-old0".to_string(),
                100,
                100,
                Some("eth0".to_string())
            ),
        ],
        "global egress mark/iface must be rolled back BEFORE reopening the old TUN"
    );
    assert_eq!(fletch::dns::ROUTING_MARK.load(Ordering::Acquire), 100);
    assert_eq!(fletch::dns::current_egress_iface().as_deref(), Some("eth0"));

    // Restored slot must retain mark=100 so re-applying the old config is a no-op.
    rb.sync_tun_mock_for_test(&cfg_old, false, Some((100, "eth0")), |_, _, _| {
        panic!("restored TUN slot must match mark=100 and hit no-op fast path");
    })
    .await
    .unwrap();

    rb.shutdown_all().await;
    sd.cancel();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_egress_mark_and_bind_device_errors_propagate() {
    use socket2::{Domain, Protocol, Socket, Type};

    struct EgressRestoreGuard(u32, String);
    impl Drop for EgressRestoreGuard {
        fn drop(&mut self) {
            fletch::dns::set_linux_egress_options(self.0, &self.1);
        }
    }

    let _restore = EgressRestoreGuard(
        fletch::dns::ROUTING_MARK.load(Ordering::Acquire),
        fletch::dns::current_egress_iface().unwrap_or_default(),
    );

    // 1. Non-existent SO_BINDTODEVICE interface must error on non-loopback UDP and TCP,
    //    while loopback sockets skip egress options and still succeed.
    fletch::dns::set_linux_egress_options(0, "fletch_no_if99");
    let udp_err = fletch::dns::resolver::create_std_udp_socket_for_ip(false, false)
        .expect_err("non-existent interface-name must fail UDP socket creation");
    assert!(
        format!("{udp_err:#}").contains("SO_BINDTODEVICE"),
        "unexpected UDP error: {udp_err:#}"
    );
    let tcp_err = fletch::dns::resolver::dial_physical_tcp(
        "192.0.2.1:80".parse().unwrap(),
        Duration::from_millis(200),
    )
    .await
    .expect_err("non-existent interface-name must fail TCP dial");
    assert!(
        format!("{tcp_err:#}").contains("SO_BINDTODEVICE"),
        "unexpected TCP error: {tcp_err:#}"
    );
    assert!(
        fletch::dns::resolver::create_std_udp_socket_for_ip(false, true).is_ok(),
        "loopback socket must not apply egress SO_BINDTODEVICE"
    );

    // 2. Non-zero SO_MARK must propagate EPERM on unprivileged environments for both
    //    outbound physical sockets and TPROXY transparent reply sockets.
    let probe = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    let unprivileged_mark = probe.set_mark(0x1a0a).is_err();
    fletch::dns::set_linux_egress_options(0x1a0a, "");
    if unprivileged_mark {
        let mark_err = fletch::dns::resolver::create_std_udp_socket_for_ip(false, false)
            .expect_err("unprivileged SO_MARK must fail egress socket creation");
        assert!(
            format!("{mark_err:#}").contains("SO_MARK"),
            "unexpected SO_MARK error: {mark_err:#}"
        );
        assert!(
            fletch::dns::resolver::create_std_udp_socket_for_ip(false, true).is_ok(),
            "loopback socket must not apply egress SO_MARK"
        );
        let tproxy_err = fletch::inbound::tproxy::open_transparent_reply_socket(
            "127.0.0.1:0".parse().unwrap(),
            0x1a0a,
        )
        .expect_err("unprivileged SO_MARK must fail TPROXY reply socket creation");
        assert_eq!(
            tproxy_err.kind(),
            io::ErrorKind::PermissionDenied,
            "unexpected TPROXY reply socket error: {tproxy_err}"
        );
    } else {
        assert!(
            fletch::dns::resolver::create_std_udp_socket_for_ip(false, false).is_ok(),
            "privileged SO_MARK egress socket creation should succeed"
        );
    }
}

#[tokio::test]
async fn egress_context_multi_tunnel_isolation_and_global_epoch_eviction() {
    struct EgressRestoreGuard(u32, String);
    impl Drop for EgressRestoreGuard {
        fn drop(&mut self) {
            fletch::dns::set_linux_egress_options(self.0, &self.1);
        }
    }

    let prev_mark = fletch::dns::ROUTING_MARK.load(Ordering::Acquire);
    let prev_iface = fletch::dns::current_egress_iface().unwrap_or_default();
    let _restore = EgressRestoreGuard(prev_mark, prev_iface.clone());

    let tmp_a = tempfile::tempdir().unwrap();
    let tmp_b = tempfile::tempdir().unwrap();
    let cfg_a = fletch::config::parse_and_validate_yaml(
        "mode: rule\nrouting-mark: 101\ninterface-name: eth-iso-a\nkeep-alive-idle: 15\nkeep-alive-interval: 15\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    let cfg_b = fletch::config::parse_and_validate_yaml(
        "mode: rule\nrouting-mark: 202\ninterface-name: eth-iso-b\nkeep-alive-idle: 45\nkeep-alive-interval: 25\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();

    let tun_a = Tunnel::from_config_isolated(cfg_a, tmp_a.path()).unwrap();
    let tun_b = Tunnel::from_config_isolated(cfg_b, tmp_b.path()).unwrap();

    // Isolated tunnels must never disturb process-global egress options.
    assert_eq!(fletch::dns::ROUTING_MARK.load(Ordering::Acquire), prev_mark);
    assert_eq!(
        fletch::dns::current_egress_iface().unwrap_or_default(),
        prev_iface
    );

    assert!(tun_a.egress.is_isolated());
    assert!(tun_b.egress.is_isolated());
    assert!(Arc::ptr_eq(&tun_a.egress, tun_a.dns.egress()));
    assert!(Arc::ptr_eq(&tun_b.egress, tun_b.dns.egress()));
    assert_eq!(tun_a.egress.routing_mark(), 101);
    assert_eq!(tun_a.egress.current_iface().as_deref(), Some("eth-iso-a"));
    assert_eq!(tun_a.egress.tcp_keepalive(), (15, 15));
    assert_eq!(tun_b.egress.routing_mark(), 202);
    assert_eq!(tun_b.egress.current_iface().as_deref(), Some("eth-iso-b"));
    assert_eq!(tun_b.egress.tcp_keepalive(), (45, 25));

    let gen_a0 = tun_a.egress.generation();
    let gen_b0 = tun_b.egress.generation();

    // Reloading Tunnel A updates only Tunnel A's egress generation and options.
    let cfg_a2 = fletch::config::parse_and_validate_yaml(
        "mode: rule\nrouting-mark: 303\ninterface-name: eth-iso-a2\nkeep-alive-idle: 60\nkeep-alive-interval: 20\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    tun_a.reload_config(cfg_a2).await.unwrap();
    assert_eq!(tun_a.egress.routing_mark(), 303);
    assert_eq!(tun_a.egress.current_iface().as_deref(), Some("eth-iso-a2"));
    assert_eq!(tun_a.egress.tcp_keepalive(), (60, 20));
    assert!(tun_a.egress.generation() > gen_a0);
    assert_eq!(
        tun_b.egress.generation(),
        gen_b0,
        "reloading Tunnel A must not bump Tunnel B's isolated egress generation"
    );
    assert_eq!(tun_b.egress.routing_mark(), 202);
    assert_eq!(tun_b.egress.current_iface().as_deref(), Some("eth-iso-b"));

    // Process-wide network-switch invalidation still advances both isolated tunnels.
    let gen_a1 = tun_a.egress.generation();
    let gen_b1 = tun_b.egress.generation();
    fletch::dns::bump_egress_generation();
    assert!(tun_a.egress.generation() > gen_a1);
    assert!(tun_b.egress.generation() > gen_b1);
}

#[test]
fn linux_route_rt_tables_aliases_hex_fwmark_whitelist_and_crash_exhaustion() {
    use fletch::inbound::tun::linux_route::{
        classify_route_table, has_main_suppress_rule, parse_fwmark_spec, parse_rt_table_aliases,
        IpCmdRunner, LinuxAutoRouteGuard, RouteTableOwnership, LINUX_AUTO_ROUTE_MAIN_PREF,
        LINUX_AUTO_ROUTE_PREF, LINUX_AUTO_ROUTE_TABLE_BASE, LINUX_AUTO_ROUTE_TABLE_SCAN,
    };

    // 1. rt_tables parsing, fwmark normalization, strict whitelist, and strict route classification.
    let aliases = parse_rt_table_aliases(
        "# comment line\n2022\tcustom_vpn # trailing comment\n0x7e7 other_tbl\nmalformed\n",
    );
    assert_eq!(aliases.get(&2022), Some(&vec!["custom_vpn".to_string()]));
    assert_eq!(aliases.get(&2023), Some(&vec!["other_tbl".to_string()]));

    assert_eq!(parse_fwmark_spec("6666"), Some((6666, u32::MAX)));
    assert_eq!(parse_fwmark_spec("0x1a0a"), Some((6666, u32::MAX)));
    assert_eq!(
        parse_fwmark_spec("0x1a0a/0xffffffff"),
        Some((6666, u32::MAX))
    );
    assert_eq!(parse_fwmark_spec("0x1a0a/0xff"), Some((0x0a, 0xff)));

    assert!(has_main_suppress_rule(
        "8999:\tfrom all lookup main suppress_prefixlength 0",
        LINUX_AUTO_ROUTE_MAIN_PREF
    ));
    assert!(has_main_suppress_rule(
        "8999:\tfrom all lookup 254 suppress_prefixlength 0",
        LINUX_AUTO_ROUTE_MAIN_PREF
    ));
    assert!(!has_main_suppress_rule(
        "8999:\tfrom all l3mdev 1 lookup main suppress_prefixlength 0",
        LINUX_AUTO_ROUTE_MAIN_PREF
    ));
    assert!(!has_main_suppress_rule(
        "8999:\tfrom all to 10.0.0.0/8 lookup main suppress_prefixlength 0",
        LINUX_AUTO_ROUTE_MAIN_PREF
    ));

    assert_eq!(
        classify_route_table(Some("default dev fletch0 proto static\n"), "fletch0"),
        RouteTableOwnership::OwnedByDev
    );
    assert_eq!(
        classify_route_table(Some("10.99.0.0/16 dev fletch0\n"), "fletch0"),
        RouteTableOwnership::Foreign
    );
    assert_eq!(
        classify_route_table(
            Some("default nexthop via 10.0.0.1 dev fletch0 nexthop via 10.0.0.2 dev eth0\n"),
            "fletch0"
        ),
        RouteTableOwnership::Foreign
    );

    #[derive(Default)]
    struct EdgeState {
        rules: HashMap<String, Vec<String>>,
        tables: HashMap<(String, String), Vec<String>>,
        hex_display_only: bool,
    }
    struct EdgeRunner(parking_lot::Mutex<EdgeState>);
    impl IpCmdRunner for EdgeRunner {
        fn query(&self, args: &[&str]) -> anyhow::Result<Option<String>> {
            let st = self.0.lock();
            match args {
                [fam, "rule", "show"] => Ok(Some(
                    st.rules.get(*fam).map(|v| v.join("\n")).unwrap_or_default(),
                )),
                [fam, "route", "show", "table", tbl] => Ok(st
                    .tables
                    .get(&((*fam).to_string(), (*tbl).to_string()))
                    .filter(|v| !v.is_empty())
                    .map(|v| v.join("\n"))),
                other => bail!("unexpected query: {other:?}"),
            }
        }
        fn run(&self, args: &[&str]) -> anyhow::Result<()> {
            let mut st = self.0.lock();
            match args {
                [fam, "route", "replace", "default", "dev", dev, "table", tbl] => {
                    let e = st
                        .tables
                        .entry(((*fam).to_string(), (*tbl).to_string()))
                        .or_default();
                    e.retain(|l| !l.starts_with("default "));
                    e.push(format!("default dev {dev}"));
                    Ok(())
                }
                [fam, "rule", "add", "table", "main", "suppress_prefixlength", "0", "pref", pref] =>
                {
                    st.rules
                        .entry((*fam).to_string())
                        .or_default()
                        .push(format!(
                            "{pref}:\tfrom all lookup main suppress_prefixlength 0"
                        ));
                    Ok(())
                }
                [fam, "rule", "add", "not", "fwmark", mark, "table", tbl, "pref", pref] => {
                    let shown = if st.hex_display_only {
                        let (v, m) = parse_fwmark_spec(mark).unwrap();
                        format!("{v:#x}/{m:#x}")
                    } else {
                        (*mark).to_string()
                    };
                    st.rules
                        .entry((*fam).to_string())
                        .or_default()
                        .push(format!("{pref}:\tnot from all fwmark {shown} lookup {tbl}"));
                    Ok(())
                }
                other => bail!("unexpected run: {other:?}"),
            }
        }
        fn run_ok(&self, args: &[&str]) -> bool {
            let mut st = self.0.lock();
            match args {
                [fam, "rule", "del", "not", "fwmark", mark, "table", tbl, "pref", pref] => {
                    let Some(list) = st.rules.get_mut(*fam) else {
                        return false;
                    };
                    let pref_c = format!("{pref}:");
                    if let Some(pos) = list.iter().position(|line| {
                        let toks: Vec<&str> = line.split_whitespace().collect();
                        toks.first() == Some(&pref_c.as_str())
                            && toks.contains(&"not")
                            && toks.windows(2).any(|w| w[0] == "fwmark" && w[1] == *mark)
                            && toks.windows(2).any(|w| w[0] == "lookup" && w[1] == *tbl)
                    }) {
                        list.remove(pos);
                        true
                    } else {
                        false
                    }
                }
                [fam, "rule", "del", "table", "main", "suppress_prefixlength", "0", "pref", pref] =>
                {
                    let Some(list) = st.rules.get_mut(*fam) else {
                        return false;
                    };
                    let want = format!("{pref}:\tfrom all lookup main suppress_prefixlength 0");
                    if let Some(pos) = list.iter().position(|l| l == &want) {
                        list.remove(pos);
                        true
                    } else {
                        false
                    }
                }
                [fam, "route", "del", "default", "dev", dev, "table", tbl] => {
                    let Some(list) = st.tables.get_mut(&((*fam).to_string(), (*tbl).to_string()))
                    else {
                        return false;
                    };
                    let want = format!("default dev {dev}");
                    if let Some(pos) = list.iter().position(|l| l == &want) {
                        list.remove(pos);
                        true
                    } else {
                        false
                    }
                }
                ["link", "set", "dev", _, "down"] => true,
                _ => false,
            }
        }
    }

    // 2. Named rt_tables alias prevents colliding on table 2022, and hex/mask cleanup removes rule.
    {
        let runner = EdgeRunner(parking_lot::Mutex::new(EdgeState {
            rules: HashMap::from([(
                "-4".into(),
                vec!["9001:\tfrom all lookup custom_vpn".into()],
            )]),
            tables: HashMap::new(),
            hex_display_only: true,
        }));
        let mut guard = LinuxAutoRouteGuard::with_table_aliases("fletch0".into(), aliases.clone());
        guard.install_family("-4", "6666", &runner).unwrap();
        assert_eq!(
            guard.families()[0].table,
            "2023",
            "table 2022 referenced via alias `custom_vpn` must be skipped"
        );
        guard.cleanup_with(&runner);
        let st = runner.0.lock();
        assert_eq!(
            st.rules.get("-4").unwrap(),
            &vec!["9001:\tfrom all lookup custom_vpn".to_string()],
            "hex/mask-formatted 0x1a0a/0xffffffff fwmark rule must be removed cleanly"
        );
    }

    // 3. 16-table SIGKILL exhaustion recovery: reclaim empty table holding ONLY our stale mark,
    //    never reclaiming a table that also carries a foreign mark rule.
    {
        let mut stale_rules = vec![
            format!("{LINUX_AUTO_ROUTE_PREF}:\tnot from all fwmark 0x9999 lookup 2022"),
            format!("{LINUX_AUTO_ROUTE_PREF}:\tnot from all fwmark 0x1a0a lookup 2022"),
        ];
        for id in (LINUX_AUTO_ROUTE_TABLE_BASE + 1)
            ..(LINUX_AUTO_ROUTE_TABLE_BASE + LINUX_AUTO_ROUTE_TABLE_SCAN)
        {
            stale_rules.push(format!(
                "{LINUX_AUTO_ROUTE_PREF}:\tnot from all fwmark 0x1a0a lookup {id}"
            ));
        }
        let runner = EdgeRunner(parking_lot::Mutex::new(EdgeState {
            rules: HashMap::from([("-4".into(), stale_rules)]),
            tables: HashMap::new(),
            hex_display_only: false,
        }));
        let mut guard = LinuxAutoRouteGuard::with_table_aliases("fletch0".into(), HashMap::new());
        guard.install_family("-4", "6666", &runner).unwrap();
        assert_eq!(
            guard.families()[0].table,
            "2023",
            "must skip table 2022 (has foreign 0x9999 rule) and reclaim purely-owned stale 2023"
        );
        guard.cleanup_with(&runner);
        let st = runner.0.lock();
        assert!(st
            .rules
            .get("-4")
            .unwrap()
            .iter()
            .any(|l| l.contains("0x9999") && l.contains("lookup 2022")));
        assert!(!st
            .rules
            .get("-4")
            .unwrap()
            .iter()
            .any(|l| l.contains("lookup 2023")));
    }
}

#[tokio::test]
async fn halo_effective_plan_scopes_pools_and_skips_unused_reapers() {
    use fletch::proxy::outbound::halo::HaloOutbound;
    use fletch::transport::halo::HaloTelemetry;

    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let dns = DnsResolver::new(&DnsConfig::default(), &HashMap::new(), geo, false);

    let make = |name: &str, net: &str, flow: Option<&str>, udp_mode: Option<&str>| {
        let cfg = ProxyConfig {
            name: name.into(),
            proto: "halo".into(),
            server: "127.0.0.1".into(),
            port: 443,
            password: Some("plan-scope-test-pw".into()),
            network: Some(net.into()),
            flow: flow.map(Into::into),
            udp_relay_mode: udp_mode.map(Into::into),
            udp: Some(true),
            skip_cert_verify: Some(true),
            ..Default::default()
        };
        HaloOutbound::from_config_with_concurrency(&cfg, dns.clone(), false).unwrap()
    };

    let ob_quic = make("plan-quic", "quic", None, Some("auto"));
    let ob_h2 = make("plan-h2", "h2", None, Some("auto"));
    let ob_tcp = make("plan-tcp", "tcp", Some("halo-splice"), Some("auto"));
    let ob_auto = make("plan-auto", "auto", None, Some("auto"));
    let ob_auto_splice = make(
        "plan-auto-splice",
        "auto",
        Some("halo-splice"),
        Some("stream"),
    );

    // (uses_quic, has_h2_pool, has_tcp_standby, idle_reaper_running)
    assert_eq!(ob_quic.debug_pool_presence(), (true, false, false, false));
    assert_eq!(ob_h2.debug_pool_presence(), (false, true, false, false));
    assert_eq!(ob_tcp.debug_pool_presence(), (false, false, true, false));
    assert_eq!(ob_auto.debug_pool_presence(), (true, true, false, false));
    assert_eq!(
        ob_auto_splice.debug_pool_presence(),
        (true, false, true, false)
    );

    // Telemetry snapshot must retain exact schema parity even when optional pools are None.
    let pools = HaloTelemetry::global().pools_json();
    let arr = pools["pools"].as_array().unwrap();
    for name in [
        "plan-quic",
        "plan-h2",
        "plan-tcp",
        "plan-auto",
        "plan-auto-splice",
    ] {
        let entry = arr
            .iter()
            .find(|v| v["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("missing pool snapshot for {name}"));
        assert_eq!(entry["h2Conns"].as_u64(), Some(0));
        assert_eq!(entry["h2FastLane"].as_bool(), Some(false));
        assert_eq!(entry["tcpStandbyConns"].as_u64(), Some(0));
    }
}

#[test]
fn smart_engine_relocated_prior_epoch_and_score_equivalence() {
    fletch::proxy::group::smart_engine::verify_smart_engine_unit_invariants_for_test();
}

#[test]
fn egress_options_snapshot_atomic_under_concurrent_hot_reload() {
    use fletch::egress::{
        bump_egress_generation, set_linux_egress_options, EgressContext, EGRESS_GENERATION,
        ROUTING_MARK,
    };
    use socket2::{Domain, Protocol, Socket, Type};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Barrier,
    };

    const PAIRS: [(u32, &str); 3] = [(0x1111, "wan-alpha"), (0x2222, "wan-beta"), (0x3333, "")];
    const UPDATES: usize = 5_000;

    let ctx = EgressContext::new_isolated();
    ctx.set_linux_options(PAIRS[0].0, PAIRS[0].1);
    let base_snap = ctx.snapshot();
    assert_eq!((base_snap.routing_mark, base_snap.iface_str()), PAIRS[0]);

    // Idempotent updates (including surrounding whitespace) must not advance generation.
    ctx.set_linux_options(PAIRS[0].0, "  wan-alpha  ");
    assert_eq!(ctx.snapshot(), base_snap);

    let base_gen = base_snap.generation;
    let done = AtomicBool::new(false);
    let barrier = Barrier::new(5);

    std::thread::scope(|s| {
        s.spawn(|| {
            barrier.wait();
            for step in 1..=UPDATES {
                let (mark, iface) = PAIRS[step % PAIRS.len()];
                ctx.set_linux_options(mark, iface);
                if step % 64 == 0 {
                    // Duplicate update must remain a no-op so step parity stays exact.
                    ctx.set_linux_options(mark, iface);
                }
            }
            done.store(true, Ordering::Release);
        });

        for _ in 0..4 {
            s.spawn(|| {
                barrier.wait();
                let mut last_gen = base_gen;
                let mut reads = 0usize;
                loop {
                    let snap = ctx.snapshot();
                    assert!(
                        snap.generation >= last_gen,
                        "snapshot generation regressed: {} < {}",
                        snap.generation,
                        last_gen
                    );
                    last_gen = snap.generation;
                    let step = (snap.generation - base_gen) as usize;
                    let expected = PAIRS[step % PAIRS.len()];
                    assert_eq!(
                        (snap.routing_mark, snap.iface_str()),
                        expected,
                        "torn egress snapshot observed at gen={} (step={step})",
                        snap.generation
                    );
                    reads += 1;
                    if done.load(Ordering::Acquire) && snap.generation == base_gen + UPDATES as u64
                    {
                        break;
                    }
                }
                assert!(reads > 0);
            });
        }
    });

    let final_snap = ctx.snapshot();
    assert_eq!(final_snap.generation, base_gen + UPDATES as u64);
    assert_eq!(
        (final_snap.routing_mark, final_snap.iface_str()),
        PAIRS[UPDATES % PAIRS.len()]
    );

    // Verify clean socket option binding from a neutral snapshot.
    ctx.set_linux_options(0, "");
    let clean_snap = ctx.snapshot();
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    ctx.bind_socket_options_from_snapshot(&sock, false, &clean_snap)
        .unwrap();

    // Verify ProcessGlobal atomic mirroring and isolation vs global network-switch bumps.
    struct GlobalEgressGuard(u32, String);
    impl Drop for GlobalEgressGuard {
        fn drop(&mut self) {
            set_linux_egress_options(self.0, &self.1);
        }
    }
    let prev_global = EgressContext::global().snapshot();
    let _guard = GlobalEgressGuard(prev_global.routing_mark, prev_global.iface_str().to_owned());

    let iso_before_global_opt = ctx.generation();
    let next_global_mark = prev_global.routing_mark.wrapping_add(1).max(1);
    set_linux_egress_options(next_global_mark, "eth-global-snap");
    let after_global = EgressContext::global().snapshot();
    assert_eq!(after_global.routing_mark, next_global_mark);
    assert_eq!(after_global.iface_str(), "eth-global-snap");
    assert_eq!(ROUTING_MARK.load(Ordering::Acquire), next_global_mark);
    assert_eq!(
        EGRESS_GENERATION.load(Ordering::Acquire),
        after_global.generation
    );
    assert_eq!(
        ctx.generation(),
        iso_before_global_opt,
        "global set_linux_options must not disturb isolated context generation"
    );

    let g_before_bump = EgressContext::global().generation();
    bump_egress_generation();
    assert!(EgressContext::global().generation() > g_before_bump);
    assert!(
        ctx.generation() > iso_before_global_opt,
        "process-wide bump_egress_generation must still advance isolated context generation"
    );
}

#[test]
fn linux_route_prefers_free_table_over_manual_same_dev_route() {
    use fletch::inbound::tun::linux_route::{
        classify_route_table, IpCmdRunner, LinuxAutoRouteGuard, RouteTableOwnership,
        LINUX_AUTO_ROUTE_PREF, LINUX_AUTO_ROUTE_TABLE_BASE, LINUX_AUTO_ROUTE_TABLE_SCAN,
    };

    assert_eq!(
        classify_route_table(Some("default via 10.0.0.1 dev fletch0"), "fletch0"),
        RouteTableOwnership::Foreign
    );
    assert_eq!(
        classify_route_table(Some("default nexthop dev fletch0 weight 1"), "fletch0"),
        RouteTableOwnership::Foreign
    );

    #[derive(Default)]
    struct State {
        rules: HashMap<String, Vec<String>>,
        tables: HashMap<(String, String), Vec<String>>,
        commands: Vec<Vec<String>>,
    }
    struct Runner(parking_lot::Mutex<State>);
    impl IpCmdRunner for Runner {
        fn query(&self, args: &[&str]) -> anyhow::Result<Option<String>> {
            let st = self.0.lock();
            match args {
                [fam, "rule", "show"] => Ok(Some(
                    st.rules.get(*fam).map(|v| v.join("\n")).unwrap_or_default(),
                )),
                [fam, "route", "show", "table", tbl] => Ok(st
                    .tables
                    .get(&((*fam).to_string(), (*tbl).to_string()))
                    .filter(|v| !v.is_empty())
                    .map(|v| v.join("\n"))),
                other => anyhow::bail!("unexpected query: {other:?}"),
            }
        }
        fn run(&self, args: &[&str]) -> anyhow::Result<()> {
            let mut st = self.0.lock();
            st.commands
                .push(args.iter().map(|s| (*s).to_string()).collect());
            match args {
                [fam, "route", "replace", "default", "dev", dev, "table", tbl] => {
                    let e = st
                        .tables
                        .entry(((*fam).to_string(), (*tbl).to_string()))
                        .or_default();
                    e.retain(|l| !l.starts_with("default "));
                    e.push(format!("default dev {dev}"));
                    Ok(())
                }
                [fam, "rule", "add", "table", "main", "suppress_prefixlength", "0", "pref", pref] =>
                {
                    st.rules
                        .entry((*fam).to_string())
                        .or_default()
                        .push(format!(
                            "{pref}:\tfrom all lookup main suppress_prefixlength 0"
                        ));
                    Ok(())
                }
                [fam, "rule", "add", "not", "fwmark", mark, "table", tbl, "pref", pref] => {
                    st.rules
                        .entry((*fam).to_string())
                        .or_default()
                        .push(format!("{pref}:\tnot from all fwmark {mark} lookup {tbl}"));
                    Ok(())
                }
                other => anyhow::bail!("unexpected run: {other:?}"),
            }
        }
        fn run_ok(&self, args: &[&str]) -> bool {
            let mut st = self.0.lock();
            st.commands
                .push(args.iter().map(|s| (*s).to_string()).collect());
            match args {
                [fam, "rule", "del", "not", "fwmark", mark, "table", tbl, "pref", pref] => {
                    let Some(list) = st.rules.get_mut(*fam) else {
                        return false;
                    };
                    let pref_c = format!("{pref}:");
                    if let Some(pos) = list.iter().position(|line| {
                        let toks: Vec<&str> = line.split_whitespace().collect();
                        toks.first() == Some(&pref_c.as_str())
                            && toks.contains(&"not")
                            && toks.windows(2).any(|w| w[0] == "fwmark" && w[1] == *mark)
                            && toks.windows(2).any(|w| w[0] == "lookup" && w[1] == *tbl)
                    }) {
                        list.remove(pos);
                        true
                    } else {
                        false
                    }
                }
                [fam, "rule", "del", "table", "main", "suppress_prefixlength", "0", "pref", pref] =>
                {
                    let Some(list) = st.rules.get_mut(*fam) else {
                        return false;
                    };
                    let want = format!("{pref}:\tfrom all lookup main suppress_prefixlength 0");
                    if let Some(pos) = list.iter().position(|l| l == &want) {
                        list.remove(pos);
                        true
                    } else {
                        false
                    }
                }
                [fam, "route", "del", "default", "dev", dev, "table", tbl] => {
                    let Some(list) = st.tables.get_mut(&((*fam).to_string(), (*tbl).to_string()))
                    else {
                        return false;
                    };
                    let want = format!("default dev {dev}");
                    if let Some(pos) = list.iter().position(|l| l == &want) {
                        list.remove(pos);
                        true
                    } else {
                        false
                    }
                }
                ["link", "set", "dev", _, "down"] => true,
                _ => false,
            }
        }
    }

    // A. Manual `default dev fletch0` in table 2022 (no pref-9000 rule) must be skipped
    //    when a completely free table (2023) is available, and remain untouched on cleanup.
    {
        let runner = Runner(parking_lot::Mutex::new(State {
            rules: HashMap::new(),
            tables: HashMap::from([(
                ("-4".into(), "2022".into()),
                vec!["default dev fletch0".into()],
            )]),
            commands: Vec::new(),
        }));
        let mut guard = LinuxAutoRouteGuard::with_table_aliases("fletch0".into(), HashMap::new());
        guard.install_family("-4", "6666", &runner).unwrap();
        assert_eq!(guard.families()[0].table, "2023");
        assert!(guard.families()[0].added_default_route);
        guard.cleanup_with(&runner);
        let st = runner.0.lock();
        assert_eq!(
            st.tables.get(&("-4".into(), "2022".into())).unwrap(),
            &vec!["default dev fletch0".to_string()],
            "user-created default route in 2022 must survive untouched"
        );
        assert!(st
            .tables
            .get(&("-4".into(), "2023".into()))
            .is_none_or(Vec::is_empty));
    }

    // B. Crashed Fletch table 2023 (`default dev fletch0` + stale pref-9000 `not fwmark` rule)
    //    must still be reclaimed ahead of empty table 2022 so the stale rule stops hijacking traffic.
    {
        let runner = Runner(parking_lot::Mutex::new(State {
            rules: HashMap::from([(
                "-4".into(),
                vec![format!(
                    "{LINUX_AUTO_ROUTE_PREF}:\tnot from all fwmark 0x64 lookup 2023"
                )],
            )]),
            tables: HashMap::from([(
                ("-4".into(), "2023".into()),
                vec!["default dev fletch0".into()],
            )]),
            commands: Vec::new(),
        }));
        let mut guard = LinuxAutoRouteGuard::with_table_aliases("fletch0".into(), HashMap::new());
        guard.install_family("-4", "6666", &runner).unwrap();
        assert_eq!(guard.families()[0].table, "2023");
        assert!(guard.families()[0].added_default_route);
        guard.cleanup_with(&runner);
        let st = runner.0.lock();
        assert!(
            st.rules.get("-4").is_none_or(Vec::is_empty),
            "stale 0x64 rule and current 6666 rule must both be removed"
        );
        assert!(st
            .tables
            .get(&("-4".into(), "2023".into()))
            .is_none_or(Vec::is_empty));
    }

    // C. Manual `default dev fletch0` in 2022 referenced by a foreign policy rule must never
    //    be hijacked even when all 15 remaining tables are occupied.
    {
        let mut tables = HashMap::from([(
            ("-4".into(), "2022".into()),
            vec!["default dev fletch0".into()],
        )]);
        for id in (LINUX_AUTO_ROUTE_TABLE_BASE + 1)
            ..(LINUX_AUTO_ROUTE_TABLE_BASE + LINUX_AUTO_ROUTE_TABLE_SCAN)
        {
            tables.insert(
                ("-4".into(), id.to_string()),
                vec!["default dev wg0".into()],
            );
        }
        let runner = Runner(parking_lot::Mutex::new(State {
            rules: HashMap::from([(
                "-4".into(),
                vec!["5000:\tfrom 10.20.0.0/16 lookup 2022".into()],
            )]),
            tables,
            commands: Vec::new(),
        }));
        let mut guard = LinuxAutoRouteGuard::with_table_aliases("fletch0".into(), HashMap::new());
        let err = guard
            .install_family("-4", "6666", &runner)
            .expect_err("foreign-referenced OwnedByDev table must never be hijacked");
        assert!(err.to_string().contains("no available Linux routing table"));
        guard.cleanup_with(&runner);
        let st = runner.0.lock();
        assert_eq!(
            st.tables.get(&("-4".into(), "2022".into())).unwrap(),
            &vec!["default dev fletch0".to_string()]
        );
        assert_eq!(
            st.rules.get("-4").unwrap(),
            &vec!["5000:\tfrom 10.20.0.0/16 lookup 2022".to_string()]
        );
    }

    // D. When all 15 other tables are occupied and 2022 holds an unreferenced `default dev fletch0`,
    //    fallback reuses 2022 without overwriting or deleting the pre-existing route on exit.
    {
        let mut tables = HashMap::from([(
            ("-4".into(), "2022".into()),
            vec!["default dev fletch0".into()],
        )]);
        for id in (LINUX_AUTO_ROUTE_TABLE_BASE + 1)
            ..(LINUX_AUTO_ROUTE_TABLE_BASE + LINUX_AUTO_ROUTE_TABLE_SCAN)
        {
            tables.insert(
                ("-4".into(), id.to_string()),
                vec!["default dev wg0".into()],
            );
        }
        let runner = Runner(parking_lot::Mutex::new(State {
            rules: HashMap::new(),
            tables,
            commands: Vec::new(),
        }));
        let mut guard = LinuxAutoRouteGuard::with_table_aliases("fletch0".into(), HashMap::new());
        guard.install_family("-4", "6666", &runner).unwrap();
        assert_eq!(guard.families()[0].table, "2022");
        assert!(
            !guard.families()[0].added_default_route,
            "fallback reuse of unreferenced OwnedByDev table must not claim route ownership"
        );
        guard.cleanup_with(&runner);
        let st = runner.0.lock();
        assert!(
            !st.commands
                .iter()
                .any(|c| c.get(1).map(String::as_str) == Some("route")),
            "fallback reuse must neither replace nor delete pre-existing manual route: {:?}",
            st.commands
        );
        assert_eq!(
            st.tables.get(&("-4".into(), "2022".into())).unwrap(),
            &vec!["default dev fletch0".to_string()],
            "pre-existing manual default route must remain intact after cleanup"
        );
        assert!(st.rules.get("-4").is_none_or(Vec::is_empty));
    }
}
