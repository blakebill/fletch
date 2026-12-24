use super::*;

#[tokio::test]
async fn l4_only_half_close_io_rst_cancel_and_ai_long_think_preservation() {
    use fletch::common::stream::DEFAULT_HALF_CLOSE_IDLE_TIMEOUT;
    use fletch::hub::start_controller;
    use fletch::inbound::mixed::start_mixed_listener;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    init_crypto_provider();
    assert_eq!(DEFAULT_HALF_CLOSE_IDLE_TIMEOUT, Duration::from_secs(8));

    // Custom outbound stream for Mode 2: replies once, then raises a real L4 IO ConnectionReset.
    struct ResetAfterFirstReplyStream(tokio::io::DuplexStream);
    impl AsyncRead for ResetAfterFirstReplyStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let before = buf.filled().len();
            match Pin::new(&mut self.0).poll_read(cx, buf) {
                Poll::Ready(Ok(())) if buf.filled().len() == before => {
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "simulated outbound L4 TCP RST",
                    )))
                }
                other => other,
            }
        }
    }
    impl AsyncWrite for ResetAfterFirstReplyStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    // Scripted mock proxy outbound keyed by dst_ip last octet
    struct ScriptedL4Outbound;
    #[async_trait::async_trait]
    impl fletch::proxy::OutboundHandler for ScriptedL4Outbound {
        fn name(&self) -> &str {
            "mock-proxy"
        }
        fn proto_type(&self) -> &str {
            "Trojan"
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(&self, meta: &Metadata) -> anyhow::Result<fletch::proxy::DialedTcp> {
            let (relay_side, mut peer) = tokio::io::duplex(64 * 1024);
            let mode = match meta.dst_ip {
                Some(IpAddr::V4(v4)) => v4.octets()[3],
                _ => 0,
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8 * 1024];
                match mode {
                    // 1: Real remote EOF (read == 0) while draining client HTTP/2 PINGs
                    1 => {
                        if peer.read(&mut buf).await.unwrap_or(0) > 0 {
                            let _ = peer.write_all(b"H2-RESP").await;
                            let _ = peer.flush().await;
                            let _ = peer.shutdown().await;
                            while let Ok(k) = peer.read(&mut buf).await {
                                if k == 0 {
                                    break;
                                }
                            }
                        }
                    }
                    // 2: Writes partial reply then drops peer -> ResetAfterFirstReplyStream emits L4 ConnectionReset
                    2 => {
                        if peer.read(&mut buf).await.unwrap_or(0) > 0 {
                            let _ = peer.write_all(b"PARTIAL").await;
                            let _ = peer.flush().await;
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                    // 3: AI assistant (:443) long silent pause + long silent thinking (> 2x half-close timeout)
                    3 => {
                        if peer.read(&mut buf).await.unwrap_or(0) > 0 {
                            let _ = peer.write_all(b"H2-ACK").await;
                            let _ = peer.flush().await;
                            if peer.read(&mut buf).await.unwrap_or(0) > 0 {
                                tokio::time::sleep(Duration::from_millis(380)).await;
                                let _ = peer.write_all(b"AGY-FIRST-BYTE-OK").await;
                                let _ = peer.flush().await;
                                let _ = peer.shutdown().await;
                                while let Ok(k) = peer.read(&mut buf).await {
                                    if k == 0 {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    // 4: Hold open cleanly for DELETE /connections/{id}
                    4 => {
                        let n = peer.read(&mut buf).await.unwrap_or(0);
                        if n > 0 {
                            let _ = peer.write_all(b"OK-HOLD").await;
                            let _ = peer.flush().await;
                            while let Ok(k) = peer.read(&mut buf).await {
                                if k == 0 {
                                    break;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            });
            let stream: fletch::common::stream::BoxedStream = if mode == 2 {
                Box::new(ResetAfterFirstReplyStream(relay_side))
            } else {
                Box::new(relay_side)
            };
            Ok(fletch::proxy::DialedTcp::simple(stream, "mock-proxy"))
        }
        async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<fletch::proxy::DialedUdp> {
            anyhow::bail!("no udp")
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let yaml = r#"
mixed-port: 0
mode: rule
log-level: silent
tun:
  enable: true
  device: Fletch TUN
  mtu: 1500
rules:
  - MATCH,mock-proxy
"#;
    let cfg = parse_and_validate_yaml(yaml).unwrap();
    let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
    tunnel
        .proxies
        .write()
        .insert("mock-proxy".to_string(), Arc::new(ScriptedL4Outbound));
    tunnel.set_half_close_timeout(Duration::from_millis(160));

    let shutdown = CancellationToken::new();
    let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(512);
    let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(512);
    tokio::spawn(run_tun_stack(
        cfg.tun.clone(),
        tunnel.clone(),
        to_stack_rx,
        from_stack_tx,
        shutdown.clone(),
    ));

    let mixed_addr = start_mixed_listener(
        "127.0.0.1:0".parse().unwrap(),
        tunnel.clone(),
        shutdown.clone(),
    )
    .await
    .unwrap();
    let ctrl_addr = start_controller(
        "127.0.0.1:0",
        String::new(),
        None,
        tunnel.clone(),
        None,
        shutdown.clone(),
    )
    .await
    .unwrap();

    let mut cli_dev = MockTunDevice::new(1500);
    let t0 = Instant::now();
    let now_fn = || SmolInstant::from_millis(t0.elapsed().as_millis() as i64);
    let mut cli_iface =
        Interface::new(SmolConfig::new(HardwareAddress::Ip), &mut cli_dev, now_fn());
    cli_iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 0));
    });
    let _ = cli_iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
    let mut cli_sockets = SocketSet::new(Vec::new());

    fn tcp_flags_of(pkt: &[u8]) -> Option<u8> {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
            return None;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        (pkt.len() >= ihl + 14).then(|| pkt[ihl + 13])
    }

    #[allow(clippy::too_many_arguments)]
    async fn pump_client_once(
        iface: &mut Interface,
        dev: &mut MockTunDevice,
        sockets: &mut SocketSet<'_>,
        to_stack: &mpsc::Sender<Vec<u8>>,
        from_stack: &mut mpsc::Receiver<Vec<u8>>,
        now: SmolInstant,
        saw_rst: &mut bool,
        saw_fin: &mut bool,
    ) {
        let _ = iface.poll(now, dev, sockets);
        while let Some(pkt) = dev.tx.pop_front() {
            to_stack.send(pkt).await.unwrap();
        }
        if let Ok(Some(in_pkt)) =
            tokio::time::timeout(Duration::from_millis(10), from_stack.recv()).await
        {
            if let Some(f) = tcp_flags_of(&in_pkt) {
                if (f & 0x04) != 0 {
                    *saw_rst = true;
                }
                if (f & 0x01) != 0 {
                    *saw_fin = true;
                }
            }
            dev.rx.push_back(in_pkt);
            while let Ok(more) = from_stack.try_recv() {
                if let Some(f) = tcp_flags_of(&more) {
                    if (f & 0x04) != 0 {
                        *saw_rst = true;
                    }
                    if (f & 0x01) != 0 {
                        *saw_fin = true;
                    }
                }
                dev.rx.push_back(more);
            }
            let _ = iface.poll(now, dev, sockets);
            while let Some(pkt) = dev.tx.pop_front() {
                to_stack.send(pkt).await.unwrap();
            }
        }
    }

    // A) TUN smoltcp: Real remote EOF (read == 0) + client CLOSE_WAIT PINGs -> bounded half-close timeout + RST
    {
        let h = cli_sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 16384]),
            TcpSocketBuffer::new(vec![0u8; 16384]),
        ));
        cli_sockets
            .get_mut::<TcpSocket>(h)
            .connect(
                cli_iface.context(),
                IpEndpoint::new(IpAddress::v4(10, 250, 0, 1), 443),
                43001,
            )
            .unwrap();
        let (mut sent, mut got, mut saw_rst, mut saw_fin) = (false, Vec::new(), false, false);
        let (mut last_ping, mut eof_at) = (Instant::now(), None);
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            pump_client_once(
                &mut cli_iface,
                &mut cli_dev,
                &mut cli_sockets,
                &to_stack_tx,
                &mut from_stack_rx,
                now_fn(),
                &mut saw_rst,
                &mut saw_fin,
            )
            .await;
            let s = cli_sockets.get_mut::<TcpSocket>(h);
            if !sent && s.can_send() {
                s.send_slice(b"H2-REQ").unwrap();
                sent = true;
            }
            if s.can_recv() {
                let _ = s.recv(|d| {
                    got.extend_from_slice(d);
                    (d.len(), ())
                });
            }
            if sent && !s.may_recv() && eof_at.is_none() {
                eof_at = Some(Instant::now());
                last_ping = Instant::now();
            }
            if eof_at.is_some() && s.can_send() && last_ping.elapsed() >= Duration::from_millis(45)
            {
                let _ = s.send_slice(b"H2-PING01");
                last_ping = Instant::now();
            }
            if s.state() == TcpState::Closed && saw_rst {
                break;
            }
        }
        assert_eq!(got.as_slice(), b"H2-RESP");
        assert!(
            saw_fin,
            "real remote EOF must first deliver FIN to TUN client"
        );
        assert!(
            saw_rst,
            "half-close timeout must immediately emit smoltcp RST"
        );
        assert_eq!(cli_sockets.get::<TcpSocket>(h).state(), TcpState::Closed);
        assert!(eof_at.unwrap().elapsed() < Duration::from_millis(1500));
        cli_sockets.remove(h);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);
    }

    // B) TUN smoltcp: Underlying outbound L4 IO error / RST immediately emits smoltcp RST + zero orphan sockets
    {
        let h = cli_sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 16384]),
            TcpSocketBuffer::new(vec![0u8; 16384]),
        ));
        cli_sockets
            .get_mut::<TcpSocket>(h)
            .connect(
                cli_iface.context(),
                IpEndpoint::new(IpAddress::v4(10, 250, 0, 2), 443),
                43002,
            )
            .unwrap();
        let (mut sent, mut got, mut saw_rst, mut saw_fin) = (false, Vec::new(), false, false);
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            pump_client_once(
                &mut cli_iface,
                &mut cli_dev,
                &mut cli_sockets,
                &to_stack_tx,
                &mut from_stack_rx,
                now_fn(),
                &mut saw_rst,
                &mut saw_fin,
            )
            .await;
            let s = cli_sockets.get_mut::<TcpSocket>(h);
            if !sent && s.can_send() {
                s.send_slice(b"REQ").unwrap();
                sent = true;
            }
            if s.can_recv() {
                let _ = s.recv(|d| {
                    got.extend_from_slice(d);
                    (d.len(), ())
                });
            }
            if s.state() == TcpState::Closed && saw_rst {
                break;
            }
        }
        assert_eq!(got.as_slice(), b"PARTIAL");
        assert!(
            saw_rst,
            "underlying outbound L4 IO error/RST must immediately emit smoltcp RST"
        );
        assert_eq!(cli_sockets.get::<TcpSocket>(h).state(), TcpState::Closed);
        cli_sockets.remove(h);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);
    }

    // C) AI long-think & silent pause preservation (agy :443) over TUN smoltcp (reusing 4-tuple port 43001 -> proves no orphan!)
    {
        let h = cli_sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 16384]),
            TcpSocketBuffer::new(vec![0u8; 16384]),
        ));
        cli_sockets
            .get_mut::<TcpSocket>(h)
            .connect(
                cli_iface.context(),
                IpEndpoint::new(IpAddress::v4(10, 250, 0, 3), 443),
                43001,
            )
            .unwrap();
        let (mut sent_init, mut sent_prompt, mut got, mut saw_rst, mut saw_fin) =
            (false, false, Vec::new(), false, false);
        let mut ack_at: Option<Instant> = None;
        let dl = Instant::now() + Duration::from_secs(3);
        while Instant::now() < dl {
            pump_client_once(
                &mut cli_iface,
                &mut cli_dev,
                &mut cli_sockets,
                &to_stack_tx,
                &mut from_stack_rx,
                now_fn(),
                &mut saw_rst,
                &mut saw_fin,
            )
            .await;
            let s = cli_sockets.get_mut::<TcpSocket>(h);
            if !sent_init && s.can_send() {
                s.send_slice(b"H2-SETTINGS").unwrap();
                sent_init = true;
            }
            if s.can_recv() {
                let _ = s.recv(|d| {
                    got.extend_from_slice(d);
                    (d.len(), ())
                });
            }
            if got == b"H2-ACK" && ack_at.is_none() {
                ack_at = Some(Instant::now());
            }
            // Stay completely silent for 340ms (> 2x half-close timeout), then send prompt and wait 380ms for AI first byte
            if !sent_prompt
                && ack_at.is_some_and(|t| t.elapsed() >= Duration::from_millis(340))
                && s.can_send()
            {
                s.send_slice(b"AGY-PROMPT").unwrap();
                sent_prompt = true;
            }
            if sent_prompt && !s.may_recv() {
                s.close();
                break;
            }
        }
        assert_eq!(
            got.as_slice(),
            b"H2-ACKAGY-FIRST-BYTE-OK",
            "AI silent pause + silent thinking on :443 must NEVER be killed"
        );
        assert!(
            saw_fin && !saw_rst,
            "graceful AI completion must finish with FIN and no spurious RST"
        );
        // Pump final FIN/ACK exchange so smoltcp cleanly reaches Closed/TimeWait
        for _ in 0..8 {
            pump_client_once(
                &mut cli_iface,
                &mut cli_dev,
                &mut cli_sockets,
                &to_stack_tx,
                &mut from_stack_rx,
                now_fn(),
                &mut saw_rst,
                &mut saw_fin,
            )
            .await;
        }
        cli_sockets.remove(h);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);
    }

    // D) REST API DELETE /connections/{id} immediately emits smoltcp RST + cleans /connections (and allows 4-tuple reuse)
    {
        let h = cli_sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 16384]),
            TcpSocketBuffer::new(vec![0u8; 16384]),
        ));
        cli_sockets
            .get_mut::<TcpSocket>(h)
            .connect(
                cli_iface.context(),
                IpEndpoint::new(IpAddress::v4(10, 250, 0, 4), 443),
                43004,
            )
            .unwrap();
        let (mut sent, mut got, mut saw_rst, mut saw_fin) = (false, Vec::new(), false, false);
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl && got != b"OK-HOLD" {
            pump_client_once(
                &mut cli_iface,
                &mut cli_dev,
                &mut cli_sockets,
                &to_stack_tx,
                &mut from_stack_rx,
                now_fn(),
                &mut saw_rst,
                &mut saw_fin,
            )
            .await;
            let s = cli_sockets.get_mut::<TcpSocket>(h);
            if !sent && s.can_send() {
                s.send_slice(b"INIT").unwrap();
                sent = true;
            }
            if s.can_recv() {
                let _ = s.recv(|d| {
                    got.extend_from_slice(d);
                    (d.len(), ())
                });
            }
        }
        assert_eq!(got.as_slice(), b"OK-HOLD");
        let snap = tunnel.connections.snapshot();
        assert_eq!(snap.connections.len(), 1);
        let conn_id = snap.connections[0].id.clone();

        let del_t0 = Instant::now();
        let mut api = tokio::net::TcpStream::connect(ctrl_addr).await.unwrap();
        let req = format!("DELETE /connections/{conn_id} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        api.write_all(req.as_bytes()).await.unwrap();
        let mut api_resp = Vec::new();
        let mut tmp_api = [0u8; 256];
        while !api_resp.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = api.read(&mut tmp_api).await.unwrap();
            if n == 0 {
                break;
            }
            api_resp.extend_from_slice(&tmp_api[..n]);
        }
        assert!(std::str::from_utf8(&api_resp)
            .unwrap()
            .starts_with("HTTP/1.1 204"));

        let rst_dl = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < rst_dl {
            pump_client_once(
                &mut cli_iface,
                &mut cli_dev,
                &mut cli_sockets,
                &to_stack_tx,
                &mut from_stack_rx,
                now_fn(),
                &mut saw_rst,
                &mut saw_fin,
            )
            .await;
            if cli_sockets.get::<TcpSocket>(h).state() == TcpState::Closed && saw_rst {
                break;
            }
        }
        assert!(
            saw_rst,
            "DELETE /connections/{{id}} must immediately emit smoltcp RST"
        );
        assert_eq!(cli_sockets.get::<TcpSocket>(h).state(), TcpState::Closed);
        assert!(del_t0.elapsed() < Duration::from_millis(1500));
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);
        cli_sockets.remove(h);

        // Immediately reconnect using the exact same 4-tuple (198.18.0.1:43004 -> 10.250.0.4:443) to verify zero orphan socket!
        let h2 = cli_sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 16384]),
            TcpSocketBuffer::new(vec![0u8; 16384]),
        ));
        cli_sockets
            .get_mut::<TcpSocket>(h2)
            .connect(
                cli_iface.context(),
                IpEndpoint::new(IpAddress::v4(10, 250, 0, 4), 443),
                43004,
            )
            .unwrap();
        let (mut sent2, mut got2, mut r2, mut f2) = (false, Vec::new(), false, false);
        let dl2 = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl2 && got2 != b"OK-HOLD" {
            pump_client_once(
                &mut cli_iface,
                &mut cli_dev,
                &mut cli_sockets,
                &to_stack_tx,
                &mut from_stack_rx,
                now_fn(),
                &mut r2,
                &mut f2,
            )
            .await;
            let s = cli_sockets.get_mut::<TcpSocket>(h2);
            if !sent2 && s.can_send() {
                s.send_slice(b"INIT2").unwrap();
                sent2 = true;
            }
            if s.can_recv() {
                let _ = s.recv(|d| {
                    got2.extend_from_slice(d);
                    (d.len(), ())
                });
            }
        }
        assert_eq!(
            got2.as_slice(),
            b"OK-HOLD",
            "smoltcp must cleanly accept immediate 4-tuple reuse after RST"
        );
        tunnel.connections.close_all();
        cli_sockets.remove(h2);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);
    }

    // E) Mixed inbound: HTTP CONNECT (:8443) real-EOF half-close timeout + SOCKS5 (:443) AI long-think preservation
    {
        // E1: Mixed HTTP CONNECT bounded half-close with client PING loop
        let mut s = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::TcpStream::connect(mixed_addr),
        )
        .await
        .expect("connect mixed")
        .unwrap();
        s.write_all(b"CONNECT 10.250.0.1:8443 HTTP/1.1\r\nHost: 10.250.0.1:8443\r\n\r\n")
            .await
            .unwrap();
        let (mut hdr, mut filled) = ([0u8; 256], 0usize);
        while filled < hdr.len() {
            let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut hdr[filled..]))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            filled += n;
            if hdr[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        assert!(std::str::from_utf8(&hdr[..filled]).unwrap().contains("200"));
        s.write_all(b"\x17\x03\x03\x00\x02h2").await.unwrap();
        let mut r = [0u8; 7];
        tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut r))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&r, b"H2-RESP");
        let mut eof_b = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), s.read(&mut eof_b))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        let t_eof = Instant::now();
        let mut closed = false;
        while t_eof.elapsed() < Duration::from_millis(700) {
            tokio::time::sleep(Duration::from_millis(45)).await;
            if s.write_all(b"H2-PING01").await.is_err()
                || tunnel.connections.snapshot().connections.is_empty()
            {
                closed = true;
                break;
            }
        }
        assert!(
            closed,
            "Mixed half-close must terminate within bounded timeout even with client PINGs"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);

        // E2: Mixed SOCKS5 (:443) AI long silent pause + silent thinking must NEVER be cut off
        let mut s5 = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::TcpStream::connect(mixed_addr),
        )
        .await
        .expect("connect mixed socks5")
        .unwrap();
        s5.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        s5.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x00]);
        s5.write_all(&[0x05, 0x01, 0x00, 0x01, 10, 250, 0, 3, 0x01, 0xbb])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        s5.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        s5.write_all(b"H2-SETTINGS").await.unwrap();
        let mut ack = [0u8; 6];
        s5.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"H2-ACK");
        tokio::time::sleep(Duration::from_millis(340)).await;
        s5.write_all(b"AGY-PROMPT").await.unwrap();
        let mut first = [0u8; 17];
        tokio::time::timeout(Duration::from_secs(2), s5.read_exact(&mut first))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&first, b"AGY-FIRST-BYTE-OK");
    }

    shutdown.cancel();
}

#[tokio::test]
async fn tun_udp_initial_burst_no_drop_and_egress_refresh_noop_without_tun() {
    init_crypto_provider();
    // Without an active TunRouteGuard, egress refresh must be a safe no-op
    assert!(!fletch::inbound::tun::win_route::refresh_physical_egress());

    struct InMemEchoUdpRelay {
        tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
        rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
    }
    #[async_trait::async_trait]
    impl fletch::proxy::PacketRelay for InMemEchoUdpRelay {
        async fn send_to(&self, data: &[u8], target: &TargetAddr) -> anyhow::Result<usize> {
            self.tx
                .send((data.to_vec(), target.clone()))
                .await
                .map_err(|_| anyhow::anyhow!("closed"))?;
            Ok(data.len())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
            let (pkt, src) = self
                .rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| anyhow::anyhow!("closed"))?;
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, src))
        }
    }
    // 60ms-slow dial keeps `first` parked in `dial_udp_for_meta` while the burst queues in `UdpNatEntry`
    struct StalledEchoUdpOutbound;
    #[async_trait::async_trait]
    impl fletch::proxy::OutboundHandler for StalledEchoUdpOutbound {
        fn name(&self) -> &str {
            "stalled-udp"
        }
        fn proto_type(&self) -> &str {
            "Direct"
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<fletch::proxy::DialedTcp> {
            anyhow::bail!("no tcp")
        }
        async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<fletch::proxy::DialedUdp> {
            tokio::time::sleep(Duration::from_millis(60)).await;
            let (tx, rx) = mpsc::channel(256);
            Ok(fletch::proxy::DialedUdp::simple(
                Arc::new(InMemEchoUdpRelay {
                    tx,
                    rx: tokio::sync::Mutex::new(rx),
                }),
                "stalled-udp",
            ))
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(
        "mode: rule\ndns:\n  enable: false\ntun:\n  enable: true\n  stack: smoltcp\n  inet4-address: [198.19.250.1/30]\nrules:\n  - MATCH,stalled-udp\n",
    ).unwrap();
    let tun_cfg = cfg.tun.clone();
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
    tunnel
        .proxies
        .write()
        .insert("stalled-udp".to_string(), Arc::new(StalledEchoUdpOutbound));
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 254, 250, 1)), 9001);
    let ((to_tx, to_rx), (from_tx, mut from_rx), shutdown) = (
        mpsc::channel(512),
        mpsc::channel(512),
        CancellationToken::new(),
    );
    tokio::spawn(run_tun_stack(
        tun_cfg,
        tunnel.clone(),
        to_rx,
        from_tx,
        shutdown.clone(),
    ));

    const BURST: usize = 64;
    let src: SocketAddr = "198.19.250.2:54321".parse().unwrap();
    for seq in 0..BURST {
        to_tx
            .send(build_udp_ip_packet(src, dst, format!("BURST-SEQ-{seq:03}").as_bytes()).unwrap())
            .await
            .unwrap();
    }
    let (mut seen, dl) = (
        std::collections::HashSet::new(),
        Instant::now() + Duration::from_secs(3),
    );
    while seen.len() < BURST {
        let Ok(Some(pkt)) =
            tokio::time::timeout(dl.saturating_duration_since(Instant::now()), from_rx.recv())
                .await
        else {
            break;
        };
        let seq = parse_ip_packet(&pkt).and_then(|p| {
            std::str::from_utf8(p.payload.get(8..)?)
                .ok()?
                .strip_prefix("BURST-SEQ-")?
                .parse::<usize>()
                .ok()
        });
        if let Some(s) = seq {
            seen.insert(s);
        }
    }
    assert_eq!(
        seen.len(),
        BURST,
        "all {BURST} initial UDP burst datagrams must survive session dial without tail-drop"
    );

    // Jumbo burst (64 x 8 KiB = 512 KiB) during 60ms slow dial must be bounded by the 256 KiB per-session byte cap
    let big_dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 254, 250, 2)), 9002);
    let big_src: SocketAddr = "198.19.250.2:54322".parse().unwrap();
    for seq in 0..64u16 {
        let mut body = vec![0x5Au8; 8192];
        body[0..2].copy_from_slice(&seq.to_be_bytes());
        to_tx
            .send(build_udp_ip_packet(big_src, big_dst, &body).unwrap())
            .await
            .unwrap();
    }
    let mut seen_big = std::collections::HashSet::new();
    let mut idle_wait = Duration::from_millis(400);
    while let Ok(Some(pkt)) = tokio::time::timeout(idle_wait, from_rx.recv()).await {
        if let Some(p) = parse_ip_packet(&pkt) {
            if p.payload.len() == 8 + 8192 {
                seen_big.insert(u16::from_be_bytes([p.payload[8], p.payload[9]]));
                idle_wait = Duration::from_millis(80);
            }
        }
    }
    assert!(
        (1..=33).contains(&seen_big.len()),
        "256 KiB byte cap should bound 64x8KiB stalled burst to <=33 packets, got {}",
        seen_big.len()
    );
    // Session must remain healthy after byte-cap tail drops
    let mut tail = vec![0xA5u8; 128];
    tail[0..8].copy_from_slice(b"AFTERCAP");
    to_tx
        .send(build_udp_ip_packet(big_src, big_dst, &tail).unwrap())
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), from_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let parsed = parse_ip_packet(&reply).unwrap();
    assert_eq!(&parsed.payload[8..16], b"AFTERCAP");
    shutdown.cancel();
}

#[tokio::test]
async fn regression_v0161_smol_syn_reject_and_split_tls_sniff() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();

    // A. SmolShard TCP port==0 & bad-checksum SYN must NOT spawn phantom outbound dials
    {
        struct CountTcpOutbound(Arc<AtomicUsize>);
        #[async_trait::async_trait]
        impl fletch::proxy::OutboundHandler for CountTcpOutbound {
            fn name(&self) -> &str {
                "count-ob"
            }
            fn proto_type(&self) -> &str {
                "Direct"
            }
            fn support_udp(&self) -> bool {
                false
            }
            async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<fletch::proxy::DialedTcp> {
                self.0.fetch_add(1, Ordering::SeqCst);
                anyhow::bail!("unexpected dial")
            }
            async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<fletch::proxy::DialedUdp> {
                anyhow::bail!("no udp")
            }
        }
        let dials = Arc::new(AtomicUsize::new(0));
        let cfg = parse_and_validate_yaml(
            "mode: rule\ndns:\n  enable: false\ntun:\n  enable: true\n  stack: smoltcp\n  inet4-address: [198.19.251.1/30]\nrules:\n  - MATCH,count-ob\n",
        ).unwrap();
        let tun_cfg = cfg.tun.clone();
        let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
        tunnel
            .proxies
            .write()
            .insert("count-ob".into(), Arc::new(CountTcpOutbound(dials.clone())));
        let ((to_tx, to_rx), (from_tx, _from_rx), sd) = (
            mpsc::channel(64),
            mpsc::channel(64),
            CancellationToken::new(),
        );
        tokio::spawn(run_tun_stack(tun_cfg, tunnel, to_rx, from_tx, sd.clone()));

        let make_ipv4_syn = |sp: u16, dp: u16, corrupt_tcp_cksum: bool| -> Vec<u8> {
            let mut p = vec![0u8; 40];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&40u16.to_be_bytes());
            p[8] = 64;
            p[9] = 6;
            p[12..16].copy_from_slice(&[198, 19, 251, 2]);
            p[16..20].copy_from_slice(&[10, 254, 251, 1]);
            // IPv4 header checksum
            let mut sum = 0u32;
            for i in (0..20).step_by(2) {
                sum += u16::from_be_bytes([p[i], p[i + 1]]) as u32;
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
            p[20..22].copy_from_slice(&sp.to_be_bytes());
            p[22..24].copy_from_slice(&dp.to_be_bytes());
            p[32] = 5 << 4;
            p[33] = 0x02; // SYN
            p[34..36].copy_from_slice(&65535u16.to_be_bytes());
            if corrupt_tcp_cksum {
                p[36..38].copy_from_slice(&0xDEADu16.to_be_bytes());
            }
            p
        };
        to_tx.send(make_ipv4_syn(50000, 0, false)).await.unwrap();
        to_tx.send(make_ipv4_syn(0, 443, false)).await.unwrap();
        to_tx.send(make_ipv4_syn(50001, 443, true)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            dials.load(Ordering::SeqCst),
            0,
            "port==0 or bad-checksum SYN must never spawn outbound dials"
        );
        sd.cancel();
    }

    // B. 1-byte split TLS ClientHello records sniffed cleanly through mixed SOCKS5 inbound
    {
        let echo_ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_ln.accept().await {
                tokio::spawn(async move {
                    let mut got = Vec::new();
                    let mut tmp = [0u8; 512];
                    while got.len() < 40 {
                        match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let _ = s.write_all(b"SNIFF-SPLIT-OK").await;
                });
            }
        });
        let yaml = r#"
mixed-port: 0
mode: rule
log-level: silent
sniffer:
  enable: true
  parse-pure-ip: true
  override-destination: false
  sniff:
    TLS:
      ports: [1-65535]
rules:
  - DOMAIN,split-sni.example.test,DIRECT
  - MATCH,REJECT
"#;
        let cfg = parse_and_validate_yaml(yaml).unwrap();
        let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let sd = CancellationToken::new();
        let mixed_addr = fletch::inbound::mixed::start_mixed_listener(
            "127.0.0.1:0".parse().unwrap(),
            tunnel,
            sd.clone(),
        )
        .await
        .unwrap();

        let mut s = tokio::net::TcpStream::connect(mixed_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&echo_port.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        // Build minimal TLS ClientHello with SNI "split-sni.example.test", split across a 1-byte first record!
        let host = b"split-sni.example.test";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0u16.to_be_bytes());
        sni_ext.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
        sni_ext.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        body.extend_from_slice(&[0x13, 0x01]);
        body.extend_from_slice(&[1, 0]); // compression
        body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni_ext);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01); // ClientHello
        hs.push(((body.len() >> 16) & 0xff) as u8);
        hs.push(((body.len() >> 8) & 0xff) as u8);
        hs.push((body.len() & 0xff) as u8);
        hs.extend_from_slice(&body);

        // Record 1: 1-byte handshake payload [0x01]
        let rec1 = [0x16u8, 0x03, 0x01, 0x00, 0x01, hs[0]];
        let rest = &hs[1..];
        let mut rec2 = Vec::with_capacity(5 + rest.len());
        rec2.extend_from_slice(&[0x16, 0x03, 0x03]);
        rec2.extend_from_slice(&(rest.len() as u16).to_be_bytes());
        rec2.extend_from_slice(rest);

        s.write_all(&rec1).await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        s.write_all(&rec2).await.unwrap();
        s.flush().await.unwrap();

        let mut ok = [0u8; 14];
        tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut ok))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ok, b"SNIFF-SPLIT-OK");
        sd.cancel();
    }
}

#[tokio::test]
async fn regression_tun_audit_all_seven_fixes() {
    use fletch::inbound::tun::stack::{
        build_icmp_port_unreachable_packet, build_udp_ip_packets_for_mtu, internet_checksum,
        DnsHijackMatcher,
    };
    use fletch::inbound::tun::system_tcp::{
        compute_full_tcp_checksum, SystemTcpAction, SystemTcpNat,
    };
    use fletch::tunnel::InboundRebinder;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    init_crypto_provider();

    fn build_ipv4_tcp_raw(
        src: SocketAddr,
        dst: SocketAddr,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let (IpAddr::V4(s), IpAddr::V4(d)) = (src.ip(), dst.ip()) else {
            panic!("expected IPv4");
        };
        let tcp_len = 20 + payload.len();
        let tot = 20 + tcp_len;
        let mut pkt = vec![0u8; tot];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(tot as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&s.octets());
        pkt[16..20].copy_from_slice(&d.octets());
        let ip_ck = internet_checksum(0, &pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());
        pkt[20..22].copy_from_slice(&src.port().to_be_bytes());
        pkt[22..24].copy_from_slice(&dst.port().to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = flags;
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);
        let ck = compute_full_tcp_checksum(&pkt).unwrap();
        pkt[36..38].copy_from_slice(&ck.to_be_bytes());
        pkt
    }

    fn build_ipv6_with_ext(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        upper_proto: u8,
        l4: &[u8],
        non_atomic_frag: bool,
    ) -> Vec<u8> {
        // IPv6(40, nh=60) + DestOpts(8, nh=44) + Frag(8, nh=upper_proto) + l4
        let plen = 16 + l4.len();
        let mut pkt = vec![0u8; 40 + plen];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(plen as u16).to_be_bytes());
        pkt[6] = 60; // Destination Options
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        // DestOpts (8 bytes): Next Header = 44 (Fragment), Hdr Ext Len = 0, PadN(len=4)
        pkt[40] = 44;
        pkt[41] = 0;
        pkt[42] = 1;
        pkt[43] = 4;
        // Fragment header (8 bytes): Next Header = upper_proto
        pkt[48] = upper_proto;
        pkt[49] = 0;
        let ff: u16 = if non_atomic_frag { 0x0001 } else { 0x0000 };
        pkt[50..52].copy_from_slice(&ff.to_be_bytes());
        pkt[52..56].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        pkt[56..].copy_from_slice(l4);
        pkt
    }

    fn build_dns_a_query(name: &str, id: u16) -> Vec<u8> {
        let mut req = Message::new();
        req.set_id(id);
        req.set_message_type(MessageType::Query);
        req.set_op_code(OpCode::Query);
        req.set_recursion_desired(true);
        req.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        req.to_vec().unwrap()
    }

    let tmp = tempfile::tempdir().unwrap();

    // -------------------------------------------------------------------------
    // 1. Bug 1: Backpressured ChannelStream tx_waker + sd.cancel() zero leak
    // -------------------------------------------------------------------------
    {
        let blast_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blast_port = blast_ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = blast_ln.accept().await {
                let chunk = vec![0xABu8; 64 * 1024];
                for _ in 0..64 {
                    if s.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                let _ = tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });

        let cfg = parse_and_validate_yaml(
            "mode: direct\nlog-level: silent\ntun:\n  enable: true\n  mtu: 1500\n",
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
        let sd = CancellationToken::new();
        let stack_task = tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let mut dev = MockTunDevice::new(1500);
        let mut iface = Interface::new(
            SmolConfig::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::from_millis(0),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(198, 18, 0, 1)),
                30,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 2));
        let mut socks = SocketSet::new(Vec::new());
        let mut cli = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 16 * 1024]),
            TcpSocketBuffer::new(vec![0u8; 16 * 1024]),
        );
        cli.connect(
            iface.context(),
            IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(127, 0, 0, 1)), blast_port),
            52001,
        )
        .unwrap();
        let ch = socks.add(cli);
        let t0 = Instant::now();
        let mut half_closed = false;
        while t0.elapsed() < Duration::from_secs(3) {
            let now = SmolInstant::from_millis(t0.elapsed().as_millis() as i64);
            let _ = iface.poll(now, &mut dev, &mut socks);
            while let Some(p) = dev.tx.pop_front() {
                let _ = in_tx.send(p).await;
            }
            if !half_closed && socks.get::<TcpSocket>(ch).state() == TcpState::Established {
                socks.get_mut::<TcpSocket>(ch).close();
                half_closed = true;
                let _ = iface.poll(now, &mut dev, &mut socks);
                while let Some(p) = dev.tx.pop_front() {
                    let _ = in_tx.send(p).await;
                }
                break;
            }
            if let Ok(Some(p)) =
                tokio::time::timeout(Duration::from_millis(20), out_rx.recv()).await
            {
                dev.rx.push_back(p);
            }
        }
        assert!(
            half_closed,
            "TCP client should reach Established and half-close"
        );
        // Stop draining client side so smoltcp TX + ChannelStream 24-slot channel fill and park tx_waker.
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            tunnel.connections.snapshot().connections.len(),
            1,
            "expected 1 active backpressured TUN TCP connection"
        );

        sd.cancel();
        tokio::time::timeout(Duration::from_millis(500), stack_task)
            .await
            .expect("run_tun_stack must exit promptly on sd.cancel()")
            .unwrap();
        let deadline = Instant::now() + Duration::from_millis(500);
        while !tunnel.connections.snapshot().connections.is_empty() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            tunnel.connections.snapshot().connections.is_empty(),
            "backpressured ChannelStream task must wake and unregister ActiveConnection on sd.cancel()"
        );
    }

    // -------------------------------------------------------------------------
    // 2. Bug 2: Full-Cone 2-Tuple UDP NAT, 3rd-party Peer Source, REJECT, Fake-IP
    // -------------------------------------------------------------------------
    {
        let server_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pa = server_a.local_addr().unwrap().port();
        let peer_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pb_addr = peer_b.local_addr().unwrap();

        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_port = dns_sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
                if let Ok(req) = Message::from_vec(&buf[..n]) {
                    let mut resp = Message::new();
                    resp.set_id(req.id());
                    resp.set_message_type(MessageType::Response);
                    resp.set_op_code(OpCode::Query);
                    resp.set_recursion_desired(true);
                    resp.set_recursion_available(true);
                    if let Some(q) = req.queries().first().cloned() {
                        resp.add_query(q.clone());
                        if q.query_type() == RecordType::A {
                            resp.add_answer(hickory_proto::rr::Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::LOCALHOST)),
                            ));
                        }
                    }
                    if let Ok(wire) = resp.to_vec() {
                        let _ = dns_sock.send_to(&wire, peer).await;
                    }
                }
            }
        });

        let yaml = format!(
            r#"
mode: rule
log-level: silent
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - 127.0.0.1:{dns_port}
tun:
  enable: true
  mtu: 1500
  dns-hijack:
    - any:53
rules:
  - DST-PORT,443,REJECT
  - MATCH,DIRECT
"#
        );
        let cfg = parse_and_validate_yaml(&yaml).unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(128);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let cli_udp: SocketAddr = "198.18.0.1:51555".parse().unwrap();

        // (a) REJECT on port 443 returns ICMP Port Unreachable and does NOT kill cli_udp session
        let rej_pkt =
            build_udp_ip_packet(cli_udp, "1.1.1.1:443".parse().unwrap(), b"quic-reject").unwrap();
        in_tx.send(rej_pkt).await.unwrap();
        let icmp = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(icmp[9], 1);
        assert_eq!(icmp[20], 3);
        assert_eq!(icmp[21], 3);

        // (b) Send from SAME cli_udp to server_a -> obtain real outbound NAT socket address
        let stun_pkt = build_udp_ip_packet(
            cli_udp,
            SocketAddr::from(([127, 0, 0, 1], pa)),
            b"stun-hello",
        )
        .unwrap();
        in_tx.send(stun_pkt).await.unwrap();
        let mut rbuf = [0u8; 256];
        let (n, nat_addr) =
            tokio::time::timeout(Duration::from_secs(2), server_a.recv_from(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&rbuf[..n], b"stun-hello");

        // (c) Full-Cone NAT1: third-party peer_b (never contacted by cli_udp!) sends directly to nat_addr
        peer_b.send_to(b"third-party-p2p", nat_addr).await.unwrap();
        let p2p_pkt = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let parsed_p2p = parse_ip_packet(&p2p_pkt).unwrap();
        assert_eq!(parsed_p2p.proto, 17);
        assert_eq!(parsed_p2p.src_ip, pb_addr.ip());
        assert_eq!(
            u16::from_be_bytes([parsed_p2p.payload[0], parsed_p2p.payload[1]]),
            pb_addr.port()
        );
        assert_eq!(
            u16::from_be_bytes([parsed_p2p.payload[2], parsed_p2p.payload[3]]),
            cli_udp.port()
        );
        assert_eq!(&parsed_p2p.payload[8..], b"third-party-p2p");

        // (c2) Outbound from SAME cli_udp to second real destination peer_b reuses SAME nat_addr (NAT1)
        let pkt_to_b = build_udp_ip_packet(cli_udp, pb_addr, b"punch-to-b").unwrap();
        in_tx.send(pkt_to_b).await.unwrap();
        let (nb, nat_addr_b) =
            tokio::time::timeout(Duration::from_secs(2), peer_b.recv_from(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&rbuf[..nb], b"punch-to-b");
        assert_eq!(
            nat_addr_b, nat_addr,
            "same local UDP port must reuse Endpoint-Independent Full-Cone NAT mapping across destinations"
        );

        // (d) Fake-IP destination from the SAME cli_udp rewrites reply back to Fake-IP
        let dns_pkt = build_udp_ip_packet(
            "198.18.0.1:51556".parse().unwrap(),
            "198.18.0.2:53".parse().unwrap(),
            &build_dns_a_query("fc-udp.example.", 0x5155),
        )
        .unwrap();
        in_tx.send(dns_pkt).await.unwrap();
        let dns_rep = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let parsed_dns = parse_ip_packet(&dns_rep).unwrap();
        let dns_msg = Message::from_vec(&parsed_dns.payload[8..]).unwrap();
        let fake_ip = match dns_msg.answers()[0].data().unwrap() {
            RData::A(a) => a.0,
            other => panic!("expected Fake-IP A record, got {other:?}"),
        };
        assert_eq!(fake_ip.octets()[0..2], [198, 18]);

        let fk_pkt = build_udp_ip_packet(
            cli_udp,
            SocketAddr::new(IpAddr::V4(fake_ip), pa),
            b"fakeip-ping",
        )
        .unwrap();
        in_tx.send(fk_pkt).await.unwrap();
        let (n2, nat_addr2) =
            tokio::time::timeout(Duration::from_secs(2), server_a.recv_from(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&rbuf[..n2], b"fakeip-ping");
        assert_eq!(
            nat_addr2, nat_addr,
            "same local UDP port must reuse Endpoint-Independent Full-Cone NAT mapping"
        );
        server_a.send_to(b"fakeip-pong", nat_addr2).await.unwrap();
        let fk_rep = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let parsed_fk = parse_ip_packet(&fk_rep).unwrap();
        assert_eq!(parsed_fk.src_ip, IpAddr::V4(fake_ip));
        assert_eq!(
            u16::from_be_bytes([parsed_fk.payload[0], parsed_fk.payload[1]]),
            pa
        );
        assert_eq!(&parsed_fk.payload[8..], b"fakeip-pong");

        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 3. Bug 4: ChannelStream batch wakeup avoids 50ms stall on sequential writes
    // -------------------------------------------------------------------------
    {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = ln.accept().await {
                let _ = s.set_nodelay(true);
                let _ = s.write_all(&vec![b'X'; 32 * 1024]).await;
                let _ = s.write_all(b"M1").await;
                tokio::time::sleep(Duration::from_millis(5)).await;
                let _ = s.write_all(b"M2").await;
                let _ = s.shutdown().await;
            }
        });

        let cfg = parse_and_validate_yaml(
            "mode: direct\nlog-level: silent\ntun:\n  enable: true\n  mtu: 1500\n",
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel,
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let mut dev = MockTunDevice::new(1500);
        let mut iface = Interface::new(
            SmolConfig::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::from_millis(0),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(198, 18, 0, 1)),
                30,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 2));
        let mut socks = SocketSet::new(Vec::new());
        let mut cli = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 128 * 1024]),
            TcpSocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        cli.set_nagle_enabled(false);
        cli.set_ack_delay(None);
        cli.connect(
            iface.context(),
            IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(127, 0, 0, 1)), port),
            52002,
        )
        .unwrap();
        let ch = socks.add(cli);
        let t0 = Instant::now();
        let mut got = Vec::new();
        let mut t_m1: Option<Instant> = None;
        let mut t_m2: Option<Instant> = None;
        while t0.elapsed() < Duration::from_secs(3) {
            let now = SmolInstant::from_millis(t0.elapsed().as_millis() as i64);
            let _ = iface.poll(now, &mut dev, &mut socks);
            while let Some(p) = dev.tx.pop_front() {
                let _ = in_tx.send(p).await;
            }
            let s = socks.get_mut::<TcpSocket>(ch);
            while s.can_recv() {
                let _ = s.recv(|d| {
                    got.extend_from_slice(d);
                    (d.len(), ())
                });
            }
            if t_m1.is_none() && got.len() >= 32 * 1024 + 2 {
                t_m1 = Some(Instant::now());
            }
            if got.len() >= 32 * 1024 + 4 {
                t_m2 = Some(Instant::now());
                break;
            }
            if let Ok(Some(p)) = tokio::time::timeout(Duration::from_millis(5), out_rx.recv()).await
            {
                dev.rx.push_back(p);
                while let Ok(more) = out_rx.try_recv() {
                    dev.rx.push_back(more);
                }
            }
        }
        assert_eq!(&got[32 * 1024..], b"M1M2");
        let gap = t_m2.unwrap().saturating_duration_since(t_m1.unwrap());
        assert!(
            gap < Duration::from_millis(45),
            "sequential un-flushed write must wake shard without 50ms fallback stall (gap={gap:?})"
        );
        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 4. Bug 5: Oversized inbound UDP DF=0 & IPv4 / IPv6 MTU fragmentation
    // -------------------------------------------------------------------------
    {
        let payload_4k: Vec<u8> = (0..4000).map(|i| ((i * 31) % 251) as u8).collect();
        let big_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let big_port = big_udp.local_addr().unwrap().port();
        let reply_copy = payload_4k.clone();
        tokio::spawn(async move {
            let mut b = [0u8; 256];
            if let Ok((_, peer)) = big_udp.recv_from(&mut b).await {
                let _ = big_udp.send_to(&reply_copy, peer).await;
            }
        });

        let cfg = parse_and_validate_yaml(
            "mode: direct\nlog-level: silent\ntun:\n  enable: true\n  mtu: 1500\n",
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel,
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let cli_sa: SocketAddr = "198.18.0.1:52100".parse().unwrap();
        let srv_sa: SocketAddr = SocketAddr::from(([127, 0, 0, 1], big_port));
        in_tx
            .send(build_udp_ip_packet(cli_sa, srv_sa, b"give-4k").unwrap())
            .await
            .unwrap();

        let mut frags = Vec::new();
        loop {
            let f = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .expect("expected UDP IPv4 fragment")
                .unwrap();
            let ff = u16::from_be_bytes([f[6], f[7]]);
            frags.push(f);
            if (ff & 0x2000) == 0 {
                break;
            }
        }
        assert!(
            frags.len() >= 3,
            "4000B UDP over MTU 1500 must emit >=3 fragments"
        );
        let ip_id = u16::from_be_bytes([frags[0][4], frags[0][5]]);
        assert_ne!(ip_id, 0);
        let mut reassembled = Vec::new();
        for (idx, f) in frags.iter().enumerate() {
            assert!(
                f.len() <= 1500,
                "fragment {idx} exceeds MTU 1500: {}",
                f.len()
            );
            assert_eq!(f[0], 0x45);
            assert_eq!(f[9], 17);
            assert_eq!(u16::from_be_bytes([f[4], f[5]]), ip_id);
            assert_eq!(internet_checksum(0, &f[..20]), 0);
            let ff = u16::from_be_bytes([f[6], f[7]]);
            assert_eq!(ff & 0x4000, 0, "DF must be 0 on fragmented UDP");
            let off_bytes = ((ff & 0x1FFF) as usize) * 8;
            assert_eq!(off_bytes, reassembled.len());
            if idx + 1 < frags.len() {
                assert_ne!(ff & 0x2000, 0, "non-final fragment must set MF");
                assert_eq!((f.len() - 20) % 8, 0);
            } else {
                assert_eq!(ff & 0x2000, 0, "final fragment must clear MF");
            }
            reassembled.extend_from_slice(&f[20..]);
        }
        assert_eq!(reassembled.len(), 8 + payload_4k.len());
        assert_eq!(&reassembled[8..], payload_4k.as_slice());
        // Verify full UDP checksum over pseudo-header + reassembled L4
        let mut pseudo = 17u32 + reassembled.len() as u32;
        for w in [0x7F00u32, 0x0001, 0xC612, 0x0001] {
            pseudo += w;
        }
        assert_eq!(internet_checksum(pseudo, &reassembled), 0);

        // IPv6 fragmentation unit check (RFC 8200 Fragment Header, MTU 1280, 3000B payload)
        let payload_3k: Vec<u8> = (0..3000).map(|i| ((i * 17) % 251) as u8).collect();
        let v6_frags = build_udp_ip_packets_for_mtu(
            "[2606:4700:4700::1111]:443".parse().unwrap(),
            "[fdfe:dcba:9876::1]:52101".parse().unwrap(),
            &payload_3k,
            1280,
        )
        .unwrap();
        assert!(v6_frags.len() >= 3);
        let mut v6_l4 = Vec::new();
        for (i, f) in v6_frags.iter().enumerate() {
            assert!(f.len() <= 1280);
            assert_eq!(f[0] >> 4, 6);
            assert_eq!(f[6], 44);
            assert_eq!(f[40], 17);
            let ff = u16::from_be_bytes([f[42], f[43]]);
            assert_eq!((ff & 0xFFF8) as usize, v6_l4.len());
            assert_eq!((ff & 1) != 0, i + 1 < v6_frags.len());
            v6_l4.extend_from_slice(&f[48..]);
        }
        assert_eq!(&v6_l4[8..], payload_3k.as_slice());
        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 5. Bug 6: Virtual peer/DNS IP & subnet broadcast self-access guard
    // -------------------------------------------------------------------------
    {
        let cfg = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
tun:
  enable: true
  inet4-address:
    - 198.18.0.1/30
  inet6-address:
    - fdfe:dcba:9876::1/126
  dns-hijack:
    - any:53
    - tcp://any:53
rules:
  - MATCH,DIRECT
"#,
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));

        // UDP DNS to IPv4 & IPv6 virtual peer DNS IPs must succeed
        for (src, dst, id) in [
            ("198.18.0.1:53001", "198.18.0.2:53", 0x6001),
            (
                "[fdfe:dcba:9876::1]:53002",
                "[fdfe:dcba:9876::2]:53",
                0x6002,
            ),
        ] {
            let q = build_udp_ip_packet(
                src.parse().unwrap(),
                dst.parse().unwrap(),
                &build_dns_a_query("peer-dns.example.", id),
            )
            .unwrap();
            in_tx.send(q).await.unwrap();
            let rep = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .expect("DNS query to virtual peer IP must succeed")
                .unwrap();
            let p = parse_ip_packet(&rep).unwrap();
            assert_eq!(p.proto, 17);
            assert_eq!(p.src_ip, dst.parse::<SocketAddr>().unwrap().ip());
        }

        // Non-DNS UDP & TCP to 198.18.0.2:443 & [fdfe:dcba:9876::2]:443 must be dropped locally
        for (src, dst) in [
            ("198.18.0.1:53003", "198.18.0.2:443"),
            ("[fdfe:dcba:9876::1]:53004", "[fdfe:dcba:9876::2]:443"),
        ] {
            in_tx
                .send(
                    build_udp_ip_packet(src.parse().unwrap(), dst.parse().unwrap(), b"probe")
                        .unwrap(),
                )
                .await
                .unwrap();
        }
        in_tx
            .send(build_ipv4_tcp_raw(
                "198.18.0.1:53005".parse().unwrap(),
                "198.18.0.2:443".parse().unwrap(),
                1,
                0,
                0x02,
                &[],
            ))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), out_rx.recv())
                .await
                .is_err(),
            "non-DNS traffic to virtual TUN peer IP must be dropped locally"
        );
        assert!(tunnel.connections.snapshot().connections.is_empty());

        // SystemTcpNat: block nat_ip:443 and broadcast:443, allow nat_ip:53 (DNS) and armed probe nat_ip:9
        let nat = SystemTcpNat::new(
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(198, 18, 0, 2),
            40000,
            Some((
                "fdfe:dcba:9876::1".parse().unwrap(),
                "fdfe:dcba:9876::2".parse().unwrap(),
                40001,
            )),
            DnsHijackMatcher::from_config(&["tcp://any:53".to_string()]),
        );
        nat.set_broadcast_v4(Some(Ipv4Addr::new(198, 18, 0, 3)));
        let mut p_peer = build_ipv4_tcp_raw(
            "198.18.0.1:50001".parse().unwrap(),
            "198.18.0.2:443".parse().unwrap(),
            1,
            0,
            0x02,
            &[],
        );
        assert_eq!(nat.process_packet(&mut p_peer), SystemTcpAction::Drop);
        let mut p_bc = build_ipv4_tcp_raw(
            "198.18.0.1:50002".parse().unwrap(),
            "198.18.0.3:443".parse().unwrap(),
            1,
            0,
            0x02,
            &[],
        );
        assert_eq!(nat.process_packet(&mut p_bc), SystemTcpAction::Drop);
        let mut p_dns = build_ipv4_tcp_raw(
            "198.18.0.1:50003".parse().unwrap(),
            "198.18.0.2:53".parse().unwrap(),
            1,
            0,
            0x02,
            &[],
        );
        assert_eq!(nat.process_packet(&mut p_dns), SystemTcpAction::Inject);
        let mut p_probe_off = build_ipv4_tcp_raw(
            "198.18.0.1:50004".parse().unwrap(),
            "198.18.0.2:9".parse().unwrap(),
            1,
            0,
            0x02,
            &[],
        );
        assert_eq!(nat.process_packet(&mut p_probe_off), SystemTcpAction::Drop);
        nat.set_probe_armed(true);
        let mut p_probe_on = build_ipv4_tcp_raw(
            "198.18.0.1:50005".parse().unwrap(),
            "198.18.0.2:9".parse().unwrap(),
            1,
            0,
            0x02,
            &[],
        );
        assert_eq!(nat.process_packet(&mut p_probe_on), SystemTcpAction::Inject);

        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 6. Bug 7A: IPv6 Extension Headers (DestOpts + Atomic Fragment)
    // -------------------------------------------------------------------------
    {
        let s6: Ipv6Addr = "fdfe:dcba:9876::1".parse().unwrap();
        let d6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();

        // Build valid UDP L4 payload
        let base_udp = build_udp_ip_packet(
            SocketAddr::new(IpAddr::V6(s6), 54001),
            SocketAddr::new(IpAddr::V6(d6), 53),
            &build_dns_a_query("ipv6-ext.example.", 0x7a01),
        )
        .unwrap();
        let udp_l4 = &base_udp[40..];
        let v6_ext_udp = build_ipv6_with_ext(s6, d6, 17, udp_l4, false);
        let parsed = parse_ip_packet(&v6_ext_udp).expect("IPv6 DestOpts+AtomicFrag UDP must parse");
        assert!(parsed.is_v6);
        assert_eq!(parsed.proto, 17);
        assert_eq!(parsed.payload, udp_l4);

        // Non-atomic IPv6 fragment (M=1) must be rejected cleanly
        let v6_non_atomic = build_ipv6_with_ext(s6, d6, 17, udp_l4, true);
        assert!(parse_ip_packet(&v6_non_atomic).is_none());

        // ICMPv6 Port Unreachable must quote full original packet (including extension headers)
        let icmp6 = build_icmp_port_unreachable_packet(&v6_ext_udp).unwrap();
        assert_eq!(icmp6[6], 58);
        assert_eq!(&icmp6[48..], v6_ext_udp.as_slice());

        // Build valid TCP SYN L4 segment with IPv6 DestOpts + Atomic Fragment
        let mut tcp_l4 = vec![0u8; 20];
        tcp_l4[0..2].copy_from_slice(&54002u16.to_be_bytes());
        tcp_l4[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp_l4[4..8].copy_from_slice(&100u32.to_be_bytes());
        tcp_l4[12] = 0x50;
        tcp_l4[13] = 0x02;
        tcp_l4[14..16].copy_from_slice(&65535u16.to_be_bytes());
        let mut v6_ext_tcp = build_ipv6_with_ext(s6, d6, 6, &tcp_l4, false);
        let tcp_ck = compute_full_tcp_checksum(&v6_ext_tcp).unwrap();
        v6_ext_tcp[56 + 16..56 + 18].copy_from_slice(&tcp_ck.to_be_bytes());

        // SystemTcpNat must rewrite IPv6 TCP with extension headers at l4_off=56 with valid checksum
        let nat = SystemTcpNat::new(
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(198, 18, 0, 2),
            40010,
            Some((s6, "fdfe:dcba:9876::2".parse().unwrap(), 40011)),
            DnsHijackMatcher::from_config(&[]),
        );
        let mut nat_pkt = v6_ext_tcp.clone();
        assert_eq!(nat.process_packet(&mut nat_pkt), SystemTcpAction::Inject);
        assert_eq!(
            u16::from_be_bytes([nat_pkt[56 + 16], nat_pkt[56 + 17]]),
            compute_full_tcp_checksum(&nat_pkt).unwrap()
        );
        // SystemTcpNat must PassThrough IPv6 UDP with extension headers (never Drop)
        let mut nat_udp = v6_ext_udp.clone();
        assert_eq!(
            nat.process_packet(&mut nat_udp),
            SystemTcpAction::PassThrough
        );

        // Live run_tun_stack: IPv6 UDP DNS + IPv6 smoltcp TCP SYN with extension headers both work!
        let cfg = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
tun:
  enable: true
  inet6-address:
    - fdfe:dcba:9876::1/126
  dns-hijack:
    - any:53
rules:
  - MATCH,REJECT
"#,
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(32);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(32);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel,
            in_rx,
            out_tx,
            sd.clone(),
        ));

        in_tx.send(v6_ext_udp).await.unwrap();
        let dns_rep = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("IPv6 UDP DNS with extension headers must reply")
            .unwrap();
        let p_dns = parse_ip_packet(&dns_rep).unwrap();
        assert!(p_dns.is_v6 && p_dns.proto == 17);

        in_tx.send(v6_ext_tcp).await.unwrap();
        let syn_ack = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("IPv6 smoltcp TCP SYN with extension headers must get SYN-ACK")
            .unwrap();
        let p_synack = parse_ip_packet(&syn_ack).unwrap();
        assert!(p_synack.is_v6 && p_synack.proto == 6);
        assert_eq!(p_synack.payload[13] & 0x12, 0x12);
        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 7. Bug 7B: Controller GET /configs & PATCH /configs TUN state & rollback
    // -------------------------------------------------------------------------
    {
        struct MockTunRebinder {
            tunnel: Arc<Tunnel>,
            fail: Arc<AtomicBool>,
            syncs: Arc<AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl InboundRebinder for MockTunRebinder {
            fn manages_tun(&self) -> bool {
                true
            }
            async fn rebind(&self, _: bool, _: String, _: bool, _: Vec<u16>) -> anyhow::Result<()> {
                Ok(())
            }
            async fn sync_runtime_services(
                &self,
                cfg: &fletch::config::RawConfig,
            ) -> anyhow::Result<()> {
                self.syncs.fetch_add(1, Ordering::AcqRel);
                if self.fail.load(Ordering::Acquire) {
                    anyhow::bail!("simulated Wintun start failure");
                }
                self.tunnel
                    .tun_active
                    .store(cfg.tun.enable, Ordering::Release);
                if cfg.tun.enable {
                    self.tunnel.set_tun_stack(cfg.tun.stack.clone());
                }
                Ok(())
            }
        }

        async fn http_req(addr: SocketAddr, req: &str) -> (u16, String) {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            s.read_to_end(&mut raw).await.unwrap();
            let text = String::from_utf8(raw).unwrap();
            let status: u16 = text
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
            (status, body.to_string())
        }

        let cfg = parse_and_validate_yaml(
            "mode: rule\nlog-level: silent\ntun:\n  enable: true\n  stack: gvisor\n  mtu: 9000\n",
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let fail = Arc::new(AtomicBool::new(false));
        let syncs = Arc::new(AtomicUsize::new(0));
        tunnel.set_inbound_rebinder(Arc::new(MockTunRebinder {
            tunnel: tunnel.clone(),
            fail: fail.clone(),
            syncs: syncs.clone(),
        }));
        let sd = CancellationToken::new();
        let api_addr = fletch::hub::start_controller(
            "127.0.0.1:0",
            String::new(),
            None,
            tunnel.clone(),
            None,
            sd.clone(),
        )
        .await
        .unwrap();

        // With manages_tun() == true and tun_active == false, GET /configs must truthfully report enable=false
        let (st, body) = http_req(
            api_addr,
            &format!("GET /configs HTTP/1.1\r\nHost: {api_addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(st, 200);
        let j: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(j["tun"]["enable"], false);

        // PATCH /configs updating stack + mtu + enable triggers sync_runtime_services
        let patch_ok = r#"{"tun":{"enable":true,"stack":"system","mtu":1500}}"#;
        let (st, _) = http_req(
            api_addr,
            &format!(
                "PATCH /configs HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{patch_ok}",
                patch_ok.len()
            ),
        )
        .await;
        assert_eq!(st, 204);
        assert_eq!(syncs.load(Ordering::Acquire), 1);
        let (st, body) = http_req(
            api_addr,
            &format!("GET /configs HTTP/1.1\r\nHost: {api_addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(st, 200);
        let j: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(j["tun"]["enable"], true);
        assert_eq!(j["tun"]["stack"], "system");
        assert_eq!(j["tun"]["mtu"], 1500);

        // Failed PATCH /configs must return 500 and roll back tun config/stack/mtu
        fail.store(true, Ordering::Release);
        let patch_err = r#"{"tun":{"enable":false,"stack":"gvisor","mtu":2000}}"#;
        let (st, _) = http_req(
            api_addr,
            &format!(
                "PATCH /configs HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{patch_err}",
                patch_err.len()
            ),
        )
        .await;
        assert_eq!(st, 500);
        let (st, body) = http_req(
            api_addr,
            &format!("GET /configs HTTP/1.1\r\nHost: {api_addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(st, 200);
        let j: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(j["tun"]["enable"], true);
        assert_eq!(j["tun"]["stack"], "system");
        assert_eq!(j["tun"]["mtu"], 1500);
        assert!(tunnel.config.read().tun.enable);

        sd.cancel();
    }
}

#[tokio::test]
async fn regression_tun_deep_seven_architecture_fixes() {
    use fletch::inbound::tun::stack::{
        build_udp_ip_packets_for_mtu, internet_checksum, is_ip_fragment, DnsHijackMatcher,
        IpFragReassembler,
    };
    use fletch::inbound::tun::system_tcp::compute_full_tcp_checksum;
    use fletch::inbound::tun::win_route::{
        parse_reg_nameserver_output, recover_stale_tun_ownership,
    };
    use fletch::inbound::tun_same_cfg;
    use fletch::proxy::{DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
    use std::collections::HashMap;
    use tokio::sync::Mutex as AsyncMutex;

    init_crypto_provider();

    struct TaggedAnycastRelay {
        tag: String,
        fixed_src: TargetAddr,
        tx: mpsc::UnboundedSender<(TargetAddr, Vec<u8>)>,
        rx: AsyncMutex<mpsc::UnboundedReceiver<(TargetAddr, Vec<u8>)>>,
    }
    #[async_trait::async_trait]
    impl PacketRelay for TaggedAnycastRelay {
        async fn send_to(&self, data: &[u8], _target: &TargetAddr) -> anyhow::Result<usize> {
            let mut out = self.tag.as_bytes().to_vec();
            out.extend_from_slice(data);
            let _ = self.tx.send((self.fixed_src.clone(), out));
            Ok(data.len())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
            let mut rx = self.rx.lock().await;
            let Some((src, data)) = rx.recv().await else {
                anyhow::bail!("mock relay closed");
            };
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            Ok((n, src))
        }
    }

    struct TaggedAnycastOutbound {
        name: String,
        tag: String,
        fixed_src: TargetAddr,
    }
    #[async_trait::async_trait]
    impl OutboundHandler for TaggedAnycastOutbound {
        fn name(&self) -> &str {
            &self.name
        }
        fn proto_type(&self) -> &str {
            "MockAnycast"
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<DialedTcp> {
            anyhow::bail!("tcp unused")
        }
        async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<DialedUdp> {
            let (tx, rx) = mpsc::unbounded_channel();
            Ok(DialedUdp::simple(
                Arc::new(TaggedAnycastRelay {
                    tag: self.tag.clone(),
                    fixed_src: self.fixed_src.clone(),
                    tx,
                    rx: AsyncMutex::new(rx),
                }),
                &self.name,
            ))
        }
    }

    fn build_dns_a_query(name: &str, id: u16) -> Vec<u8> {
        let mut req = Message::new();
        req.set_id(id);
        req.set_message_type(MessageType::Query);
        req.set_op_code(OpCode::Query);
        req.set_recursion_desired(true);
        req.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        req.to_vec().unwrap()
    }

    fn build_ipv4_syn(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
        let (IpAddr::V4(s), IpAddr::V4(d)) = (src.ip(), dst.ip()) else {
            panic!("v4");
        };
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&s.octets());
        pkt[16..20].copy_from_slice(&d.octets());
        let ip_ck = internet_checksum(0, &pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());
        pkt[20..22].copy_from_slice(&src.port().to_be_bytes());
        pkt[22..24].copy_from_slice(&dst.port().to_be_bytes());
        pkt[24..28].copy_from_slice(&1u32.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x02;
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        let ck = compute_full_tcp_checksum(&pkt).unwrap();
        pkt[36..38].copy_from_slice(&ck.to_be_bytes());
        pkt
    }

    let tmp = tempfile::tempdir().unwrap();

    // -------------------------------------------------------------------------
    // 1. Multi-target same-port & identical Anycast Fake-IP UDP reverse mapping
    // -------------------------------------------------------------------------
    {
        let cfg = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,AnycastProxy
"#,
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        tunnel.proxies.write().insert(
            "AnycastProxy".into(),
            Arc::new(TaggedAnycastOutbound {
                name: "AnycastProxy".into(),
                tag: "echo:".into(),
                fixed_src: TargetAddr::Ip("104.16.1.1:443".parse().unwrap()),
            }),
        );
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel,
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let mut fips = Vec::new();
        for (i, host) in ["q1.anycast.example.", "q2.anycast.example."]
            .iter()
            .enumerate()
        {
            let q = build_udp_ip_packet(
                SocketAddr::from(([198, 18, 0, 1], 56010 + i as u16)),
                "198.18.0.2:53".parse().unwrap(),
                &build_dns_a_query(host, 0x100 + i as u16),
            )
            .unwrap();
            in_tx.send(q).await.unwrap();
            let rep = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let p = parse_ip_packet(&rep).unwrap();
            let msg = Message::from_vec(&p.payload[8..]).unwrap();
            let RData::A(a) = msg.answers()[0].data().unwrap() else {
                panic!("expected Fake-IP A");
            };
            fips.push(a.0);
        }
        assert_ne!(fips[0], fips[1]);

        let cli: SocketAddr = "198.18.0.1:56000".parse().unwrap();
        in_tx
            .send(
                build_udp_ip_packet(cli, SocketAddr::new(IpAddr::V4(fips[0]), 443), b"hello-q1")
                    .unwrap(),
            )
            .await
            .unwrap();
        in_tx
            .send(
                build_udp_ip_packet(cli, SocketAddr::new(IpAddr::V4(fips[1]), 443), b"hello-q2")
                    .unwrap(),
            )
            .await
            .unwrap();

        let mut seen = HashMap::new();
        for _ in 0..2 {
            let pkt = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let p = parse_ip_packet(&pkt).unwrap();
            let sp = u16::from_be_bytes([p.payload[0], p.payload[1]]);
            assert_eq!(sp, 443);
            seen.insert(
                String::from_utf8(p.payload[8..].to_vec()).unwrap(),
                p.src_ip,
            );
        }
        assert_eq!(seen.get("echo:hello-q1"), Some(&IpAddr::V4(fips[0])));
        assert_eq!(seen.get("echo:hello-q2"), Some(&IpAddr::V4(fips[1])));
        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 2. DNS Hijack consistency with OS TUN system DNS (UDP + TCP, IPv4 + IPv6)
    // -------------------------------------------------------------------------
    {
        let cfg = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
tun:
  enable: true
  auto-route: true
  inet4-address:
    - 198.18.0.1/30
  inet6-address:
    - fdfe:dcba:9876::1/126
  dns-hijack:
    - udp://1.1.1.1:53
rules:
  - MATCH,REJECT
"#,
        )
        .unwrap();
        let hj = DnsHijackMatcher::from_tun_config(&cfg.tun, true);
        assert!(hj.matches_udp("198.18.0.2:53".parse().unwrap()));
        assert!(hj.matches_tcp("198.18.0.2:53".parse().unwrap()));
        assert!(hj.matches_udp("[fdfe:dcba:9876::2]:53".parse().unwrap()));
        assert!(hj.matches_tcp("[fdfe:dcba:9876::2]:53".parse().unwrap()));
        assert!(hj.matches_udp("1.1.1.1:53".parse().unwrap()));
        assert!(!hj.matches_udp("8.8.8.8:53".parse().unwrap()));

        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(32);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(32);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel,
            in_rx,
            out_tx,
            sd.clone(),
        ));

        for (src, dst, id) in [
            ("198.18.0.1:56020", "198.18.0.2:53", 0x201),
            ("[fdfe:dcba:9876::1]:56021", "[fdfe:dcba:9876::2]:53", 0x202),
        ] {
            in_tx
                .send(
                    build_udp_ip_packet(
                        src.parse().unwrap(),
                        dst.parse().unwrap(),
                        &build_dns_a_query("sys-dns-consistency.example.", id),
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
            let rep = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .expect("system DNS IP must be hijacked even when omitted from custom dns-hijack")
                .unwrap();
            assert_eq!(parse_ip_packet(&rep).unwrap().proto, 17);
        }
        // TCP :53 fallback to 198.18.0.2:53 must also be hijacked (SYN-ACK returned, not dropped!)
        in_tx
            .send(build_ipv4_syn(
                "198.18.0.1:56022".parse().unwrap(),
                "198.18.0.2:53".parse().unwrap(),
            ))
            .await
            .unwrap();
        let synack = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect(
                "TCP DNS to 198.18.0.2:53 must be hijacked even when dns-hijack only lists udp://",
            )
            .unwrap();
        let p = parse_ip_packet(&synack).unwrap();
        assert_eq!(p.proto, 6);
        assert_eq!(p.payload[13] & 0x12, 0x12);
        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 3. Windows route/DNS registry parser & live-PID orphan journal protection
    // -------------------------------------------------------------------------
    {
        assert!(parse_reg_nameserver_output(
            "HKEY_LOCAL_MACHINE\\...\\{GUID}\r\n    NameServer    REG_SZ    \r\n"
        )
        .is_empty());
        assert_eq!(
            parse_reg_nameserver_output("    NameServer    REG_SZ    223.5.5.5,119.29.29.29\r\n"),
            vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()]
        );
        assert_eq!(
            parse_reg_nameserver_output(
                "    NameServer    REG_SZ    2400:3200::1 2606:4700:4700::1111\n"
            ),
            vec![
                "2400:3200::1".to_string(),
                "2606:4700:4700::1111".to_string()
            ]
        );

        let jdir = tempfile::tempdir().unwrap();
        recover_stale_tun_ownership(jdir.path());
        let jpath = jdir.path().join("tun-route-journal.json");
        let live_json = format!(
            r#"{{"pid":{},"luid":999999,"if_target":"nonexistent","created_v4":null,"created_v6":null,"split_v4":false,"split_v6":false,"prev_dns_v4":[],"prev_dns_v6":[],"dns_v4_touched":false,"dns_v6_touched":false,"firewall_rule":false}}"#,
            std::process::id()
        );
        std::fs::write(&jpath, &live_json).unwrap();
        recover_stale_tun_ownership(jdir.path());
        assert!(
            jpath.exists(),
            "journal owned by a currently alive PID must never be touched or removed"
        );
    }

    // -------------------------------------------------------------------------
    // 4. System TCP fallback stack state transition contract
    // -------------------------------------------------------------------------
    {
        let actual_fallback = fletch::config::TunConfig {
            stack: "smoltcp".into(),
            ..Default::default()
        };
        let mut want_sys = actual_fallback.clone();
        want_sys.stack = "system".into();
        let mut want_gv = actual_fallback.clone();
        want_gv.stack = "gvisor".into();
        assert!(
            !tun_same_cfg(&actual_fallback, false, &want_sys, false),
            "after fallback to smoltcp, requesting system must trigger restart/re-probe"
        );
        assert!(
            tun_same_cfg(&actual_fallback, false, &want_gv, false),
            "after fallback to smoltcp, reloading gvisor/smoltcp must NOT spuriously restart TUN"
        );
    }

    // -------------------------------------------------------------------------
    // 5. Runtime MTU snapshot preserved across omitted-MTU PUT /configs reload
    // -------------------------------------------------------------------------
    {
        async fn http_req(addr: SocketAddr, req: &str) -> (u16, String) {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            s.read_to_end(&mut raw).await.unwrap();
            let text = String::from_utf8(raw).unwrap();
            let status: u16 = text
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
            (status, body.to_string())
        }

        let cfg = parse_and_validate_yaml("mode: rule\nlog-level: silent\n").unwrap();
        let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let sd = CancellationToken::new();
        let api_addr = fletch::hub::start_controller(
            "127.0.0.1:0",
            String::new(),
            None,
            tunnel.clone(),
            None,
            sd.clone(),
        )
        .await
        .unwrap();

        let p_mtu = r#"{"tun":{"mtu":1500}}"#;
        let (st, _) = http_req(
            api_addr,
            &format!(
                "PATCH /configs HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{p_mtu}",
                p_mtu.len()
            ),
        )
        .await;
        assert_eq!(st, 204);
        assert_eq!(tunnel.get_tun_mtu(), 1500);

        // PUT /configs omitting tun.mtu must preserve runtime 1500
        let put_omit = serde_json::json!({
            "payload": "mode: direct\nlog-level: silent\ntun:\n  enable: false\n"
        })
        .to_string();
        let (st, _) = http_req(
            api_addr,
            &format!(
                "PUT /configs HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{put_omit}",
                put_omit.len()
            ),
        )
        .await;
        assert_eq!(st, 204);
        assert_eq!(
            tunnel.get_tun_mtu(),
            1500,
            "reload omitting tun.mtu must preserve runtime PATCHed MTU snapshot"
        );

        // PUT /configs explicitly setting tun.mtu: 9000 must apply 9000
        let put_explicit = serde_json::json!({
            "payload": "mode: direct\nlog-level: silent\ntun:\n  enable: false\n  mtu: 9000\n"
        })
        .to_string();
        let (st, _) = http_req(
            api_addr,
            &format!(
                "PUT /configs HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{put_explicit}",
                put_explicit.len()
            ),
        )
        .await;
        assert_eq!(st, 204);
        assert_eq!(tunnel.get_tun_mtu(), 9000);
        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 6. UDP task lifecycle: Selector switch immediately evicts old relay
    // -------------------------------------------------------------------------
    {
        let cfg = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
proxies:
  - { name: NodeA, type: direct }
  - { name: NodeB, type: direct }
proxy-groups:
  - name: Proxy
    type: select
    proxies: [NodeA, NodeB]
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,Proxy
"#,
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        {
            let mut ps = tunnel.proxies.write();
            ps.insert(
                "NodeA".into(),
                Arc::new(TaggedAnycastOutbound {
                    name: "NodeA".into(),
                    tag: "A:".into(),
                    fixed_src: TargetAddr::Ip("8.8.4.4:9000".parse().unwrap()),
                }),
            );
            ps.insert(
                "NodeB".into(),
                Arc::new(TaggedAnycastOutbound {
                    name: "NodeB".into(),
                    tag: "B:".into(),
                    fixed_src: TargetAddr::Ip("8.8.4.4:9000".parse().unwrap()),
                }),
            );
        }
        tunnel.sync_all_groups();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let cli: SocketAddr = "198.18.0.1:56100".parse().unwrap();
        let dst: SocketAddr = "8.8.4.4:9000".parse().unwrap();
        in_tx
            .send(build_udp_ip_packet(cli, dst, b"p1").unwrap())
            .await
            .unwrap();
        let r1 = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&parse_ip_packet(&r1).unwrap().payload[8..], b"A:p1");

        // Switch Selector Proxy -> NodeB; same local UDP port must immediately evict NodeA and use NodeB
        tunnel
            .get_proxy("Proxy")
            .unwrap()
            .select_member("NodeB")
            .unwrap();
        in_tx
            .send(build_udp_ip_packet(cli, dst, b"p2").unwrap())
            .await
            .unwrap();
        let r2 = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&parse_ip_packet(&r2).unwrap().payload[8..], b"B:p2");
        assert_eq!(
            tunnel.connections.snapshot().connections.len(),
            1,
            "stale NodeA UDP relay must be evicted and unregistered immediately on selector switch"
        );
        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 7. Bidirectional IPv4 & IPv6 fragmentation (out-of-order reassembly + overlap drop)
    // -------------------------------------------------------------------------
    {
        let payload_4200: Vec<u8> = (0..4200).map(|i| ((i * 29 + 7) % 251) as u8).collect();
        let echo_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_udp.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut b = vec![0u8; 65535];
            while let Ok((n, peer)) = echo_udp.recv_from(&mut b).await {
                let _ = echo_udp.send_to(&b[..n], peer).await;
            }
        });

        let cfg = parse_and_validate_yaml(
            "mode: direct\nlog-level: silent\ntun:\n  enable: true\n  mtu: 1500\n",
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel,
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let cli: SocketAddr = "198.18.0.1:56200".parse().unwrap();
        let srv: SocketAddr = SocketAddr::from(([127, 0, 0, 1], echo_port));
        let out_frags = build_udp_ip_packets_for_mtu(cli, srv, &payload_4200, 1500).unwrap();
        assert!(out_frags.len() >= 3);
        assert!(out_frags.iter().all(|f| is_ip_fragment(f)));
        // Feed outbound IPv4 fragments OUT OF ORDER into run_tun_stack
        in_tx.send(out_frags[1].clone()).await.unwrap();
        in_tx.send(out_frags[2].clone()).await.unwrap();
        in_tx.send(out_frags[0].clone()).await.unwrap();

        // Collect echoed inbound IPv4 fragments and reassemble them
        let mut rx_reasm = IpFragReassembler::default();
        let mut full_reply = None;
        for _ in 0..8 {
            let f = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .expect("expected echoed IPv4 fragment")
                .unwrap();
            assert!(f.len() <= 1500);
            assert!(is_ip_fragment(&f));
            if let Some(full) = rx_reasm.feed(&f) {
                full_reply = Some(full);
                break;
            }
        }
        let full_reply = full_reply.expect("reassembled echoed IPv4 UDP packet");
        let parsed = parse_ip_packet(&full_reply).unwrap();
        assert_eq!(parsed.proto, 17);
        assert_eq!(&parsed.payload[8..], payload_4200.as_slice());

        // IPv6 out-of-order reassembly + RFC 5722 overlapping fragment rejection
        let payload_3200: Vec<u8> = (0..3200).map(|i| ((i * 19 + 3) % 251) as u8).collect();
        let v6_frags = build_udp_ip_packets_for_mtu(
            "[fdfe:dcba:9876::1]:56201".parse().unwrap(),
            "[2606:4700:4700::1111]:443".parse().unwrap(),
            &payload_3200,
            1280,
        )
        .unwrap();
        assert!(v6_frags.len() >= 3);
        assert!(v6_frags.iter().all(|f| is_ip_fragment(f)));
        let mut v6_reasm = IpFragReassembler::default();
        assert!(v6_reasm.feed(&v6_frags[2]).is_none());
        assert!(v6_reasm.feed(&v6_frags[0]).is_none());
        let v6_full = v6_reasm
            .feed(&v6_frags[1])
            .expect("IPv6 out-of-order fragments must reassemble");
        let v6_parsed = parse_ip_packet(&v6_full).unwrap();
        assert!(v6_parsed.is_v6 && v6_parsed.proto == 17);
        assert_eq!(&v6_parsed.payload[8..], payload_3200.as_slice());

        // Overlapping IPv4 fragment must drop the flow and NOT reassemble
        let mut bad_frag = out_frags[1].clone();
        // Shift offset back by 8 bytes so it overlaps frag[0]
        let old_ff = u16::from_be_bytes([bad_frag[6], bad_frag[7]]);
        let new_ff = (old_ff & 0xE000) | ((old_ff & 0x1FFF) - 1);
        bad_frag[6..8].copy_from_slice(&new_ff.to_be_bytes());
        bad_frag[10..12].copy_from_slice(&[0, 0]);
        let ck = internet_checksum(0, &bad_frag[..20]);
        bad_frag[10..12].copy_from_slice(&ck.to_be_bytes());
        let mut ov_reasm = IpFragReassembler::default();
        assert!(ov_reasm.feed(&out_frags[0]).is_none());
        assert!(ov_reasm.feed(&bad_frag).is_none());
        assert!(ov_reasm.feed(&out_frags[2]).is_none());

        sd.cancel();
    }
}
