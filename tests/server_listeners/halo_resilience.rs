use super::*;

#[tokio::test]
async fn halo_m1_to_m7_state_auth_qos_smart_api_and_1000x_reload() {
    use bytes::BytesMut;
    use common::xorshift64;
    use fletch::feedback::{classify_error, DialFeedbackStore};
    use fletch::hub::start_controller;
    use fletch::proxy::group::{smart::SmartGroup, smart_engine::SmartNetwork, MemberSource};
    use fletch::proxy::{DialedTcp, DialedUdp};
    use fletch::transport::halo::{
        decode_halo_quic_dgram, decode_halo_stream_udp, derive_master_key, encode_auth_token_at,
        encode_halo_quic_dgrams, encode_halo_stream_udp, encode_padded_frame, encode_plain_frame,
        peek_frame_header, read_initial_frame, unpad_payload, HaloOuter, HaloProfile,
        HaloServerAuth, HaloStream, HaloTelemetry, RespStripMode, AUTH_MODE_CDN, AUTH_MODE_EKM,
        CARRIER_H2, CARRIER_QUIC, FLAG_PADDED, FRAME_DATA, FRAME_FIN, FRAME_HDR_LEN,
        FRAME_OPEN_TCP, FRAME_SWITCH_DIRECT, FRAME_SWITCH_PASSTHROUGH, MAX_AUTH_SKEW_SECS,
        REPLAY_BUCKET_SECS, REPLAY_SHARDS, REPLAY_SHARD_CAP,
    };
    use parking_lot::RwLock;
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::Ordering;

    init_crypto_provider();
    let tcp_echo = start_tcp_echo_server().await;
    let udp_echo = start_udp_echo_server().await;

    // ==================== Part A: Deterministic RFC-Style Test Vectors ====================
    let vec_secret = "halo-v1-rfc-test-vector-secret-2026";
    let vec_mk = derive_master_key(vec_secret);
    let vec_prof = HaloProfile::from_master_key(&vec_mk);
    let mut vec_ekm = [0u8; 32];
    for (i, b) in vec_ekm.iter_mut().enumerate() {
        *b = 0x10u8 + i as u8;
    }
    let vec_ts = 1_760_000_000u64;
    let vec_nonce_ekm = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let vec_nonce_cdn = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let tok_ekm = encode_auth_token_at(&vec_mk, &vec_ekm, false, vec_ts, vec_nonce_ekm);
    let tok_cdn = encode_auth_token_at(&vec_mk, &vec_ekm, true, vec_ts, vec_nonce_cdn);
    assert_eq!(tok_ekm.len(), 66);
    assert_eq!(tok_cdn.len(), 66);

    let vec_auth = HaloServerAuth::new(vec![("rfc-user".into(), vec_secret.into())], true).unwrap();
    let (u1, p1, m1) = vec_auth
        .verify_at(&tok_ekm, &vec_ekm, vec_ts)
        .expect("EKM vector must verify");
    assert_eq!(u1, "rfc-user");
    assert_eq!(m1, AUTH_MODE_EKM);
    assert_eq!(p1.default_path, vec_prof.default_path);
    assert_eq!(p1.buckets, vec_prof.buckets);
    let (u2, _, m2) = vec_auth
        .verify_at(&tok_cdn, &[0xffu8; 32], vec_ts)
        .expect("CDN vector must verify regardless of conn EKM");
    assert_eq!(u2, "rfc-user");
    assert_eq!(m2, AUTH_MODE_CDN);
    assert!(
        vec_auth.verify_at(&tok_ekm, &vec_ekm, vec_ts).is_none(),
        "immediate EKM replay must be rejected"
    );

    let mut frame_vec = BytesMut::new();
    encode_padded_frame(&mut frame_vec, 0, FRAME_DATA, 7, b"hello-halo", 6);
    let (fv_fl, fv_ty, fv_sid, fv_tot) = peek_frame_header(&frame_vec).unwrap().unwrap();
    assert_eq!(
        (fv_fl, fv_ty, fv_sid, fv_tot),
        (FLAG_PADDED, FRAME_DATA, 7, 26)
    );
    assert_eq!(
        unpad_payload(fv_fl, &frame_vec[FRAME_HDR_LEN..fv_tot]).unwrap(),
        b"hello-halo"
    );

    let udp_tgt = TargetAddr::Ip(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        5353,
    ));
    let qd_full = encode_halo_quic_dgrams(b"halo-udp-vec", 42, 100, Some(&udp_tgt), 1200).unwrap();
    assert_eq!(qd_full.len(), 1);
    let (qa, qp, qfid, qfc, qaddr, qpl) = decode_halo_quic_dgram(&qd_full[0]).unwrap();
    assert_eq!((qa, qp, qfid, qfc), (42, 100, 0, 1));
    assert_eq!(qaddr, Some(udp_tgt.clone()));
    assert_eq!(qpl, b"halo-udp-vec");

    let qd_cmp = encode_halo_quic_dgrams(b"halo-udp-cmp", 42, 101, None, 1200).unwrap();
    let (_, _, _, _, qaddr2, qpl2) = decode_halo_quic_dgram(&qd_cmp[0]).unwrap();
    assert_eq!(qaddr2, None);
    assert_eq!(qpl2, b"halo-udp-cmp");

    let qd_frag =
        encode_halo_quic_dgrams(&vec![0x5Au8; 300], 42, 102, Some(&udp_tgt), 256).unwrap();
    assert_eq!(qd_frag.len(), 2);
    assert_eq!(
        decode_halo_quic_dgram(&qd_frag[0]).unwrap().3 as usize,
        qd_frag.len()
    );

    let mut su_full = BytesMut::new();
    encode_halo_stream_udp(&mut su_full, 9, Some(&udp_tgt), b"stream-udp-1").unwrap();
    let (suf_fl, _, suf_sid, suf_tot) = peek_frame_header(&su_full).unwrap().unwrap();
    assert_eq!(suf_sid, 9);
    let (su_a, su_p) = decode_halo_stream_udp(suf_fl, &su_full[FRAME_HDR_LEN..suf_tot]).unwrap();
    assert_eq!(su_a, Some(udp_tgt.clone()));
    assert_eq!(su_p, b"stream-udp-1");

    let mut su_cmp = BytesMut::new();
    encode_halo_stream_udp(&mut su_cmp, 9, None, b"stream-udp-2").unwrap();
    let (suc_fl, _, _, suc_tot) = peek_frame_header(&su_cmp).unwrap().unwrap();
    let (suc_a, suc_p) = decode_halo_stream_udp(suc_fl, &su_cmp[FRAME_HDR_LEN..suc_tot]).unwrap();
    assert_eq!(suc_a, None);
    assert_eq!(suc_p, b"stream-udp-2");

    println!("=== HALO_V1_TEST_VECTORS ===");
    println!("master_key_hex={}", hex::encode(vec_mk));
    println!("profile_default_path={}", vec_prof.default_path);
    println!("profile_buckets={:?}", vec_prof.buckets);
    println!("profile_morph_budget={}", vec_prof.morph_budget);
    println!(
        "profile_rot_max_age_secs={}",
        vec_prof.rot_max_age.as_secs()
    );
    println!("profile_rot_max_bytes={}", vec_prof.rot_max_bytes);
    println!("token_ekm={tok_ekm}");
    println!("token_cdn={tok_cdn}");
    println!("frame_padded_hex={}", hex::encode(&frame_vec));
    println!("quic_dgram_full_hex={}", hex::encode(&qd_full[0]));
    println!("quic_dgram_compact_hex={}", hex::encode(&qd_cmp[0]));
    println!("stream_udp_full_hex={}", hex::encode(&su_full));
    println!("stream_udp_compact_hex={}", hex::encode(&su_cmp));

    // ==================== Part B: Seeded State-Machine Property Test ====================
    {
        let (cli_io, mut srv_io) = tokio::io::duplex(64);
        let cli = HaloStream::new_client(
            HaloOuter::Boxed(Box::new(cli_io)),
            1,
            vec_prof.clone(),
            BytesMut::new(),
            RespStripMode::None,
            0,
            TargetAddr::Ip(tcp_echo),
            false,
        );

        let mut prng = 0x4841_4c4f_2026_0171u64;
        let total = 64 * 1024usize;
        let mut c2s = vec![0u8; total];
        let mut s2c = vec![0u8; total];
        for b in &mut c2s {
            *b = (xorshift64(&mut prng) & 0xff) as u8;
        }
        for b in &mut s2c {
            *b = (xorshift64(&mut prng) & 0xff) as u8;
        }
        let c2s_exp = c2s.clone();
        let s2c_exp = s2c.clone();
        let prof_srv = vec_prof.clone();
        let srv_task = tokio::spawn(async move {
            let mut rx_buf = BytesMut::with_capacity(4096);
            let (_fl, ft, sid, body) = read_initial_frame(&mut srv_io, &mut rx_buf).await.unwrap();
            assert_eq!(ft, FRAME_OPEN_TCP);
            let (_, alen) = TargetAddr::parse_socks5_slice(&body[1..]).unwrap();
            let init_plain = body[1 + alen..].to_vec();
            let srv = HaloStream::new_server(
                HaloOuter::Boxed(Box::new(srv_io)),
                sid,
                prof_srv,
                rx_buf,
                init_plain,
                false,
            );
            let (mut sr, mut sw) = tokio::io::split(srv);
            let w_task = tokio::spawn(async move {
                let mut sp = 0x1111_2222_3333_4444u64;
                let mut off = 0usize;
                while off < s2c.len() {
                    let step = ((xorshift64(&mut sp) as usize) % 2048 + 1).min(s2c.len() - off);
                    sw.write_all(&s2c[off..off + step]).await.unwrap();
                    off += step;
                }
                sw.flush().await.unwrap();
                sw.shutdown().await.unwrap();
            });
            let mut got = Vec::with_capacity(total);
            sr.read_to_end(&mut got).await.unwrap();
            w_task.await.unwrap();
            assert_eq!(got, c2s_exp, "seeded client->server bytes mismatch");
        });

        let (mut cr, mut cw) = tokio::io::split(cli);
        let cw_task = tokio::spawn(async move {
            let mut cp = 0x5555_6666_7777_8888u64;
            let mut off = 0usize;
            while off < c2s.len() {
                let step = ((xorshift64(&mut cp) as usize) % 2048 + 1).min(c2s.len() - off);
                cw.write_all(&c2s[off..off + step]).await.unwrap();
                off += step;
            }
            cw.flush().await.unwrap();
            cw.shutdown().await.unwrap();
        });
        let mut got_s2c = Vec::with_capacity(total);
        cr.read_to_end(&mut got_s2c).await.unwrap();
        cw_task.await.unwrap();
        srv_task.await.unwrap();
        assert_eq!(got_s2c, s2c_exp, "seeded server->client bytes mismatch");
    }

    // Illegal control frame rejections (including unassigned 0x04 removed in 0.19.0)
    {
        let tel = HaloTelemetry::global();
        let bad_cases: [(&str, u8, u8, &[u8]); 4] = [
            ("non-empty FIN", 0, FRAME_FIN, b"x"),
            ("unassigned 0x04 frame", 0, 0x04, &[0, 0, 1, 0]),
            (
                "padded SWITCH_PASSTHROUGH",
                FLAG_PADDED,
                FRAME_SWITCH_PASSTHROUGH,
                b"",
            ),
            ("SWITCH_DIRECT on non-splice", 0, FRAME_SWITCH_DIRECT, b""),
        ];
        for (label, fl, ft, body) in bad_cases {
            let rej_before = tel.illegal_frame_rejects.load(Ordering::Relaxed);
            let (a, mut b) = tokio::io::duplex(1024);
            let mut hs = HaloStream::new_server(
                HaloOuter::Boxed(Box::new(a)),
                1,
                vec_prof.clone(),
                BytesMut::new(),
                Vec::new(),
                false,
            );
            let mut w = BytesMut::new();
            if (fl & FLAG_PADDED) != 0 {
                encode_padded_frame(&mut w, 0, ft, 1, body, 2);
            } else {
                encode_plain_frame(&mut w, fl, ft, 1, body);
            }
            b.write_all(&w).await.unwrap();
            let mut tmp = [0u8; 16];
            let err = hs
                .read(&mut tmp)
                .await
                .expect_err(&format!("{label} must fail"));
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{label}");
            assert!(
                tel.illegal_frame_rejects.load(Ordering::Relaxed) > rej_before,
                "{label} must bump illegal_frame_rejects"
            );
        }
    }

    // ==================== Part C: Rotation, Skew, Epoch & 8192 Shard Capacity ====================
    {
        let pw_old = "alice-old-secret-v1";
        let pw_new = "alice-new-secret-v2";
        let mk_old = derive_master_key(pw_old);
        let mk_new = derive_master_key(pw_new);
        let base_t = (2_000_000_000u64 / REPLAY_BUCKET_SECS) * REPLAY_BUCKET_SECS;

        let rot_both = HaloServerAuth::new(
            vec![
                ("alice".into(), pw_old.into()),
                ("alice".into(), pw_new.into()),
            ],
            true,
        )
        .unwrap();
        let t_old = encode_auth_token_at(&mk_old, &vec_ekm, false, base_t, [1; 8]);
        let t_new = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, [2; 8]);
        assert_eq!(
            rot_both.verify_at(&t_old, &vec_ekm, base_t).unwrap().0,
            "alice"
        );
        assert_eq!(
            rot_both.verify_at(&t_new, &vec_ekm, base_t).unwrap().0,
            "alice"
        );

        let rot_only_new =
            HaloServerAuth::new(vec![("alice".into(), pw_new.into())], true).unwrap();
        assert!(rot_only_new.verify_at(&t_old, &vec_ekm, base_t).is_none());
        let t_new2 = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, [3; 8]);
        assert_eq!(
            rot_only_new.verify_at(&t_new2, &vec_ekm, base_t).unwrap().0,
            "alice"
        );

        // Skew boundaries: +/-120s OK, +/-121s REJECT
        let t_sk1 = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, [4; 8]);
        assert!(rot_only_new
            .verify_at(&t_sk1, &vec_ekm, base_t + MAX_AUTH_SKEW_SECS)
            .is_some());
        let t_sk2 = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, [5; 8]);
        assert!(rot_only_new
            .verify_at(&t_sk2, &vec_ekm, base_t + MAX_AUTH_SKEW_SECS + 1)
            .is_none());
        let t_sk3 = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, [6; 8]);
        assert!(rot_only_new
            .verify_at(&t_sk3, &vec_ekm, base_t - MAX_AUTH_SKEW_SECS)
            .is_some());
        let t_sk4 = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, [7; 8]);
        assert!(rot_only_new
            .verify_at(&t_sk4, &vec_ekm, base_t - MAX_AUTH_SKEW_SECS - 1)
            .is_none());

        // Cross-connection EKM binding
        let mut other_ekm = vec_ekm;
        other_ekm[0] ^= 0xff;
        let t_bind = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, [8; 8]);
        assert!(rot_only_new
            .verify_at(&t_bind, &other_ekm, base_t)
            .is_none());

        // Single-shard 8,192 capacity boundary + +1 / +2 epoch rollover
        let cap_auth = HaloServerAuth::new(vec![("cap".into(), pw_new.into())], false).unwrap();
        let mut seq = 1u64;
        let mut filled = 0usize;
        let mut first_shard0_tok = String::new();
        while filled < REPLAY_SHARD_CAP {
            let nonce = seq.to_le_bytes();
            seq += 1;
            let tok = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, nonce);
            let raw = b64::URL_SAFE_NO_PAD.decode(&tok).unwrap();
            let tag = u128::from_ne_bytes(raw[17..33].try_into().unwrap());
            if ((tag as usize) & (REPLAY_SHARDS - 1)) != 0 {
                continue;
            }
            if filled == 0 {
                first_shard0_tok = tok.clone();
            }
            assert!(
                cap_auth.verify_at(&tok, &vec_ekm, base_t).is_some(),
                "shard0 fill #{filled} must succeed"
            );
            filled += 1;
        }
        assert_eq!(
            cap_auth.replay_occupancy(),
            (REPLAY_SHARD_CAP, REPLAY_SHARD_CAP)
        );

        // 8193rd entry in shard 0 must be rejected with auth_fail_cap
        let cap_before = HaloTelemetry::global()
            .auth_fail_cap
            .load(Ordering::Relaxed);
        let overflow_tok = loop {
            let nonce = seq.to_le_bytes();
            seq += 1;
            let tok = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, nonce);
            let raw = b64::URL_SAFE_NO_PAD.decode(&tok).unwrap();
            let tag = u128::from_ne_bytes(raw[17..33].try_into().unwrap());
            if ((tag as usize) & (REPLAY_SHARDS - 1)) == 0 {
                break tok;
            }
        };
        assert!(cap_auth
            .verify_at(&overflow_tok, &vec_ekm, base_t)
            .is_none());
        assert_eq!(
            HaloTelemetry::global()
                .auth_fail_cap
                .load(Ordering::Relaxed),
            cap_before + 1
        );

        // +1 epoch rollover: prev still catches old replays, new tokens accepted again
        let ep1_t = base_t + REPLAY_BUCKET_SECS;
        let first_dup_t = encode_auth_token_at(&mk_new, &vec_ekm, false, ep1_t, {
            let mut k = seq;
            loop {
                let n = k.to_le_bytes();
                k += 1;
                let t = encode_auth_token_at(&mk_new, &vec_ekm, false, ep1_t, n);
                let raw = b64::URL_SAFE_NO_PAD.decode(&t).unwrap();
                let tag = u128::from_ne_bytes(raw[17..33].try_into().unwrap());
                if ((tag as usize) & (REPLAY_SHARDS - 1)) == 0 {
                    break n;
                }
            }
        });
        assert!(
            cap_auth.verify_at(&first_dup_t, &vec_ekm, ep1_t).is_some(),
            "shard0 must recover on +1 epoch"
        );
        // Old token at base_t is now > 120s skewed, verify with base_t + 120s wouldn't roll epoch;
        // verify rollover cleared curr and moved 8192 entries into prev:
        assert_eq!(cap_auth.replay_occupancy(), (REPLAY_SHARD_CAP + 1, 1));
        assert!(!first_shard0_tok.is_empty());

        // +2 epoch jump clears both curr and prev
        let ep3_t = ep1_t + REPLAY_BUCKET_SECS * 2;
        let ep3_tok = loop {
            let nonce = seq.to_le_bytes();
            seq += 1;
            let tok = encode_auth_token_at(&mk_new, &vec_ekm, false, ep3_t, nonce);
            let raw = b64::URL_SAFE_NO_PAD.decode(&tok).unwrap();
            let tag = u128::from_ne_bytes(raw[17..33].try_into().unwrap());
            if ((tag as usize) & (REPLAY_SHARDS - 1)) == 0 {
                break tok;
            }
        };
        assert!(cap_auth.verify_at(&ep3_tok, &vec_ekm, ep3_t).is_some());
        assert_eq!(cap_auth.replay_occupancy(), (1, 1));
    }

    // ==================== Part D: Auto Policy, CC, QoS, UDP Mode & Smart Feedback ====================
    let secret_pw = "halo-roadmap-secret-DO-NOT-LEAK";
    let halo_port = free_port();
    let srv_yaml = format!(
        r#"mixed-port: 0
log-level: warning
listeners:
  - name: halo-m1m7
    type: halo
    listen: 127.0.0.1
    port: {halo_port}
    self-signed: true
    password: "{secret_pw}"
    congestion-controller: cubic
    allow-cdn: true
    sni: localhost
rules:
  - IP-CIDR,192.0.2.0/24,REJECT,no-resolve
"#
    );
    let h = ServerTestHarness::start(&srv_yaml).await;

    for (label, extra) in [
        (
            "quic-cubic-interactive",
            "network: quic\ncongestion-controller: cubic\ntraffic-class: interactive",
        ),
        (
            "quic-newreno-bulk-streamudp",
            "network: quic\ncongestion-controller: new_reno\ntraffic-class: bulk\nudp-relay-mode: stream",
        ),
        (
            "auto-dynamic-standard",
            "network: auto\nauto-policy: dynamic\ntraffic-class: standard\nauto-headstart-ms: 120\nauto-cooldown-ms: 10000",
        ),
        ("auto-fixed", "network: auto\nauto-policy: fixed"),
    ] {
        let yaml = format!(
            "name: {label}\ntype: halo\nserver: 127.0.0.1\nport: {halo_port}\npassword: \"{secret_pw}\"\nsni: localhost\nskip-cert-verify: true\n{extra}\n"
        );
        h.assert_tcp_udp(
            &yaml,
            tcp_echo,
            udp_echo,
            format!("tcp-{label}").as_bytes(),
            format!("udp-{label}").as_bytes(),
        )
        .await;
    }

    // Auth error fail-fast in dynamic Auto (1-RTT pipelined QUIC auth + zero H2 fallback)
    {
        let auth_before = HaloTelemetry::global().carriers[CARRIER_QUIC]
            .fail_auth
            .load(Ordering::Relaxed);
        let h2_dials_before = HaloTelemetry::global().carriers[CARRIER_H2]
            .dials
            .load(Ordering::Relaxed);
        let bad_ob = h.outbound(&format!(
            "name: halo-bad-auth\ntype: halo\nserver: 127.0.0.1\nport: {halo_port}\npassword: \"wrong-password-123\"\nnetwork: auto\nauto-policy: dynamic\nsni: localhost\nskip-cert-verify: true\n"
        ));
        let meta = Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(tcp_echo));
        let first_res: std::io::Result<()> = match bad_ob.dial_tcp(&meta).await {
            Ok(mut d) => {
                let _ = d.stream.write_all(b"ping").await;
                let _ = d.stream.flush().await;
                let mut b = [0u8; 8];
                match tokio::time::timeout(Duration::from_secs(5), d.stream.read(&mut b)).await {
                    Ok(Ok(0)) => Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "closed on bad auth",
                    )),
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "bad auth read timeout",
                    )),
                }
            }
            Err(e) => Err(std::io::Error::other(e)),
        };
        assert!(first_res.is_err(), "bad password cold stream must fail");
        assert!(
            HaloTelemetry::global().carriers[CARRIER_QUIC]
                .fail_auth
                .load(Ordering::Relaxed)
                > auth_before,
            "bad password must bump QUIC fail_auth"
        );
        assert_eq!(
            HaloTelemetry::global().carriers[CARRIER_H2]
                .dials
                .load(Ordering::Relaxed),
            h2_dials_before,
            "bad password must not fall back to H2"
        );
        assert!(
            bad_ob.dial_tcp(&meta).await.is_err(),
            "subsequent dial_tcp after QUIC auth rejection must fail fast"
        );
        fletch::dns::bump_egress_generation();
    }

    // Smart + Auto dual-layer feedback classification
    {
        assert_eq!(
            classify_error(&anyhow::anyhow!("HALO auth rejected: status '403'")),
            "auth"
        );
        assert_eq!(
            classify_error(&anyhow::anyhow!("target connection refused")),
            "target"
        );
        assert_eq!(
            classify_error(&anyhow::anyhow!("operation canceled")),
            "canceled"
        );

        struct FailStub {
            name: String,
            msg: String,
        }
        #[async_trait::async_trait]
        impl OutboundHandler for FailStub {
            fn name(&self) -> &str {
                &self.name
            }
            fn proto_type(&self) -> &str {
                "Stub"
            }
            fn support_udp(&self) -> bool {
                true
            }
            async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<DialedTcp> {
                anyhow::bail!("{}", self.msg)
            }
            async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<DialedUdp> {
                anyhow::bail!("{}", self.msg)
            }
        }

        let reg: Arc<RwLock<HashMap<String, Arc<dyn OutboundHandler>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let cancel_node: Arc<dyn OutboundHandler> = Arc::new(FailStub {
            name: "CancelNode".into(),
            msg: "request canceled by caller".into(),
        });
        let target_node: Arc<dyn OutboundHandler> = Arc::new(FailStub {
            name: "TargetNode".into(),
            msg: "target unreachable".into(),
        });
        reg.write().insert("CancelNode".into(), cancel_node.clone());
        reg.write().insert("TargetNode".into(), target_node.clone());

        let mk_group = |member: &str, fb: Arc<dyn OutboundHandler>| {
            let src = MemberSource::new(
                vec![member.into()],
                vec![],
                false,
                false,
                vec![member.into()],
                None,
                None,
                None,
                reg.clone(),
                Arc::new(RwLock::new(None)),
            );
            SmartGroup::new(
                format!("Smart-{member}"),
                "balanced".into(),
                String::new(),
                false,
                false,
                None,
                src,
                fb,
            )
        };
        let meta = Metadata::from_target(
            Network::Tcp,
            "Test",
            None,
            TargetAddr::Domain("example.com".into(), 443),
        );
        let g_can = mk_group("CancelNode", cancel_node);
        for _ in 0..4 {
            let _ = g_can.dial_tcp(&meta).await;
        }
        let s_can = g_can.engine().snapshot(SmartNetwork::Tcp);
        assert_eq!(
            s_can[0].consecutive_fails, 0,
            "canceled must not penalize Smart node"
        );
        assert!(s_can[0].alive, "canceled must keep Smart node alive");

        let g_tgt = mk_group("TargetNode", target_node);
        for _ in 0..3 {
            let _ = g_tgt.dial_tcp(&meta).await;
        }
        let s_tgt = g_tgt.engine().snapshot(SmartNetwork::Tcp);
        assert!(
            s_tgt[0].alive,
            "target SoftFail must not mark whole proxy node dead after 3 fails"
        );

        let net_node: Arc<dyn OutboundHandler> = Arc::new(FailStub {
            name: "NetNode".into(),
            msg: "connection reset by peer".into(),
        });
        reg.write().insert("NetNode".into(), net_node.clone());
        let g_net = mk_group("NetNode", net_node);
        for _ in 0..3 {
            let _ = g_net.dial_tcp(&meta).await;
        }
        let s_net = g_net.engine().snapshot(SmartNetwork::Tcp);
        assert!(
            !s_net[0].alive,
            "3 hard network failures must mark Smart node dead"
        );

        let snap = DialFeedbackStore::global().snapshot_since(0, true);
        assert!(snap.events.iter().any(|e| e.error_class == "canceled"));
        assert!(snap.events.iter().any(|e| e.error_class == "target"));
    }

    // ==================== Part E: /halo/* Controller API Auth, no-store & Redaction ====================
    {
        let ctrl_sd = CancellationToken::new();
        let ctrl_secret = "ctrl-halo-secret-99";
        let ctrl_addr = start_controller(
            "127.0.0.1:0",
            ctrl_secret.into(),
            None,
            h.tun.clone(),
            None,
            ctrl_sd.clone(),
        )
        .await
        .unwrap();

        async fn http_get(
            addr: SocketAddr,
            path: &str,
            auth: Option<&str>,
        ) -> (u16, String, String) {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let mut req =
                format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
            if let Some(a) = auth {
                req.push_str(&format!("Authorization: Bearer {a}\r\n"));
            }
            req.push_str("\r\n");
            s.write_all(req.as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            s.read_to_end(&mut raw).await.unwrap();
            let text = String::from_utf8_lossy(&raw).into_owned();
            let (hdrs, body) = text.split_once("\r\n\r\n").unwrap();
            let status: u16 = hdrs
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            (status, hdrs.to_ascii_lowercase(), body.to_string())
        }

        let (st_unauth, _, _) = http_get(ctrl_addr, "/halo/stats", None).await;
        assert_eq!(st_unauth, 401, "/halo/stats without secret must return 401");

        let (st_info, _, body_info) = http_get(ctrl_addr, "/fletch/info", Some(ctrl_secret)).await;
        assert_eq!(st_info, 200);
        let j_info: serde_json::Value = serde_json::from_str(&body_info).unwrap();
        assert!(j_info["configGeneration"].as_u64().unwrap_or(0) >= 1);

        for ep in [
            "/halo/stats",
            "/halo/carriers",
            "/halo/pools",
            "/halo/sessions",
            "/halo/performance",
            "/halo/health",
        ] {
            let (st, hdrs, body) = http_get(ctrl_addr, ep, Some(ctrl_secret)).await;
            assert_eq!(st, 200, "{ep} must return 200");
            assert!(
                hdrs.contains("cache-control: no-store"),
                "{ep} must set Cache-Control: no-store"
            );
            let v: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
            assert!(v.is_object(), "{ep} must return JSON object");
            assert!(!body.contains(secret_pw), "{ep} leaked HALO password!");
            assert!(
                !body.contains("127.0.0.1"),
                "{ep} leaked server IP address!"
            );
        }

        let (_, _, st_body) = http_get(ctrl_addr, "/halo/stats", Some(ctrl_secret)).await;
        let st_json: serde_json::Value = serde_json::from_str(&st_body).unwrap();
        assert_eq!(st_json["protocol"], "halo-v1");
        assert!(st_json["auth"]["okEkm"].as_u64().unwrap() > 0);

        let (_, _, car_body) = http_get(ctrl_addr, "/halo/carriers", Some(ctrl_secret)).await;
        let car_json: serde_json::Value = serde_json::from_str(&car_body).unwrap();
        assert!(car_json["totalDials"].as_u64().unwrap() > 0);

        ctrl_sd.cancel();
    }

    // ==================== Part F: 1,000x Hot-Reload + Failed Rebind Rollback ====================
    {
        let (mut app_side, tun_side) = tokio::io::duplex(4096);
        let tun_active_stream = h.tun.clone();
        let active_relay = tokio::spawn(async move {
            let meta =
                Metadata::from_target(Network::Tcp, "ReloadTest", None, TargetAddr::Ip(tcp_echo));
            let _ = tun_active_stream
                .handle_tcp_stream(Box::new(tun_side), meta)
                .await;
        });

        // Verify live stream works before reloads
        app_side.write_all(b"pre-reload").await.unwrap();
        let mut rbuf = [0u8; 10];
        app_side.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf, b"pre-reload");

        let cfg_a = parse_and_validate_yaml(&srv_yaml).unwrap();
        let cfg_b =
            parse_and_validate_yaml(&srv_yaml.replace("log-level: warning", "log-level: error"))
                .unwrap();
        let gen_start = h.tun.config_generation();
        for i in 0..1000usize {
            let c = if i % 2 == 0 {
                cfg_a.clone()
            } else {
                cfg_b.clone()
            };
            h.tun
                .reload_config(c)
                .await
                .unwrap_or_else(|e| panic!("reload #{i} failed: {e:#}"));
            if i == 500 {
                app_side.write_all(b"mid-reload").await.unwrap();
                app_side.read_exact(&mut rbuf).await.unwrap();
                assert_eq!(&rbuf, b"mid-reload");
            }
        }
        assert_eq!(h.tun.config_generation(), gen_start + 1000);

        // Active stream must remain completely intact after 1,000 reloads
        app_side.write_all(b"end-reload").await.unwrap();
        app_side.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf, b"end-reload");
        drop(app_side);
        let _ = tokio::time::timeout(Duration::from_secs(2), active_relay).await;

        // Failed listener rebind rollback: occupy a port, attempt reload, verify rollback
        let blocker = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let busy_port = blocker.local_addr().unwrap().port();
        let bad_yaml = format!(
            r#"mixed-port: 0
log-level: warning
listeners:
  - name: halo-conflict
    type: halo
    listen: 127.0.0.1
    port: {busy_port}
    self-signed: true
    password: "{secret_pw}"
    sni: localhost
"#
        );
        let bad_cfg = parse_and_validate_yaml(&bad_yaml).unwrap();
        let gen_before_fail = h.tun.config_generation();
        assert!(
            h.tun.reload_config(bad_cfg).await.is_err(),
            "occupied listener port must fail reload_config"
        );
        assert_eq!(
            h.tun.config_generation(),
            gen_before_fail,
            "failed reload must not advance config_generation"
        );
        drop(blocker);

        // Old Halo listener must still serve traffic cleanly after rollback!
        h.assert_tcp(
            &format!(
                "name: post-rollback\ntype: halo\nserver: 127.0.0.1\nport: {halo_port}\npassword: \"{secret_pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\n"
            ),
            tcp_echo,
            b"alive-after-rollback",
        )
        .await;
    }

    // ==================== Part G: Server No-DIRECT Logs & No-MATCH Rules ====================
    {
        use fletch::log_store::{LogHub, LogLevel};

        // 1. Server config with only SSRF REJECT rule (no MATCH,DIRECT) rejects 192.0.2.1:80
        //    and forwards unmatched targets directly without needing MATCH,DIRECT.
        let mut rej_meta = Metadata::from_target(
            Network::Tcp,
            "HALO",
            None,
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 80)),
        );
        rej_meta.inbound_name = "halo-m1m7".into();
        let (ob_rej, _, _) = h.tun.resolve_route(&mut rej_meta).await;
        assert_eq!(ob_rej.name(), "REJECT");

        // 2. Under INFO level, server listener traffic emits zero "using DIRECT" access logs,
        //    while client inbound (empty inbound_name) still emits its INFO route log.
        let hub = LogHub::global();
        let prev_lvl = hub.level();
        hub.set_level(LogLevel::Info);
        let mut rx = hub.subscribe();
        h.assert_tcp(
            &format!(
                "name: silent-srv-log\ntype: halo\nserver: 127.0.0.1\nport: {halo_port}\npassword: \"{secret_pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\n"
            ),
            tcp_echo,
            b"server-no-info-log",
        )
        .await;
        let mut srv_info_logs = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            srv_info_logs.push(ev.payload);
        }
        assert!(
            !srv_info_logs.iter().any(|p| p.contains("using DIRECT") || p.contains(&tcp_echo.to_string())),
            "server listener INFO must not log 'using DIRECT' or target access logs: {srv_info_logs:?}"
        );

        // Client inbound (inbound_name empty) must still emit INFO route log
        let (mut cli_end, tun_end) = tokio::io::duplex(1024);
        let tun_c = h.tun.clone();
        let cli_task = tokio::spawn(async move {
            let meta = Metadata::from_target(Network::Tcp, "Mixed", None, TargetAddr::Ip(tcp_echo));
            let _ = tun_c.handle_tcp_stream(Box::new(tun_end), meta).await;
        });
        cli_end.write_all(b"cli-log-ok").await.unwrap();
        let mut cb = [0u8; 10];
        cli_end.read_exact(&mut cb).await.unwrap();
        assert_eq!(&cb, b"cli-log-ok");
        drop(cli_end);
        let _ = tokio::time::timeout(Duration::from_secs(2), cli_task).await;

        let mut cli_info_logs = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            cli_info_logs.push(ev.payload);
        }
        assert!(
            cli_info_logs
                .iter()
                .any(|p| p.contains("Mixed") && p.contains("using DIRECT")),
            "client inbound INFO must keep normal route log: {cli_info_logs:?}"
        );

        // 3. Under DEBUG level, server listener logs concise trace without "using DIRECT"
        hub.set_level(LogLevel::Debug);
        h.assert_tcp(
            &format!(
                "name: debug-srv-log\ntype: halo\nserver: 127.0.0.1\nport: {halo_port}\npassword: \"{secret_pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\n"
            ),
            tcp_echo,
            b"server-debug-trace",
        )
        .await;
        let mut srv_dbg_logs = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            srv_dbg_logs.push(ev.payload);
        }
        assert!(
            srv_dbg_logs
                .iter()
                .any(|p| p.contains("[halo-m1m7]") && p.contains(&tcp_echo.to_string())),
            "server listener DEBUG must log concise trace: {srv_dbg_logs:?}"
        );
        assert!(
            !srv_dbg_logs.iter().any(|p| p.contains("using DIRECT")),
            "server listener DEBUG must not print 'using DIRECT': {srv_dbg_logs:?}"
        );
        hub.set_level(prev_lvl);

        // 4. Post-DNS private-egress SSRF / DNS-rebinding guard defaults & enforcement
        let pub_cfg = parse_and_validate_yaml(
            "listeners:\n  - name: p1\n    type: socks5\n    listen: \"*\"\n    port: 1080\n  - name: p2\n    type: socks5\n    listen: 127.0.0.1\n    port: 1081\n  - name: p3\n    type: socks5\n    listen: \"*\"\n    port: 1082\n    block-private-egress: false\n  - name: p4\n    type: socks5\n    listen: 127.0.0.1\n    port: 1083\n    block-private-egress: true\n",
        )
        .unwrap();
        assert!(pub_cfg.listeners[0].effective_block_private_egress());
        assert!(!pub_cfg.listeners[1].effective_block_private_egress());
        assert!(!pub_cfg.listeners[2].effective_block_private_egress());
        assert!(pub_cfg.listeners[3].effective_block_private_egress());

        let ssrf_yaml = format!(
            r#"mixed-port: 0
ipv6: true
log-level: debug
hosts:
  rebind-loopback.test: 127.0.0.1
  rebind-imds.test: 169.254.169.254
listeners:
  - name: halo-ssrf
    type: halo
    listen: 127.0.0.1
    port: {halo_port}
    self-signed: true
    password: "{secret_pw}"
    block-private-egress: true
    sni: localhost
"#
        );
        h.tun
            .reload_config(parse_and_validate_yaml(&ssrf_yaml).unwrap())
            .await
            .unwrap();
        let ob_ssrf = h.outbound(&format!(
            "name: ssrf-cli\ntype: halo\nserver: 127.0.0.1\nport: {halo_port}\npassword: \"{secret_pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\n"
        ));
        for (dom, port) in [
            ("rebind-loopback.test", tcp_echo.port()),
            ("rebind-imds.test", 80),
        ] {
            let meta = Metadata::from_target(
                Network::Tcp,
                "Test",
                None,
                TargetAddr::Domain(dom.into(), port),
            );
            if let Ok(mut d) = ob_ssrf.dial_tcp(&meta).await {
                let _ = d.stream.write_all(b"probe").await;
                let _ = d.stream.flush().await;
                let mut buf = [0u8; 16];
                let res =
                    tokio::time::timeout(Duration::from_millis(800), d.stream.read(&mut buf)).await;
                assert!(
                    matches!(res, Ok(Ok(0)) | Ok(Err(_))),
                    "DNS-rebinding TCP to {dom}:{port} must be blocked post-DNS, got {res:?}"
                );
            }
        }
        // NAT64 and special-use IPv4/IPv6 bypass targets must all be rejected with blocked private/local egress
        hub.set_level(LogLevel::Debug);
        while rx.try_recv().is_ok() {}
        let bypass_targets = [
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::10.0.0.1",
            "::ffff:0:127.0.0.1",
            "::127.0.0.1",
            "fec0::1",
            "2002:7f00:1::",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "0.0.0.1",
        ];
        for raw_ip in bypass_targets {
            let ip: std::net::IpAddr = raw_ip.parse().unwrap();
            let meta = Metadata::from_target(
                Network::Tcp,
                "Test",
                None,
                TargetAddr::Ip(SocketAddr::new(ip, 80)),
            );
            if let Ok(mut d) = ob_ssrf.dial_tcp(&meta).await {
                let _ = d.stream.write_all(b"probe").await;
                let _ = d.stream.flush().await;
                let mut buf = [0u8; 16];
                let res =
                    tokio::time::timeout(Duration::from_millis(800), d.stream.read(&mut buf)).await;
                assert!(
                    matches!(res, Ok(Ok(0)) | Ok(Err(_))),
                    "special-use/NAT64 TCP to {raw_ip}:80 must be blocked, got {res:?}"
                );
            }
            let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
            let mut saw_block = false;
            let expected_dst = format!("blocked private/local egress to {ip}:80");
            while tokio::time::Instant::now() < deadline {
                while let Ok(ev) = rx.try_recv() {
                    if ev.payload.contains(&expected_dst) {
                        saw_block = true;
                        break;
                    }
                }
                if saw_block {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                saw_block,
                "server listener must log '{expected_dst}' for bypass target {raw_ip}"
            );
        }
        hub.set_level(prev_lvl);
        // UDP DNS-rebinding to 127.0.0.1 must also be blocked post-DNS
        let udp_meta = Metadata::from_target(
            Network::Udp,
            "Test",
            None,
            TargetAddr::Domain("rebind-loopback.test".into(), udp_echo.port()),
        );
        let udp_conn = ob_ssrf.dial_udp(&udp_meta).await.unwrap().conn;
        let _ = udp_conn
            .send_to(
                b"rebind-udp",
                &TargetAddr::Domain("rebind-loopback.test".into(), udp_echo.port()),
            )
            .await;
        let mut ub = [0u8; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(300), udp_conn.recv_from(&mut ub))
                .await
                .is_err(),
            "DNS-rebinding UDP to 127.0.0.1 must not receive echo when block-private-egress is true"
        );
    }

    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_v0172_n5_vmess_udp_n7_halo_close_n9_hy2_udp_disabled_n11_server_udp() {
    use async_trait::async_trait;
    use fletch::proxy::{DialedTcp, DialedUdp, PacketRelay};
    use hickory_proto::{
        op::{Message, MessageType, OpCode},
        rr::{rdata::A, RData, Record, RecordType},
    };
    use std::net::Ipv4Addr;
    use std::time::Instant;
    use tokio::net::UdpSocket;

    init_crypto_provider();
    let tcp_echo = start_tcp_echo_server().await;
    let udp_echo = start_udp_echo_server().await;
    let bg_sd = CancellationToken::new();

    // ---- N5: VMess UDP 20,000B reply must NEVER split into 16,368 + 3,632; valid replies remain intact ----
    {
        struct InjectOversizeUdpRelay {
            rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
            tx: tokio::sync::mpsc::Sender<(Vec<u8>, TargetAddr)>,
        }
        #[async_trait]
        impl PacketRelay for InjectOversizeUdpRelay {
            async fn send_to(&self, data: &[u8], target: &TargetAddr) -> anyhow::Result<usize> {
                if data == b"BIG20K" {
                    let _ = self.tx.send((vec![0xAB; 20_000], target.clone())).await;
                } else if data == b"OK12K" {
                    let _ = self.tx.send((vec![0xCD; 12_000], target.clone())).await;
                }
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
        struct InjectOversizeOutbound;
        #[async_trait]
        impl OutboundHandler for InjectOversizeOutbound {
            fn name(&self) -> &str {
                "INJECT20K"
            }
            fn proto_type(&self) -> &str {
                "Mock"
            }
            fn support_udp(&self) -> bool {
                true
            }
            async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<DialedTcp> {
                anyhow::bail!("no tcp")
            }
            async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<DialedUdp> {
                let (tx, rx) = tokio::sync::mpsc::channel(16);
                Ok(DialedUdp::simple(
                    Arc::new(InjectOversizeUdpRelay {
                        rx: tokio::sync::Mutex::new(rx),
                        tx,
                    }),
                    "INJECT20K",
                ))
            }
        }

        let p_vm = free_port();
        let uuid = "11111111-2222-3333-4444-555555555555";
        let yaml = format!(
            r#"mode: rule
rules:
  - MATCH,INJECT20K
listeners:
  - name: vm-n5
    type: vmess
    listen: 127.0.0.1
    port: {p_vm}
    uuid: "{uuid}"
    udp: true
"#
        );
        let h = ServerTestHarness::start(&yaml).await;
        h.tun
            .proxies
            .write()
            .insert("INJECT20K".into(), Arc::new(InjectOversizeOutbound));

        let ob = h.outbound(&format!(
            "name: vm-n5-cli\ntype: vmess\nserver: 127.0.0.1\nport: {p_vm}\nuuid: \"{uuid}\"\ncipher: aes-128-gcm\nudp: true\n"
        ));
        let target = TargetAddr::Ip(udp_echo);
        let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
        let relay = ob.dial_udp(&meta).await.unwrap().conn;

        // Client-side send_to > max_udp_payload must also reject atomically instead of splitting
        let oversize_tx = vec![0xEF; 20_000];
        assert!(
            relay.send_to(&oversize_tx, &target).await.is_err(),
            "N5: VMess client send_to 20,000B must reject rather than split"
        );

        // Trigger server-side 20,000B reply followed by valid 12,000B reply
        relay.send_to(b"BIG20K", &target).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        relay.send_to(b"OK12K", &target).await.unwrap();

        let mut buf = vec![0u8; 65535];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut buf))
            .await
            .expect("N5: valid 12,000B reply must arrive after dropped 20,000B reply")
            .unwrap();
        assert_ne!(
            n, 16_368,
            "N5: 20,000B reply must NOT be split into 16,368B"
        );
        assert_ne!(n, 3_632, "N5: 20,000B reply must NOT be split into 3,632B");
        assert_eq!(
            n, 12_000,
            "N5: subsequent 12,000B datagram must stay intact"
        );
        assert!(buf[..n].iter().all(|&b| b == 0xCD));

        h.shutdown().await;
    }

    // ---- N7: Halo QUIC connection close wakes blocked HaloQuicUdpRelay::recv_from ----
    {
        let p_halo = free_port();
        let pw = generate_keygen_output(KeygenCommand::Halo)
            .trim()
            .to_string();
        let yaml = format!(
            r#"mode: direct
listeners:
  - name: halo-n7
    type: halo
    listen: 127.0.0.1
    port: {p_halo}
    password: "{pw}"
    network: quic
    self-signed: true
    servername: localhost
    udp: true
"#
        );
        let h = ServerTestHarness::start(&yaml).await;
        let ob = h.outbound(&format!(
            "name: halo-n7-cli\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let target = TargetAddr::Ip(udp_echo);
        let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        relay.send_to(b"n7-warmup", &target).await.unwrap();
        let mut buf = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"n7-warmup");

        let recv_task = tokio::spawn(async move {
            let mut b = [0u8; 256];
            relay.recv_from(&mut b).await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let t_close = Instant::now();
        h.shutdown().await;
        let res = tokio::time::timeout(Duration::from_secs(2), recv_task)
            .await
            .expect("N7: Halo QUIC recv_from must wake promptly after QUIC close")
            .unwrap();
        assert!(
            res.is_err(),
            "N7: Halo QUIC recv_from must return Err on connection close, got {res:?}"
        );
        assert!(
            t_close.elapsed() < Duration::from_secs(1),
            "N7: wakeup took too long ({:?})",
            t_close.elapsed()
        );
    }

    // ---- N9: Hysteria2 server with udp: false causes client dial_udp to fail explicitly ----
    {
        let p_hy2 = free_port();
        let yaml = format!(
            r#"mode: direct
listeners:
  - name: hy2-no-udp
    type: hysteria2
    listen: 127.0.0.1
    port: {p_hy2}
    password: "hy2-n9-secret"
    self-signed: true
    servername: localhost
    udp: false
"#
        );
        let h = ServerTestHarness::start(&yaml).await;
        let ob = h.outbound(&format!(
            "name: hy2-n9-cli\ntype: hysteria2\nserver: 127.0.0.1\nport: {p_hy2}\npassword: \"hy2-n9-secret\"\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        assert_tcp_echo(&ob, tcp_echo, b"hy2-tcp-ok").await;
        let udp_meta = Metadata::from_target(Network::Udp, "Test", None, TargetAddr::Ip(udp_echo));
        let err = match ob.dial_udp(&udp_meta).await {
            Ok(_) => {
                panic!("N9: Hysteria2 dial_udp must fail when server declares hysteria-udp: false")
            }
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("disabled UDP"),
            "N9: expected explicit disabled UDP error, got: {err:#}"
        );
        h.shutdown().await;
    }

    // ---- N11 (Server): slow target DNS on Halo & Shadowsocks must not block fast targets ----
    {
        let dns_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let dns_port = dns_sock.local_addr().unwrap().port();
        {
            let (sock, sd) = (dns_sock.clone(), bg_sd.clone());
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let (n, peer) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = sock.recv_from(&mut buf) => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    let req = Message::from_vec(&buf[..n]).unwrap();
                    let sock_r = sock.clone();
                    tokio::spawn(async move {
                        let qn = req
                            .queries()
                            .first()
                            .map(|q| {
                                q.name()
                                    .to_utf8()
                                    .trim_end_matches('.')
                                    .to_ascii_lowercase()
                            })
                            .unwrap_or_default();
                        if qn.starts_with("slow-srv") {
                            tokio::time::sleep(Duration::from_millis(700)).await;
                        }
                        let mut resp = Message::new();
                        resp.set_id(req.id());
                        resp.set_message_type(MessageType::Response);
                        resp.set_op_code(OpCode::Query);
                        resp.set_recursion_desired(true);
                        resp.set_recursion_available(true);
                        if let Some(q) = req.queries().first().cloned() {
                            resp.add_query(q.clone());
                            if q.query_type() == RecordType::A {
                                resp.add_answer(Record::from_rdata(
                                    q.name().clone(),
                                    60,
                                    RData::A(A(Ipv4Addr::LOCALHOST)),
                                ));
                            }
                        }
                        let _ = sock_r.send_to(&resp.to_vec().unwrap(), peer).await;
                    });
                }
            });
        }

        let p_halo = free_port();
        let p_ss = free_port();
        let halo_pw = generate_keygen_output(KeygenCommand::Halo)
            .trim()
            .to_string();
        let ss_pw = b64::STANDARD.encode([0x42u8; 16]);
        let yaml = format!(
            r#"mode: direct
dns:
  enable: true
  ipv6: false
  enhanced-mode: redir-host
  nameserver:
    - 127.0.0.1:{dns_port}
  direct-nameserver:
    - 127.0.0.1:{dns_port}
listeners:
  - name: halo-n11
    type: halo
    listen: 127.0.0.1
    port: {p_halo}
    password: "{halo_pw}"
    network: quic
    self-signed: true
    servername: localhost
    udp: true
  - name: ss-n11
    type: shadowsocks
    listen: 127.0.0.1
    port: {p_ss}
    cipher: 2022-blake3-aes-128-gcm
    password: "{ss_pw}"
    udp: true
"#
        );
        let h = ServerTestHarness::start(&yaml).await;
        let ob_halo = h.outbound(&format!(
            "name: halo-n11-cli\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let ob_ss = h.outbound(&format!(
            "name: ss-n11-cli\ntype: ss\nserver: 127.0.0.1\nport: {p_ss}\ncipher: 2022-blake3-aes-128-gcm\npassword: \"{ss_pw}\"\nudp: true\n"
        ));

        for (label, ob, slow_dom, fast_dom) in [
            (
                "HALO",
                ob_halo,
                "slow-srv-halo.n11.test",
                "fast-srv-halo.n11.test",
            ),
            (
                "SS2022",
                ob_ss,
                "slow-srv-ss.n11.test",
                "fast-srv-ss.n11.test",
            ),
        ] {
            let slow_t = TargetAddr::Domain(slow_dom.into(), udp_echo.port());
            let fast_t = TargetAddr::Domain(fast_dom.into(), udp_echo.port());
            let meta = Metadata::from_target(Network::Udp, "Test", None, slow_t.clone());
            let relay = ob.dial_udp(&meta).await.unwrap().conn;
            relay.send_to(b"SRV_SLOW", &slow_t).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            let t0 = Instant::now();
            relay.send_to(b"SRV_FAST", &fast_t).await.unwrap();
            let mut buf = [0u8; 512];
            let mut fast_dt = None;
            let mut got_slow = false;
            let dl = Instant::now() + Duration::from_secs(3);
            while Instant::now() < dl && (fast_dt.is_none() || !got_slow) {
                let rem = dl.saturating_duration_since(Instant::now());
                let (n, _) = tokio::time::timeout(rem, relay.recv_from(&mut buf))
                    .await
                    .unwrap_or_else(|_| panic!("N11 {label} recv timeout"))
                    .unwrap();
                if &buf[..n] == b"SRV_FAST" && fast_dt.is_none() {
                    fast_dt = Some(t0.elapsed());
                } else if &buf[..n] == b"SRV_SLOW" {
                    got_slow = true;
                }
            }
            let fdt = fast_dt.unwrap_or_else(|| panic!("N11 {label}: missing SRV_FAST"));
            assert!(
                fdt < Duration::from_millis(550),
                "N11 {label}: fast target blocked by 700ms slow target DNS (took {:?})",
                fdt
            );
            assert!(got_slow, "N11 {label}: slow target must still reply");
        }
        h.shutdown().await;
    }

    bg_sd.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_v0172_n6_100s_idle_and_n10_90s_downlink_longevity() {
    use std::time::Instant;
    use tokio::net::UdpSocket;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();

    // Two distinct UDP echo targets A and B for N6
    let udp_echo_a = start_udp_echo_server().await;
    let udp_echo_b = start_udp_echo_server().await;

    // Helper: UDP downlink streamer that receives ONE uplink packet and then pushes 10 pkt/s for 4.2s
    async fn spawn_downlink_streamer(sd: CancellationToken) -> SocketAddr {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            loop {
                let (_, peer) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = sock.recv_from(&mut buf) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let s2 = sock.clone();
                let sd2 = sd.clone();
                tokio::spawn(async move {
                    let mut tick = tokio::time::interval(Duration::from_millis(100));
                    for seq in 1u32..=42 {
                        tokio::select! {
                            _ = sd2.cancelled() => break,
                            _ = tick.tick() => {
                                let msg = format!("DL:{seq:04}");
                                let _ = s2.send_to(msg.as_bytes(), peer).await;
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    let p_halo = free_port();
    let p_tuic = free_port();
    let p_hy2 = free_port();
    let p_ss = free_port();
    let halo_pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let tuic_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let ss_pw = b64::STANDARD.encode([0x55u8; 16]);
    let yaml = format!(
        r#"mode: direct
listeners:
  - name: halo-long
    type: halo
    listen: 127.0.0.1
    port: {p_halo}
    password: "{halo_pw}"
    network: auto
    self-signed: true
    servername: localhost
    udp: true
    udp-idle-timeout: 2
  - name: tuic-long
    type: tuic
    listen: 127.0.0.1
    port: {p_tuic}
    uuid: "{tuic_uuid}"
    password: "tuic-long-pw"
    self-signed: true
    servername: localhost
    udp: true
    udp-idle-timeout: 2
  - name: hy2-long
    type: hysteria2
    listen: 127.0.0.1
    port: {p_hy2}
    password: "hy2-long-pw"
    self-signed: true
    servername: localhost
    udp: true
    udp-idle-timeout: 2
  - name: ss-long
    type: shadowsocks
    listen: 127.0.0.1
    port: {p_ss}
    cipher: 2022-blake3-aes-128-gcm
    password: "{ss_pw}"
    udp: true
    udp-idle-timeout: 2
"#
    );
    let h = ServerTestHarness::start(&yaml).await;

    let ob_halo_quic_n6 = h.outbound(&format!(
        "name: halo-quic-n6\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\nudp-addr-refresh-ms: 600\n"
    ));
    let ob_halo_h2_n6 = h.outbound(&format!(
        "name: halo-h2-n6\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: h2\nsni: localhost\nskip-cert-verify: true\nudp: true\nudp-addr-refresh-ms: 600\n"
    ));
    let ob_halo_quic_n10 = h.outbound(&format!(
        "name: halo-quic-n10\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
    ));
    let ob_halo_h2_n10 = h.outbound(&format!(
        "name: halo-h2-n10\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: h2\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
    ));
    let ob_tuic_n10 = h.outbound(&format!(
        "name: tuic-n10\ntype: tuic\nserver: 127.0.0.1\nport: {p_tuic}\nuuid: \"{tuic_uuid}\"\npassword: \"tuic-long-pw\"\nudp-relay-mode: native\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
    ));
    let ob_hy2_n10 = h.outbound(&format!(
        "name: hy2-n10\ntype: hysteria2\nserver: 127.0.0.1\nport: {p_hy2}\npassword: \"hy2-long-pw\"\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
    ));
    let ob_ss_n10 = h.outbound(&format!(
        "name: ss-n10\ntype: ss\nserver: 127.0.0.1\nport: {p_ss}\ncipher: 2022-blake3-aes-128-gcm\npassword: \"{ss_pw}\"\nudp: true\n"
    ));

    async fn run_n6_idle_target_check(
        label: &'static str,
        ob: Arc<dyn OutboundHandler>,
        echo_a: SocketAddr,
        echo_b: SocketAddr,
    ) -> anyhow::Result<()> {
        let ta = TargetAddr::Ip(echo_a);
        let tb = TargetAddr::Ip(echo_b);
        let meta = Metadata::from_target(Network::Udp, "Test", None, ta.clone());
        let relay = ob.dial_udp(&meta).await?.conn;
        let mut buf = [0u8; 256];

        // Warm up Target A (5 packets so QUIC cnt>=4 & is_acked=true, and H2 compact mode active)
        for i in 0..5u8 {
            let msg = format!("A-init-{i}");
            relay.send_to(msg.as_bytes(), &ta).await?;
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf)).await??;
            anyhow::ensure!(&buf[..n] == msg.as_bytes(), "{label}: warmup A mismatch");
        }
        // Keep Target B active every 250ms for 3.6s (> 2s server udp-idle-timeout + 1s sweep) while Target A stays completely silent
        let idle_start = Instant::now();
        let mut seq = 0u32;
        while idle_start.elapsed() < Duration::from_millis(3_600) {
            seq += 1;
            let msg = format!("B-keep-{seq}");
            relay.send_to(msg.as_bytes(), &tb).await?;
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut buf)).await??;
            anyhow::ensure!(&buf[..n] == msg.as_bytes(), "{label}: active B mismatch");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        // Resume Target A: BOTH consecutive probes must succeed on the very first attempt (0 timeouts)
        for probe in [b"A-resume-1".as_slice(), b"A-resume-2".as_slice()] {
            relay.send_to(probe, &ta).await?;
            let (n, _) =
                tokio::time::timeout(Duration::from_millis(1500), relay.recv_from(&mut buf))
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!(
                            "N6 {label}: Target A timed out after server idle sweep on probe {:?}",
                            String::from_utf8_lossy(probe)
                        )
                    })??;
            anyhow::ensure!(
                &buf[..n] == probe,
                "N6 {label}: unexpected reply {:?} for {:?}",
                String::from_utf8_lossy(&buf[..n]),
                String::from_utf8_lossy(probe)
            );
        }
        Ok(())
    }

    async fn run_n10_sustained_downlink_check(
        label: &'static str,
        ob: Arc<dyn OutboundHandler>,
        streamer: SocketAddr,
    ) -> anyhow::Result<()> {
        let target = TargetAddr::Ip(streamer);
        let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
        let relay = ob.dial_udp(&meta).await?.conn;
        // Single uplink packet only; zero uplink traffic across >1.8x server udp-idle-timeout
        relay.send_to(b"START", &target).await?;
        let t0 = Instant::now();
        let mut buf = [0u8; 256];
        let mut count = 0u32;
        while t0.elapsed() < Duration::from_millis(3_600) {
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "N10 {label}: downlink stopped prematurely at {:?} (received {count} pkts)",
                        t0.elapsed()
                    )
                })??;
            if buf[..n].starts_with(b"DL:") {
                count += 1;
            }
        }
        anyhow::ensure!(
            count >= 30,
            "N10 {label}: expected >=30 continuous downlink packets over 3.6s, got {count}"
        );
        Ok(())
    }

    let dl_halo_q = spawn_downlink_streamer(bg_sd.clone()).await;
    let dl_halo_h2 = spawn_downlink_streamer(bg_sd.clone()).await;
    let dl_tuic = spawn_downlink_streamer(bg_sd.clone()).await;
    let dl_hy2 = spawn_downlink_streamer(bg_sd.clone()).await;
    let dl_ss = spawn_downlink_streamer(bg_sd.clone()).await;

    let res = tokio::try_join!(
        run_n6_idle_target_check("HALO-QUIC", ob_halo_quic_n6, udp_echo_a, udp_echo_b),
        run_n6_idle_target_check("HALO-H2", ob_halo_h2_n6, udp_echo_a, udp_echo_b),
        run_n10_sustained_downlink_check("HALO-QUIC", ob_halo_quic_n10, dl_halo_q),
        run_n10_sustained_downlink_check("HALO-H2", ob_halo_h2_n10, dl_halo_h2),
        run_n10_sustained_downlink_check("TUIC-v5", ob_tuic_n10, dl_tuic),
        run_n10_sustained_downlink_check("Hysteria2", ob_hy2_n10, dl_hy2),
        run_n10_sustained_downlink_check("Shadowsocks-2022", ob_ss_n10, dl_ss),
    );
    bg_sd.cancel();
    h.shutdown().await;
    res.expect("N6 100s idle and N10 >90s downlink longevity checks must all pass");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_v0182_udp_reorder_handoff_n6_and_cold_probe_regressions() {
    use bytes::{Buf, BytesMut};
    use fletch::transport::{
        h2::encode_h3_response_headers,
        halo::{
            decode_halo_quic_dgram, decode_halo_stream_udp, encode_halo_quic_dgrams,
            encode_halo_stream_udp, HaloTelemetry, CARRIER_H2, FRAME_FIN, FRAME_HDR_LEN,
            FRAME_UDP_DGRAM,
        },
    };
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
    use std::time::Instant;
    use tokio::net::UdpSocket;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();
    let tcp_echo = start_tcp_echo_server().await;
    let udp_echo = start_udp_echo_server().await;

    const MODE_PASS: u8 = 0;
    const MODE_REORDER_15_16: u8 = 1;
    const MODE_DROP35: u8 = 2;

    struct FaultProxy {
        port: u16,
        mode: Arc<AtomicU8>,
        seq: Arc<AtomicU32>,
        sd: CancellationToken,
    }

    impl FaultProxy {
        async fn start(srv_port: u16) -> Self {
            let port = free_port();
            let srv_addr: SocketAddr = ([127, 0, 0, 1], srv_port).into();
            let mode = Arc::new(AtomicU8::new(MODE_PASS));
            let seq = Arc::new(AtomicU32::new(0));
            let sd = CancellationToken::new();

            // Clean TCP forwarder (H2 fallback path)
            let tcp_ln = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
            {
                let sd_tcp = sd.clone();
                tokio::spawn(async move {
                    loop {
                        let (mut cli, _) = tokio::select! {
                            _ = sd_tcp.cancelled() => break,
                            r = tcp_ln.accept() => match r {
                                Ok(v) => v,
                                Err(_) => break,
                            }
                        };
                        tokio::spawn(async move {
                            if let Ok(mut srv) = TcpStream::connect(srv_addr).await {
                                let _ = tokio::io::copy_bidirectional(&mut cli, &mut srv).await;
                            }
                        });
                    }
                });
            }

            // Fault-injecting UDP forwarder (QUIC path)
            let cli_sock = Arc::new(UdpSocket::bind(("127.0.0.1", port)).await.unwrap());
            {
                let (sd_u, mode_u, seq_u) = (sd.clone(), mode.clone(), seq.clone());
                tokio::spawn(async move {
                    let mut peers: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
                    let mut buf = vec![0u8; 65535];
                    loop {
                        let (n, peer) = tokio::select! {
                            _ = sd_u.cancelled() => break,
                            r = cli_sock.recv_from(&mut buf) => match r {
                                Ok(v) => v,
                                Err(_) => break,
                            }
                        };
                        let up = if let Some(u) = peers.get(&peer) {
                            u.clone()
                        } else {
                            let u = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                            u.connect(srv_addr).await.unwrap();
                            peers.insert(peer, u.clone());
                            let (u_rx, c_tx, m_rx, s_rx, sd_rx) = (
                                u.clone(),
                                cli_sock.clone(),
                                mode_u.clone(),
                                seq_u.clone(),
                                sd_u.clone(),
                            );
                            tokio::spawn(async move {
                                let mut rbuf = vec![0u8; 65535];
                                let mut held: Vec<Vec<u8>> = Vec::new();
                                loop {
                                    let rn = tokio::select! {
                                        _ = sd_rx.cancelled() => break,
                                        r = u_rx.recv(&mut rbuf) => match r {
                                            Ok(n) => n,
                                            Err(_) => break,
                                        }
                                    };
                                    let pkt = &rbuf[..rn];
                                    let cur_mode = m_rx.load(Ordering::Acquire);
                                    if !(180..=1150).contains(&rn) || cur_mode == MODE_PASS {
                                        let _ = c_tx.send_to(pkt, peer).await;
                                        continue;
                                    }
                                    let idx = s_rx.fetch_add(1, Ordering::Relaxed) + 1;
                                    match cur_mode {
                                        MODE_REORDER_15_16 => {
                                            if idx == 15 || idx == 16 {
                                                held.push(pkt.to_vec());
                                            } else if idx == 17 {
                                                let _ = c_tx.send_to(pkt, peer).await;
                                                let delayed = std::mem::take(&mut held);
                                                let c_del = c_tx.clone();
                                                tokio::spawn(async move {
                                                    tokio::time::sleep(Duration::from_millis(15))
                                                        .await;
                                                    for d in delayed {
                                                        let _ = c_del.send_to(&d, peer).await;
                                                    }
                                                });
                                            } else {
                                                let _ = c_tx.send_to(pkt, peer).await;
                                            }
                                        }
                                        MODE_DROP35 => {
                                            if matches!(idx % 20, 0 | 3 | 6 | 9 | 11 | 14 | 17) {
                                                continue;
                                            }
                                            let _ = c_tx.send_to(pkt, peer).await;
                                        }
                                        _ => {
                                            let _ = c_tx.send_to(pkt, peer).await;
                                        }
                                    }
                                }
                            });
                            u
                        };
                        let _ = up.send(&buf[..n]).await;
                    }
                });
            }

            Self {
                port,
                mode,
                seq,
                sd,
            }
        }

        fn set_mode(&self, m: u8) {
            self.seq.store(0, Ordering::Release);
            self.mode.store(m, Ordering::Release);
        }

        fn stop(&self) {
            self.sd.cancel();
        }
    }

    fn find_pool(name: &str) -> Option<serde_json::Value> {
        let v = HaloTelemetry::global().pools_json();
        v["pools"]
            .as_array()?
            .iter()
            .find(|p| p["name"].as_str() == Some(name))
            .cloned()
    }

    fn h2_dials() -> u64 {
        HaloTelemetry::global().carriers[CARRIER_H2]
            .dials
            .load(Ordering::Relaxed)
    }

    fn make_200b(tag: &str) -> Vec<u8> {
        let mut v = tag.as_bytes().to_vec();
        v.resize(200, b'X');
        v
    }

    let p_halo = free_port();
    let halo_pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let srv_yaml = format!(
        r#"mode: direct
listeners:
  - name: halo-v0182
    type: halo
    listen: 127.0.0.1
    port: {p_halo}
    password: "{halo_pw}"
    network: auto
    self-signed: true
    servername: localhost
    udp: true
"#
    );
    let h = ServerTestHarness::start(&srv_yaml).await;

    // ---- (a) Reorder (1..=14, 17, 15, 16, 18..=28) + sustained 35% UDP drop ----
    {
        let target = TargetAddr::Ip(udp_echo);
        let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
        let mut buf = [0u8; 2048];

        // (a1) Halo AUTO: 0 false degradation on reorder, then switches cleanly on 35% drop
        let proxy_auto = FaultProxy::start(p_halo).await;
        let auto_name = "halo-v0182-a-auto";
        let ob_auto = h.outbound(&format!(
            "name: {auto_name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{halo_pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy_auto.port
        ));
        let relay_auto = ob_auto.dial_udp(&meta).await.unwrap().conn;
        relay_auto.send_to(b"WARM-AUTO", &target).await.unwrap();
        let (wn, _) = tokio::time::timeout(Duration::from_secs(3), relay_auto.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..wn], b"WARM-AUTO");

        let h2_before_reorder = h2_dials();
        proxy_auto.set_mode(MODE_REORDER_15_16);
        for i in 1u32..=14 {
            let pkt = make_200b(&format!("R:{i:02}:"));
            relay_auto.send_to(&pkt, &target).await.unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), relay_auto.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buf[..n], pkt.as_slice());
        }
        // Pipeline 15, 16, 17 so proxy holds 15 & 16 by 15ms and delivers 17 first
        for i in 15u32..=17 {
            let pkt = make_200b(&format!("R:{i:02}:"));
            relay_auto.send_to(&pkt, &target).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut reordered = Vec::with_capacity(3);
        for _ in 0..3 {
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), relay_auto.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            reordered.push(String::from_utf8_lossy(&buf[..5.min(n)]).into_owned());
        }
        assert_eq!(
            reordered,
            vec!["R:17:", "R:15:", "R:16:"],
            "fault proxy must deliver 17 before 15ms-delayed 15 & 16"
        );
        for i in 18u32..=28 {
            let pkt = make_200b(&format!("R:{i:02}:"));
            relay_auto.send_to(&pkt, &target).await.unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), relay_auto.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buf[..n], pkt.as_slice());
        }
        let snap_auto_ok = find_pool(auto_name).expect("auto pool registered");
        assert_eq!(
            snap_auto_ok["quicHealthState"], "healthy",
            "reorder 1..=14,17,15,16,18..=28 must not degrade QUIC: {snap_auto_ok}"
        );
        assert_eq!(
            h2_dials(),
            h2_before_reorder,
            "AUTO must stay on QUIC under benign reorder"
        );

        // Now inject sustained 35% UDP drop -> AUTO must switch to stream UDP with 0% subsequent loss
        proxy_auto.set_mode(MODE_DROP35);
        let mut demoted = false;
        for i in 1u32..=90 {
            let pkt = make_200b(&format!("D:{i:03}:"));
            relay_auto.send_to(&pkt, &target).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(6), relay_auto.recv_from(&mut buf))
                .await;
            if find_pool(auto_name)
                .and_then(|p| p["quicHealthState"].as_str().map(|s| s == "demoted"))
                .unwrap_or(false)
            {
                demoted = true;
                break;
            }
        }
        assert!(
            demoted,
            "AUTO must demote QUIC under sustained 35% UDP drop"
        );
        // Trigger fallback switch on next send_to and drain any in-flight D: echoes
        relay_auto
            .send_to(&make_200b("SWITCH-NOW:"), &target)
            .await
            .unwrap();
        let drain_dl = Instant::now() + Duration::from_millis(80);
        while Instant::now() < drain_dl {
            if tokio::time::timeout(Duration::from_millis(15), relay_auto.recv_from(&mut buf))
                .await
                .is_err()
            {
                break;
            }
        }
        assert!(
            h2_dials() > h2_before_reorder,
            "AUTO must switch to H2 stream UDP after sustained 35% UDP drop"
        );
        // Send 20 packets while 35% UDP drop is STILL active -> must observe 0% loss on H2 stream
        for k in 0u32..20 {
            let tag = format!("POST:{k:02}:");
            let pkt = make_200b(&tag);
            relay_auto.send_to(&pkt, &target).await.unwrap();
            let dl = Instant::now() + Duration::from_secs(2);
            let mut got = false;
            while Instant::now() < dl {
                let rem = dl.saturating_duration_since(Instant::now());
                let (n, _) = tokio::time::timeout(rem, relay_auto.recv_from(&mut buf))
                    .await
                    .expect("post-switch stream UDP packet timed out")
                    .unwrap();
                if buf[..n].starts_with(tag.as_bytes()) {
                    assert_eq!(&buf[..n], pkt.as_slice());
                    got = true;
                    break;
                }
            }
            assert!(got, "AUTO stream UDP fallback lost packet {k}");
        }
        proxy_auto.stop();

        // (a2) Explicit udp-relay-mode: quic -> 0 loss on reorder, stays raw QUIC under 35% drop
        let proxy_quic = FaultProxy::start(p_halo).await;
        let quic_name = "halo-v0182-a-quic";
        let ob_quic = h.outbound(&format!(
            "name: {quic_name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{halo_pw}\"\nnetwork: auto\nudp-relay-mode: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy_quic.port
        ));
        let relay_quic = ob_quic.dial_udp(&meta).await.unwrap().conn;
        relay_quic.send_to(b"WARM-QUIC", &target).await.unwrap();
        let (wn, _) = tokio::time::timeout(Duration::from_secs(3), relay_quic.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..wn], b"WARM-QUIC");

        proxy_quic.set_mode(MODE_REORDER_15_16);
        for i in 1u32..=14 {
            let pkt = make_200b(&format!("Q:{i:02}:"));
            relay_quic.send_to(&pkt, &target).await.unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), relay_quic.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buf[..n], pkt.as_slice());
        }
        for i in 15u32..=17 {
            let pkt = make_200b(&format!("Q:{i:02}:"));
            relay_quic.send_to(&pkt, &target).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut q_reordered = Vec::with_capacity(3);
        for _ in 0..3 {
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), relay_quic.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            q_reordered.push(String::from_utf8_lossy(&buf[..5.min(n)]).into_owned());
        }
        assert_eq!(q_reordered, vec!["Q:17:", "Q:15:", "Q:16:"]);
        for i in 18u32..=28 {
            let pkt = make_200b(&format!("Q:{i:02}:"));
            relay_quic.send_to(&pkt, &target).await.unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), relay_quic.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buf[..n], pkt.as_slice());
        }
        assert_eq!(
            find_pool(quic_name).unwrap()["quicHealthState"],
            "healthy",
            "explicit udp-relay-mode: quic must remain healthy under reorder"
        );

        let h2_before_qdrop = h2_dials();
        proxy_quic.set_mode(MODE_DROP35);
        let mut q_rx = 0u32;
        for i in 1u32..=60 {
            let pkt = make_200b(&format!("QD:{i:02}:"));
            relay_quic.send_to(&pkt, &target).await.unwrap();
            if tokio::time::timeout(Duration::from_millis(6), relay_quic.recv_from(&mut buf))
                .await
                .is_ok()
            {
                q_rx += 1;
            }
        }
        while tokio::time::timeout(Duration::from_millis(40), relay_quic.recv_from(&mut buf))
            .await
            .is_ok()
        {
            q_rx += 1;
        }
        assert_eq!(
            h2_dials(),
            h2_before_qdrop,
            "explicit udp-relay-mode: quic must NEVER switch to H2 stream UDP"
        );
        assert!(
            (20..52).contains(&q_rx),
            "explicit udp-relay-mode: quic should observe raw ~35% UDP drop, got {q_rx}/60"
        );
        proxy_quic.stop();
    }

    // ---- (b) Switch handoff late-packet delivery (120ms-delayed primary echo while fb silent) ----
    {
        let delayed_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let delayed_addr = delayed_sock.local_addr().unwrap();
        {
            let (s, sd) = (delayed_sock.clone(), bg_sd.clone());
            tokio::spawn(async move {
                let mut b = vec![0u8; 4096];
                loop {
                    let (n, peer) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = s.recv_from(&mut b) => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    let data = b[..n].to_vec();
                    let s2 = s.clone();
                    if data.starts_with(b"LATE-ECHO:") {
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(120)).await;
                            let _ = s2.send_to(&data, peer).await;
                        });
                    } else {
                        let _ = s2.send_to(&data, peer).await;
                    }
                }
            });
        }
        let silent_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent_sock.local_addr().unwrap();

        let proxy_b = FaultProxy::start(p_halo).await;
        let b_name = "halo-v0182-b-handoff";
        let ob_b = h.outbound(&format!(
            "name: {b_name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{halo_pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy_b.port
        ));
        let t_echo = TargetAddr::Ip(udp_echo);
        let t_delayed = TargetAddr::Ip(delayed_addr);
        let t_silent = TargetAddr::Ip(silent_addr);
        let meta = Metadata::from_target(Network::Udp, "Test", None, t_echo.clone());
        let relay = ob_b.dial_udp(&meta).await.unwrap().conn;
        let mut buf = [0u8; 2048];

        // Warm both targets
        relay.send_to(b"W1", &t_echo).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"W1");
        relay.send_to(b"W2", &t_delayed).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"W2");

        // Advance to 1 bad window (28 packets -> max_pid ~30, still healthy before window 2 at ~36)
        proxy_b.set_mode(MODE_DROP35);
        for i in 1u32..=28 {
            let pkt = make_200b(&format!("B1:{i:02}:"));
            relay.send_to(&pkt, &t_echo).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(5), relay.recv_from(&mut buf)).await;
        }
        assert_eq!(
            find_pool(b_name).unwrap()["quicHealthState"],
            "healthy",
            "must still be healthy right before queuing late primary echo"
        );

        // Queue the 120ms-delayed echo on PRIMARY QUIC datagram before demotion
        let late_pkt = make_200b("LATE-ECHO:120ms:");
        relay.send_to(&late_pkt, &t_delayed).await.unwrap();

        let h2_before_b = h2_dials();
        // Push past window 2 in a tight burst (<5ms << 120ms) so demotion happens long before echo
        for i in 29u32..=56 {
            if find_pool(b_name)
                .and_then(|p| p["quicHealthState"].as_str().map(|s| s == "demoted"))
                .unwrap_or(false)
            {
                break;
            }
            let mut pkt = format!("B2:{i:02}:").into_bytes();
            pkt.resize(450, b'Y');
            relay.send_to(&pkt, &t_echo).await.unwrap();
            tokio::task::yield_now().await;
        }
        let mut demoted = false;
        let demote_dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < demote_dl {
            if find_pool(b_name)
                .and_then(|p| p["quicHealthState"].as_str().map(|s| s == "demoted"))
                .unwrap_or(false)
            {
                demoted = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(demoted, "handoff test must demote QUIC before 120ms echo");

        // Stop dropping so the 120ms-delayed primary echo is guaranteed to arrive
        proxy_b.set_mode(MODE_PASS);
        // Trigger fallback switch to H2 stream UDP using silent target (fb sends nothing back)
        relay
            .send_to(b"TRIGGER-FB-SILENT", &t_silent)
            .await
            .unwrap();
        assert!(
            h2_dials() > h2_before_b,
            "fallback H2 stream must be opened on silent trigger packet"
        );
        assert_eq!(
            find_pool(b_name).unwrap()["udpSessions"][0]["state"],
            "fallback"
        );

        // Send NOTHING new; recv_from must wake and return the 120ms-delayed primary QUIC echo!
        let mut got_late = false;
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            let rem = dl.saturating_duration_since(Instant::now());
            let (n, _) = tokio::time::timeout(rem, relay.recv_from(&mut buf))
                .await
                .expect("AdaptiveHaloUdpRelay::recv_from stranded 120ms-delayed primary echo")
                .unwrap();
            if buf[..n].starts_with(b"LATE-ECHO:120ms:") {
                assert_eq!(&buf[..n], late_pkt.as_slice());
                got_late = true;
                break;
            }
        }
        assert!(got_late, "missing 120ms-delayed primary QUIC echo");
        drop(silent_sock);
        proxy_b.stop();
    }

    // ---- (c) N6 continuous sending (<50ms cadence) across server mapping expiry ----
    {
        // (c1) Fault-injected Halo QUIC server clearing assoc table after packet #6
        {
            let mock_q_port = free_port();
            let tls_cfg = build_rustls_server_config(&ServerTlsOptions {
                cert: None,
                key: None,
                self_signed: true,
                sni_hint: Some("localhost".into()),
                alpn: vec!["h3".into()],
                workdir: std::path::PathBuf::from("."),
                reload_interval_secs: 0,
            })
            .unwrap();
            let q_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg).unwrap();
            let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(q_tls));
            let mut tr = quinn::TransportConfig::default();
            tr.datagram_receive_buffer_size(Some(1 << 20));
            tr.datagram_send_buffer_size(1 << 20);
            srv_cfg.transport_config(Arc::new(tr));
            let q_ep =
                quinn::Endpoint::server(srv_cfg, ([127, 0, 0, 1], mock_q_port).into()).unwrap();

            let dropped_no_addr = Arc::new(AtomicU32::new(0));
            let recovered = Arc::new(AtomicBool::new(false));
            let (sd_q, drop_c, rec_c) = (bg_sd.clone(), dropped_no_addr.clone(), recovered.clone());
            let q_ep_srv = q_ep.clone();
            tokio::spawn(async move {
                let inc = tokio::select! {
                    _ = sd_q.cancelled() => return,
                    r = q_ep_srv.accept() => match r {
                        Some(i) => i,
                        None => return,
                    }
                };
                let Ok(conn) = inc.await else { return };
                // Auth stream -> reply 200 + fast1
                let c_auth = conn.clone();
                tokio::spawn(async move {
                    if let Ok((mut send, mut recv)) = c_auth.accept_bi().await {
                        let mut tmp = [0u8; 1024];
                        let _ = recv.read(&mut tmp).await;
                        let resp = encode_h3_response_headers("200", &[]);
                        let _ = send.write_all(&resp).await;
                        let _ = send.finish();
                    }
                });
                let mut assocs: HashMap<u16, TargetAddr> = HashMap::new();
                let mut echoed = 0u32;
                let mut swept = false;
                loop {
                    let raw = tokio::select! {
                        _ = sd_q.cancelled() => break,
                        r = conn.read_datagram() => match r {
                            Ok(d) => d,
                            Err(_) => break,
                        }
                    };
                    let Some((aid, pid, _fid, _fc, opt_addr, payload)) =
                        decode_halo_quic_dgram(&raw)
                    else {
                        continue;
                    };
                    if let Some(a) = opt_addr {
                        assocs.insert(aid, a);
                        if swept {
                            rec_c.store(true, Ordering::Release);
                        }
                    }
                    if assocs.contains_key(&aid) {
                        if let Ok(pkts) = encode_halo_quic_dgrams(payload, aid, pid, None, 1200) {
                            for p in pkts {
                                let _ = conn.send_datagram(p);
                            }
                        }
                        echoed += 1;
                        if echoed == 6 && !swept {
                            assocs.clear();
                            swept = true;
                        }
                    } else {
                        drop_c.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });

            let ob_mq = h.outbound(&format!(
                "name: halo-v0182-c-quic\ntype: halo\nserver: 127.0.0.1\nport: {mock_q_port}\npassword: \"{halo_pw}\"\nnetwork: quic\nudp-relay-mode: quic\nudp-addr-refresh-ms: 350\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
            ));
            let target = TargetAddr::Ip(udp_echo);
            let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
            let relay = ob_mq.dial_udp(&meta).await.unwrap().conn;
            let mut buf = [0u8; 512];

            for i in 1u32..=6 {
                let msg = format!("N6Q:{i:02}");
                relay.send_to(msg.as_bytes(), &target).await.unwrap();
                let (n, _) =
                    tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(&buf[..n], msg.as_bytes());
            }
            // Server just swept assoc map; keep sending every 25ms (<50ms, never pausing!)
            let mut recovered_seq = None;
            for i in 7u32..=45 {
                let msg = format!("N6Q:{i:02}");
                relay.send_to(msg.as_bytes(), &target).await.unwrap();
                if let Ok(Ok((n, _))) =
                    tokio::time::timeout(Duration::from_millis(25), relay.recv_from(&mut buf)).await
                {
                    if buf[..n].starts_with(b"N6Q:") {
                        recovered_seq = Some(i);
                        break;
                    }
                }
            }
            assert!(
                dropped_no_addr.load(Ordering::Relaxed) >= 1,
                "N6 QUIC test must observe compact packet dropped after server sweep"
            );
            assert!(
                recovered.load(Ordering::Acquire) && recovered_seq.is_some(),
                "N6 QUIC continuous sender (<50ms) must recover via periodic TargetAddr refresh"
            );
            for j in 0u32..3 {
                let msg = format!("N6Q-OK:{j}");
                relay.send_to(msg.as_bytes(), &target).await.unwrap();
                let (n, _) =
                    tokio::time::timeout(Duration::from_secs(1), relay.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(&buf[..n], msg.as_bytes());
            }
            q_ep.close(0u32.into(), b"done");
        }

        // (c2) Fault-injected Halo Stream-UDP server clearing assoc table after packet #6
        {
            let mock_s_port = free_port();
            let tls_cfg = build_rustls_server_config(&ServerTlsOptions {
                cert: None,
                key: None,
                self_signed: true,
                sni_hint: Some("localhost".into()),
                alpn: vec!["http/1.1".into()],
                workdir: std::path::PathBuf::from("."),
                reload_interval_secs: 0,
            })
            .unwrap();
            let acceptor = TlsAcceptor::from(tls_cfg);
            let ln = TcpListener::bind(("127.0.0.1", mock_s_port)).await.unwrap();
            let dropped_no_addr = Arc::new(AtomicU32::new(0));
            let recovered = Arc::new(AtomicBool::new(false));
            let (sd_s, drop_c, rec_c) = (bg_sd.clone(), dropped_no_addr.clone(), recovered.clone());
            tokio::spawn(async move {
                let (tcp, _) = tokio::select! {
                    _ = sd_s.cancelled() => return,
                    r = ln.accept() => match r {
                        Ok(v) => v,
                        Err(_) => return,
                    }
                };
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut rx = BytesMut::with_capacity(4096);
                let hdr_end = loop {
                    if let Some(pos) = rx.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    if tls.read_buf(&mut rx).await.unwrap_or(0) == 0 {
                        return;
                    }
                };
                rx.advance(hdr_end);
                if tls
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                    )
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tls.flush().await;
                let mut assocs: HashMap<u16, TargetAddr> = HashMap::new();
                let mut echoed = 0u32;
                let mut swept = false;
                let mut out = BytesMut::with_capacity(1024);
                loop {
                    while rx.len() >= FRAME_HDR_LEN {
                        let flags = rx[0];
                        let ftype = rx[1];
                        let plen = u16::from_be_bytes([rx[2], rx[3]]) as usize;
                        let sid = u32::from_be_bytes([rx[4], rx[5], rx[6], rx[7]]);
                        let total = FRAME_HDR_LEN + plen;
                        if rx.len() < total {
                            break;
                        }
                        if ftype == FRAME_FIN {
                            return;
                        }
                        if ftype == FRAME_UDP_DGRAM {
                            let aid = sid as u16;
                            if let Some((opt_addr, payload)) =
                                decode_halo_stream_udp(flags, &rx[FRAME_HDR_LEN..total])
                            {
                                if let Some(a) = opt_addr {
                                    assocs.insert(aid, a);
                                    if swept {
                                        rec_c.store(true, Ordering::Release);
                                    }
                                }
                                if assocs.contains_key(&aid) {
                                    out.clear();
                                    if encode_halo_stream_udp(&mut out, aid, None, payload).is_ok()
                                    {
                                        let _ = tls.write_all(&out).await;
                                        let _ = tls.flush().await;
                                    }
                                    echoed += 1;
                                    if echoed == 6 && !swept {
                                        assocs.clear();
                                        swept = true;
                                    }
                                } else {
                                    drop_c.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        rx.advance(total);
                    }
                    let r = tokio::select! {
                        _ = sd_s.cancelled() => break,
                        res = tls.read_buf(&mut rx) => res,
                    };
                    if matches!(r, Ok(0) | Err(_)) {
                        break;
                    }
                }
            });

            let ob_ms = h.outbound(&format!(
                "name: halo-v0182-c-stream\ntype: halo\nserver: 127.0.0.1\nport: {mock_s_port}\npassword: \"{halo_pw}\"\nnetwork: tcp\nudp-relay-mode: stream\nudp-addr-refresh-ms: 350\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
            ));
            let target = TargetAddr::Ip(udp_echo);
            let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
            let relay = ob_ms.dial_udp(&meta).await.unwrap().conn;
            let mut buf = [0u8; 512];

            for i in 1u32..=6 {
                let msg = format!("N6S:{i:02}");
                relay.send_to(msg.as_bytes(), &target).await.unwrap();
                let (n, _) =
                    tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(&buf[..n], msg.as_bytes());
            }
            let mut recovered_seq = None;
            for i in 7u32..=45 {
                let msg = format!("N6S:{i:02}");
                relay.send_to(msg.as_bytes(), &target).await.unwrap();
                if let Ok(Ok((n, _))) =
                    tokio::time::timeout(Duration::from_millis(25), relay.recv_from(&mut buf)).await
                {
                    if buf[..n].starts_with(b"N6S:") {
                        recovered_seq = Some(i);
                        break;
                    }
                }
            }
            assert!(
                dropped_no_addr.load(Ordering::Relaxed) >= 1,
                "N6 Stream-UDP test must observe compact packet dropped after server sweep"
            );
            assert!(
                recovered.load(Ordering::Acquire) && recovered_seq.is_some(),
                "N6 Stream-UDP continuous sender (<50ms) must recover via periodic TargetAddr refresh"
            );
        }
    }

    // ---- (d) Persistent AUTO TCP across 2x 600ms think-time + cold 1st stream prewarm guard ----
    {
        let meta = Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(tcp_echo));
        let auto_d_name = "halo-v0182-d-auto";
        let ob_auto_d = h.outbound(&format!(
            "name: {auto_d_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\n"
        ));

        let mut s1 = ob_auto_d.dial_tcp(&meta).await.unwrap().stream;
        let payload = vec![0x5Au8; 100 * 1024];
        let mut rbuf = vec![0u8; payload.len()];
        for round in 0..3 {
            s1.write_all(&payload).await.unwrap();
            s1.flush().await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), s1.read_exact(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(rbuf, payload);
            if round < 2 {
                tokio::time::sleep(Duration::from_millis(600)).await;
                if round == 0 {
                    let snap1 = find_pool(auto_d_name).expect("d-auto pool registered");
                    assert_eq!(
                        snap1["quicFastLane"], false,
                        "cold 1st AUTO TCP stream must not prewarm quicFastLane: {snap1}"
                    );
                    assert_eq!(
                        snap1["h2FastLane"], false,
                        "cold 1st AUTO TCP stream must not prewarm h2FastLane: {snap1}"
                    );
                }
            }
        }
        let _ = s1.shutdown().await;
        drop(s1);
        tokio::time::sleep(Duration::from_millis(30)).await;

        let snap_after = find_pool(auto_d_name).expect("d-auto pool registered");
        assert_eq!(
            snap_after["quicHealthState"], "healthy",
            "persistent AUTO TCP across 2x 600ms pauses must remain healthy: {snap_after}"
        );
        assert_ne!(
            snap_after["quicDemoteReason"], "quic-bulk-stall",
            "persistent AUTO TCP must not trigger quic-bulk-stall: {snap_after}"
        );
        assert_eq!(snap_after["quicFastLane"], false);
        assert_eq!(snap_after["h2FastLane"], false);

        // Stream #2 must trigger QUIC fast-lane prewarm
        assert_tcp_echo(&ob_auto_d, tcp_echo, b"auto-stream-2-prewarm").await;
        let dl = Instant::now() + Duration::from_secs(3);
        let mut q_prewarmed = false;
        while Instant::now() < dl {
            if find_pool(auto_d_name)
                .and_then(|p| p["quicFastLane"].as_bool())
                .unwrap_or(false)
            {
                q_prewarmed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            q_prewarmed,
            "AUTO stream #2+ must trigger background quicFastLane prewarm"
        );

        // H2 cold 1st stream prewarm guard -> stream #2 triggers h2FastLane
        let h2_d_name = "halo-v0182-d-h2";
        let ob_h2_d = h.outbound(&format!(
            "name: {h2_d_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: h2\nsni: localhost\nskip-cert-verify: true\n"
        ));
        assert_tcp_echo(&ob_h2_d, tcp_echo, b"h2-cold-stream-1").await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        let snap_h2_1 = find_pool(h2_d_name).expect("d-h2 pool registered");
        assert_eq!(
            snap_h2_1["h2FastLane"], false,
            "cold 1st H2 TCP stream must not fire background prewarm: {snap_h2_1}"
        );
        assert_eq!(
            snap_h2_1["h2Conns"], 1,
            "cold 1st H2 TCP stream must keep only 1 H2 conn: {snap_h2_1}"
        );

        assert_tcp_echo(&ob_h2_d, tcp_echo, b"h2-warm-stream-2").await;
        let dl_h2 = Instant::now() + Duration::from_secs(3);
        let mut h2_prewarmed = false;
        while Instant::now() < dl_h2 {
            if find_pool(h2_d_name)
                .and_then(|p| p["h2FastLane"].as_bool())
                .unwrap_or(false)
            {
                h2_prewarmed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            h2_prewarmed,
            "H2 stream #2+ must trigger background h2FastLane prewarm"
        );
    }

    bg_sd.cancel();
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_h1_independent_path_close_shared_fate_and_handoff_drain() {
    use std::collections::HashSet;
    use std::time::Instant;

    init_crypto_provider();
    let udp_echo = start_udp_echo_server().await;
    let target = TargetAddr::Ip(udp_echo);
    let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let mut buf = [0u8; 2048];

    // ---- Row 1 & Row 5a: Primary QUIC closes while H2 fallback is active -> H2 keeps working;
    //      then H2 also closes -> recv_from returns Err promptly without hanging ----
    {
        let (p_q, p_h2) = (free_port(), free_port());
        let h_q = start_halo_single_listener(p_q, &pw, "quic").await;
        let h_h2 = start_halo_single_listener(p_h2, &pw, "h2").await;
        let proxy = SplitHaloFaultProxy::start(p_q, p_h2).await;

        let name = "halo-h1-row1-5a";
        let ob = h_h2.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 200\nudp-handoff-drain-ms: 300\nudp-reprobe-ms: 400\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        relay.send_to(b"H1-WARM-1", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"H1-WARM-1");

        drive_udp_to_fallback(&proxy, name, &relay, &target, "R1").await;
        // Close ONLY the primary QUIC server while H2 server remains live
        h_q.shutdown().await;
        tokio::time::sleep(Duration::from_millis(60)).await;

        for k in 0u32..5 {
            let tag = format!("H1-FB-ALIVE:{k}:");
            let pkt = make_udp_pkt(&tag, 120);
            relay.send_to(&pkt, &target).await.unwrap();
            let dl = Instant::now() + Duration::from_secs(2);
            let mut got = false;
            while Instant::now() < dl {
                let rem = dl.saturating_duration_since(Instant::now());
                let (n, _) = tokio::time::timeout(rem, relay.recv_from(&mut buf))
                    .await
                    .expect("H2 fallback must survive primary QUIC close")
                    .unwrap();
                if buf[..n].starts_with(tag.as_bytes()) {
                    got = true;
                    break;
                }
            }
            assert!(got, "H2 fallback missed packet {k} after primary close");
        }
        let snap1 = find_halo_pool_snap(name).unwrap();
        assert_eq!(snap1["udpSessions"][0]["primaryDead"], true);
        assert_eq!(snap1["udpSessions"][0]["state"], "fallback");
        assert_eq!(snap1["udpSessions"][0]["hasActiveFallback"], true);

        // Now kill H2 fallback too (both primary and fallback dead) -> recv_from returns Err promptly
        proxy.set_tcp_block(true);
        proxy.kill_all_tcp();
        let res = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .expect("recv_from must not hang when both primary and fallback close");
        assert!(
            res.is_err(),
            "recv_from must return Err when both paths are dead, got {res:?}"
        );

        proxy.stop();
        h_h2.shutdown().await;
    }

    // ---- Row 2 & Row 3: Dead fallback eviction + fresh redial, retired_fb drain timeout,
    //      and retired_fb EOF while primary stays healthy ----
    {
        let (p_q, p_h2) = (free_port(), free_port());
        let h_q = start_halo_single_listener(p_q, &pw, "quic").await;
        let h_h2 = start_halo_single_listener(p_h2, &pw, "h2").await;
        let proxy = SplitHaloFaultProxy::start(p_q, p_h2).await;

        let name = "halo-h1-row2-3";
        let ob = h_h2.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 350\nudp-handoff-drain-ms: 300\nudp-reprobe-ms: 400\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        relay.send_to(b"H1-WARM-2", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"H1-WARM-2");

        drive_udp_to_fallback(&proxy, name, &relay, &target, "R2").await;
        let fb_id_1 = find_halo_pool_snap(name).unwrap()["udpSessions"][0]["activeFallbackId"]
            .as_u64()
            .unwrap();
        assert!(fb_id_1 >= 1);

        // Drain any buffered pre-switch packets then park recv_from and kill active H2 fallback
        while tokio::time::timeout(Duration::from_millis(20), relay.recv_from(&mut buf))
            .await
            .is_ok()
        {}
        let r_bg = relay.clone();
        let rx_task = tokio::spawn(async move {
            let mut b = [0u8; 2048];
            let dl = Instant::now() + Duration::from_secs(3);
            while Instant::now() < dl {
                let rem = dl.saturating_duration_since(Instant::now());
                let (n, _) = tokio::time::timeout(rem, r_bg.recv_from(&mut b))
                    .await
                    .unwrap()
                    .unwrap();
                if b[..n].starts_with(b"REDIAL-FB-2:") {
                    return b[..n].to_vec();
                }
            }
            panic!("did not receive REDIAL-FB-2 after dead fallback eviction");
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        proxy.kill_all_tcp();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let pkt_redial = make_udp_pkt("REDIAL-FB-2:", 120);
        relay.send_to(&pkt_redial, &target).await.unwrap();
        let got_redial = rx_task.await.unwrap();
        assert_eq!(got_redial, pkt_redial);
        let fb_id_2 = find_halo_pool_snap(name).unwrap()["udpSessions"][0]["activeFallbackId"]
            .as_u64()
            .unwrap();
        assert!(
            fb_id_2 > fb_id_1,
            "dead fallback slot must be evicted and replaced with a new slot ({fb_id_2} > {fb_id_1})"
        );

        // Recover Fallback -> Primary: active_fb moves to retired_fb and drops after handoff_drain_ms
        proxy.set_udp_mode(TEST_UDP_PASS);
        tokio::time::sleep(Duration::from_millis(450)).await;
        let mut back_primary = false;
        for i in 0u32..32 {
            let pkt = make_udp_pkt(&format!("REC1:{i:02}:"), 220);
            relay.send_to(&pkt, &target).await.unwrap();
            let _ =
                tokio::time::timeout(Duration::from_millis(30), relay.recv_from(&mut buf)).await;
            if find_halo_pool_snap(name)
                .and_then(|p| {
                    p["udpSessions"][0]["state"]
                        .as_str()
                        .map(|s| s == "primary")
                })
                .unwrap_or(false)
            {
                back_primary = true;
                break;
            }
        }
        assert!(back_primary, "must promote back to Primary after recovery");
        assert_eq!(
            find_halo_pool_snap(name).unwrap()["udpSessions"][0]["hasRetiredFallback"],
            true,
            "promoted relay must hold retired_fb during handoff drain window"
        );
        // Wait past handoff_drain_ms (300ms) -> retired_fb must be dropped automatically
        tokio::time::sleep(Duration::from_millis(380)).await;
        assert_eq!(
            find_halo_pool_snap(name).unwrap()["udpSessions"][0]["hasRetiredFallback"],
            false,
            "retired_fb must be cleared once handoff_drain_ms expires"
        );

        // Second cycle: trigger retired_fb EOF immediately after promotion -> primary continues cleanly
        while tokio::time::timeout(Duration::from_millis(15), relay.recv_from(&mut buf))
            .await
            .is_ok()
        {}
        drive_udp_to_fallback(&proxy, name, &relay, &target, "R3").await;
        let fb_id_3 = find_halo_pool_snap(name).unwrap()["udpSessions"][0]["activeFallbackId"]
            .as_u64()
            .unwrap();
        assert!(
            fb_id_3 > fb_id_2,
            "new degradation must dial brand-new fallback slot"
        );
        proxy.set_udp_mode(TEST_UDP_PASS);
        tokio::time::sleep(Duration::from_millis(450)).await;
        let mut back_primary_2 = false;
        for i in 0u32..32 {
            let pkt = make_udp_pkt(&format!("REC2:{i:02}:"), 220);
            relay.send_to(&pkt, &target).await.unwrap();
            let _ =
                tokio::time::timeout(Duration::from_millis(30), relay.recv_from(&mut buf)).await;
            if find_halo_pool_snap(name)
                .and_then(|p| {
                    p["udpSessions"][0]["state"]
                        .as_str()
                        .map(|s| s == "primary")
                })
                .unwrap_or(false)
            {
                back_primary_2 = true;
                break;
            }
        }
        assert!(back_primary_2, "cycle 2 must promote back to Primary");
        // Kill retired_fb via TCP close while still inside drain window -> primary must NOT fail!
        proxy.kill_all_tcp();
        let eof_dl = Instant::now() + Duration::from_millis(220);
        while find_halo_pool_snap(name).unwrap()["udpSessions"][0]["hasRetiredFallback"] == true
            && Instant::now() < eof_dl
        {
            let rem = eof_dl
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(20));
            if rem.is_zero() {
                break;
            }
            let _ = tokio::time::timeout(rem, relay.recv_from(&mut buf)).await;
        }
        assert_eq!(
            find_halo_pool_snap(name).unwrap()["udpSessions"][0]["hasRetiredFallback"],
            false,
            "retired_fb must be evicted promptly upon EOF"
        );
        let pkt_ok = make_udp_pkt("PRIMARY-AFTER-RET-EOF:", 120);
        relay.send_to(&pkt_ok, &target).await.unwrap();
        let dl = Instant::now() + Duration::from_secs(2);
        let mut got_ok = false;
        while Instant::now() < dl {
            let rem = dl.saturating_duration_since(Instant::now());
            let (n, _) = tokio::time::timeout(rem, relay.recv_from(&mut buf))
                .await
                .expect("primary must stay healthy after retired_fb EOF")
                .unwrap();
            if buf[..n].starts_with(b"PRIMARY-AFTER-RET-EOF:") {
                got_ok = true;
                break;
            }
        }
        assert!(got_ok, "primary failed after retired_fb EOF");

        proxy.stop();
        h_q.shutdown().await;
        h_h2.shutdown().await;
    }

    // ---- Row 4: Shared-fate UdpFallbackKind::QuicStream close -> evict dead QuicConn & rebuild ----
    {
        let (p_sf1, p_sf2) = (free_port(), free_port());
        let h_sf1 = start_halo_single_listener(p_sf1, &pw, "quic").await;
        let h_sf2 = start_halo_single_listener(p_sf2, &pw, "quic").await;
        let proxy = SplitHaloFaultProxy::start(p_sf1, p_sf1).await;

        let name = "halo-h1-row4-sf";
        let ob = h_sf1.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: quic\nudp-relay-mode: auto\nudp-handoff-drain-ms: 300\nudp-reprobe-ms: 400\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        relay.send_to(b"SF-WARM", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"SF-WARM");

        drive_udp_to_fallback(&proxy, name, &relay, &target, "SF").await;
        let snap_sf = find_halo_pool_snap(name).unwrap();
        assert_eq!(snap_sf["udpSessions"][0]["kind"], "quic_stream");
        let cid1 = snap_sf["udpSessions"][0]["quicConnId"].as_u64().unwrap();

        // Point proxy at fresh QUIC server p_sf2 and shut down p_sf1 -> triggers shared-fate close!
        proxy.set_udp_upstream(p_sf2);
        proxy.set_udp_mode(TEST_UDP_PASS);
        h_sf1.shutdown().await;
        tokio::time::sleep(Duration::from_millis(60)).await;

        let pkt_rb = make_udp_pkt("SF-REBUILT-OK:", 120);
        relay.send_to(&pkt_rb, &target).await.unwrap();
        let dl = Instant::now() + Duration::from_secs(3);
        let mut got_rb = false;
        while Instant::now() < dl {
            let rem = dl.saturating_duration_since(Instant::now());
            let (n, _) = tokio::time::timeout(rem, relay.recv_from(&mut buf))
                .await
                .expect("shared-fate rebuild must deliver echo on new QuicConn")
                .unwrap();
            if buf[..n].starts_with(b"SF-REBUILT-OK:") {
                got_rb = true;
                break;
            }
        }
        assert!(got_rb, "missing echo after shared-fate QUIC rebuild");
        let snap_after = find_halo_pool_snap(name).unwrap();
        let cid2 = snap_after["udpSessions"][0]["quicConnId"].as_u64().unwrap();
        assert_ne!(
            cid2, cid1,
            "shared-fate rebuild must allocate a new QuicConn"
        );
        assert_eq!(snap_after["udpSessions"][0]["state"], "primary");
        assert!(
            snap_after["udpSessions"][0]["transitions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["reason"] == "quic-shared-fate-rebuild"),
            "missing quic-shared-fate-rebuild transition: {snap_after}"
        );

        // Shut down h_sf2 with NO replacement -> rebuild must fail with clear error (no hang)
        proxy.set_udp_mode(TEST_UDP_DROP_ALL);
        h_sf2.shutdown().await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        let rx_err = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf)).await;
        assert!(
            matches!(rx_err, Ok(Err(_)) | Err(_)),
            "dead server must not hang/succeed"
        );

        proxy.stop();
    }

    // ---- Row 5b: Concurrent cancel during handoff -> 0 duplicates, 0 hangs ----
    {
        let p_c = free_port();
        let h_c = start_halo_single_listener(p_c, &pw, "auto").await;
        let proxy = SplitHaloFaultProxy::start(p_c, p_c).await;
        let name = "halo-h1-row5b-cancel";
        let ob = h_c.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 200\nudp-handoff-drain-ms: 300\nudp-reprobe-ms: 400\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        relay.send_to(b"C-WARM", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"C-WARM");

        let cancel = CancellationToken::new();
        let (r_tx, r_rx, t_tx, c_rx) =
            (relay.clone(), relay.clone(), target.clone(), cancel.clone());
        let recv_handle = tokio::spawn(async move {
            let mut b = [0u8; 2048];
            let mut seen = HashSet::new();
            let mut dups = 0u32;
            loop {
                let res = tokio::select! {
                    _ = c_rx.cancelled() => break,
                    r = r_rx.recv_from(&mut b) => r,
                };
                let Ok((n, _)) = res else { break };
                let s = String::from_utf8_lossy(&b[..n.min(16)]).into_owned();
                if !seen.insert(s) {
                    dups += 1;
                }
            }
            dups
        });
        proxy.set_udp_mode(TEST_UDP_DROP35);
        for i in 0u32..45 {
            let pkt = make_udp_pkt(&format!("CSEQ:{i:04}:"), 220);
            let _ = r_tx.send_to(&pkt, &t_tx).await;
            if i == 30 {
                proxy.set_udp_mode(TEST_UDP_PASS);
            }
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
        cancel.cancel();
        let dups = tokio::time::timeout(Duration::from_secs(2), recv_handle)
            .await
            .expect("cancelled receiver must exit promptly")
            .unwrap();
        assert_eq!(
            dups, 0,
            "at-most-once submission must produce 0 duplicate echoes"
        );
        drop(r_tx);
        drop(relay);
        proxy.stop();
        h_c.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_h2_multi_relay_isolation_two_cycle_recovery_and_forced_modes() {
    use fletch::transport::{
        h2::encode_h3_response_headers,
        halo::{decode_halo_quic_dgram, encode_halo_quic_dgrams},
    };
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::time::Instant;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();
    let udp_echo = start_udp_echo_server().await;
    let target = TargetAddr::Ip(udp_echo);
    let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let mut buf = [0u8; 2048];

    // ---- (1) Tracker edge cases: u16 wraparound (65530..=25), duplicates, low-freq & >5s silence ----
    {
        let mock_port = free_port();
        let q_ep = build_mock_halo_quic_endpoint(mock_port);
        let (sd_m, ep_m) = (bg_sd.clone(), q_ep.clone());
        tokio::spawn(async move {
            let inc = tokio::select! {
                _ = sd_m.cancelled() => return,
                r = ep_m.accept() => match r {
                    Some(i) => i,
                    None => return,
                }
            };
            let Ok(conn) = inc.await else { return };
            let c_auth = conn.clone();
            tokio::spawn(async move {
                if let Ok((mut send, mut recv)) = c_auth.accept_bi().await {
                    let mut tmp = [0u8; 1024];
                    let _ = recv.read(&mut tmp).await;
                    let resp = encode_h3_response_headers("200", &[]);
                    let _ = send.write_all(&resp).await;
                    let _ = send.finish();
                }
            });
            // Wait for 1 trigger packet to capture aid, then emit controlled PID sequence
            let first = tokio::select! {
                _ = sd_m.cancelled() => return,
                r = conn.read_datagram() => match r {
                    Ok(d) => d,
                    Err(_) => return,
                }
            };
            let Some((aid, _, _, _, _, _)) = decode_halo_quic_dgram(&first) else {
                return;
            };
            let send_pid = |pid: u16, tag: &str| {
                if let Ok(pkts) = encode_halo_quic_dgrams(tag.as_bytes(), aid, pid, None, 1200) {
                    for p in pkts {
                        let _ = conn.send_datagram(p);
                    }
                }
            };
            // Wraparound 65530..=65535 -> 0..=25 with duplicates & benign reorder (12, 10, 11)
            let seq: Vec<u16> = vec![
                65530, 65531, 65532, 65532, 65533, 65534, 65535, 0, 1, 2, 0, 3, 4, 5, 6, 7, 8, 9,
                12, 10, 11, 10, 65535, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
            ];
            for pid in seq {
                send_pid(pid, &format!("WRAP:{pid}"));
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            // Low-frequency clean traffic (6 packets spaced 150ms apart)
            for pid in 26u16..=31 {
                tokio::time::sleep(Duration::from_millis(150)).await;
                send_pid(pid, &format!("LOWF:{pid}"));
            }
            // >5s silence then 22 clean packets
            tokio::time::sleep(Duration::from_millis(5_150)).await;
            for pid in 32u16..=53 {
                send_pid(pid, &format!("SIL:{pid}"));
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            sd_m.cancelled().await;
        });

        let dummy_h = ServerTestHarness::start("mode: direct\n").await;
        let name = "halo-h2-edge";
        let ob = dummy_h.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {mock_port}\npassword: \"{pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        relay.send_to(b"START-EDGE", &target).await.unwrap();
        let dl = Instant::now() + Duration::from_secs(10);
        let mut saw_final = false;
        while Instant::now() < dl {
            let rem = dl.saturating_duration_since(Instant::now());
            let (n, _) = tokio::time::timeout(rem, relay.recv_from(&mut buf))
                .await
                .expect("edge tracker test timed out")
                .unwrap();
            if &buf[..n] == b"SIL:53" {
                saw_final = true;
                break;
            }
        }
        assert!(
            saw_final,
            "did not receive final post-silence packet SIL:53"
        );
        let snap = find_halo_pool_snap(name).unwrap();
        assert_eq!(
            snap["quicHealthState"], "healthy",
            "wraparound/dups/low-freq/>5s silence must cause 0 false degradation: {snap}"
        );
        assert_eq!(snap["udpSessions"][0]["state"], "primary");
        q_ep.close(0u32.into(), b"done");
        dummy_h.shutdown().await;
    }

    let p_srv = free_port();
    let h_srv = start_halo_single_listener(p_srv, &pw, "auto").await;

    // ---- (2) 2 sibling relays sharing 1 QuicConn under 35% loss across >=2 reprobe cycles ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;
        let name = "halo-h2-sib";
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 250\nudp-handoff-drain-ms: 250\nudp-reprobe-ms: 300\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        // Dial r1 and r2 back-to-back so both attach to the same QuicConn
        let r1 = ob.dial_udp(&meta).await.unwrap().conn;
        let r2 = ob.dial_udp(&meta).await.unwrap().conn;
        for (tag, r) in [("S1W", &r1), ("S2W", &r2)] {
            r.send_to(tag.as_bytes(), &target).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), r.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], tag.as_bytes());
        }
        let s0 = find_halo_pool_snap(name).unwrap();
        let sess = s0["udpSessions"].as_array().unwrap();
        assert_eq!(sess.len(), 2);
        assert_eq!(
            sess[0]["quicConnId"], sess[1]["quicConnId"],
            "sibling relays must share 1 QuicConn: {s0}"
        );

        // Drive into Fallback under 35% UDP drop
        drive_udp_to_fallback(&proxy, name, &r1, &target, "SIB1").await;
        r2.send_to(&make_udp_pkt("SIB2-SW:", 120), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(100), r2.recv_from(&mut buf)).await;
        let s_fb = find_halo_pool_snap(name).unwrap();
        assert_eq!(s_fb["udpSessions"][0]["state"], "fallback");
        assert_eq!(s_fb["udpSessions"][1]["state"], "fallback");

        // Keep 35% drop active across >=2 reprobe cycles (~1.6s) while both relays send concurrently
        let stop_sib = Arc::new(AtomicBool::new(false));
        let concurrent_probers_max = Arc::new(AtomicU32::new(0));
        let (st_m, cpm_m) = (stop_sib.clone(), concurrent_probers_max.clone());
        let mon = tokio::spawn(async move {
            while !st_m.load(Ordering::Relaxed) {
                if let Some(s) = find_halo_pool_snap(name) {
                    if let Some(arr) = s["udpSessions"].as_array() {
                        let p = arr
                            .iter()
                            .filter(|x| x["state"] == "probing_primary")
                            .count() as u32;
                        cpm_m.fetch_max(p, Ordering::Relaxed);
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let run_sib = |r: Arc<dyn fletch::proxy::PacketRelay>,
                       t: TargetAddr,
                       prefix: &'static str,
                       stop: Arc<AtomicBool>| {
            tokio::spawn(async move {
                let mut b = [0u8; 2048];
                let mut seq = 0u32;
                while !stop.load(Ordering::Relaxed) {
                    seq += 1;
                    let pkt = make_udp_pkt(&format!("{prefix}:{seq:04}:"), 220);
                    let _ = r.send_to(&pkt, &t).await;
                    let _ =
                        tokio::time::timeout(Duration::from_millis(12), r.recv_from(&mut b)).await;
                    tokio::time::sleep(Duration::from_millis(3)).await;
                }
            })
        };
        let t1 = run_sib(r1.clone(), target.clone(), "SR1", stop_sib.clone());
        let t2 = run_sib(r2.clone(), target.clone(), "SR2", stop_sib.clone());
        tokio::time::sleep(Duration::from_millis(1_900)).await;
        stop_sib.store(true, Ordering::Relaxed);
        let _ = tokio::join!(mon, t1, t2);

        assert!(
            concurrent_probers_max.load(Ordering::Relaxed) <= 1,
            "at most 1 sibling relay may probe a shared QuicConn concurrently"
        );
        let s_end = find_halo_pool_snap(name).unwrap();
        let arr = s_end["udpSessions"].as_array().unwrap();
        let total_probes: u64 = arr
            .iter()
            .map(|x| x["probeAttempts"].as_u64().unwrap_or(0))
            .sum();
        let max_bo: u64 = arr
            .iter()
            .map(|x| x["reprobeBackoffMs"].as_u64().unwrap_or(0))
            .max()
            .unwrap_or(0);
        let false_recoveries: usize = arr
            .iter()
            .flat_map(|x| x["transitions"].as_array().into_iter().flatten())
            .filter(|t| {
                matches!(
                    t["reason"].as_str(),
                    Some("probe-recovered" | "conn-recovered")
                )
            })
            .count();
        assert_eq!(
            false_recoveries, 0,
            "0 false probe-recovered/conn-recovered transitions allowed while TEST_UDP_DROP35 is active: {s_end}"
        );
        assert!(
            total_probes >= 2,
            "expected >=2 reprobe cycles across siblings, got {total_probes}: {s_end}"
        );
        assert!(
            max_bo >= 600,
            "failed reprobe must exponentially back off (>=600ms), got {max_bo}: {s_end}"
        );
        proxy.stop();
    }

    // ---- (3) >=2 full Normal -> Loss -> Recover -> Loss -> Recover cycles ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;
        let name = "halo-h2-cycles";
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 200\nudp-handoff-drain-ms: 250\nudp-reprobe-ms: 300\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        relay.send_to(b"CYC-WARM", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"CYC-WARM");

        for cyc in 1u32..=2 {
            drive_udp_to_fallback(&proxy, name, &relay, &target, &format!("CYC{cyc}L")).await;
            // Verify clean 5/5 delivery in Fallback while 35% UDP drop is active
            for k in 0u32..5 {
                let tag = format!("CYC{cyc}FB:{k}:");
                let pkt = make_udp_pkt(&tag, 180);
                relay.send_to(&pkt, &target).await.unwrap();
                let dl = Instant::now() + Duration::from_secs(2);
                let mut ok = false;
                while Instant::now() < dl {
                    let rem = dl.saturating_duration_since(Instant::now());
                    let (n, _) = tokio::time::timeout(rem, relay.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                    if buf[..n].starts_with(tag.as_bytes()) {
                        ok = true;
                        break;
                    }
                }
                assert!(ok, "cycle {cyc} fallback lost pkt {k}");
            }

            // Recover link -> probe -> promote to Primary
            proxy.set_udp_mode(TEST_UDP_PASS);
            tokio::time::sleep(Duration::from_millis(380)).await;
            let mut recovered = false;
            for i in 0u32..36 {
                let pkt = make_udp_pkt(&format!("CYC{cyc}R:{i:02}:"), 220);
                relay.send_to(&pkt, &target).await.unwrap();
                let _ = tokio::time::timeout(Duration::from_millis(25), relay.recv_from(&mut buf))
                    .await;
                if find_halo_pool_snap(name)
                    .and_then(|p| {
                        p["udpSessions"][0]["state"]
                            .as_str()
                            .map(|s| s == "primary")
                    })
                    .unwrap_or(false)
                {
                    recovered = true;
                    break;
                }
            }
            assert!(
                recovered,
                "cycle {cyc} failed to recover back to Primary: {:?}",
                find_halo_pool_snap(name)
            );
        }

        let snap_cyc = find_halo_pool_snap(name).unwrap();
        let trs = snap_cyc["udpSessions"][0]["transitions"]
            .as_array()
            .unwrap();
        let n_p2f = trs
            .iter()
            .filter(|t| t["from"] == "primary" && t["to"] == "fallback")
            .count();
        let n_f2pr = trs
            .iter()
            .filter(|t| t["from"] == "fallback" && t["to"] == "probing_primary")
            .count();
        let n_pr2p = trs
            .iter()
            .filter(|t| {
                t["from"] == "probing_primary"
                    && t["to"] == "primary"
                    && t["reason"] == "probe-recovered"
            })
            .count();
        assert!(
            n_p2f >= 2 && n_f2pr >= 2 && n_pr2p >= 2,
            "expected >=2 full recovery cycles in transitions (p2f={n_p2f}, f2pr={n_f2pr}, pr2p={n_pr2p}): {snap_cyc}"
        );
        proxy.stop();
    }

    // ---- (4) All 4 mode combinations strictly obeying user config ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;

        // Mode 1: network: auto + udp-relay-mode: auto -> h2_stream fallback
        let ob_m1 = h_srv.outbound(&format!(
            "name: halo-h2-m1\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nudp-relay-mode: auto\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r_m1 = ob_m1.dial_udp(&meta).await.unwrap().conn;
        r_m1.send_to(b"M1W", &target).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), r_m1.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            find_halo_pool_snap("halo-h2-m1").unwrap()["udpSessions"][0]["kind"],
            "h2_stream"
        );

        // Mode 2: network: quic + udp-relay-mode: auto -> quic_stream fallback (0 H2 dials)
        let h2_before_m2 = halo_h2_dials_count();
        let ob_m2 = h_srv.outbound(&format!(
            "name: halo-h2-m2\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: quic\nudp-relay-mode: auto\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r_m2 = ob_m2.dial_udp(&meta).await.unwrap().conn;
        r_m2.send_to(b"M2W", &target).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), r_m2.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        drive_udp_to_fallback(&proxy, "halo-h2-m2", &r_m2, &target, "M2").await;
        assert_eq!(
            find_halo_pool_snap("halo-h2-m2").unwrap()["udpSessions"][0]["kind"],
            "quic_stream"
        );
        assert_eq!(
            halo_h2_dials_count(),
            h2_before_m2,
            "network: quic + udp-relay-mode: auto must NEVER dial H2"
        );

        // Mode 3: forced udp-relay-mode: quic -> raw HaloQuicUdpRelay (never switches)
        let h2_before_m3 = halo_h2_dials_count();
        let ob_m3 = h_srv.outbound(&format!(
            "name: halo-h2-m3\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nudp-relay-mode: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        proxy.set_udp_mode(TEST_UDP_PASS);
        let r_m3 = ob_m3.dial_udp(&meta).await.unwrap().conn;
        r_m3.send_to(b"M3W", &target).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), r_m3.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(
            find_halo_pool_snap("halo-h2-m3").unwrap()["udpSessions"]
                .as_array()
                .unwrap()
                .is_empty(),
            "forced udp-relay-mode: quic must use raw HaloQuicUdpRelay without adaptive wrapper"
        );
        assert_eq!(halo_h2_dials_count(), h2_before_m3);

        // Mode 4: forced udp-relay-mode: stream -> immediate H2 stream even under UDP DropAll
        proxy.set_udp_mode(TEST_UDP_DROP_ALL);
        let h2_before_m4 = halo_h2_dials_count();
        let ob_m4 = h_srv.outbound(&format!(
            "name: halo-h2-m4\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nudp-relay-mode: stream\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r_m4 = ob_m4.dial_udp(&meta).await.unwrap().conn;
        assert!(
            halo_h2_dials_count() > h2_before_m4,
            "forced udp-relay-mode: stream must immediately dial H2 stream"
        );
        r_m4.send_to(b"M4-STREAM-ONLY", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), r_m4.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"M4-STREAM-ONLY");

        proxy.stop();
    }

    bg_sd.cancel();
    h_srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_h3_per_target_n6_default_timer_and_fragment_delivery_accounting() {
    use bytes::{Buf, BytesMut};
    use fletch::transport::{
        h2::encode_h3_response_headers,
        halo::{
            decode_halo_quic_dgram, decode_halo_stream_udp, encode_halo_quic_dgrams,
            encode_halo_stream_udp, HaloTelemetry, FRAME_FIN, FRAME_HDR_LEN, FRAME_UDP_DGRAM,
        },
    };
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::time::Instant;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();
    let udp_echo_a = start_udp_echo_server().await;
    let udp_echo_b = start_udp_echo_server().await;
    let ta = TargetAddr::Ip(udp_echo_a);
    let tb = TargetAddr::Ip(udp_echo_b);
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let dummy_h = ServerTestHarness::start("mode: direct\n").await;

    // ---- Part 1: Fragment delivery accounting, dedup, timeout & post-reassembly PID loss ----
    {
        let mock_frag_port = free_port();
        let q_ep = build_mock_halo_quic_endpoint(mock_frag_port);
        let (sd_f, ep_f) = (bg_sd.clone(), q_ep.clone());
        let step_notify = Arc::new(tokio::sync::Notify::new());
        let step_srv = step_notify.clone();
        tokio::spawn(async move {
            let inc = tokio::select! {
                _ = sd_f.cancelled() => return,
                r = ep_f.accept() => match r {
                    Some(i) => i,
                    None => return,
                }
            };
            let Ok(conn) = inc.await else { return };
            let c_auth = conn.clone();
            tokio::spawn(async move {
                if let Ok((mut send, mut recv)) = c_auth.accept_bi().await {
                    let mut tmp = [0u8; 1024];
                    let _ = recv.read(&mut tmp).await;
                    let resp = encode_h3_response_headers("200", &[]);
                    let _ = send.write_all(&resp).await;
                    let _ = send.finish();
                }
            });
            let first = match conn.read_datagram().await {
                Ok(d) => d,
                Err(_) => return,
            };
            let Some((aid, _, _, _, _, payload)) = decode_halo_quic_dgram(&first) else {
                return;
            };
            // Echo warmup pid=1
            for p in encode_halo_quic_dgrams(payload, aid, 1, None, 1200).unwrap() {
                let _ = conn.send_datagram(p);
            }
            step_srv.notified().await;

            // (i) Drop 1-of-3 fragments for pid=100 (send only fid 0 and 1, drop fid 2)
            let big1 = vec![0xA1u8; 700];
            let frags100 = encode_halo_quic_dgrams(&big1, aid, 100, None, 300).unwrap();
            assert_eq!(
                frags100.len(),
                3,
                "expected 3 fragments for 700B @ max_dgram=300"
            );
            let _ = conn.send_datagram(frags100[0].clone());
            let _ = conn.send_datagram(frags100[1].clone());
            step_srv.notified().await;

            // (ii) Reordered + duplicate fragments for pid=101: fid 2, 0, dup(2), 1, dup(0), dup(2)
            let big2 = vec![0xB2u8; 700];
            let frags101 = encode_halo_quic_dgrams(&big2, aid, 101, None, 300).unwrap();
            assert_eq!(frags101.len(), 3);
            for idx in [2usize, 0, 2, 1, 0, 2] {
                let _ = conn.send_datagram(frags101[idx].clone());
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            step_srv.notified().await;

            // (iv) 48 consecutive 3-frag packets dropping fid=2 on 35% of PIDs -> must demote QUIC!
            let big3 = vec![0xC3u8; 700];
            for i in 0u16..48 {
                let pid = 200 + i;
                let frags = encode_halo_quic_dgrams(&big3, aid, pid, None, 300).unwrap();
                assert_eq!(frags.len(), 3);
                let drop_third = matches!(i % 20, 0 | 3 | 6 | 9 | 11 | 14 | 17);
                let _ = conn.send_datagram(frags[0].clone());
                let _ = conn.send_datagram(frags[1].clone());
                if !drop_third {
                    let _ = conn.send_datagram(frags[2].clone());
                }
                tokio::time::sleep(Duration::from_millis(3)).await;
            }
            sd_f.cancelled().await;
        });

        let name = "halo-h3-frag";
        let ob = dummy_h.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {mock_frag_port}\npassword: \"{pw}\"\nnetwork: auto\nudp-relay-mode: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let meta = Metadata::from_target(Network::Udp, "Test", None, ta.clone());
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        let mut buf = [0u8; 2048];

        relay.send_to(b"FRAG-WARM", &ta).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"FRAG-WARM");

        let tel = HaloTelemetry::global();
        let snap_udp = || {
            let u = &tel.sessions_json()["udp"];
            (
                u["dgramsRx"].as_u64().unwrap(),
                u["pidsSeen"].as_u64().unwrap(),
                u["fragsReassembled"].as_u64().unwrap(),
                u["fragTimeouts"].as_u64().unwrap(),
                u["dgramsDelivered"].as_u64().unwrap(),
            )
        };
        let (rx0, pids0, reasm0, tout0, deliv0) = snap_udp();

        // Step (i): 2-of-3 incomplete packet -> 0 delivered, 1 distinct pid seen, 2 dgramsRx
        step_notify.notify_one();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), relay.recv_from(&mut buf))
                .await
                .is_err(),
            "incomplete 2-of-3 fragmented packet must NOT be delivered"
        );
        let (rx1, pids1, reasm1, _, deliv1) = snap_udp();
        assert_eq!(rx1 - rx0, 2, "expected 2 wire fragments in dgramsRx");
        assert_eq!(pids1 - pids0, 1, "expected 1 distinct PID in pidsSeen");
        assert_eq!(
            reasm1 - reasm0,
            0,
            "incomplete packet must not increment fragsReassembled"
        );
        assert_eq!(
            deliv1 - deliv0,
            0,
            "incomplete packet must have dgramsDelivered == 0"
        );

        // Step (ii): reordered + duplicate 3-frag packet -> delivered exactly ONCE, 0 duplicates
        step_notify.notify_one();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .expect("reordered 3-frag packet must reassemble")
            .unwrap();
        assert_eq!(n, 700);
        assert!(buf[..n].iter().all(|&b| b == 0xB2));
        assert!(
            tokio::time::timeout(Duration::from_millis(180), relay.recv_from(&mut buf))
                .await
                .is_err(),
            "duplicate fragments must produce 0 duplicate deliveries"
        );
        let (_, pids2, reasm2, _, deliv2) = snap_udp();
        assert_eq!(
            pids2 - pids0,
            2,
            "pidsSeen must count only 2 distinct PIDs (100 & 101)"
        );
        assert_eq!(reasm2 - reasm0, 1, "fragsReassembled must equal 1");
        assert_eq!(deliv2 - deliv0, 1, "dgramsDelivered must equal 1");

        // Step (iii): wait for incomplete pid=100 to expire (>5s) -> fragTimeouts == 1
        let tout_dl = Instant::now() + Duration::from_secs(8);
        let mut timed_out = false;
        while Instant::now() < tout_dl {
            let (_, _, _, t_now, _) = snap_udp();
            if t_now - tout0 >= 1 {
                timed_out = true;
                assert_eq!(
                    t_now - tout0,
                    1,
                    "late duplicates of completed pid=101 must not spawn bogus extra timeout"
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        assert!(
            timed_out,
            "incomplete 2-of-3 packet must increment fragTimeouts after 5s"
        );

        // Step (iv): 35% drop of 3rd fragment across 40 PIDs -> post-reassembly tracker MUST demote QUIC!
        step_notify.notify_one();
        let dem_dl = Instant::now() + Duration::from_secs(3);
        let mut demoted = false;
        while Instant::now() < dem_dl {
            if let Some(p) = find_halo_pool_snap(name) {
                if p["quicHealthState"] == "demoted" && p["quicDemoteReason"] == "quic-udp-pid-loss"
                {
                    demoted = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            demoted,
            "dropping 1-of-3 fragments on 35% of PIDs must trigger post-reassembly quic-udp-pid-loss: {:?}",
            find_halo_pool_snap(name)
        );
        q_ep.close(0u32.into(), b"done");
    }

    // ---- Part 2: Per-target N6 (A & B sharing 1 conn; B healthy, only A swept) on REAL 15s default timer ----
    let quic_n6_fut = async {
        let mock_q_port = free_port();
        let q_ep = build_mock_halo_quic_endpoint(mock_q_port);
        let dropped_compact_a = Arc::new(AtomicU32::new(0));
        let dropped_first_refresh_a = Arc::new(AtomicBool::new(false));
        let recovered_a = Arc::new(AtomicBool::new(false));
        let (sd_q, ep_q, dc_a, dfr_a, rec_a) = (
            bg_sd.clone(),
            q_ep.clone(),
            dropped_compact_a.clone(),
            dropped_first_refresh_a.clone(),
            recovered_a.clone(),
        );
        let ta_srv = ta.clone();
        tokio::spawn(async move {
            let inc = tokio::select! {
                _ = sd_q.cancelled() => return,
                r = ep_q.accept() => match r {
                    Some(i) => i,
                    None => return,
                }
            };
            let Ok(conn) = inc.await else { return };
            let c_auth = conn.clone();
            tokio::spawn(async move {
                if let Ok((mut send, mut recv)) = c_auth.accept_bi().await {
                    let mut tmp = [0u8; 1024];
                    let _ = recv.read(&mut tmp).await;
                    let resp = encode_h3_response_headers("200", &[]);
                    let _ = send.write_all(&resp).await;
                    let _ = send.finish();
                }
            });
            let mut assocs: HashMap<u16, TargetAddr> = HashMap::new();
            let mut aid_a: Option<u16> = None;
            let mut echoed_a = 0u32;
            let mut swept_a = false;
            let mut next_pid = 1u16;
            loop {
                let raw = tokio::select! {
                    _ = sd_q.cancelled() => break,
                    r = conn.read_datagram() => match r {
                        Ok(d) => d,
                        Err(_) => break,
                    }
                };
                let Some((aid, _pid, _fid, _fc, opt_addr, payload)) = decode_halo_quic_dgram(&raw)
                else {
                    continue;
                };
                if let Some(a) = opt_addr {
                    if a == ta_srv {
                        aid_a = Some(aid);
                        if swept_a && !dfr_a.swap(true, Ordering::AcqRel) {
                            // Explicitly drop the 1st refresh packet for A to confirm immediate retry!
                            continue;
                        }
                        if swept_a {
                            rec_a.store(true, Ordering::Release);
                        }
                    }
                    assocs.insert(aid, a);
                }
                if assocs.contains_key(&aid) {
                    let pid = next_pid;
                    next_pid = next_pid.wrapping_add(1);
                    if let Ok(pkts) = encode_halo_quic_dgrams(payload, aid, pid, None, 1200) {
                        for p in pkts {
                            let _ = conn.send_datagram(p);
                        }
                    }
                    if Some(aid) == aid_a {
                        echoed_a += 1;
                        if echoed_a == 6 && !swept_a {
                            // Sweep ONLY target A while target B remains untouched!
                            assocs.remove(&aid);
                            swept_a = true;
                        }
                    }
                } else if Some(aid) == aid_a {
                    dc_a.fetch_add(1, Ordering::Relaxed);
                }
            }
        });

        let ob = dummy_h.outbound(&format!(
            "name: halo-h3-n6-quic\ntype: halo\nserver: 127.0.0.1\nport: {mock_q_port}\npassword: \"{pw}\"\nnetwork: quic\nudp-relay-mode: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let meta = Metadata::from_target(Network::Udp, "Test", None, ta.clone());
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        let mut buf = [0u8; 512];

        // Warm A and B (6 packets each -> compact mode active, server sweeps ONLY A after #6)
        for i in 1u32..=6 {
            let ma = format!("QA:{i:02}");
            relay.send_to(ma.as_bytes(), &ta).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], ma.as_bytes());
            let mb = format!("QB:{i:02}");
            relay.send_to(mb.as_bytes(), &tb).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], mb.as_bytes());
        }

        // Real 15s default refresh timer: send continuously every 400ms to BOTH A and B
        let t_sweep = Instant::now();
        let mut a_recovered_at = None;
        let mut b_ok = 0u32;
        let mut b_sent = 0u32;
        for step in 7u32..=60 {
            let mb = format!("QB:{step:02}");
            let ma = format!("QA:{step:02}");
            relay.send_to(mb.as_bytes(), &tb).await.unwrap();
            b_sent += 1;
            relay.send_to(ma.as_bytes(), &ta).await.unwrap();

            let tick_dl = Instant::now() + Duration::from_millis(400);
            let mut got_b_this = false;
            while Instant::now() < tick_dl {
                let rem = tick_dl.saturating_duration_since(Instant::now());
                match tokio::time::timeout(rem, relay.recv_from(&mut buf)).await {
                    Ok(Ok((n, _))) => {
                        if &buf[..n] == mb.as_bytes() {
                            got_b_this = true;
                            b_ok += 1;
                        } else if buf[..n].starts_with(b"QA:") && a_recovered_at.is_none() {
                            a_recovered_at = Some(t_sweep.elapsed());
                        }
                    }
                    _ => break,
                }
            }
            assert!(
                got_b_this,
                "healthy target B must never drop on step {step}"
            );
            if a_recovered_at.is_some() {
                break;
            }
        }
        let rec_dt = a_recovered_at.expect("QUIC target A must recover on real 15s default timer");
        assert_eq!(
            b_ok, b_sent,
            "target B must remain 100% healthy while A recovers"
        );
        assert!(
            dropped_compact_a.load(Ordering::Relaxed) >= 5,
            "QUIC target A must observe compact drops while swept"
        );
        assert!(
            dropped_first_refresh_a.load(Ordering::Acquire),
            "test must have dropped 1st refresh packet for A"
        );
        assert!(recovered_a.load(Ordering::Acquire));
        // 15s refresh + 1 dropped refresh + 1 retry send_interval (400ms) + slack
        assert!(
            rec_dt <= Duration::from_millis(17_000),
            "QUIC N6 recovery after dropped 1st refresh took too long: {rec_dt:?}"
        );
        q_ep.close(0u32.into(), b"done");
    };

    let stream_n6_fut = async {
        let mock_s_port = free_port();
        let tls_cfg = build_rustls_server_config(&ServerTlsOptions {
            cert: None,
            key: None,
            self_signed: true,
            sni_hint: Some("localhost".into()),
            alpn: vec!["http/1.1".into()],
            workdir: std::path::PathBuf::from("."),
            reload_interval_secs: 0,
        })
        .unwrap();
        let acceptor = TlsAcceptor::from(tls_cfg);
        let ln = TcpListener::bind(("127.0.0.1", mock_s_port)).await.unwrap();
        let dropped_compact_a = Arc::new(AtomicU32::new(0));
        let recovered_a = Arc::new(AtomicBool::new(false));
        let (sd_s, dc_a, rec_a) = (
            bg_sd.clone(),
            dropped_compact_a.clone(),
            recovered_a.clone(),
        );
        let ta_srv = ta.clone();
        tokio::spawn(async move {
            let (tcp, _) = tokio::select! {
                _ = sd_s.cancelled() => return,
                r = ln.accept() => match r {
                    Ok(v) => v,
                    Err(_) => return,
                }
            };
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                return;
            };
            let mut rx = BytesMut::with_capacity(4096);
            let hdr_end = loop {
                if let Some(pos) = rx.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if tls.read_buf(&mut rx).await.unwrap_or(0) == 0 {
                    return;
                }
            };
            rx.advance(hdr_end);
            if tls
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                )
                .await
                .is_err()
            {
                return;
            }
            let _ = tls.flush().await;
            let mut assocs: HashMap<u16, TargetAddr> = HashMap::new();
            let mut aid_a: Option<u16> = None;
            let mut echoed_a = 0u32;
            let mut swept_a = false;
            let mut out = BytesMut::with_capacity(1024);
            loop {
                while rx.len() >= FRAME_HDR_LEN {
                    let flags = rx[0];
                    let ftype = rx[1];
                    let plen = u16::from_be_bytes([rx[2], rx[3]]) as usize;
                    let sid = u32::from_be_bytes([rx[4], rx[5], rx[6], rx[7]]);
                    let total = FRAME_HDR_LEN + plen;
                    if rx.len() < total {
                        break;
                    }
                    if ftype == FRAME_FIN {
                        return;
                    }
                    if ftype == FRAME_UDP_DGRAM {
                        let aid = sid as u16;
                        if let Some((opt_addr, payload)) =
                            decode_halo_stream_udp(flags, &rx[FRAME_HDR_LEN..total])
                        {
                            if let Some(a) = opt_addr {
                                if a == ta_srv {
                                    aid_a = Some(aid);
                                    if swept_a {
                                        rec_a.store(true, Ordering::Release);
                                    }
                                }
                                assocs.insert(aid, a);
                            }
                            if assocs.contains_key(&aid) {
                                out.clear();
                                if encode_halo_stream_udp(&mut out, aid, None, payload).is_ok() {
                                    let _ = tls.write_all(&out).await;
                                    let _ = tls.flush().await;
                                }
                                if Some(aid) == aid_a {
                                    echoed_a += 1;
                                    if echoed_a == 6 && !swept_a {
                                        assocs.remove(&aid);
                                        swept_a = true;
                                    }
                                }
                            } else if Some(aid) == aid_a {
                                dc_a.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    rx.advance(total);
                }
                let r = tokio::select! {
                    _ = sd_s.cancelled() => break,
                    res = tls.read_buf(&mut rx) => res,
                };
                if matches!(r, Ok(0) | Err(_)) {
                    break;
                }
            }
        });

        let ob = dummy_h.outbound(&format!(
            "name: halo-h3-n6-stream\ntype: halo\nserver: 127.0.0.1\nport: {mock_s_port}\npassword: \"{pw}\"\nnetwork: tcp\nudp-relay-mode: stream\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let meta = Metadata::from_target(Network::Udp, "Test", None, ta.clone());
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        let mut buf = [0u8; 512];

        for i in 1u32..=6 {
            let ma = format!("SA:{i:02}");
            relay.send_to(ma.as_bytes(), &ta).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], ma.as_bytes());
            let mb = format!("SB:{i:02}");
            relay.send_to(mb.as_bytes(), &tb).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], mb.as_bytes());
        }

        let t_sweep = Instant::now();
        let mut a_recovered_at = None;
        for step in 7u32..=60 {
            let mb = format!("SB:{step:02}");
            let ma = format!("SA:{step:02}");
            relay.send_to(mb.as_bytes(), &tb).await.unwrap();
            relay.send_to(ma.as_bytes(), &ta).await.unwrap();

            let tick_dl = Instant::now() + Duration::from_millis(400);
            let mut got_b_this = false;
            while Instant::now() < tick_dl {
                let rem = tick_dl.saturating_duration_since(Instant::now());
                match tokio::time::timeout(rem, relay.recv_from(&mut buf)).await {
                    Ok(Ok((n, _))) => {
                        if &buf[..n] == mb.as_bytes() {
                            got_b_this = true;
                        } else if buf[..n].starts_with(b"SA:") && a_recovered_at.is_none() {
                            a_recovered_at = Some(t_sweep.elapsed());
                        }
                    }
                    _ => break,
                }
            }
            assert!(
                got_b_this,
                "Stream-UDP healthy target B must never drop on step {step}"
            );
            if a_recovered_at.is_some() {
                break;
            }
        }
        let rec_dt =
            a_recovered_at.expect("Stream-UDP target A must recover on real 15s default timer");
        assert!(dropped_compact_a.load(Ordering::Relaxed) >= 5);
        assert!(recovered_a.load(Ordering::Acquire));
        assert!(
            rec_dt <= Duration::from_millis(16_500),
            "Stream-UDP N6 recovery took too long: {rec_dt:?}"
        );
    };

    tokio::join!(quic_n6_fut, stream_n6_fut);

    bg_sd.cancel();
    dummy_h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_j1_end_to_end_tun_session_continuity_any_vs_strict_source() {
    use fletch::inbound::tun::stack::{build_udp_ip_packet, parse_ip_packet, run_tun_stack};
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query},
        rr::{rdata::A, Name, RData, Record, RecordType},
    };
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr};
    use std::str::FromStr;
    use std::time::Instant;
    use tokio::net::UdpSocket;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();

    // 1. Remote Any-Source UDP Echo Server (delays "LATE:" packets by 120ms, logs observed (seq, peer))
    let any_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let any_addr = any_sock.local_addr().unwrap();
    let any_log: Arc<parking_lot::Mutex<Vec<(u32, SocketAddr)>>> =
        Arc::new(parking_lot::Mutex::new(Vec::new()));
    {
        let (s, log, sd) = (any_sock.clone(), any_log.clone(), bg_sd.clone());
        tokio::spawn(async move {
            let mut b = vec![0u8; 4096];
            loop {
                let (n, peer) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = s.recv_from(&mut b) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let data = b[..n].to_vec();
                let text = String::from_utf8_lossy(&data);
                if let Some(rest) = text.strip_prefix("SEQ:") {
                    if let Some(num_s) = rest.split(':').next() {
                        if let Ok(seq) = num_s.parse::<u32>() {
                            log.lock().push((seq, peer));
                        }
                    }
                }
                let s2 = s.clone();
                if text.contains(":LATE:") {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        let _ = s2.send_to(&data, peer).await;
                    });
                } else {
                    let _ = s2.send_to(&data, peer).await;
                }
            }
        });
    }

    // 2. Remote Strict-First-Source UDP Echo Servers (one for AUTO, one for pinned mode)
    async fn spawn_strict_server(
        sd: CancellationToken,
    ) -> (
        SocketAddr,
        Arc<parking_lot::Mutex<Vec<(u32, SocketAddr, bool)>>>,
    ) {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        let log: Arc<parking_lot::Mutex<Vec<(u32, SocketAddr, bool)>>> =
            Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (s, l) = (sock.clone(), log.clone());
        tokio::spawn(async move {
            let mut b = vec![0u8; 4096];
            let mut first_peer: Option<SocketAddr> = None;
            loop {
                let (n, peer) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = s.recv_from(&mut b) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let fp = *first_peer.get_or_insert(peer);
                let accepted = peer == fp;
                let text = String::from_utf8_lossy(&b[..n]);
                if let Some(rest) = text.strip_prefix("SEQ:") {
                    if let Some(num_s) = rest.split(':').next() {
                        if let Ok(seq) = num_s.parse::<u32>() {
                            l.lock().push((seq, peer, accepted));
                        }
                    }
                }
                if accepted {
                    let _ = s.send_to(&b[..n], peer).await;
                }
            }
        });
        (addr, log)
    }
    let (strict_auto_addr, strict_auto_log) = spawn_strict_server(bg_sd.clone()).await;
    let (strict_pin_addr, strict_pin_log) = spawn_strict_server(bg_sd.clone()).await;

    // 3. Local mock DNS answering j1-any.test -> 127.0.0.1 for client TUN Fake-IP allocation
    let dns_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let dns_port = dns_sock.local_addr().unwrap().port();
    {
        let (s, sd) = (dns_sock.clone(), bg_sd.clone());
        tokio::spawn(async move {
            let mut b = [0u8; 2048];
            loop {
                let (n, peer) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = s.recv_from(&mut b) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                if let Ok(req) = Message::from_vec(&b[..n]) {
                    let mut resp = Message::new();
                    resp.set_id(req.id());
                    resp.set_message_type(MessageType::Response);
                    resp.set_op_code(OpCode::Query);
                    resp.set_recursion_desired(true);
                    resp.set_recursion_available(true);
                    if let Some(q) = req.queries().first().cloned() {
                        resp.add_query(q.clone());
                        if q.query_type() == RecordType::A {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::A(A(Ipv4Addr::LOCALHOST)),
                            ));
                        }
                    }
                    if let Ok(w) = resp.to_vec() {
                        let _ = s.send_to(&w, peer).await;
                    }
                }
            }
        });
    }

    // 4. Real Halo Server + 2 SplitHaloFaultProxies (isolated for Any-Source and Strict-Source)
    let p_srv = free_port();
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let srv_yaml = format!(
        r#"mode: direct
hosts:
  j1-any.test: 127.0.0.1
listeners:
  - name: halo-j1-srv
    type: halo
    listen: 127.0.0.1
    port: {p_srv}
    password: "{pw}"
    network: auto
    self-signed: true
    servername: localhost
    udp: true
"#
    );
    let h_srv = ServerTestHarness::start(&srv_yaml).await;
    let proxy_any = SplitHaloFaultProxy::start(p_srv, p_srv).await;
    let proxy_strict = SplitHaloFaultProxy::start(p_srv, p_srv).await;

    // 5. Client Tunnel + in-memory TUN stack (Fake-IP 198.18.0.1/16 + direct IP)
    let cli_dir = tempfile::tempdir().unwrap();
    let cli_yaml = format!(
        r#"mixed-port: 0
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
  device: J1 Mock TUN
  mtu: 1500
  dns-hijack:
    - any:53
proxies:
  - name: HALO-J1-ANY
    type: halo
    server: 127.0.0.1
    port: {}
    password: "{pw}"
    network: auto
    auto-cooldown-ms: 250
    udp-handoff-drain-ms: 2000
    udp-reprobe-ms: 300
    sni: localhost
    skip-cert-verify: true
    udp: true
  - name: HALO-J1-STRICT
    type: halo
    server: 127.0.0.1
    port: {}
    password: "{pw}"
    network: auto
    auto-cooldown-ms: 250
    udp-handoff-drain-ms: 2000
    udp-reprobe-ms: 300
    sni: localhost
    skip-cert-verify: true
    udp: true
  - name: HALO-J1-PINNED
    type: halo
    server: 127.0.0.1
    port: {p_srv}
    password: "{pw}"
    network: h2
    udp-relay-mode: stream
    sni: localhost
    skip-cert-verify: true
    udp: true
rules:
  - DOMAIN,j1-any.test,HALO-J1-ANY
  - DST-PORT,{},HALO-J1-PINNED
  - IP-CIDR,127.0.0.1/32,HALO-J1-STRICT,no-resolve
  - MATCH,DIRECT
"#,
        proxy_any.port,
        proxy_strict.port,
        strict_pin_addr.port(),
    );
    let cli_cfg = parse_and_validate_yaml(&cli_yaml).unwrap();
    let cli_tun = Tunnel::from_config(cli_cfg.clone(), cli_dir.path()).unwrap();
    let tun_sd = CancellationToken::new();
    let (to_stack_tx, to_stack_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(512);
    let (from_stack_tx, mut from_stack_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(512);
    tokio::spawn(run_tun_stack(
        cli_cfg.tun.clone(),
        cli_tun.clone(),
        to_stack_rx,
        from_stack_tx,
        tun_sd.clone(),
    ));

    let client_ip = Ipv4Addr::new(198, 18, 0, 1);

    // Hijack DNS query for j1-any.test -> Fake-IP
    let mut dns_req = Message::new();
    dns_req.set_id(0x4242);
    dns_req.set_message_type(MessageType::Query);
    dns_req.set_op_code(OpCode::Query);
    dns_req.set_recursion_desired(true);
    dns_req.add_query(Query::query(
        Name::from_str("j1-any.test.").unwrap(),
        RecordType::A,
    ));
    let dns_pkt = build_udp_ip_packet(
        SocketAddr::new(IpAddr::V4(client_ip), 50001),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
        &dns_req.to_vec().unwrap(),
    )
    .unwrap();
    to_stack_tx.send(dns_pkt).await.unwrap();
    let dns_reply_raw = tokio::time::timeout(Duration::from_secs(3), from_stack_rx.recv())
        .await
        .expect("TUN DNS hijack reply timeout")
        .unwrap();
    let dns_parsed = parse_ip_packet(&dns_reply_raw).unwrap();
    let dns_resp = Message::from_vec(&dns_parsed.payload[8..]).unwrap();
    let fake_ip = dns_resp
        .answers()
        .iter()
        .find_map(|r| match r.data() {
            Some(RData::A(a)) => Some(a.0),
            _ => None,
        })
        .expect("Fake-IP A record");
    assert_eq!(fake_ip.octets()[0], 198);
    assert_eq!(fake_ip.octets()[1], 18);

    // ---- Phase 1: Fake-IP + Any-Source Server across Primary -> Fallback (with 120ms delayed pre-switch response) -> Primary ----
    let app_src_any = SocketAddr::new(IpAddr::V4(client_ip), 44444);
    let fake_dst_any = SocketAddr::new(IpAddr::V4(fake_ip), any_addr.port());
    let mut tun_rx_any: Vec<(u32, SocketAddr, SocketAddr)> = Vec::new();
    async fn recv_one_tun(
        rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
        to: Duration,
    ) -> Option<(SocketAddr, SocketAddr, Vec<u8>)> {
        let raw = tokio::time::timeout(to, rx.recv()).await.ok()??;
        let p = parse_ip_packet(&raw)?;
        if p.proto != 17 || p.payload.len() < 8 {
            return None;
        }
        let sp = u16::from_be_bytes([p.payload[0], p.payload[1]]);
        let dp = u16::from_be_bytes([p.payload[2], p.payload[3]]);
        let body = p.payload[8..].to_vec();
        Some((
            SocketAddr::new(p.src_ip, sp),
            SocketAddr::new(p.dst_ip, dp),
            body,
        ))
    }

    // Pre-switch Primary (seq 1..=5)
    for seq in 1u32..=5 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:P1:"), 120);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_any, fake_dst_any, &body).unwrap())
            .await
            .unwrap();
        let (src, dst, rbody) = recv_one_tun(&mut from_stack_rx, Duration::from_secs(3))
            .await
            .expect("J1 pre-switch TUN UDP echo timeout");
        assert_eq!(src, fake_dst_any, "Fake-IP reverse src must match");
        assert_eq!(dst, app_src_any, "App dst 4-tuple must match");
        assert_eq!(rbody, body);
        tun_rx_any.push((seq, src, dst));
    }

    // Advance under 35% drop up to 28 packets (still Primary), then queue 120ms-delayed pre-switch SEQ:0034:LATE:
    let h2_before_j1 = halo_h2_dials_count();
    proxy_any.set_udp_mode(TEST_UDP_DROP35);
    for seq in 6u32..=33 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:D1:"), 220);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_any, fake_dst_any, &body).unwrap())
            .await
            .unwrap();
        let _ = recv_one_tun(&mut from_stack_rx, Duration::from_millis(4)).await;
    }
    let late_body = make_udp_pkt("SEQ:0034:LATE:", 200);
    to_stack_tx
        .send(build_udp_ip_packet(app_src_any, fake_dst_any, &late_body).unwrap())
        .await
        .unwrap();
    // Rapid burst to trigger demotion (<10ms << 120ms)
    for seq in 35u32..=62 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:D2:"), 450);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_any, fake_dst_any, &body).unwrap())
            .await
            .unwrap();
        tokio::task::yield_now().await;
    }
    let dem_dl = Instant::now() + Duration::from_secs(3);
    let mut demoted_any = false;
    while Instant::now() < dem_dl {
        if find_halo_pool_snap("HALO-J1-ANY")
            .and_then(|p| p["quicHealthState"].as_str().map(|s| s == "demoted"))
            .unwrap_or(false)
        {
            demoted_any = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(demoted_any, "HALO-J1-ANY must demote under 35% drop");

    // Stop dropping so 120ms-delayed SEQ:0034 arrives cleanly while Fallback (H2) is active!
    proxy_any.set_udp_mode(TEST_UDP_PASS);
    for seq in 63u32..=67 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:FB:"), 180);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_any, fake_dst_any, &body).unwrap())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut saw_late_34 = false;
    let mut fb_seqs_got = HashSet::new();
    let fb_dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < fb_dl && (!saw_late_34 || fb_seqs_got.len() < 5) {
        if let Some((src, dst, rbody)) =
            recv_one_tun(&mut from_stack_rx, Duration::from_millis(200)).await
        {
            assert_eq!(
                src, fake_dst_any,
                "Fake-IP src must remain continuous across switch"
            );
            assert_eq!(
                dst, app_src_any,
                "App dst port must remain continuous across switch"
            );
            let text = String::from_utf8_lossy(&rbody);
            if text.starts_with("SEQ:0034:LATE:") {
                saw_late_34 = true;
            } else if let Some(rest) = text.strip_prefix("SEQ:") {
                if let Some(ns) = rest.split(':').next() {
                    if let Ok(n) = ns.parse::<u32>() {
                        if (63..=67).contains(&n) {
                            fb_seqs_got.insert(n);
                        }
                    }
                }
            }
        }
    }
    assert!(
        saw_late_34,
        "J1 Layer 1: 120ms-delayed pre-switch SEQ:0034 must arrive cleanly through TUN with Fake-IP fidelity"
    );
    assert_eq!(
        fb_seqs_got.len(),
        5,
        "J1 Layer 1: all 5 fallback packets must arrive through TUN"
    );
    assert!(
        halo_h2_dials_count() > h2_before_j1,
        "J1 Layer 2: H2 fallback must open"
    );
    assert_eq!(
        find_halo_pool_snap("HALO-J1-ANY").unwrap()["udpSessions"][0]["state"],
        "fallback"
    );

    // Recover Fallback -> Primary (Pass mode already active)
    tokio::time::sleep(Duration::from_millis(350)).await;
    let mut recovered_j1 = false;
    for seq in 68u32..=104 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:REC:"), 220);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_any, fake_dst_any, &body).unwrap())
            .await
            .unwrap();
        let _ = recv_one_tun(&mut from_stack_rx, Duration::from_millis(25)).await;
        if find_halo_pool_snap("HALO-J1-ANY")
            .and_then(|p| {
                p["udpSessions"][0]["state"]
                    .as_str()
                    .map(|s| s == "primary")
            })
            .unwrap_or(false)
        {
            recovered_j1 = true;
            break;
        }
    }
    assert!(
        recovered_j1,
        "J1 Layer 2: HALO-J1-ANY must recover to Primary"
    );
    // Send 3 post-recovery packets on Primary
    for seq in 105u32..=107 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:P2:"), 120);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_any, fake_dst_any, &body).unwrap())
            .await
            .unwrap();
        let dl = Instant::now() + Duration::from_secs(2);
        let mut got = false;
        while Instant::now() < dl {
            if let Some((src, dst, rbody)) =
                recv_one_tun(&mut from_stack_rx, Duration::from_millis(200)).await
            {
                assert_eq!(src, fake_dst_any);
                assert_eq!(dst, app_src_any);
                if rbody.starts_with(format!("SEQ:{seq:04}:P2:").as_bytes()) {
                    got = true;
                    break;
                }
            }
        }
        assert!(got, "J1 Layer 1: post-recovery seq {seq} missed");
    }

    // Assert Layer 3 (Any-Source Server observed remote (src_ip, src_port) per phase)
    let (any_port_p1, any_port_fb, any_port_p2) = {
        let lg = any_log.lock();
        let p1 = lg.iter().find(|&&(s, _)| s == 1).map(|&(_, a)| a).unwrap();
        let fb = lg.iter().find(|&&(s, _)| s == 65).map(|&(_, a)| a).unwrap();
        let p2 = lg
            .iter()
            .find(|&&(s, _)| s == 106)
            .map(|&(_, a)| a)
            .unwrap();
        (p1, fb, p2)
    };
    assert_ne!(
        any_port_fb.port(),
        any_port_p1.port(),
        "J1 Layer 3: cross-carrier QUIC->H2 fallback uses a distinct server egress UDP source port"
    );
    assert_eq!(
        any_port_p2.port(),
        any_port_p1.port(),
        "J1 Layer 3: recovery back to Primary QUIC reuses the original QUIC egress UDP socket"
    );

    // ---- Phase 2: Direct-IP + Strict-First-Source Server (AUTO boundary vs Pinned mitigation) ----
    while recv_one_tun(&mut from_stack_rx, Duration::from_millis(30))
        .await
        .is_some()
    {}
    let app_src_strict = SocketAddr::new(IpAddr::V4(client_ip), 44445);
    for seq in 1u32..=5 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:SP1:"), 120);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_strict, strict_auto_addr, &body).unwrap())
            .await
            .unwrap();
        let (src, dst, rbody) = recv_one_tun(&mut from_stack_rx, Duration::from_secs(3))
            .await
            .expect("J1 Strict pre-switch echo timeout");
        assert_eq!(src, strict_auto_addr);
        assert_eq!(dst, app_src_strict);
        assert_eq!(rbody, body);
    }
    proxy_strict.set_udp_mode(TEST_UDP_DROP35);
    let mut strict_fb = false;
    for seq in 6u32..=120 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:SD:"), 220);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_strict, strict_auto_addr, &body).unwrap())
            .await
            .unwrap();
        let _ = recv_one_tun(&mut from_stack_rx, Duration::from_millis(5)).await;
        if find_halo_pool_snap("HALO-J1-STRICT")
            .and_then(|p| {
                p["udpSessions"][0]["state"]
                    .as_str()
                    .map(|s| s == "fallback")
            })
            .unwrap_or(false)
        {
            strict_fb = true;
            break;
        }
    }
    assert!(
        strict_fb,
        "HALO-J1-STRICT must switch to Fallback under 35% drop"
    );
    // Send seq 200..=204 in Fallback (H2) -> Strict server MUST observe new port & drop (accepted == false)
    for seq in 200u32..=204 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:SFB:"), 120);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_strict, strict_auto_addr, &body).unwrap())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    // Recover back to Primary QUIC -> Strict server sees original first_peer again (accepted == true)!
    proxy_strict.set_udp_mode(TEST_UDP_PASS);
    tokio::time::sleep(Duration::from_millis(350)).await;
    let mut strict_rec = false;
    for seq in 300u32..=340 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:SREC:"), 220);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_strict, strict_auto_addr, &body).unwrap())
            .await
            .unwrap();
        let _ = recv_one_tun(&mut from_stack_rx, Duration::from_millis(25)).await;
        if find_halo_pool_snap("HALO-J1-STRICT")
            .and_then(|p| {
                p["udpSessions"][0]["state"]
                    .as_str()
                    .map(|s| s == "primary")
            })
            .unwrap_or(false)
        {
            strict_rec = true;
            break;
        }
    }
    assert!(strict_rec, "HALO-J1-STRICT must recover back to Primary");
    let body_after = make_udp_pkt("SEQ:0400:SP2:", 120);
    to_stack_tx
        .send(build_udp_ip_packet(app_src_strict, strict_auto_addr, &body_after).unwrap())
        .await
        .unwrap();
    let mut got_400 = false;
    let dl400 = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl400 {
        if let Some((src, dst, rbody)) =
            recv_one_tun(&mut from_stack_rx, Duration::from_millis(200)).await
        {
            assert_eq!(src, strict_auto_addr);
            assert_eq!(dst, app_src_strict);
            if rbody.starts_with(b"SEQ:0400:SP2:") {
                got_400 = true;
                break;
            }
        }
    }
    assert!(
        got_400,
        "Strict server must resume echoing once Primary QUIC recovers"
    );
    {
        let lg = strict_auto_log.lock();
        assert!(lg.iter().any(|&(s, _, ok)| s == 1 && ok));
        assert!(
            lg.iter().any(|&(s, _, ok)| (200..=204).contains(&s) && !ok),
            "J1 Layer 3: Strict-First-Source server must reject cross-carrier H2 egress port: {lg:?}"
        );
        assert!(lg.iter().any(|&(s, _, ok)| s == 400 && ok));
    }

    // Pinned carrier (udp-relay-mode: stream) on Strict-First-Source server -> 10/10 accepted from 1 port!
    let app_src_pin = SocketAddr::new(IpAddr::V4(client_ip), 44446);
    for seq in 1u32..=10 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:PIN:"), 120);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_pin, strict_pin_addr, &body).unwrap())
            .await
            .unwrap();
        let (src, dst, rbody) = recv_one_tun(&mut from_stack_rx, Duration::from_secs(3))
            .await
            .expect("J1 Pinned Strict echo timeout");
        assert_eq!(src, strict_pin_addr);
        assert_eq!(dst, app_src_pin);
        assert_eq!(rbody, body);
    }
    let pin_peers: HashSet<SocketAddr> = {
        let lg = strict_pin_log.lock();
        assert_eq!(lg.len(), 10);
        assert!(lg.iter().all(|&(_, _, ok)| ok));
        lg.iter().map(|&(_, p, _)| p).collect()
    };
    assert_eq!(
        pin_peers.len(),
        1,
        "J1 Layer 3: pinned udp-relay-mode: stream must preserve a single remote egress (ip, port)"
    );

    eprintln!(
        "[J1-E2E] Layer1(TUN FakeIP={fake_ip} late34={saw_late_34} fb5={}) Layer2(any_state={} strict_state={}) Layer3(any_ports={any_port_p1}->{any_port_fb}->{any_port_p2} pinned_unique_ports={})",
        fb_seqs_got.len(),
        find_halo_pool_snap("HALO-J1-ANY").unwrap()["udpSessions"][0]["state"],
        find_halo_pool_snap("HALO-J1-STRICT").unwrap()["udpSessions"][0]["state"],
        pin_peers.len(),
    );

    tun_sd.cancel();
    bg_sd.cancel();
    proxy_any.stop();
    proxy_strict.stop();
    h_srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_h2_v0190_idle_cancelled_and_dropped_probe_owner_takeover_and_recovery() {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::time::Instant;

    init_crypto_provider();
    let udp_echo = start_udp_echo_server().await;
    let target = TargetAddr::Ip(udp_echo);
    let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let p_srv = free_port();
    let h_srv = start_halo_single_listener(p_srv, &pw, "auto").await;
    let mut buf = [0u8; 2048];

    // ---- Sub-case 1: Idle probe owner stays alive & silent -> sibling takes over after 2s lease ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;
        let name = "halo-h2-v0190-idle";
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 250\nudp-handoff-drain-ms: 250\nudp-reprobe-ms: 300\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r1 = ob.dial_udp(&meta).await.unwrap().conn;
        let r2 = ob.dial_udp(&meta).await.unwrap().conn;
        for (tag, r) in [("I1W", &r1), ("I2W", &r2)] {
            r.send_to(tag.as_bytes(), &target).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), r.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], tag.as_bytes());
        }
        let s0 = find_halo_pool_snap(name).unwrap();
        let sess0 = s0["udpSessions"].as_array().unwrap();
        assert_eq!(sess0.len(), 2);
        assert_eq!(
            sess0[0]["quicConnId"], sess0[1]["quicConnId"],
            "r1 and r2 must share 1 QuicConn: {s0}"
        );

        // 35% drop -> both r1 and r2 in fallback
        drive_udp_to_fallback(&proxy, name, &r1, &target, "I1D").await;
        r2.send_to(&make_udp_pkt("I2-SW:", 120), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;
        let s_fb = find_halo_pool_snap(name).unwrap();
        assert_eq!(s_fb["udpSessions"][0]["state"], "fallback");
        assert_eq!(s_fb["udpSessions"][1]["state"], "fallback");

        // Link recovers; wait past cooldown & reprobe backoff
        proxy.set_udp_mode(TEST_UDP_PASS);
        tokio::time::sleep(Duration::from_millis(420)).await;

        // r1 sends 1 packet entering probing_primary, then stays alive and completely silent
        r1.send_to(&make_udp_pkt("I1-PROBE-1:", 220), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r1.recv_from(&mut buf)).await;
        let s_p1 = find_halo_pool_snap(name).unwrap();
        assert_eq!(s_p1["udpSessions"][0]["state"], "probing_primary");
        assert_eq!(s_p1["udpSessions"][0]["probeAttempts"], 1);

        // Monitor concurrent probing_primary count while r2 sends 100 packets spaced 35ms apart
        let stop_mon = Arc::new(AtomicBool::new(false));
        let max_concurrent_probers = Arc::new(AtomicU32::new(0));
        let (sm, mcp) = (stop_mon.clone(), max_concurrent_probers.clone());
        let mon = tokio::spawn(async move {
            while !sm.load(Ordering::Relaxed) {
                if let Some(s) = find_halo_pool_snap(name) {
                    if let Some(arr) = s["udpSessions"].as_array() {
                        let cnt = arr
                            .iter()
                            .filter(|x| x["state"] == "probing_primary")
                            .count() as u32;
                        mcp.fetch_max(cnt, Ordering::Relaxed);
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });

        for i in 0u32..100 {
            let t_step = Instant::now();
            let pkt = make_udp_pkt(&format!("I2-ACT:{i:03}:"), 220);
            r2.send_to(&pkt, &target).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(25), r2.recv_from(&mut buf)).await;
            let rem = Duration::from_millis(35).saturating_sub(t_step.elapsed());
            if !rem.is_zero() {
                tokio::time::sleep(rem).await;
            }
        }
        stop_mon.store(true, Ordering::Relaxed);
        let _ = mon.await;

        // (a) <= 1 concurrent probing_primary during the lease window
        assert!(
            max_concurrent_probers.load(Ordering::Relaxed) <= 1,
            "at most 1 concurrent probing_primary allowed on shared QuicConn"
        );

        let s_end = find_halo_pool_snap(name).unwrap();
        let arr_end = s_end["udpSessions"].as_array().unwrap();
        // (b) No stale probe owner left stuck in probing_primary(probeAttempts==1) + r1 expired
        assert!(
            arr_end
                .iter()
                .all(|s| s["state"] != "probing_primary" || s["probeAttempts"] != 1),
            "idle prober must not remain stuck in probing_primary: {s_end}"
        );
        let r1_trs = arr_end[0]["transitions"].as_array().unwrap();
        assert!(
            r1_trs.iter().any(|t| {
                t["from"] == "probing_primary"
                    && t["to"] == "fallback"
                    && t["reason"] == "probe-lease-expired"
            }),
            "r1 must record probing_primary -> fallback (probe-lease-expired): {s_end}"
        );
        // (c) Active sibling r2 fully recovered to primary
        assert_eq!(
            arr_end[1]["state"], "primary",
            "active sibling r2 must take over and recover primary: {s_end}"
        );

        // (d) Waking r1 afterwards promotes r1 cleanly via conn-recovered without disturbing r2
        for k in 0u32..3 {
            let tag = format!("I1-WAKE:{k}:");
            let pkt = make_udp_pkt(&tag, 140);
            r1.send_to(&pkt, &target).await.unwrap();
            let dl = Instant::now() + Duration::from_secs(2);
            let mut got = false;
            while Instant::now() < dl {
                let rem = dl.saturating_duration_since(Instant::now());
                let (n, _) = tokio::time::timeout(rem, r1.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                if buf[..n].starts_with(tag.as_bytes()) {
                    got = true;
                    break;
                }
            }
            assert!(got, "woken r1 missed packet {k}");
        }
        for k in 0u32..3 {
            let tag = format!("I2-STILL:{k}:");
            let pkt = make_udp_pkt(&tag, 140);
            r2.send_to(&pkt, &target).await.unwrap();
            let dl = Instant::now() + Duration::from_secs(2);
            let mut got = false;
            while Instant::now() < dl {
                let rem = dl.saturating_duration_since(Instant::now());
                let (n, _) = tokio::time::timeout(rem, r2.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                if buf[..n].starts_with(tag.as_bytes()) {
                    got = true;
                    break;
                }
            }
            assert!(got, "r2 disturbed after r1 wakeup on packet {k}");
        }
        let s_wake = find_halo_pool_snap(name).unwrap();
        let arr_wake = s_wake["udpSessions"].as_array().unwrap();
        assert_eq!(arr_wake[0]["state"], "primary");
        assert_eq!(arr_wake[1]["state"], "primary");
        assert!(
            arr_wake[0]["transitions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| {
                    t["from"] == "fallback"
                        && t["to"] == "primary"
                        && t["reason"] == "conn-recovered"
                }),
            "woken r1 must promote via conn-recovered: {s_wake}"
        );
        proxy.stop();
    }

    // ---- Sub-case 2: Dropped/closed prober immediate handover (<500ms) ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;
        let name = "halo-h2-v0190-drop";
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 250\nudp-handoff-drain-ms: 250\nudp-reprobe-ms: 300\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r1 = ob.dial_udp(&meta).await.unwrap().conn;
        let r2 = ob.dial_udp(&meta).await.unwrap().conn;
        for (tag, r) in [("D1W", &r1), ("D2W", &r2)] {
            r.send_to(tag.as_bytes(), &target).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), r.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], tag.as_bytes());
        }
        let s0 = find_halo_pool_snap(name).unwrap();
        let sess0 = s0["udpSessions"].as_array().unwrap();
        assert_eq!(sess0.len(), 2);
        assert_eq!(sess0[0]["quicConnId"], sess0[1]["quicConnId"]);

        drive_udp_to_fallback(&proxy, name, &r1, &target, "D1D").await;
        r2.send_to(&make_udp_pkt("D2-SW:", 120), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;
        proxy.set_udp_mode(TEST_UDP_PASS);
        tokio::time::sleep(Duration::from_millis(420)).await;

        // r1 enters probing_primary, then immediately drops!
        r1.send_to(&make_udp_pkt("D1-PROBE:", 220), &target)
            .await
            .unwrap();
        assert_eq!(
            find_halo_pool_snap(name).unwrap()["udpSessions"][0]["state"],
            "probing_primary"
        );
        let t_drop = Instant::now();
        drop(r1);

        // r2 must take over immediately (<< 500ms, never waiting 2s!) and recover primary
        let mut takeover_dt = None;
        let mut r2_primary = false;
        for i in 0u32..40 {
            let pkt = make_udp_pkt(&format!("D2-TAKE:{i:02}:"), 220);
            r2.send_to(&pkt, &target).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(25), r2.recv_from(&mut buf)).await;
            if let Some(s) = find_halo_pool_snap(name) {
                if let Some(st) = s["udpSessions"][0]["state"].as_str() {
                    if (st == "probing_primary" || st == "primary") && takeover_dt.is_none() {
                        takeover_dt = Some(t_drop.elapsed());
                    }
                    if st == "primary" {
                        r2_primary = true;
                        break;
                    }
                }
            }
        }
        let dt = takeover_dt.expect("r2 must take over probing after r1 drops");
        assert!(
            dt < Duration::from_millis(500),
            "dropped prober handover must happen immediately (<500ms), took {dt:?}"
        );
        assert!(
            r2_primary,
            "r2 must recover primary after taking over from dropped r1: {:?}",
            find_halo_pool_snap(name)
        );
        proxy.stop();
    }

    // ---- Sub-case 3: Un-paced zero-sleep coalesced bursts + quic-demoted expiry under 35% drop ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;
        let name = "halo-h2-v0190-burst";
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 250\nudp-handoff-drain-ms: 250\nudp-reprobe-ms: 300\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r1 = ob.dial_udp(&meta).await.unwrap().conn;
        let r2 = ob.dial_udp(&meta).await.unwrap().conn;
        for (tag, r) in [("B1W", &r1), ("B2W", &r2)] {
            r.send_to(tag.as_bytes(), &target).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), r.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], tag.as_bytes());
        }
        let s0 = find_halo_pool_snap(name).unwrap();
        let sess0 = s0["udpSessions"].as_array().unwrap();
        assert_eq!(sess0.len(), 2);
        assert_eq!(sess0[0]["quicConnId"], sess0[1]["quicConnId"]);

        // Drive r1 into fallback under 35% drop; r2 switches via quic-demoted
        drive_udp_to_fallback(&proxy, name, &r1, &target, "B1D").await;
        r2.send_to(&make_udp_pkt("B2-SW:", 120), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;
        let s_fb = find_halo_pool_snap(name).unwrap();
        assert_eq!(s_fb["udpSessions"][0]["state"], "fallback");
        assert_eq!(s_fb["udpSessions"][1]["state"], "fallback");

        // Drain echoes concurrently while blasting zero-sleep 220B bursts across cooldown expiry
        let drain_sd = CancellationToken::new();
        let spawn_drain = |r: Arc<dyn fletch::proxy::PacketRelay>, sd: CancellationToken| {
            tokio::spawn(async move {
                let mut b = [0u8; 2048];
                loop {
                    tokio::select! {
                        biased;
                        _ = sd.cancelled() => break,
                        res = r.recv_from(&mut b) => {
                            if res.is_err() {
                                break;
                            }
                        }
                    }
                }
            })
        };
        let d1 = spawn_drain(r1.clone(), drain_sd.clone());
        let d2 = spawn_drain(r2.clone(), drain_sd.clone());

        for round in 0u32..2 {
            // Wait past both auto-cooldown-ms (250ms, triggering needs_canary) and reprobe (300ms)
            tokio::time::sleep(Duration::from_millis(360)).await;
            let blast = |r: Arc<dyn fletch::proxy::PacketRelay>,
                         t: TargetAddr,
                         tag: &'static str| async move {
                for i in 0u32..72 {
                    let pkt = make_udp_pkt(&format!("{tag}:{round}:{i:03}:"), 220);
                    let _ = r.send_to(&pkt, &t).await;
                }
            };
            tokio::join!(
                blast(r1.clone(), target.clone(), "BR1"),
                blast(r2.clone(), target.clone(), "BR2"),
            );
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        for (tag, r) in [("B1-CHK:", &r1), ("B2-CHK:", &r2)] {
            let _ = r.send_to(&make_udp_pkt(tag, 220), &target).await;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        drain_sd.cancel();
        let _ = tokio::join!(d1, d2);

        let s_burst = find_halo_pool_snap(name).unwrap();
        let arr_b = s_burst["udpSessions"].as_array().unwrap();
        let total_probes: u64 = arr_b
            .iter()
            .map(|x| x["probeAttempts"].as_u64().unwrap_or(0))
            .sum();
        assert!(
            total_probes >= 1,
            "zero-sleep burst after cooldown expiry must attempt >=1 probe: {s_burst}"
        );
        for (idx, sess) in arr_b.iter().enumerate() {
            assert_ne!(
                sess["state"], "primary",
                "session {idx} must not falsely recover to primary under active TEST_UDP_DROP35: {s_burst}"
            );
        }
        let false_recoveries: usize = arr_b
            .iter()
            .flat_map(|x| x["transitions"].as_array().into_iter().flatten())
            .filter(|t| {
                matches!(
                    t["reason"].as_str(),
                    Some("probe-recovered" | "conn-recovered")
                )
            })
            .count();
        assert_eq!(
            false_recoveries, 0,
            "zero-sleep coalesced bursts under TEST_UDP_DROP35 must produce 0 probe-recovered/conn-recovered transitions: {s_burst}"
        );
        proxy.stop();
    }

    h_srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_h2_v0190_delta_weak_upgrade_last_arc_drop_barrier_and_no_poll_recovery() {
    use std::time::Instant;

    init_crypto_provider();
    let udp_echo = start_udp_echo_server().await;
    let target = TargetAddr::Ip(udp_echo);
    let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let p_srv = free_port();
    let h_srv = start_halo_single_listener(p_srv, &pw, "auto").await;
    let mut buf = [0u8; 2048];

    // ---- Part 1a: Concurrent unexpired-lease owner drop vs sibling send_to (no deadlock) ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;
        let name = "halo-h2-v0190-bar-unexp";
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 250\nudp-handoff-drain-ms: 250\nudp-reprobe-ms: 300\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r1 = ob.dial_udp(&meta).await.unwrap().conn;
        let r2 = ob.dial_udp(&meta).await.unwrap().conn;
        for (tag, r) in [("BU1W", &r1), ("BU2W", &r2)] {
            r.send_to(tag.as_bytes(), &target).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), r.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], tag.as_bytes());
        }
        let s0 = find_halo_pool_snap(name).unwrap();
        let sess0 = s0["udpSessions"].as_array().unwrap();
        assert_eq!(sess0.len(), 2);
        assert_eq!(sess0[0]["quicConnId"], sess0[1]["quicConnId"]);

        drive_udp_to_fallback(&proxy, name, &r1, &target, "BU1D").await;
        r2.send_to(&make_udp_pkt("BU2-SW:", 120), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;
        proxy.set_udp_mode(TEST_UDP_PASS);
        tokio::time::sleep(Duration::from_millis(420)).await;

        r1.send_to(&make_udp_pkt("BU1-P:", 220), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r1.recv_from(&mut buf)).await;
        assert_eq!(
            find_halo_pool_snap(name).unwrap()["udpSessions"][0]["state"],
            "probing_primary"
        );

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let (b1, b2, r2_c, t_c) = (barrier.clone(), barrier, r2.clone(), target.clone());
        let t_drop = tokio::spawn(async move {
            b1.wait().await;
            drop(r1);
        });
        let t_r2 = tokio::spawn(async move {
            b2.wait().await;
            r2_c.send_to(&make_udp_pkt("BU2-HIT:", 220), &t_c).await
        });
        let (res_drop, res_r2) =
            tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(t_drop, t_r2) })
                .await
                .expect("concurrent drop(r1) + r2.send_to must never deadlock");
        res_drop.unwrap();
        res_r2.unwrap().unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;

        // After r1 dropped, r2 takes over probing immediately on its next send (if not already)
        r2.send_to(&make_udp_pkt("BU2-NEXT:", 220), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;
        let s_next = find_halo_pool_snap(name).unwrap();
        let arr_next = s_next["udpSessions"].as_array().unwrap();
        assert_eq!(arr_next.len(), 1, "dropped r1 must be pruned: {s_next}");
        assert!(
            matches!(
                arr_next[0]["state"].as_str(),
                Some("probing_primary" | "primary")
            ),
            "r2 must immediately enter probing_primary after r1 drop: {s_next}"
        );

        let mut r2_primary = arr_next[0]["state"] == "primary";
        for i in 0u32..40 {
            if r2_primary {
                break;
            }
            let pkt = make_udp_pkt(&format!("BU2-REC:{i:02}:"), 220);
            r2.send_to(&pkt, &target).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(25), r2.recv_from(&mut buf)).await;
            if find_halo_pool_snap(name)
                .and_then(|s| {
                    s["udpSessions"][0]["state"]
                        .as_str()
                        .map(|v| v == "primary")
                })
                .unwrap_or(false)
            {
                r2_primary = true;
                break;
            }
        }
        assert!(
            r2_primary,
            "r2 must recover primary after unexpired-lease concurrent drop: {:?}",
            find_halo_pool_snap(name)
        );
        proxy.stop();
    }

    // ---- Part 1b: Pure read-only telemetry proof + expired-lease takeover & drop ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;
        let name = "halo-h2-v0190-bar-exp";
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 250\nudp-handoff-drain-ms: 250\nudp-reprobe-ms: 300\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r1 = ob.dial_udp(&meta).await.unwrap().conn;
        let r2 = ob.dial_udp(&meta).await.unwrap().conn;
        for (tag, r) in [("BE1W", &r1), ("BE2W", &r2)] {
            r.send_to(tag.as_bytes(), &target).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), r.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], tag.as_bytes());
        }
        let s0 = find_halo_pool_snap(name).unwrap();
        let sess0 = s0["udpSessions"].as_array().unwrap();
        assert_eq!(sess0.len(), 2);
        assert_eq!(sess0[0]["quicConnId"], sess0[1]["quicConnId"]);

        drive_udp_to_fallback(&proxy, name, &r1, &target, "BE1D").await;
        r2.send_to(&make_udp_pkt("BE2-SW:", 120), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;
        proxy.set_udp_mode(TEST_UDP_PASS);
        tokio::time::sleep(Duration::from_millis(420)).await;

        // r1 enters probing_primary; sleep 2,100ms past UDP_REPROBE_WINDOW_MS
        r1.send_to(&make_udp_pkt("BE1-P:", 220), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r1.recv_from(&mut buf)).await;
        tokio::time::sleep(Duration::from_millis(2_100)).await;

        // Read-only telemetry proof: polling telemetry MUST NOT mutate or expire r1's probing_primary state!
        let s_ro = find_halo_pool_snap(name).unwrap();
        assert_eq!(
            s_ro["udpSessions"][0]["state"], "probing_primary",
            "read-only telemetry snapshot must NOT mutate/expire r1's probing state: {s_ro}"
        );

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let (b1, b2, r2_c, t_c) = (barrier.clone(), barrier, r2.clone(), target.clone());
        let t_drop = tokio::spawn(async move {
            b1.wait().await;
            drop(r1);
        });
        let t_r2 = tokio::spawn(async move {
            b2.wait().await;
            r2_c.send_to(&make_udp_pkt("BE2-TAKE:", 220), &t_c).await
        });
        let (res_drop, res_r2) =
            tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(t_drop, t_r2) })
                .await
                .expect("concurrent expired-lease takeover + drop(r1) must never deadlock");
        res_drop.unwrap();
        res_r2.unwrap().unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;

        let s_take = find_halo_pool_snap(name).unwrap();
        let arr_take = s_take["udpSessions"].as_array().unwrap();
        assert_eq!(arr_take.len(), 1, "dropped r1 must be pruned: {s_take}");
        assert_eq!(
            arr_take[0]["state"], "probing_primary",
            "r2 must claim probing_primary on expired takeover: {s_take}"
        );
        assert_eq!(arr_take[0]["probeAttempts"], 1);

        let mut r2_primary = false;
        for i in 0u32..40 {
            let pkt = make_udp_pkt(&format!("BE2-REC:{i:02}:"), 220);
            r2.send_to(&pkt, &target).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(25), r2.recv_from(&mut buf)).await;
            if find_halo_pool_snap(name)
                .and_then(|s| {
                    s["udpSessions"][0]["state"]
                        .as_str()
                        .map(|v| v == "primary")
                })
                .unwrap_or(false)
            {
                r2_primary = true;
                break;
            }
        }
        let s_done = find_halo_pool_snap(name).unwrap();
        assert!(
            r2_primary,
            "r2 must complete recovery to primary after expired takeover: {s_done}"
        );
        assert_eq!(
            s_done["udpSessions"][0]["probeAttempts"], 1,
            "r1's old token must not release r2's new lease (would force re-probe): {s_done}"
        );
        let r2_exp_cnt = s_done["udpSessions"][0]["transitions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| t["reason"] == "probe-lease-expired")
            .count();
        assert_eq!(
            r2_exp_cnt, 0,
            "r2 must have 0 probe-lease-expired transitions after r1's old token drops: {s_done}"
        );
        proxy.stop();
    }

    // ---- Part 2: Zero-telemetry-polling sibling recovery proof ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;
        let name = "halo-h2-v0190-nopoll";
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 250\nudp-handoff-drain-ms: 250\nudp-reprobe-ms: 300\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r1 = ob.dial_udp(&meta).await.unwrap().conn;
        let r2 = ob.dial_udp(&meta).await.unwrap().conn;
        for (tag, r) in [("NP1W", &r1), ("NP2W", &r2)] {
            r.send_to(tag.as_bytes(), &target).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), r.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], tag.as_bytes());
        }
        let s0 = find_halo_pool_snap(name).unwrap();
        let sess0 = s0["udpSessions"].as_array().unwrap();
        assert_eq!(sess0.len(), 2);
        assert_eq!(sess0[0]["quicConnId"], sess0[1]["quicConnId"]);

        drive_udp_to_fallback(&proxy, name, &r1, &target, "NP1D").await;
        r2.send_to(&make_udp_pkt("NP2-SW:", 120), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;
        let s_fb = find_halo_pool_snap(name).unwrap();
        assert_eq!(s_fb["udpSessions"][0]["state"], "fallback");
        assert_eq!(s_fb["udpSessions"][1]["state"], "fallback");

        proxy.set_udp_mode(TEST_UDP_PASS);
        tokio::time::sleep(Duration::from_millis(420)).await;

        // ZERO find_halo_pool_snap / pools_json() calls from here until after r2's 100-packet loop
        let t_probe_start = Instant::now();
        r1.send_to(&make_udp_pkt("NP1-PROBE:", 220), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r1.recv_from(&mut buf)).await;

        for i in 0u32..100 {
            let t_step = Instant::now();
            let pkt = make_udp_pkt(&format!("NP2-ACT:{i:03}:"), 220);
            r2.send_to(&pkt, &target).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(25), r2.recv_from(&mut buf)).await;
            let rem = Duration::from_millis(35).saturating_sub(t_step.elapsed());
            if !rem.is_zero() {
                tokio::time::sleep(rem).await;
            }
        }

        let snap_elapsed_ms = t_probe_start.elapsed().as_millis() as u64;
        let s_end = find_halo_pool_snap(name).unwrap();
        let arr_end = s_end["udpSessions"].as_array().unwrap();
        assert_eq!(arr_end.len(), 2);
        assert_eq!(
            arr_end[0]["state"], "fallback",
            "idle r1 must already be fallback (expired by business-path send_to): {s_end}"
        );
        assert_eq!(
            arr_end[1]["state"], "primary",
            "active r2 must recover primary with zero telemetry polling: {s_end}"
        );

        let r1_trs = arr_end[0]["transitions"].as_array().unwrap();
        let r2_trs = arr_end[1]["transitions"].as_array().unwrap();
        let r1_probe_ts = r1_trs
            .iter()
            .rev()
            .find(|t| {
                t["from"] == "fallback"
                    && t["to"] == "probing_primary"
                    && t["reason"] == "reprobe-timer"
            })
            .and_then(|t| t["tsMs"].as_u64())
            .expect("r1 must record fallback -> probing_primary (reprobe-timer)");
        let r1_expire_ts = r1_trs
            .iter()
            .rev()
            .find(|t| {
                t["from"] == "probing_primary"
                    && t["to"] == "fallback"
                    && t["reason"] == "probe-lease-expired"
            })
            .and_then(|t| t["tsMs"].as_u64())
            .expect("r1 must record probing_primary -> fallback (probe-lease-expired)");
        let r2_reprobe_ts = r2_trs
            .iter()
            .rev()
            .find(|t| {
                t["from"] == "fallback"
                    && t["to"] == "probing_primary"
                    && t["reason"] == "reprobe-timer"
            })
            .and_then(|t| t["tsMs"].as_u64())
            .expect("r2 must record fallback -> probing_primary (reprobe-timer)");

        assert!(
            r1_expire_ts.abs_diff(r2_reprobe_ts) <= 50,
            "r1 probe-lease-expired tsMs ({r1_expire_ts}) must match r2 reprobe-timer tsMs ({r2_reprobe_ts}): {s_end}"
        );
        let expire_age_before_snap_ms =
            snap_elapsed_ms.saturating_sub(r1_expire_ts.saturating_sub(r1_probe_ts));
        assert!(
            expire_age_before_snap_ms >= 800,
            "r1 lease expiry must occur >=800ms before post-loop snapshot (age={expire_age_before_snap_ms}ms, snap_elapsed={snap_elapsed_ms}ms): {s_end}"
        );
        proxy.stop();
    }

    h_srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quality_v0190_halo_telemetry_readonly_and_concurrency_safety() {
    use fletch::transport::halo::HaloTelemetry;
    use std::sync::atomic::{AtomicBool, Ordering};

    init_crypto_provider();
    let udp_echo = start_udp_echo_server().await;
    let target = TargetAddr::Ip(udp_echo);
    let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let p_srv = free_port();
    let h_srv = start_halo_single_listener(p_srv, &pw, "auto").await;

    let stop = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for _ in 0..4 {
        let st = stop.clone();
        readers.push(tokio::spawn(async move {
            let mut iters = 0u64;
            while !st.load(Ordering::Relaxed) {
                let _ = HaloTelemetry::global().pools_json();
                let _ = HaloTelemetry::global().sessions_json();
                iters += 1;
                if iters.is_multiple_of(32) {
                    tokio::task::yield_now().await;
                }
            }
            iters
        }));
    }

    let mut buf = [0u8; 512];
    for i in 0u32..30 {
        let name = format!("halo-tel-conc-{i}");
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {p_srv}\npassword: \"{pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let r = ob.dial_udp(&meta).await.unwrap().conn;
        r.send_to(b"TEL-PING", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), r.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"TEL-PING");
        drop(r);
        drop(ob);
    }

    stop.store(true, Ordering::Release);
    for t in readers {
        let iters = tokio::time::timeout(Duration::from_secs(3), t)
            .await
            .expect("telemetry reader task must never deadlock")
            .unwrap();
        assert!(iters > 0);
    }
    h_srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quality_v0190_quic_idle_close_on_drop_and_egress_change() {
    use fletch::transport::h2::encode_h3_response_headers;

    init_crypto_provider();
    let dummy_h = ServerTestHarness::start("mode: direct\n").await;
    let target = TargetAddr::Domain("example.com".into(), 443);
    let meta = Metadata::from_target(Network::Tcp, "Test", None, target);

    // ---- (1) Hysteria2: OwnedQuicBiStream keeps conn alive; drop & egress bump close promptly (<1s) ----
    {
        let port = free_port();
        let q_ep = build_mock_halo_quic_endpoint(port);
        let (conn_closed_tx, mut conn_closed_rx) = tokio::sync::mpsc::unbounded_channel::<u32>();
        let ep_srv = q_ep.clone();
        let bg_sd = CancellationToken::new();
        let sd_srv = bg_sd.clone();
        tokio::spawn(async move {
            let mut cid = 0u32;
            loop {
                let inc = tokio::select! {
                    _ = sd_srv.cancelled() => break,
                    r = ep_srv.accept() => match r {
                        Some(i) => i,
                        None => break,
                    }
                };
                cid += 1;
                let my_id = cid;
                let tx = conn_closed_tx.clone();
                tokio::spawn(async move {
                    let Ok(conn) = inc.await else { return };
                    let c_auth = conn.clone();
                    tokio::spawn(async move {
                        let mut first = true;
                        while let Ok((mut send, mut recv)) = c_auth.accept_bi().await {
                            if first {
                                first = false;
                                let mut tmp = [0u8; 1024];
                                let _ = recv.read(&mut tmp).await;
                                let resp = encode_h3_response_headers(
                                    "233",
                                    &[("hysteria-udp", "true"), ("hysteria-cc-rx", "0")],
                                );
                                let _ = send.write_all(&resp).await;
                                let _ = send.finish();
                            } else {
                                tokio::spawn(async move {
                                    let mut hdr = [0u8; 256];
                                    let _ = recv.read(&mut hdr).await;
                                    // Hy2 TCP OK response: status=0, msg_len=0, pad_len=0
                                    let _ = send.write_all(&[0u8, 0u8, 0u8]).await;
                                    let mut b = [0u8; 256];
                                    while let Ok(Some(n)) = recv.read(&mut b).await {
                                        if send.write_all(&b[..n]).await.is_err() {
                                            break;
                                        }
                                    }
                                });
                            }
                        }
                    });
                    conn.closed().await;
                    let _ = tx.send(my_id);
                });
            }
        });

        // (1a) In-flight stream keeps QUIC conn alive after outbound drop, then closes in <1s on stream drop
        let ob1 = dummy_h.outbound(&format!(
            "name: hy2-q01-drop\ntype: hysteria2\nserver: 127.0.0.1\nport: {port}\npassword: \"secret\"\nsni: localhost\nskip-cert-verify: true\n"
        ));
        let mut s1 = ob1.dial_tcp(&meta).await.unwrap().stream;
        s1.write_all(b"HY2-ALIVE-1").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), s1.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"HY2-ALIVE-1");
        drop(ob1);
        // Connection MUST remain alive while s1 is open
        s1.write_all(b"HY2-ALIVE-2").await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), s1.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"HY2-ALIVE-2");
        drop(s1);
        let closed_1 = tokio::time::timeout(Duration::from_secs(1), conn_closed_rx.recv())
            .await
            .expect(
                "Hysteria2 idle QUIC conn must close promptly (<1s) after stream & outbound drop",
            )
            .unwrap();
        assert_eq!(closed_1, 1);

        // (1b) bump_egress_generation() closes stale pooled conn promptly (<1s) on next dial
        let ob2 = dummy_h.outbound(&format!(
            "name: hy2-q01-egress\ntype: hysteria2\nserver: 127.0.0.1\nport: {port}\npassword: \"secret\"\nsni: localhost\nskip-cert-verify: true\n"
        ));
        let s2 = ob2.dial_tcp(&meta).await.unwrap().stream;
        drop(s2);
        fletch::dns::bump_egress_generation();
        let s3 = ob2.dial_tcp(&meta).await.unwrap().stream;
        let closed_2 = tokio::time::timeout(Duration::from_secs(1), conn_closed_rx.recv())
            .await
            .expect("stale Hysteria2 QUIC conn must close promptly (<1s) on egress generation swap")
            .unwrap();
        assert_eq!(closed_2, 2);
        drop(s3);
        drop(ob2);
        let closed_3 = tokio::time::timeout(Duration::from_secs(1), conn_closed_rx.recv())
            .await
            .expect("replacement Hysteria2 QUIC conn must close promptly (<1s) on drop")
            .unwrap();
        assert_eq!(closed_3, 3);

        bg_sd.cancel();
        q_ep.close(0u32.into(), b"done");
    }

    // ---- (2) Halo QUIC: PriorityQuicBiStream._owner + HaloOutbound drop closes conn promptly (<1s) ----
    {
        let port = free_port();
        let pw = generate_keygen_output(KeygenCommand::Halo)
            .trim()
            .to_string();
        let q_ep = build_mock_halo_quic_endpoint(port);
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
        let ep_srv = q_ep.clone();
        let pw_srv = pw.clone();
        tokio::spawn(async move {
            let Some(inc) = ep_srv.accept().await else {
                return;
            };
            let Ok(conn) = inc.await else { return };
            let c_auth = conn.clone();
            let prof_srv = fletch::transport::halo::HaloProfile::from_master_key(
                &fletch::transport::halo::derive_master_key(&pw_srv),
            );
            tokio::spawn(async move {
                while let Ok((mut send, mut recv)) = c_auth.accept_bi().await {
                    let prof = prof_srv.clone();
                    tokio::spawn(async move {
                        use bytes::BytesMut;
                        use fletch::common::stream::PrefixedStream;
                        use fletch::transport::h2::read_h3_headers_map;
                        use fletch::transport::halo::{
                            read_initial_frame, HaloOuter, HaloStream, FAST_STREAM_MAGIC,
                            FRAME_FIN, FRAME_OPEN_TCP,
                        };
                        let mut pre = BytesMut::with_capacity(512);
                        if recv.read_buf(&mut pre).await.unwrap_or(0) == 0 {
                            return;
                        }
                        if pre[0] == FAST_STREAM_MAGIC {
                            let _ = send.write_all(b"HALO-OK").await;
                            let mut b = [0u8; 512];
                            while let Ok(Some(k)) = recv.read(&mut b).await {
                                if send.write_all(&b[..k]).await.is_err() {
                                    break;
                                }
                            }
                            return;
                        }
                        let mut pr = PrefixedStream::new(pre.to_vec(), recv);
                        if read_h3_headers_map(&mut pr, "mock-halo").await.is_err() {
                            return;
                        }
                        let resp = encode_h3_response_headers("200", &[("accept-ranges", "bytes")]);
                        if send.write_all(&resp).await.is_err() {
                            return;
                        }
                        let (rem, recv) = pr.into_parts();
                        let mut bi = tokio::io::join(recv, send);
                        let mut rx_buf = BytesMut::from(&rem[..]);
                        let Ok((_fl, ft, sid, body)) =
                            read_initial_frame(&mut bi, &mut rx_buf).await
                        else {
                            return;
                        };
                        if ft == FRAME_FIN {
                            let _ = bi.shutdown().await;
                            return;
                        }
                        if ft == FRAME_OPEN_TCP && body.len() >= 2 {
                            let Ok((_, alen)) = TargetAddr::parse_socks5_slice(&body[1..]) else {
                                return;
                            };
                            let mut hs = HaloStream::new_server(
                                HaloOuter::Boxed(Box::new(bi)),
                                sid,
                                prof,
                                rx_buf,
                                body[1 + alen..].to_vec(),
                                false,
                            );
                            let mut b = [0u8; 512];
                            let Ok(n) = hs.read(&mut b).await else {
                                return;
                            };
                            if n > 0 {
                                let _ = hs.write_all(b"HALO-OK").await;
                                let _ = hs.flush().await;
                            }
                            while let Ok(k) = hs.read(&mut b).await {
                                if k == 0
                                    || hs.write_all(&b[..k]).await.is_err()
                                    || hs.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                        }
                    });
                }
            });
            conn.closed().await;
            let _ = closed_tx.send(());
        });

        let ob = dummy_h.outbound(&format!(
            "name: halo-q01-drop\ntype: halo\nserver: 127.0.0.1\nport: {port}\npassword: \"{pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\n"
        ));
        let mut s = ob.dial_tcp(&meta).await.unwrap().stream;
        s.write_all(b"PING").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"HALO-OK");
        drop(ob);
        // Active PriorityQuicBiStream._owner keeps conn alive after HaloOutbound drop
        s.write_all(b"STILL-UP").await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"STILL-UP");
        drop(s);
        tokio::time::timeout(Duration::from_secs(1), closed_rx)
            .await
            .expect("Halo QUIC conn must close promptly (<1s) after last stream & outbound drop")
            .unwrap();
        q_ep.close(0u32.into(), b"done");
    }

    dummy_h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quality_v0190_halo_udp_fallback_aid_multi_target_fidelity() {
    use tokio::net::UdpSocket;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let p_srv = free_port();
    let h_srv = start_halo_single_listener(p_srv, &pw, "auto").await;

    // Overflow Target A delays echo by 50ms so Target B is sent BEFORE Target A's reply returns!
    let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr_a = sock_a.local_addr().unwrap();
    {
        let (s, sd) = (sock_a.clone(), bg_sd.clone());
        tokio::spawn(async move {
            let mut b = [0u8; 2048];
            loop {
                let (n, peer) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = s.recv_from(&mut b) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let data = b[..n].to_vec();
                let s2 = s.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let _ = s2.send_to(&data, peer).await;
                });
            }
        });
    }
    let addr_b = start_udp_echo_server().await;
    let ta = TargetAddr::Ip(addr_a);
    let tb = TargetAddr::Ip(addr_b);
    let meta = Metadata::from_target(Network::Udp, "Test", None, ta.clone());

    // ---- (1) Stream UDP: fill 255 dedicated AIDs, then overflow A & B share aid == 1 ----
    {
        let ob = h_srv.outbound(&format!(
            "name: halo-h05-stream\ntype: halo\nserver: 127.0.0.1\nport: {p_srv}\npassword: \"{pw}\"\nnetwork: h2\nudp-relay-mode: stream\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        for port in 19_000u16..19_255u16 {
            let dummy = TargetAddr::Ip(([127, 0, 0, 1], port).into());
            relay.send_to(b"FILL", &dummy).await.unwrap();
        }
        relay.send_to(b"OVF-STREAM-A", &ta).await.unwrap();
        relay.send_to(b"OVF-STREAM-B", &tb).await.unwrap();
        let mut got_a = false;
        let mut got_b = false;
        let mut buf = [0u8; 512];
        for _ in 0..2 {
            let (n, src) = tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut buf))
                .await
                .expect("stream overflow reply timeout")
                .unwrap();
            match &buf[..n] {
                b"OVF-STREAM-A" => {
                    assert_eq!(
                        src, ta,
                        "stream aid==1 must preserve exact src for target A"
                    );
                    got_a = true;
                }
                b"OVF-STREAM-B" => {
                    assert_eq!(
                        src, tb,
                        "stream aid==1 must preserve exact src for target B"
                    );
                    got_b = true;
                }
                other => panic!("unexpected stream overflow payload: {other:?}"),
            }
        }
        assert!(got_a && got_b);
    }

    // ---- (2) QUIC UDP: fill 128 dedicated AIDs, then overflow A (delayed 50ms) & B share fallback_aid ----
    {
        let ob = h_srv.outbound(&format!(
            "name: halo-h05-quic\ntype: halo\nserver: 127.0.0.1\nport: {p_srv}\npassword: \"{pw}\"\nnetwork: quic\nudp-relay-mode: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        for port in 19_300u16..19_428u16 {
            let dummy = TargetAddr::Ip(([127, 0, 0, 1], port).into());
            relay.send_to(b"FILL", &dummy).await.unwrap();
        }
        relay.send_to(b"OVF-QUIC-A", &ta).await.unwrap();
        relay.send_to(b"OVF-QUIC-B", &tb).await.unwrap();
        let mut got_a = false;
        let mut got_b = false;
        let mut buf = [0u8; 512];
        for _ in 0..2 {
            let (n, src) = tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut buf))
                .await
                .expect("QUIC overflow reply timeout")
                .unwrap();
            match &buf[..n] {
                b"OVF-QUIC-A" => {
                    assert_eq!(
                        src, ta,
                        "QUIC fallback_aid must preserve exact src for target A"
                    );
                    got_a = true;
                }
                b"OVF-QUIC-B" => {
                    assert_eq!(
                        src, tb,
                        "QUIC fallback_aid must preserve exact src for target B"
                    );
                    got_b = true;
                }
                other => panic!("unexpected QUIC overflow payload: {other:?}"),
            }
        }
        assert!(got_a && got_b);
    }

    bg_sd.cancel();
    h_srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quality_v0190_halo_1000_cycle_degrade_recover_stress() {
    use fletch::transport::{
        h2::encode_h3_response_headers,
        halo::{decode_halo_quic_dgram, encode_halo_quic_dgrams, HaloTelemetry},
    };
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();
    let udp_echo = start_udp_echo_server().await;
    let target = TargetAddr::Ip(udp_echo);
    let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();

    // Real Halo H2 listener for fallback + deterministic mock Halo QUIC server for exact PID bursts
    let p_h2 = free_port();
    let p_q = free_port();
    let h_h2 = start_halo_single_listener(p_h2, &pw, "h2").await;
    let q_ep = build_mock_halo_quic_endpoint(p_q);
    {
        let (ep_srv, sd_srv) = (q_ep.clone(), bg_sd.clone());
        tokio::spawn(async move {
            let inc = tokio::select! {
                _ = sd_srv.cancelled() => return,
                r = ep_srv.accept() => match r {
                    Some(i) => i,
                    None => return,
                }
            };
            let Ok(conn) = inc.await else { return };
            let c_auth = conn.clone();
            tokio::spawn(async move {
                if let Ok((mut send, mut recv)) = c_auth.accept_bi().await {
                    let mut tmp = [0u8; 1024];
                    let _ = recv.read(&mut tmp).await;
                    let resp = encode_h3_response_headers("200", &[]);
                    let _ = send.write_all(&resp).await;
                    let _ = send.finish();
                }
            });
            let mut srv_pid = 1u16;
            loop {
                let raw = tokio::select! {
                    _ = sd_srv.cancelled() => break,
                    r = conn.read_datagram() => match r {
                        Ok(d) => d,
                        Err(_) => break,
                    }
                };
                let Some((aid, _pid, _fid, _fc, _opt_addr, payload)) = decode_halo_quic_dgram(&raw)
                else {
                    continue;
                };
                if let Some(rest) = payload.strip_prefix(b"DROP:") {
                    // 20 packets advancing +2 per packet (50% PID loss across >=2 eval windows)
                    for idx in 0u16..20 {
                        srv_pid = srv_pid.wrapping_add(2);
                        let body = if idx == 19 {
                            [b"DROP-DONE:".as_slice(), rest].concat()
                        } else {
                            b"D".to_vec()
                        };
                        if let Ok(pkts) = encode_halo_quic_dgrams(&body, aid, srv_pid, None, 1200) {
                            for p in pkts {
                                let _ = conn.send_datagram(p);
                            }
                        }
                    }
                } else if let Some(rest) = payload.strip_prefix(b"CLEAN:") {
                    // 21 consecutive clean PIDs (0% loss -> immediate udp_recovered_seq update)
                    for idx in 0u16..21 {
                        srv_pid = srv_pid.wrapping_add(1);
                        let body = if idx == 20 {
                            [b"CLEAN-DONE:".as_slice(), rest].concat()
                        } else {
                            b"C".to_vec()
                        };
                        if let Ok(pkts) = encode_halo_quic_dgrams(&body, aid, srv_pid, None, 1200) {
                            for p in pkts {
                                let _ = conn.send_datagram(p);
                            }
                        }
                    }
                } else {
                    srv_pid = srv_pid.wrapping_add(1);
                    if let Ok(pkts) = encode_halo_quic_dgrams(payload, aid, srv_pid, None, 1200) {
                        for p in pkts {
                            let _ = conn.send_datagram(p);
                        }
                    }
                }
            }
        });
    }

    let proxy = SplitHaloFaultProxy::start(p_q, p_h2).await;
    let name = "halo-stress-1000";
    let ob = h_h2.outbound(&format!(
        "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 1\nudp-handoff-drain-ms: 1\nudp-reprobe-ms: 1\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
        proxy.port
    ));
    let relay = ob.dial_udp(&meta).await.unwrap().conn;
    let mut buf = [0u8; 2048];
    let recv_until_prefix = |relay: Arc<dyn fletch::proxy::PacketRelay>,
                             prefix: Vec<u8>,
                             mut buf: Vec<u8>| async move {
        let dl = Instant::now() + Duration::from_secs(3);
        while Instant::now() < dl {
            let rem = dl.saturating_duration_since(Instant::now());
            let (n, _) = tokio::time::timeout(rem, relay.recv_from(&mut buf))
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "timed out waiting for {:?}",
                        String::from_utf8_lossy(&prefix)
                    )
                })
                .unwrap();
            if buf[..n].starts_with(&prefix) {
                return buf;
            }
        }
        panic!(
            "did not receive expected prefix {:?}",
            String::from_utf8_lossy(&prefix)
        );
    };

    // Warm primary
    relay.send_to(b"WARM:0", &target).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"WARM:0");

    let base_sessions = HaloTelemetry::global()
        .udp_sessions_active
        .load(Ordering::Relaxed);
    let mut rbuf = vec![0u8; 2048];
    let t0 = Instant::now();

    for cyc in 1u64..=1_000 {
        // 1. Trigger deterministic 50% PID loss burst -> primary demoted
        relay
            .send_to(format!("DROP:{cyc}").as_bytes(), &target)
            .await
            .unwrap();
        rbuf =
            recv_until_prefix(relay.clone(), format!("DROP-DONE:{cyc}").into_bytes(), rbuf).await;

        // 2. Send fallback packet -> Primary -> Fallback (H2 stream UDP)
        let fb_tag = format!("FB:{cyc}");
        relay.send_to(fb_tag.as_bytes(), &target).await.unwrap();
        rbuf = recv_until_prefix(relay.clone(), fb_tag.into_bytes(), rbuf).await;

        // 3. Advance monotonic clock >= 2ms past auto-cooldown-ms(1) & udp-reprobe-ms(1)
        let wait_t0 = Instant::now();
        while wait_t0.elapsed() < Duration::from_millis(2) {
            tokio::task::yield_now().await;
        }

        // 4. Send CLEAN trigger -> Fallback -> ProbingPrimary -> 21 clean PIDs -> recovered
        relay
            .send_to(format!("CLEAN:{cyc}").as_bytes(), &target)
            .await
            .unwrap();
        rbuf = recv_until_prefix(
            relay.clone(),
            format!("CLEAN-DONE:{cyc}").into_bytes(),
            rbuf,
        )
        .await;

        // 5. Promote ProbingPrimary -> Primary & verify QUIC primary echo
        let prom_tag = format!("PROM:{cyc}");
        relay.send_to(prom_tag.as_bytes(), &target).await.unwrap();
        rbuf = recv_until_prefix(relay.clone(), prom_tag.into_bytes(), rbuf).await;

        if cyc.is_multiple_of(100) || cyc == 1_000 {
            let snap = find_halo_pool_snap(name).unwrap();
            let sess = &snap["udpSessions"][0];
            assert_eq!(
                sess["state"], "primary",
                "cycle {cyc} must finish in primary: {snap}"
            );
            assert_eq!(
                snap["quicHealthState"], "healthy",
                "cycle {cyc} must promote quicHealthState to healthy: {snap}"
            );
            assert_eq!(
                sess["probeAttempts"], cyc,
                "cycle {cyc} probeAttempts mismatch: {snap}"
            );
            assert_eq!(
                sess["hasActiveFallback"], false,
                "cycle {cyc} must not leak active fallback: {snap}"
            );
            let cur_sessions = HaloTelemetry::global()
                .udp_sessions_active
                .load(Ordering::Relaxed);
            assert!(
                cur_sessions <= base_sessions + 2,
                "cycle {cyc} leaked UDP sessions (cur={cur_sessions}, base={base_sessions})"
            );
        }
    }

    let elapsed = t0.elapsed();
    let final_snap = find_halo_pool_snap(name).unwrap();
    assert_eq!(final_snap["udpSessions"][0]["probeAttempts"], 1_000);
    assert_eq!(final_snap["udpSessions"][0]["state"], "primary");
    assert_eq!(final_snap["quicHealthState"], "healthy");
    eprintln!("[STRESS-1000] completed 1000 full Halo degrade->fallback->reprobe->recover cycles in {elapsed:?}");

    drop(relay);
    drop(ob);
    bg_sd.cancel();
    proxy.stop();
    q_ep.close(0u32.into(), b"done");
    h_h2.shutdown().await;
}

#[tokio::test]
async fn halo_v2_key_hint_and_h2_auth_cache() {
    use base64::{engine::general_purpose as b64, Engine};
    use fletch::transport::h2::h2_client_handshake;
    use fletch::transport::halo::{
        derive_0rtt_bind_key, derive_key_hint, derive_master_key, encode_0rtt_auth_token_at,
        encode_0rtt_auth_token_v2_at, encode_auth_token_at, encode_auth_token_v2_at,
        encode_bearer_token_stack, encode_bearer_token_v2_stack, HaloProfile, HaloServerAuth,
        HaloTelemetry, AUTH_MODE_0RTT, AUTH_MODE_0RTT_V2, AUTH_MODE_CDN_V2, AUTH_MODE_EKM,
        AUTH_MODE_EKM_V2, EKM_CTX, EKM_LABEL, MAX_AUTH_SKEW_SECS,
    };
    use fletch::transport::tls::{connect_tls, TlsOptions};
    use std::sync::atomic::Ordering;

    init_crypto_provider();

    let ekm = [0x33u8; 32];
    let sni_bind = derive_0rtt_bind_key("edge.example.com");
    let now = 1_760_000_000u64;

    // 1. v2 round-trip encoding (EKM, CDN, 0-RTT, stack bearer) and key_hint determinism
    let mk_a = derive_master_key("v2-user-alice-secret");
    let mk_b = derive_master_key("v2-user-bob-secret");
    let hint_a = derive_key_hint(&mk_a);
    let hint_b = derive_key_hint(&mk_b);
    assert_eq!(hint_a, derive_key_hint(&mk_a));
    assert_ne!(hint_a, hint_b);

    let tok_v2_ekm = encode_auth_token_v2_at(&mk_a, &ekm, false, now, [1; 8]);
    let tok_v2_cdn = encode_auth_token_v2_at(&mk_a, &ekm, true, now, [2; 8]);
    let tok_v2_0rtt = encode_0rtt_auth_token_v2_at(&mk_a, &sni_bind, now, [3; 8]);
    assert_eq!(tok_v2_ekm.len(), 76);
    assert_eq!(tok_v2_cdn.len(), 76);
    assert_eq!(tok_v2_0rtt.len(), 76);

    let bearer_v1 = encode_bearer_token_stack(&mk_a, &ekm, false);
    let bearer_v2 = encode_bearer_token_v2_stack(&mk_a, &ekm, false);
    assert_eq!(bearer_v1.len(), 73);
    assert_eq!(bearer_v2.len(), 83);
    assert!(bearer_v1.starts_with(b"Bearer "));
    assert!(bearer_v2.starts_with(b"Bearer "));

    let auth = HaloServerAuth::new(
        vec![
            ("alice".into(), "v2-user-alice-secret".into()),
            ("bob".into(), "v2-user-bob-secret".into()),
        ],
        true,
    )
    .unwrap();
    let prof_a = HaloProfile::from_master_key(&mk_a);
    let tel = HaloTelemetry::global();

    let ekm_ok_before = tel.auth_ok_ekm.load(Ordering::Relaxed);
    let (u, p, m) = auth
        .verify_at(&tok_v2_ekm, &ekm, now)
        .expect("v2 EKM must verify");
    assert_eq!(u, "alice");
    assert_eq!(p.default_path, prof_a.default_path);
    assert_eq!(m, AUTH_MODE_EKM_V2);
    assert!(tel.auth_ok_ekm.load(Ordering::Relaxed) > ekm_ok_before);
    assert!(
        auth.verify_at(&tok_v2_ekm, &ekm, now).is_none(),
        "v2 EKM replay must be rejected"
    );

    let cdn_ok_before = tel.auth_ok_cdn.load(Ordering::Relaxed);
    let (u, _, m) = auth
        .verify_at(&tok_v2_cdn, &[0xFF; 32], now)
        .expect("v2 CDN must verify regardless of conn EKM");
    assert_eq!(u, "alice");
    assert_eq!(m, AUTH_MODE_CDN_V2);
    assert!(tel.auth_ok_cdn.load(Ordering::Relaxed) > cdn_ok_before);

    let (u, _, m) = auth
        .verify_quic_token_at(&tok_v2_0rtt, None, &sni_bind, now)
        .expect("v2 0-RTT must verify");
    assert_eq!(u, "alice");
    assert_eq!(m, AUTH_MODE_0RTT_V2);
    assert!(
        auth.verify_quic_token_at(&tok_v2_0rtt, None, &sni_bind, now)
            .is_none(),
        "v2 0-RTT replay must be rejected"
    );

    // v2 1-RTT QUIC EKM requires Some(ekm)
    let tok_v2_qekm = encode_auth_token_v2_at(&mk_a, &ekm, false, now, [4; 8]);
    assert!(
        auth.verify_quic_token_at(&tok_v2_qekm, None, &sni_bind, now)
            .is_none(),
        "v2 EKM without QUIC EKM must be rejected"
    );
    let (u, _, m) = auth
        .verify_quic_token_at(&tok_v2_qekm, Some(&ekm), &sni_bind, now)
        .expect("v2 EKM with QUIC EKM must verify");
    assert_eq!(u, "alice");
    assert_eq!(m, AUTH_MODE_EKM_V2);

    // 2. Mixed v1/v2 acceptance & zero-downtime dual-password rotation
    let tok_v1_ekm = encode_auth_token_at(&mk_a, &ekm, false, now, [5; 8]);
    let tok_v1_0rtt = encode_0rtt_auth_token_at(&mk_b, &sni_bind, now, [6; 8]);
    assert_eq!(
        auth.verify_at(&tok_v1_ekm, &ekm, now).unwrap().2,
        AUTH_MODE_EKM
    );
    assert_eq!(
        auth.verify_quic_token_at(&tok_v1_0rtt, None, &sni_bind, now)
            .unwrap()
            .2,
        AUTH_MODE_0RTT
    );

    let rot_auth = HaloServerAuth::new(
        vec![
            ("alice".into(), "alice-old-pw".into()),
            ("alice".into(), "alice-new-pw".into()),
        ],
        false,
    )
    .unwrap();
    let mk_old = derive_master_key("alice-old-pw");
    let mk_new = derive_master_key("alice-new-pw");
    assert_ne!(derive_key_hint(&mk_old), derive_key_hint(&mk_new));
    let t_rot_old = encode_auth_token_v2_at(&mk_old, &ekm, false, now, [7; 8]);
    let t_rot_new = encode_auth_token_v2_at(&mk_new, &ekm, false, now, [8; 8]);
    assert_eq!(
        rot_auth.verify_at(&t_rot_old, &ekm, now).unwrap().0,
        "alice"
    );
    assert_eq!(
        rot_auth.verify_at(&t_rot_new, &ekm, now).unwrap().0,
        "alice"
    );

    // 3. key_hint collision bucket (both front and back positions evaluated without early exit)
    let mut col_auth = HaloServerAuth::new(
        vec![
            ("alice".into(), "v2-user-alice-secret".into()),
            ("bob".into(), "v2-user-bob-secret".into()),
        ],
        false,
    )
    .unwrap();
    // Put bob (idx 1) at front of alice's hint bucket -> bucket is [1, 0]
    col_auth.register_hint_alias_for_test(hint_a, 1, true);
    // Put alice (idx 0) at back of bob's hint bucket -> bucket is [1, 0]
    col_auth.register_hint_alias_for_test(hint_b, 0, false);

    let tok_col_a = encode_auth_token_v2_at(&mk_a, &ekm, false, now, [9; 8]);
    let tok_col_b = encode_auth_token_v2_at(&mk_b, &ekm, false, now, [10; 8]);
    assert_eq!(
        col_auth.verify_at(&tok_col_a, &ekm, now).unwrap().0,
        "alice",
        "match at second position in collision bucket must succeed"
    );
    assert_eq!(
        col_auth.verify_at(&tok_col_b, &ekm, now).unwrap().0,
        "bob",
        "match at first position in collision bucket must succeed"
    );

    // 4. key_hint miss telemetry & tampered key_hint & cross-version mode mismatch
    let mk_unknown = derive_master_key("unregistered-user-secret");
    let tok_miss = encode_auth_token_v2_at(&mk_unknown, &ekm, false, now, [11; 8]);
    let fail_mac_before = tel.auth_fail_mac.load(Ordering::Relaxed);
    let fail_mal_before = tel.auth_fail_malformed.load(Ordering::Relaxed);
    assert!(
        auth.verify_at(&tok_miss, &ekm, now).is_none(),
        "unknown key_hint must be rejected"
    );
    assert_eq!(
        tel.auth_fail_mac.load(Ordering::Relaxed),
        fail_mac_before + 1,
        "key_hint miss must increment auth_fail_mac"
    );
    assert_eq!(
        tel.auth_fail_malformed.load(Ordering::Relaxed),
        fail_mal_before,
        "key_hint miss must not increment auth_fail_malformed"
    );

    // Tampering with key_hint in a valid v2 token must fail MAC
    let mut raw_tamper = b64::URL_SAFE_NO_PAD
        .decode(encode_auth_token_v2_at(&mk_a, &ekm, false, now, [12; 8]))
        .unwrap();
    raw_tamper[1] ^= 0xFF;
    let tok_tamper = b64::URL_SAFE_NO_PAD.encode(&raw_tamper);
    assert!(auth.verify_at(&tok_tamper, &ekm, now).is_none());

    // Cross-version mode mismatch (76-char token with v1 mode byte) -> auth_fail_malformed
    let mut raw_xver = b64::URL_SAFE_NO_PAD
        .decode(encode_auth_token_v2_at(&mk_a, &ekm, false, now, [13; 8]))
        .unwrap();
    raw_xver[0] = AUTH_MODE_EKM;
    let tok_xver = b64::URL_SAFE_NO_PAD.encode(&raw_xver);
    let fail_mal_before = tel.auth_fail_malformed.load(Ordering::Relaxed);
    assert!(auth.verify_at(&tok_xver, &ekm, now).is_none());
    assert_eq!(
        tel.auth_fail_malformed.load(Ordering::Relaxed),
        fail_mal_before + 1
    );

    // 5. verify_at_cached: direct EKM caches & falls back; CDN ignores cache
    let direct_auth = HaloServerAuth::new(
        vec![
            ("alice".into(), "v2-user-alice-secret".into()),
            ("bob".into(), "v2-user-bob-secret".into()),
        ],
        false,
    )
    .unwrap();
    let t_v1_b1 = encode_auth_token_at(&mk_b, &ekm, false, now, [14; 8]);
    let (u, _, m, idx_b) = direct_auth
        .verify_at_cached(&t_v1_b1, &ekm, now, None)
        .unwrap();
    assert_eq!((u.as_str(), m, idx_b), ("bob", AUTH_MODE_EKM, 1));
    let t_v1_b2 = encode_auth_token_at(&mk_b, &ekm, false, now, [15; 8]);
    let (u, _, _, idx_b2) = direct_auth
        .verify_at_cached(&t_v1_b2, &ekm, now, Some(idx_b))
        .unwrap();
    assert_eq!((u.as_str(), idx_b2), ("bob", 1));
    // Fallback when another user's token arrives with stale cache hint
    let t_v1_a1 = encode_auth_token_at(&mk_a, &ekm, false, now, [16; 8]);
    let (u, _, _, idx_a) = direct_auth
        .verify_at_cached(&t_v1_a1, &ekm, now, Some(idx_b))
        .unwrap();
    assert_eq!((u.as_str(), idx_a), ("alice", 0));

    // CDN mode must ignore cached_user_idx and verify interleaved users cleanly
    let t_cdn_a = encode_auth_token_v2_at(&mk_a, &ekm, true, now, [17; 8]);
    let t_cdn_b = encode_auth_token_v2_at(&mk_b, &ekm, true, now, [18; 8]);
    let (u1, _, m1, _) = auth.verify_at_cached(&t_cdn_a, &ekm, now, Some(1)).unwrap();
    let (u2, _, m2, _) = auth.verify_at_cached(&t_cdn_b, &ekm, now, Some(0)).unwrap();
    assert_eq!((u1.as_str(), m1), ("alice", AUTH_MODE_CDN_V2));
    assert_eq!((u2.as_str(), m2), ("bob", AUTH_MODE_CDN_V2));

    // 6. Live H2 Direct (!allow_cdn): legacy v1 cached fast path + decoy on replay/skew/invalid
    let p_direct = free_port();
    let p_cdn = free_port();
    let mut srv_yaml = format!(
        "listeners:\n  - name: halo-h2-direct-cache\n    type: halo\n    listen: 127.0.0.1\n    port: {p_direct}\n    self-signed: true\n    udp: false\n    users:\n"
    );
    for i in 0..64 {
        srv_yaml.push_str(&format!(
            "      - username: u{i}\n        password: \"direct-h2-secret-{i:04}\"\n"
        ));
    }
    srv_yaml.push_str(&format!(
        "  - name: halo-h2-cdn-mux\n    type: halo\n    listen: 127.0.0.1\n    port: {p_cdn}\n    flow: halo-cdn\n    self-signed: true\n    udp: false\n    users:\n      - username: alice\n        password: \"cdn-alice-secret\"\n      - username: bob\n        password: \"cdn-bob-secret\"\n      - username: carol\n        password: \"cdn-carol-secret\"\n"
    ));
    let h = ServerTestHarness::start(&srv_yaml).await;

    let tcp = TcpStream::connect(("127.0.0.1", p_direct)).await.unwrap();
    let tls = connect_tls(
        tcp,
        &TlsOptions {
            sni: "localhost".into(),
            alpn: vec!["h2".into()],
            skip_cert_verify: true,
        },
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let mut direct_ekm = [0u8; 32];
    tls.get_ref()
        .1
        .export_keying_material(&mut direct_ekm, EKM_LABEL, Some(EKM_CTX))
        .unwrap();
    let (sender, h2_conn) = h2_client_handshake(tls, Duration::from_secs(5), "h2 direct")
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let send_h2_tok = |sender: &h2::client::SendRequest<bytes::Bytes>, tok: String| {
        let s = sender.clone();
        async move {
            let mut cli = s.ready().await.unwrap();
            let req = http::Request::builder()
                .method(http::Method::POST)
                .uri("https://localhost/api/v1/sync")
                .header("authorization", format!("Bearer {tok}"))
                .body(())
                .unwrap();
            let (resp_fut, _send) = cli.send_request(req, true).unwrap();
            let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
                .await
                .unwrap()
                .unwrap();
            resp.status().as_u16()
        }
    };

    let mk_last = derive_master_key("direct-h2-secret-0063");
    let now_live = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let v1_s1 = encode_auth_token_at(&mk_last, &direct_ekm, false, now_live, [0xA1; 8]);
    let v1_s2 = encode_auth_token_at(&mk_last, &direct_ekm, false, now_live, [0xA2; 8]);
    let v2_s3 = encode_auth_token_v2_at(&mk_last, &direct_ekm, false, now_live, [0xA3; 8]);
    let v1_skew = encode_auth_token_at(
        &mk_last,
        &direct_ekm,
        false,
        now_live - MAX_AUTH_SKEW_SECS - 10,
        [0xA4; 8],
    );
    let v1_bad = encode_auth_token_at(&mk_unknown, &direct_ekm, false, now_live, [0xA5; 8]);
    let v1_s7 = encode_auth_token_at(&mk_last, &direct_ekm, false, now_live, [0xA6; 8]);

    assert_eq!(send_h2_tok(&sender, v1_s1.clone()).await, 200);
    assert_eq!(
        send_h2_tok(&sender, v1_s2).await,
        200,
        "cached v1 repeat stream must succeed"
    );
    assert_eq!(
        send_h2_tok(&sender, v2_s3).await,
        200,
        "v2 stream on same H2 conn must succeed"
    );
    assert_eq!(
        send_h2_tok(&sender, v1_s1).await,
        404,
        "replayed v1 token on cached H2 conn must return decoy 404"
    );
    assert_eq!(
        send_h2_tok(&sender, v1_skew).await,
        404,
        "skewed v1 token on cached H2 conn must return decoy 404"
    );
    assert_eq!(
        send_h2_tok(&sender, v1_bad).await,
        404,
        "invalid MAC token on cached H2 conn must return decoy 404"
    );
    assert_eq!(
        send_h2_tok(&sender, v1_s7).await,
        200,
        "valid v1 stream after decoys must still succeed"
    );

    // 7. Live H2 CDN (allow_cdn = true): interleaved distinct users on ONE H2 connection
    let tcp_cdn = TcpStream::connect(("127.0.0.1", p_cdn)).await.unwrap();
    let tls_cdn = connect_tls(
        tcp_cdn,
        &TlsOptions {
            sni: "localhost".into(),
            alpn: vec!["h2".into()],
            skip_cert_verify: true,
        },
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let (cdn_sender, cdn_h2_conn) = h2_client_handshake(tls_cdn, Duration::from_secs(5), "h2 cdn")
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = cdn_h2_conn.await;
    });

    let mk_c_a = derive_master_key("cdn-alice-secret");
    let mk_c_b = derive_master_key("cdn-bob-secret");
    let mk_c_c = derive_master_key("cdn-carol-secret");
    let zero_ekm = [0u8; 32];
    let cdn_ok_start = tel.auth_ok_cdn.load(Ordering::Relaxed);
    let interleaved = [
        encode_auth_token_v2_at(&mk_c_a, &zero_ekm, true, now_live, [0xB1; 8]),
        encode_auth_token_v2_at(&mk_c_b, &zero_ekm, true, now_live, [0xB2; 8]),
        encode_auth_token_at(&mk_c_c, &zero_ekm, true, now_live, [0xB3; 8]),
        encode_auth_token_v2_at(&mk_c_a, &zero_ekm, true, now_live, [0xB4; 8]),
        encode_auth_token_at(&mk_c_b, &zero_ekm, true, now_live, [0xB5; 8]),
    ];
    for (i, tok) in interleaved.into_iter().enumerate() {
        assert_eq!(
            send_h2_tok(&cdn_sender, tok).await,
            200,
            "CDN interleaved stream {i} must succeed"
        );
    }
    assert!(
        tel.auth_ok_cdn.load(Ordering::Relaxed) >= cdn_ok_start + 5,
        "all 5 interleaved CDN streams must record auth_ok_cdn"
    );
    let cdn_bad = encode_auth_token_v2_at(&mk_unknown, &zero_ekm, true, now_live, [0xB6; 8]);
    assert_eq!(
        send_h2_tok(&cdn_sender, cdn_bad).await,
        404,
        "invalid CDN token on shared H2 conn must return decoy 404"
    );

    h.shutdown().await;
}
