use super::*;

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + val.len());
    out.push(tag);
    if val.len() < 0x80 {
        out.push(val.len() as u8);
    } else if val.len() <= 0xff {
        out.push(0x81);
        out.push(val.len() as u8);
    } else {
        out.push(0x82);
        out.push((val.len() >> 8) as u8);
        out.push((val.len() & 0xff) as u8);
    }
    out.extend_from_slice(val);
    out
}

fn build_mock_reality_ed25519_cert(ed_pub: &[u8; 32], sig64: &[u8; 64]) -> Vec<u8> {
    let alg_ed = der_tlv(0x30, &der_tlv(0x06, &[0x2b, 0x65, 0x70]));
    let ver = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
    let serial = der_tlv(0x02, &[0x01]);
    let cn = der_tlv(
        0x30,
        &der_tlv(
            0x31,
            &der_tlv(
                0x30,
                &[
                    der_tlv(0x06, &[0x55, 0x04, 0x03]),
                    der_tlv(0x0c, b"www.example.com"),
                ]
                .concat(),
            ),
        ),
    );
    let validity = der_tlv(
        0x30,
        &[
            der_tlv(0x17, b"240101000000Z"),
            der_tlv(0x17, b"350101000000Z"),
        ]
        .concat(),
    );
    let mut pk_bits = Vec::with_capacity(33);
    pk_bits.push(0x00);
    pk_bits.extend_from_slice(ed_pub);
    let spki = der_tlv(0x30, &[alg_ed.clone(), der_tlv(0x03, &pk_bits)].concat());
    let tbs = der_tlv(
        0x30,
        &[ver, serial, alg_ed.clone(), cn.clone(), validity, cn, spki].concat(),
    );
    let mut sig_bits = Vec::with_capacity(65);
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(sig64);
    der_tlv(0x30, &[tbs, alg_ed, der_tlv(0x03, &sig_bits)].concat())
}

fn tls13_hkdf_expand_label_256(secret: &[u8], label: &[u8], ctx: &[u8], len: usize) -> Vec<u8> {
    let mut info = Vec::with_capacity(16 + label.len() + ctx.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(ctx.len() as u8);
    info.extend_from_slice(ctx);
    let mut out = vec![0u8; len];
    Hkdf::<Sha256>::from_prk(secret)
        .unwrap()
        .expand(&info, &mut out)
        .unwrap();
    out
}

fn tls13_seal_256(
    key: &Aes128Gcm,
    iv: &[u8; 12],
    seq: &mut u64,
    inner_type: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut nonce = *iv;
    let sb = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= sb[i];
    }
    *seq += 1;
    let enc_len = payload.len() + 1 + 16;
    let hdr = [
        0x17,
        0x03,
        0x03,
        ((enc_len >> 8) & 0xff) as u8,
        (enc_len & 0xff) as u8,
    ];
    let mut pt = Vec::with_capacity(payload.len() + 1);
    pt.extend_from_slice(payload);
    pt.push(inner_type);
    let ct = key
        .encrypt(
            Nonce::from_slice(&nonce),
            aes_gcm::aead::Payload {
                msg: &pt,
                aad: &hdr,
            },
        )
        .unwrap();
    let mut out = Vec::with_capacity(5 + ct.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&ct);
    out
}

fn tls13_open_256(
    key: &Aes128Gcm,
    iv: &[u8; 12],
    seq: &mut u64,
    hdr: &[u8; 5],
    body: &[u8],
) -> (u8, Vec<u8>) {
    let mut nonce = *iv;
    let sb = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= sb[i];
    }
    *seq += 1;
    let pt = key
        .decrypt(
            Nonce::from_slice(&nonce),
            aes_gcm::aead::Payload {
                msg: body,
                aad: hdr,
            },
        )
        .unwrap();
    let idx = pt.iter().rposition(|&b| b != 0).unwrap();
    (pt[idx], pt[..idx].to_vec())
}

async fn read_tls_rec(s: &mut TcpStream) -> std::io::Result<([u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await?;
    Ok((hdr, body))
}

fn extract_client_x25519_key_share(ch: &[u8]) -> [u8; 32] {
    let mut pos = 4 + 2 + 32;
    let sid_len = ch[pos] as usize;
    pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
    pos += 2 + cs_len;
    let comp_len = ch[pos] as usize;
    pos += 1 + comp_len;
    let ext_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
    pos += 2;
    let end = pos + ext_len;
    while pos + 4 <= end {
        let et = u16::from_be_bytes([ch[pos], ch[pos + 1]]);
        let el = u16::from_be_bytes([ch[pos + 2], ch[pos + 3]]) as usize;
        pos += 4;
        if et == 0x0033 {
            let mut kpos = pos + 2;
            let kend = pos + el;
            while kpos + 4 <= kend {
                let grp = u16::from_be_bytes([ch[kpos], ch[kpos + 1]]);
                let kl = u16::from_be_bytes([ch[kpos + 2], ch[kpos + 3]]) as usize;
                kpos += 4;
                if grp == 0x001d && kl == 32 {
                    return ch[kpos..kpos + 32].try_into().unwrap();
                }
                kpos += kl;
            }
        }
        pos += el;
    }
    panic!("ClientHello missing X25519 key_share");
}

fn self_signed_server_config() -> Arc<rustls::ServerConfig> {
    let (cert, key) = generate_self_signed_tls();
    Arc::new(
        fletch::ring_server_config_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    )
}

async fn read_tls_server_flight(up: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(2048);
    let mut seen_app = false;
    loop {
        let mut hdr = [0u8; 5];
        if seen_app {
            match tokio::time::timeout(Duration::from_millis(15), up.read_exact(&mut hdr)).await {
                Ok(Ok(_)) => {}
                _ => break,
            }
        } else {
            up.read_exact(&mut hdr).await?;
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len];
        up.read_exact(&mut body).await?;
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&body);
        if hdr[0] == 0x17 {
            seen_app = true;
        }
    }
    Ok(out)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_reality_vision_utls_and_xudp_e2e() {
    use fletch::transport::reality::{
        extract_ed25519_cert_pubkey_and_sig, parse_reality_public_key, parse_reality_short_id,
        x25519, x25519_basepoint, x25519_checked,
    };
    use hmac::Mac;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use sha2::Sha512;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    init_crypto_provider();

    // 1. RFC 7748 X25519 official test vectors + ring::agreement cross-check + low-order rejection
    {
        let s1: [u8; 32] =
            hex::decode("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
                .unwrap()
                .try_into()
                .unwrap();
        let u1: [u8; 32] =
            hex::decode("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
                .unwrap()
                .try_into()
                .unwrap();
        let exp1: [u8; 32] =
            hex::decode("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(x25519(s1, u1), exp1, "RFC 7748 §5.2 vector 1 failed");

        let alice_priv: [u8; 32] =
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap()
                .try_into()
                .unwrap();
        let alice_pub: [u8; 32] =
            hex::decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
                .unwrap()
                .try_into()
                .unwrap();
        let bob_priv: [u8; 32] =
            hex::decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
                .unwrap()
                .try_into()
                .unwrap();
        let bob_pub: [u8; 32] =
            hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
                .unwrap()
                .try_into()
                .unwrap();
        let shared: [u8; 32] =
            hex::decode("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(x25519_basepoint(alice_priv), alice_pub);
        assert_eq!(x25519_basepoint(bob_priv), bob_pub);
        assert_eq!(x25519_checked(alice_priv, bob_pub).unwrap(), shared);
        assert_eq!(x25519_checked(bob_priv, alice_pub).unwrap(), shared);

        // Cross-check against ring::agreement::X25519
        let rng = ring::rand::SystemRandom::new();
        let r_priv =
            ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::X25519, &rng).unwrap();
        let r_pub: [u8; 32] = r_priv
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let our_shared = x25519_checked(alice_priv, r_pub).unwrap();
        let ring_shared: [u8; 32] = ring::agreement::agree_ephemeral(
            r_priv,
            &ring::agreement::UnparsedPublicKey::new(&ring::agreement::X25519, &alice_pub),
            |k| k.try_into().unwrap(),
        )
        .unwrap();
        assert_eq!(
            our_shared, ring_shared,
            "X25519 must match ring::agreement bit-for-bit"
        );
        assert!(
            x25519_checked(alice_priv, [0u8; 32]).is_err(),
            "low-order all-zero point must be rejected"
        );
    }

    // 2. Config validation: YAML numeric short-id, URL-safe/standard base64 pubkey, Vision constraints
    let tmp_geo = tempfile::tempdir().unwrap();
    let dns = DnsResolver::new(
        &Default::default(),
        &Default::default(),
        Arc::new(GeoDatabase::open(tmp_geo.path())),
        false,
    );
    let uid = uuid::Uuid::new_v4();
    let srv_priv: [u8; 32] = [0x42; 32];
    let srv_pub = x25519_basepoint(srv_priv);
    let srv_pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(srv_pub);
    assert_eq!(parse_reality_public_key(&srv_pub_b64).unwrap(), srv_pub);
    assert_eq!(
        parse_reality_short_id("12345678").unwrap(),
        [0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0]
    );
    assert_eq!(
        parse_reality_short_id("abc").unwrap(),
        [0xab, 0xc0, 0, 0, 0, 0, 0, 0]
    );
    assert!(parse_reality_short_id("zzzz").is_err());

    let numeric_sid_cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
        "name: num-sid\ntype: vless\nserver: 127.0.0.1\nport: 443\nuuid: {uid}\nflow: xtls-rprx-vision\nreality-opts:\n  public-key: {srv_pub_b64}\n  short-id: 12345678\n"
    )).unwrap();
    assert!(fletch::proxy::outbound::build_outbound(&numeric_sid_cfg, dns.clone(), true).is_ok());

    let vision_ws_cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
        "name: bad-v-ws\ntype: vless\nserver: 127.0.0.1\nport: 443\nuuid: {uid}\ntls: true\nnetwork: ws\nflow: xtls-rprx-vision\n"
    )).unwrap();
    assert!(fletch::proxy::outbound::build_outbound(&vision_ws_cfg, dns.clone(), true).is_err());

    // 3. In-process mock REALITY + Vision + XUDP server
    let expected_sid = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    let observed_direct_splice = Arc::new(AtomicBool::new(false));
    let observed_plain_end = Arc::new(AtomicBool::new(false));
    let observed_decoy_post_hs_bytes = Arc::new(AtomicUsize::new(0));
    let observed_xudp_targets = Arc::new(AtomicUsize::new(0));

    let inner_tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let inner_tls_port = inner_tls_listener.local_addr().unwrap().port();
    let inner_srv_cfg = self_signed_server_config();
    let inner_acceptor = TlsAcceptor::from(inner_srv_cfg);
    tokio::spawn(async move {
        while let Ok((s, _)) = inner_tls_listener.accept().await {
            let acc = inner_acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut ts) = acc.accept(s).await {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = ts.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if ts.write_all(&buf[..n]).await.is_err() || ts.flush().await.is_err() {
                            break;
                        }
                    }
                    let _ = ts.shutdown().await;
                }
            });
        }
    });

    let plain_echo_addr = start_tcp_echo_server().await;
    let udp_echo_1 = start_udp_echo_server().await;
    let udp_echo_2 = start_udp_echo_server().await;

    let reality_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reality_port = reality_listener.local_addr().unwrap().port();
    let obs_direct_c = observed_direct_splice.clone();
    let obs_end_c = observed_plain_end.clone();
    let obs_decoy_c = observed_decoy_post_hs_bytes.clone();
    let obs_xudp_c = observed_xudp_targets.clone();
    let uid_bytes = *uid.as_bytes();

    tokio::spawn(async move {
        while let Ok((mut s, _)) = reality_listener.accept().await {
            let obs_direct = obs_direct_c.clone();
            let obs_end = obs_end_c.clone();
            let obs_decoy = obs_decoy_c.clone();
            let obs_xudp = obs_xudp_c.clone();
            tokio::spawn(async move {
                // Read ClientHello TLS record
                let (ch_hdr, ch) = match read_tls_rec(&mut s).await {
                    Ok(v) => v,
                    Err(_) => return,
                };
                assert_eq!(ch_hdr[0], 0x16);
                assert_eq!(ch[0], 0x01);
                let client_random: [u8; 32] = ch[6..38].try_into().unwrap();
                assert_eq!(ch[38], 0x20);
                let sealed_sid: [u8; 32] = ch[39..71].try_into().unwrap();
                let client_pub = extract_client_x25519_key_share(&ch);

                let auth_shared = x25519(srv_priv, client_pub);
                let mut auth_key = [0u8; 32];
                Hkdf::<Sha256>::new(Some(&client_random[..20]), &auth_shared)
                    .expand(b"REALITY", &mut auth_key)
                    .unwrap();
                let mut aad = ch.clone();
                aad[39..71].fill(0);
                let auth_aead = Aes256Gcm::new_from_slice(&auth_key).unwrap();
                let dec_sid = auth_aead.decrypt(
                    Nonce::from_slice(&client_random[20..32]),
                    aes_gcm::aead::Payload {
                        msg: &sealed_sid,
                        aad: &aad,
                    },
                );
                let is_authed = dec_sid
                    .as_ref()
                    .is_ok_and(|pt| pt.len() == 16 && pt[8..16] == expected_sid);

                // ServerHello (TLS 1.3 + AES_128_GCM_SHA256 + X25519)
                let srv_eph_priv: [u8; 32] = rand::random();
                let srv_eph_pub = x25519_basepoint(srv_eph_priv);
                let mut sh_body = Vec::new();
                sh_body.extend_from_slice(&[0x03, 0x03]);
                let srv_rand: [u8; 32] = rand::random();
                sh_body.extend_from_slice(&srv_rand);
                sh_body.push(0x20);
                sh_body.extend_from_slice(&sealed_sid);
                sh_body.extend_from_slice(&0x1301u16.to_be_bytes());
                sh_body.push(0x00);
                let mut sh_exts = Vec::new();
                sh_exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
                sh_exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
                sh_exts.extend_from_slice(&srv_eph_pub);
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let mut sh = vec![
                    0x02,
                    0,
                    (sh_body.len() >> 8) as u8,
                    (sh_body.len() & 0xff) as u8,
                ];
                sh.extend_from_slice(&sh_body);
                let mut sh_rec = vec![
                    0x16,
                    0x03,
                    0x03,
                    (sh.len() >> 8) as u8,
                    (sh.len() & 0xff) as u8,
                ];
                sh_rec.extend_from_slice(&sh);
                sh_rec.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
                if s.write_all(&sh_rec).await.is_err() {
                    return;
                }

                // Key schedule (SHA-256)
                let mut tr = Sha256::new();
                tr.update(&ch);
                tr.update(&sh);
                let th_sh = tr.clone().finalize().to_vec();
                let tls_shared = x25519(srv_eph_priv, client_pub);
                let empty_h = Sha256::digest([]).to_vec();
                let (early, _) = Hkdf::<Sha256>::extract(Some(&[0u8; 32]), &[0u8; 32]);
                let d1 = tls13_hkdf_expand_label_256(&early, b"derived", &empty_h, 32);
                let (hs_sec, _) = Hkdf::<Sha256>::extract(Some(&d1), &tls_shared);
                let c_hs = tls13_hkdf_expand_label_256(&hs_sec, b"c hs traffic", &th_sh, 32);
                let s_hs = tls13_hkdf_expand_label_256(&hs_sec, b"s hs traffic", &th_sh, 32);
                let s_hs_key =
                    Aes128Gcm::new_from_slice(&tls13_hkdf_expand_label_256(&s_hs, b"key", &[], 16))
                        .unwrap();
                let s_hs_iv: [u8; 12] = tls13_hkdf_expand_label_256(&s_hs, b"iv", &[], 12)
                    .try_into()
                    .unwrap();
                let c_hs_key =
                    Aes128Gcm::new_from_slice(&tls13_hkdf_expand_label_256(&c_hs, b"key", &[], 16))
                        .unwrap();
                let c_hs_iv: [u8; 12] = tls13_hkdf_expand_label_256(&c_hs, b"iv", &[], 12)
                    .try_into()
                    .unwrap();
                let (mut s_hs_seq, mut c_hs_seq) = (0u64, 0u64);

                // EncryptedExtensions + Certificate (valid REALITY HMAC if is_authed, else decoy invalid sig) + CertVerify + Finished
                let ee = vec![0x08, 0, 0, 2, 0, 0];
                tr.update(&ee);

                let pkcs8 =
                    Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
                let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
                let ed_pub: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
                let sig64: [u8; 64] = if is_authed {
                    let mut mac = <hmac::Hmac<Sha512> as Mac>::new_from_slice(&auth_key).unwrap();
                    mac.update(&ed_pub);
                    mac.finalize().into_bytes().as_slice().try_into().unwrap()
                } else {
                    [0xde; 64] // Decoy / non-REALITY signature
                };
                let cert_der = build_mock_reality_ed25519_cert(&ed_pub, &sig64);
                assert_eq!(
                    extract_ed25519_cert_pubkey_and_sig(&cert_der).unwrap(),
                    (ed_pub, sig64)
                );
                let mut cert_body = vec![0x00]; // empty context
                let entry_len = 3 + cert_der.len() + 2;
                cert_body.extend_from_slice(&[
                    (entry_len >> 16) as u8,
                    (entry_len >> 8) as u8,
                    (entry_len & 0xff) as u8,
                ]);
                cert_body.extend_from_slice(&[
                    (cert_der.len() >> 16) as u8,
                    (cert_der.len() >> 8) as u8,
                    (cert_der.len() & 0xff) as u8,
                ]);
                cert_body.extend_from_slice(&cert_der);
                cert_body.extend_from_slice(&[0x00, 0x00]);
                let mut cert_msg = vec![
                    0x0b,
                    (cert_body.len() >> 16) as u8,
                    (cert_body.len() >> 8) as u8,
                    (cert_body.len() & 0xff) as u8,
                ];
                cert_msg.extend_from_slice(&cert_body);
                tr.update(&cert_msg);
                let th_cert = tr.clone().finalize().to_vec();

                let mut cv_input = vec![0x20u8; 64];
                cv_input.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                cv_input.extend_from_slice(&th_cert);
                let cv_sig = kp.sign(&cv_input);
                let mut cv_msg = vec![
                    0x0f,
                    0,
                    0,
                    (4 + cv_sig.as_ref().len()) as u8,
                    0x08,
                    0x07,
                    0,
                    cv_sig.as_ref().len() as u8,
                ];
                cv_msg.extend_from_slice(cv_sig.as_ref());
                tr.update(&cv_msg);
                let th_cv = tr.clone().finalize().to_vec();

                let s_fin_key = tls13_hkdf_expand_label_256(&s_hs, b"finished", &[], 32);
                let mut mac = <hmac::Hmac<Sha256> as Mac>::new_from_slice(&s_fin_key).unwrap();
                mac.update(&th_cv);
                let s_fin_data = mac.finalize().into_bytes();
                let mut s_fin = vec![0x14, 0, 0, 32];
                s_fin.extend_from_slice(&s_fin_data);
                tr.update(&s_fin);
                let th_sfin = tr.clone().finalize().to_vec();

                let mut flight = Vec::new();
                flight.extend_from_slice(&ee);
                flight.extend_from_slice(&cert_msg);
                flight.extend_from_slice(&cv_msg);
                flight.extend_from_slice(&s_fin);
                let enc_flight = tls13_seal_256(&s_hs_key, &s_hs_iv, &mut s_hs_seq, 0x16, &flight);
                if s.write_all(&enc_flight).await.is_err() {
                    return;
                }

                // Read client CCS + Finished
                let client_fin_ok = loop {
                    match read_tls_rec(&mut s).await {
                        Ok((h, _)) if h[0] == 0x14 => continue,
                        Ok((h, b)) if h[0] == 0x17 => {
                            let (it, _) =
                                tls13_open_256(&c_hs_key, &c_hs_iv, &mut c_hs_seq, &h, &b);
                            break it == 0x16;
                        }
                        _ => break false,
                    }
                };
                if !is_authed {
                    if client_fin_ok {
                        obs_decoy.fetch_add(1, Ordering::SeqCst);
                    }
                    return;
                }
                assert!(client_fin_ok);

                // Application traffic secrets + send a post-handshake NewSessionTicket (0x04) like Go crypto/tls
                let d2 = tls13_hkdf_expand_label_256(&hs_sec, b"derived", &empty_h, 32);
                let (master, _) = Hkdf::<Sha256>::extract(Some(&d2), &[0u8; 32]);
                let c_ap = tls13_hkdf_expand_label_256(&master, b"c ap traffic", &th_sfin, 32);
                let s_ap = tls13_hkdf_expand_label_256(&master, b"s ap traffic", &th_sfin, 32);
                let s_ap_key =
                    Aes128Gcm::new_from_slice(&tls13_hkdf_expand_label_256(&s_ap, b"key", &[], 16))
                        .unwrap();
                let s_ap_iv: [u8; 12] = tls13_hkdf_expand_label_256(&s_ap, b"iv", &[], 12)
                    .try_into()
                    .unwrap();
                let c_ap_key =
                    Aes128Gcm::new_from_slice(&tls13_hkdf_expand_label_256(&c_ap, b"key", &[], 16))
                        .unwrap();
                let c_ap_iv: [u8; 12] = tls13_hkdf_expand_label_256(&c_ap, b"iv", &[], 12)
                    .try_into()
                    .unwrap();
                let (mut s_ap_seq, mut c_ap_seq) = (0u64, 0u64);

                let fake_nst = [0x04, 0, 0, 4, 0, 0, 0, 1];
                let _ = s
                    .write_all(&tls13_seal_256(
                        &s_ap_key,
                        &s_ap_iv,
                        &mut s_ap_seq,
                        0x16,
                        &fake_nst,
                    ))
                    .await;

                // Read first VLESS + Vision application record from client
                let mut plain_buf = BytesMut::new();
                async fn read_app(
                    s: &mut TcpStream,
                    key: &Aes128Gcm,
                    iv: &[u8; 12],
                    seq: &mut u64,
                ) -> std::io::Result<Vec<u8>> {
                    let (h, b) = read_tls_rec(s).await?;
                    let (it, p) = tls13_open_256(key, iv, seq, &h, &b);
                    assert_eq!(it, 0x17);
                    Ok(p)
                }
                while plain_buf.len() < 40 {
                    let p = match read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq).await {
                        Ok(v) => v,
                        Err(_) => return,
                    };
                    plain_buf.extend_from_slice(&p);
                }
                assert_eq!(plain_buf[0], 0x00);
                assert_eq!(&plain_buf[1..17], &uid_bytes);
                let addons_len = plain_buf[17] as usize;
                assert_eq!(&plain_buf[18..18 + addons_len], b"\x0a\x10xtls-rprx-vision");
                let mut pos = 18 + addons_len;
                let cmd = plain_buf[pos];
                pos += 1;

                if cmd == 0x03 {
                    // XUDP over Vision!
                    let _ = plain_buf.split_to(pos);
                    while plain_buf.len() < 21 {
                        let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                            .await
                            .unwrap();
                        plain_buf.extend_from_slice(&p);
                    }
                    assert_eq!(&plain_buf[..16], &uid_bytes);
                    let vcmd = plain_buf[16];
                    assert_eq!(vcmd, 0x01, "XUDP over Vision should emit CMD_END (0x01)");
                    let clen = u16::from_be_bytes([plain_buf[17], plain_buf[18]]) as usize;
                    let plen = u16::from_be_bytes([plain_buf[19], plain_buf[20]]) as usize;
                    let _ = plain_buf.split_to(21);
                    while plain_buf.len() < clen + plen {
                        let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                            .await
                            .unwrap();
                        plain_buf.extend_from_slice(&p);
                    }
                    let mut xudp_stream = plain_buf.split_to(clen);
                    let _ = plain_buf.split_to(plen);

                    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let mut first_resp = true;
                    for pkt_idx in 0..2 {
                        while xudp_stream.len() < 2 {
                            xudp_stream.extend_from_slice(&plain_buf.split());
                            if xudp_stream.len() < 2 {
                                let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                                    .await
                                    .unwrap();
                                xudp_stream.extend_from_slice(&p);
                            }
                        }
                        let mlen = u16::from_be_bytes([xudp_stream[0], xudp_stream[1]]) as usize;
                        while xudp_stream.len() < 2 + mlen + 2 {
                            let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                                .await
                                .unwrap();
                            xudp_stream.extend_from_slice(&p);
                        }
                        let meta = &xudp_stream[2..2 + mlen];
                        let status = meta[2];
                        assert_eq!(status, if pkt_idx == 0 { 0x01 } else { 0x02 });
                        assert_eq!(meta[4], 0x02);
                        let (target, consumed) = TargetAddr::parse_vless_slice(&meta[5..]).unwrap();
                        if pkt_idx == 0 {
                            assert_eq!(
                                meta.len() - 5 - consumed,
                                8,
                                "XUDP New frame must carry 8-byte GlobalID"
                            );
                        }
                        let dlen =
                            u16::from_be_bytes([xudp_stream[2 + mlen], xudp_stream[3 + mlen]])
                                as usize;
                        while xudp_stream.len() < 4 + mlen + dlen {
                            let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                                .await
                                .unwrap();
                            xudp_stream.extend_from_slice(&p);
                        }
                        let data = xudp_stream[4 + mlen..4 + mlen + dlen].to_vec();
                        let _ = xudp_stream.split_to(4 + mlen + dlen);
                        obs_xudp.fetch_add(1, Ordering::SeqCst);

                        let dst: SocketAddr = target.host_port_string().parse().unwrap();
                        let mut rbuf = [0u8; 2048];
                        let (rn, rsrc) = loop {
                            udp_sock.send_to(&data, dst).await.unwrap();
                            if let Ok(Ok(res)) = tokio::time::timeout(
                                Duration::from_millis(250),
                                udp_sock.recv_from(&mut rbuf),
                            )
                            .await
                            {
                                break res;
                            }
                        };

                        let mut rmeta = BytesMut::new();
                        rmeta.put_u16(1);
                        rmeta.put_u8(0x02); // Keep
                        rmeta.put_u8(0x01); // OptionData
                        rmeta.put_u8(0x02); // UDP
                        TargetAddr::Ip(rsrc).write_vless(&mut rmeta).unwrap();
                        let mut rframe = BytesMut::new();
                        rframe.put_u16(rmeta.len() as u16);
                        rframe.put_slice(&rmeta);
                        rframe.put_u16(rn as u16);
                        rframe.put_slice(&rbuf[..rn]);

                        let mut out_plain = BytesMut::new();
                        if first_resp {
                            first_resp = false;
                            out_plain.put_slice(&[0x00, 0x00]); // VLESS resp hdr
                            out_plain.put_slice(&uid_bytes);
                            out_plain.put_u8(0x01); // CMD_END
                            out_plain.put_u16(rframe.len() as u16);
                            out_plain.put_u16(16);
                            out_plain.put_slice(&rframe);
                            out_plain.put_slice(&[0xaa; 16]);
                        } else {
                            out_plain.put_slice(&rframe);
                        }
                        let rec =
                            tls13_seal_256(&s_ap_key, &s_ap_iv, &mut s_ap_seq, 0x17, &out_plain);
                        s.write_all(&rec).await.unwrap();
                    }
                    return;
                }

                // TCP cmd == 0x01
                assert_eq!(cmd, 0x01);
                let (target, consumed) = TargetAddr::parse_vless_slice(&plain_buf[pos..]).unwrap();
                let _ = plain_buf.split_to(pos + consumed);
                let dst: SocketAddr = target.host_port_string().parse().unwrap();
                let mut up = TcpStream::connect(dst).await.unwrap();

                // Read client's first Vision frame (UUID + cmd + clen + plen + content + pad)
                while plain_buf.len() < 21 {
                    let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                        .await
                        .unwrap();
                    plain_buf.extend_from_slice(&p);
                }
                assert_eq!(&plain_buf[..16], &uid_bytes);
                let vcmd1 = plain_buf[16];
                let clen1 = u16::from_be_bytes([plain_buf[17], plain_buf[18]]) as usize;
                let plen1 = u16::from_be_bytes([plain_buf[19], plain_buf[20]]) as usize;
                let _ = plain_buf.split_to(21);
                while plain_buf.len() < clen1 + plen1 {
                    let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                        .await
                        .unwrap();
                    plain_buf.extend_from_slice(&p);
                }
                let content1 = plain_buf.split_to(clen1);
                let _ = plain_buf.split_to(plen1);

                if vcmd1 == 0x01 {
                    // Plain HTTP / non-TLS: stayed inside outer REALITY TLS
                    obs_end.store(true, Ordering::SeqCst);
                    up.write_all(&content1).await.unwrap();
                    let mut rbuf = vec![0u8; content1.len()];
                    up.read_exact(&mut rbuf).await.unwrap();
                    let mut out_plain = BytesMut::new();
                    out_plain.put_slice(&[0x00, 0x00]);
                    out_plain.put_slice(&uid_bytes);
                    out_plain.put_u8(0x01); // CMD_END
                    out_plain.put_u16(rbuf.len() as u16);
                    out_plain.put_u16(24);
                    out_plain.put_slice(&rbuf);
                    out_plain.put_slice(&[0x55; 24]);
                    let rec = tls13_seal_256(&s_ap_key, &s_ap_iv, &mut s_ap_seq, 0x17, &out_plain);
                    s.write_all(&rec).await.unwrap();
                    return;
                }

                // Inner TLS 1.3 handshake over Vision -> forward ClientHello to inner TLS server
                assert_eq!(vcmd1, 0x00);
                up.write_all(&content1).await.unwrap();

                // Read complete inner server TLS 1.3 flight (ServerHello + CCS + EncryptedExtensions/Cert/CertVerify/Finished)
                let srv_hs = read_tls_server_flight(&mut up).await.unwrap();
                // Split server flight before first 0x17 0x03 0x03 record if present, send ServerHello.. with CMD_DIRECT (0x02)!
                let mut out_plain = BytesMut::new();
                out_plain.put_slice(&[0x00, 0x00]); // VLESS resp hdr
                out_plain.put_slice(&uid_bytes);
                out_plain.put_u8(0x02); // CMD_DIRECT -> switches client RX to raw TCP immediately after this frame!
                out_plain.put_u16(srv_hs.len() as u16);
                out_plain.put_u16(32);
                out_plain.put_slice(&srv_hs);
                out_plain.put_slice(&[0x77; 32]);
                let rec = tls13_seal_256(&s_ap_key, &s_ap_iv, &mut s_ap_seq, 0x17, &out_plain);
                s.write_all(&rec).await.unwrap();
                s.flush().await.unwrap();

                // Read client Vision frames until client emits CMD_DIRECT (0x02) on its inner TLS 1.3 Finished/AppData!
                loop {
                    while plain_buf.len() < 5 {
                        let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                            .await
                            .unwrap();
                        plain_buf.extend_from_slice(&p);
                    }
                    let vcmd = plain_buf[0];
                    let clen = u16::from_be_bytes([plain_buf[1], plain_buf[2]]) as usize;
                    let plen = u16::from_be_bytes([plain_buf[3], plain_buf[4]]) as usize;
                    let _ = plain_buf.split_to(5);
                    while plain_buf.len() < clen + plen {
                        let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                            .await
                            .unwrap();
                        plain_buf.extend_from_slice(&p);
                    }
                    let content = plain_buf.split_to(clen);
                    let _ = plain_buf.split_to(plen);
                    up.write_all(&content).await.unwrap();
                    if vcmd == 0x02 {
                        obs_direct.store(true, Ordering::SeqCst);
                        break;
                    }
                }
                // Both directions are now RAW TCP direct copy (no outer TLS encryption/decryption!)
                let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
            });
        }
    });

    // (a) Inner TLS 1.3 128 KiB roundtrip over VLESS + REALITY + Vision (verifies CMD_DIRECT raw splice!)
    {
        let cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
            "name: vl-reality\ntype: vless\nserver: 127.0.0.1\nport: {reality_port}\nuuid: {uid}\ntls: true\nservername: www.example.com\nclient-fingerprint: chrome\nflow: xtls-rprx-vision\nreality-opts:\n  public-key: {srv_pub_b64}\n  short-id: '0123456789abcdef'\n"
        )).unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let meta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], inner_tls_port))),
        );
        let dialed = ob.dial_tcp(&meta).await.unwrap();
        let inner_tls = fletch::transport::tls::connect_tls(
            dialed.stream,
            &fletch::transport::tls::TlsOptions {
                sni: "inner.vision.test".into(),
                alpn: vec![],
                skip_cert_verify: true,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let payload: Vec<u8> = (0..(128 * 1024))
            .map(|i| ((i * 31 + 7) & 0xff) as u8)
            .collect();
        let (mut r, mut w) = tokio::io::split(inner_tls);
        let p_tx = payload.clone();
        let tx_task = tokio::spawn(async move {
            w.write_all(&p_tx).await.unwrap();
            w.flush().await.unwrap();
        });
        let mut got = vec![0u8; payload.len()];
        r.read_exact(&mut got).await.unwrap();
        tx_task.await.unwrap();
        assert_eq!(
            got, payload,
            "128 KiB inner TLS 1.3 payload over REALITY+Vision must match byte-for-byte"
        );
        assert!(
            observed_direct_splice.load(Ordering::SeqCst),
            "Vision CMD_DIRECT (0x02) raw TCP splice must engage"
        );
    }

    // (b) Plain TCP/HTTP over VLESS + REALITY + Vision (firefox fingerprint -> CMD_END 0x01)
    {
        let cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
            "name: vl-reality-ff\ntype: vless\nserver: 127.0.0.1\nport: {reality_port}\nuuid: {uid}\ntls: true\nservername: www.example.com\nclient-fingerprint: firefox\nflow: xtls-rprx-vision\nreality-opts:\n  public-key: {srv_pub_b64}\n  short-id: '0123456789abcdef'\n"
        )).unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let meta =
            Metadata::from_target(Network::Tcp, "test", None, TargetAddr::Ip(plain_echo_addr));
        let mut dialed = ob.dial_tcp(&meta).await.unwrap();
        let req = b"PLAIN-VISION-ECHO-PAYLOAD-0123456789-ABCDEFGHIJK";
        dialed.stream.write_all(req).await.unwrap();
        dialed.stream.flush().await.unwrap();
        let mut got = vec![0u8; req.len()];
        dialed.stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, req);
        assert!(
            observed_plain_end.load(Ordering::SeqCst),
            "Plain HTTP over Vision must trigger CMD_END (0x01)"
        );
    }

    // (c) Decoy fallback / wrong short-id MUST fail handshake with 0 VLESS UUID bytes leaked
    {
        let cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
            "name: vl-bad-sid\ntype: vless\nserver: 127.0.0.1\nport: {reality_port}\nuuid: {uid}\ntls: true\nservername: www.example.com\nflow: xtls-rprx-vision\nreality-opts:\n  public-key: {srv_pub_b64}\n  short-id: 'deadbeef'\n"
        )).unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let meta =
            Metadata::from_target(Network::Tcp, "test", None, TargetAddr::Ip(plain_echo_addr));
        let err = ob
            .dial_tcp(&meta)
            .await
            .err()
            .expect("wrong short-id must be rejected on REALITY cert HMAC");
        assert!(
            err.to_string().contains("REALITY"),
            "unexpected error: {err}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            observed_decoy_post_hs_bytes.load(Ordering::SeqCst),
            0,
            "must abort before sending Client Finished or VLESS UUID"
        );
    }

    // (d) XUDP multi-target UDP over REALITY+Vision + UDP :443 block check
    {
        let cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
            "name: vl-xudp\ntype: vless\nserver: 127.0.0.1\nport: {reality_port}\nuuid: {uid}\ntls: true\nudp: true\nservername: www.example.com\nflow: xtls-rprx-vision\nreality-opts:\n  public-key: {srv_pub_b64}\n  short-id: '0123456789abcdef'\n"
        )).unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let meta_443 = Metadata::from_target(
            Network::Udp,
            "test",
            None,
            TargetAddr::Ip(SocketAddr::from(([1, 1, 1, 1], 443))),
        );
        assert!(
            ob.dial_udp(&meta_443).await.is_err(),
            "xtls-rprx-vision must block UDP :443 (QUIC)"
        );

        let meta_u = Metadata::from_target(Network::Udp, "test", None, TargetAddr::Ip(udp_echo_1));
        let dialed = ob.dial_udp(&meta_u).await.unwrap();
        dialed
            .conn
            .send_to(b"xudp-one", &TargetAddr::Ip(udp_echo_1))
            .await
            .unwrap();
        let mut rbuf = [0u8; 256];
        let (n1, src1) =
            tokio::time::timeout(Duration::from_secs(5), dialed.conn.recv_from(&mut rbuf))
                .await
                .expect("e2e stage (d) XUDP #1 timed out")
                .unwrap();
        assert_eq!(&rbuf[..n1], b"xudp-one");
        assert_eq!(src1, TargetAddr::Ip(udp_echo_1));

        dialed
            .conn
            .send_to(b"xudp-two", &TargetAddr::Ip(udp_echo_2))
            .await
            .unwrap();
        let (n2, src2) =
            tokio::time::timeout(Duration::from_secs(5), dialed.conn.recv_from(&mut rbuf))
                .await
                .expect("e2e stage (d) XUDP #2 timed out")
                .unwrap();
        assert_eq!(&rbuf[..n2], b"xudp-two");
        assert_eq!(src2, TargetAddr::Ip(udp_echo_2));
        assert_eq!(observed_xudp_targets.load(Ordering::SeqCst), 2);
    }

    // (e) Standard TLS (rustls) + XTLS-Vision raw TCP splice (non-REALITY node with flow: xtls-rprx-vision)
    {
        let outer_srv_cfg = self_signed_server_config();
        let std_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std_port = std_listener.local_addr().unwrap().port();
        let std_direct = Arc::new(AtomicBool::new(false));
        let std_direct_c = std_direct.clone();
        tokio::spawn(async move {
            let (mut s, _) = std_listener.accept().await.unwrap();
            let mut conn = rustls::ServerConnection::new(outer_srv_cfg).unwrap();
            let mut raw_in = BytesMut::with_capacity(8192);
            let mut tmp = [0u8; 4096];
            while conn.is_handshaking() {
                while conn.wants_write() {
                    let mut out = Vec::new();
                    conn.write_tls(&mut out).unwrap();
                    s.write_all(&out).await.unwrap();
                }
                if !conn.is_handshaking() {
                    break;
                }
                while raw_in.len() < 5 {
                    let n = match s.read(&mut tmp).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    raw_in.extend_from_slice(&tmp[..n]);
                }
                let rl = u16::from_be_bytes([raw_in[3], raw_in[4]]) as usize;
                while raw_in.len() < 5 + rl {
                    let n = match s.read(&mut tmp).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    raw_in.extend_from_slice(&tmp[..n]);
                }
                let rec = raw_in.split_to(5 + rl);
                let mut cur = std::io::Cursor::new(&rec[..]);
                conn.read_tls(&mut cur).unwrap();
                conn.process_new_packets().unwrap();
            }
            while conn.wants_write() {
                let mut out = Vec::new();
                conn.write_tls(&mut out).unwrap();
                s.write_all(&out).await.unwrap();
            }
            async fn read_one(
                s: &mut TcpStream,
                raw_in: &mut BytesMut,
                conn: &mut rustls::ServerConnection,
            ) -> std::io::Result<Vec<u8>> {
                let mut t = [0u8; 4096];
                loop {
                    let mut out = [0u8; 4096];
                    match std::io::Read::read(&mut conn.reader(), &mut out) {
                        Ok(n) if n > 0 => return Ok(out[..n].to_vec()),
                        _ => {}
                    }
                    while raw_in.len() < 5 {
                        let n = s.read(&mut t).await?;
                        if n == 0 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "EOF",
                            ));
                        }
                        raw_in.extend_from_slice(&t[..n]);
                    }
                    let rl = u16::from_be_bytes([raw_in[3], raw_in[4]]) as usize;
                    while raw_in.len() < 5 + rl {
                        let n = s.read(&mut t).await?;
                        if n == 0 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "EOF",
                            ));
                        }
                        raw_in.extend_from_slice(&t[..n]);
                    }
                    let rec = raw_in.split_to(5 + rl);
                    let mut cur = std::io::Cursor::new(&rec[..]);
                    conn.read_tls(&mut cur).unwrap();
                    conn.process_new_packets().unwrap();
                }
            }
            let mut pb = BytesMut::new();
            while pb.len() < 40 {
                let Ok(chunk) = read_one(&mut s, &mut raw_in, &mut conn).await else {
                    return;
                };
                pb.extend_from_slice(&chunk);
            }
            let addons_len = pb[17] as usize;
            let pos = 18 + addons_len + 1;
            let (target, consumed) = TargetAddr::parse_vless_slice(&pb[pos..]).unwrap();
            let _ = pb.split_to(pos + consumed);
            let mut up = TcpStream::connect(target.host_port_string()).await.unwrap();
            while pb.len() < 21 {
                let Ok(chunk) = read_one(&mut s, &mut raw_in, &mut conn).await else {
                    return;
                };
                pb.extend_from_slice(&chunk);
            }
            let clen = u16::from_be_bytes([pb[17], pb[18]]) as usize;
            let plen = u16::from_be_bytes([pb[19], pb[20]]) as usize;
            let _ = pb.split_to(21);
            while pb.len() < clen + plen {
                let Ok(chunk) = read_one(&mut s, &mut raw_in, &mut conn).await else {
                    return;
                };
                pb.extend_from_slice(&chunk);
            }
            let ch_inner = pb.split_to(clen);
            let _ = pb.split_to(plen);
            up.write_all(&ch_inner).await.unwrap();
            let sh_inner = read_tls_server_flight(&mut up).await.unwrap();
            let mut resp = BytesMut::new();
            resp.put_slice(&[0x00, 0x00]);
            resp.put_slice(&uid_bytes);
            resp.put_u8(0x02);
            resp.put_u16(sh_inner.len() as u16);
            resp.put_u16(16);
            resp.put_slice(&sh_inner);
            resp.put_slice(&[0x33; 16]);
            std::io::Write::write_all(&mut conn.writer(), &resp).unwrap();
            while conn.wants_write() {
                let mut out = Vec::new();
                conn.write_tls(&mut out).unwrap();
                s.write_all(&out).await.unwrap();
            }
            loop {
                while pb.len() < 5 {
                    let Ok(chunk) = read_one(&mut s, &mut raw_in, &mut conn).await else {
                        return;
                    };
                    pb.extend_from_slice(&chunk);
                }
                let vcmd = pb[0];
                let cl = u16::from_be_bytes([pb[1], pb[2]]) as usize;
                let pl = u16::from_be_bytes([pb[3], pb[4]]) as usize;
                let _ = pb.split_to(5);
                while pb.len() < cl + pl {
                    let Ok(chunk) = read_one(&mut s, &mut raw_in, &mut conn).await else {
                        return;
                    };
                    pb.extend_from_slice(&chunk);
                }
                let c = pb.split_to(cl);
                let _ = pb.split_to(pl);
                up.write_all(&c).await.unwrap();
                if vcmd == 0x02 {
                    std_direct_c.store(true, Ordering::SeqCst);
                    break;
                }
            }
            if !raw_in.is_empty() {
                up.write_all(&raw_in).await.unwrap();
            }
            let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
        });

        let cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
            "name: vl-std-vision\ntype: vless\nserver: 127.0.0.1\nport: {std_port}\nuuid: {uid}\ntls: true\nskip-cert-verify: true\nservername: outer.vision.test\nflow: xtls-rprx-vision-udp443\n"
        )).unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let meta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], inner_tls_port))),
        );
        let dialed = ob.dial_tcp(&meta).await.unwrap();
        let inner_tls = fletch::transport::tls::connect_tls(
            dialed.stream,
            &fletch::transport::tls::TlsOptions {
                sni: "inner.vision.test".into(),
                alpn: vec![],
                skip_cert_verify: true,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let payload: Vec<u8> = (0..(64 * 1024))
            .map(|i| ((i * 17 + 3) & 0xff) as u8)
            .collect();
        let (mut r, mut w) = tokio::io::split(inner_tls);
        let p_tx = payload.clone();
        let tx = tokio::spawn(async move {
            w.write_all(&p_tx).await.unwrap();
            w.flush().await.unwrap();
        });
        let mut got = vec![0u8; payload.len()];
        r.read_exact(&mut got).await.unwrap();
        tx.await.unwrap();
        assert_eq!(got, payload);
        assert!(
            std_direct.load(Ordering::SeqCst),
            "Standard TLS + Vision must also engage CMD_DIRECT raw splice"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_reality_vision_xudp_live_sing_box_interop() {
    let sb_exe = std::path::Path::new(r"d:\WorkFiles\Kernel\sing-box\sing-box.exe");
    if !sb_exe.exists() {
        return; // Gracefully skipped on CI runners without local sing-box binary
    }
    init_crypto_provider();

    // Local TLS 1.3 decoy server for sing-box REALITY handshake fallback target
    let decoy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_port = decoy_listener.local_addr().unwrap().port();
    let decoy_tls_cfg = self_signed_server_config();
    let decoy_acc = TlsAcceptor::from(decoy_tls_cfg);
    tokio::spawn(async move {
        while let Ok((s, _)) = decoy_listener.accept().await {
            let acc = decoy_acc.clone();
            tokio::spawn(async move {
                if let Ok(mut ts) = acc.accept(s).await {
                    let mut b = [0u8; 1024];
                    let _ = ts.read(&mut b).await;
                    let _ = ts.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nDECOY").await;
                    let _ = ts.shutdown().await;
                }
            });
        }
    });

    // Inner TLS 1.3 echo target + plain TCP echo + 2 UDP echo targets
    let inner_tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let inner_tls_port = inner_tls_listener.local_addr().unwrap().port();
    let inner_tls_cfg = self_signed_server_config();
    let inner_acc = TlsAcceptor::from(inner_tls_cfg);
    tokio::spawn(async move {
        while let Ok((s, _)) = inner_tls_listener.accept().await {
            let acc = inner_acc.clone();
            tokio::spawn(async move {
                if let Ok(mut ts) = acc.accept(s).await {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = ts.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if ts.write_all(&buf[..n]).await.is_err() || ts.flush().await.is_err() {
                            break;
                        }
                    }
                    let _ = ts.shutdown().await;
                }
            });
        }
    });
    let plain_echo_addr = start_tcp_echo_server().await;
    let udp_echo_1 = start_udp_echo_server().await;
    let udp_echo_2 = start_udp_echo_server().await;

    // Reserve a free port for sing-box REALITY inbound
    let sb_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("sing-box-reality.json");
    let sb_uuid = "11111111-2222-3333-4444-555555555555";
    let sb_priv = "KLHaJcBtZAQmkTRcl9dQXziUs9X-vT6abAjECys071M";
    let sb_pub = "JIW9uxUzrvRXHKaPfzkSDrqrunIUelrajXlOSTk2EUU";
    let sb_json = format!(
        r#"{{
  "log": {{ "level": "warn" }},
  "inbounds": [{{
    "type": "vless",
    "listen": "127.0.0.1",
    "listen_port": {sb_port},
    "users": [{{ "uuid": "{sb_uuid}", "flow": "xtls-rprx-vision" }}],
    "tls": {{
      "enabled": true,
      "server_name": "www.example.com",
      "reality": {{
        "enabled": true,
        "handshake": {{ "server": "127.0.0.1", "server_port": {decoy_port} }},
        "private_key": "{sb_priv}",
        "short_id": ["0123456789abcdef"]
      }}
    }}
  }}],
  "outbounds": [{{ "type": "direct" }}]
}}"#
    );
    std::fs::write(&cfg_path, sb_json).unwrap();
    let sb_log_path = tmp.path().join("sing-box.log");
    let sb_log_file = std::fs::File::create(&sb_log_path).unwrap();

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _sb = ChildGuard(
        std::process::Command::new(sb_exe)
            .args(["run", "-c", cfg_path.to_str().unwrap()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::from(sb_log_file))
            .spawn()
            .expect("spawn sing-box.exe"),
    );

    // Wait until sing-box REALITY inbound starts listening
    let mut ready = false;
    for _ in 0..40 {
        if TcpStream::connect(("127.0.0.1", sb_port)).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ready,
        "sing-box REALITY inbound did not start listening on 127.0.0.1:{sb_port}"
    );

    let dns = DnsResolver::new(
        &Default::default(),
        &Default::default(),
        Arc::new(GeoDatabase::open(tmp.path())),
        false,
    );
    let cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
        "name: sb-reality\ntype: vless\nserver: 127.0.0.1\nport: {sb_port}\nuuid: {sb_uuid}\ntls: true\nudp: true\nservername: www.example.com\nclient-fingerprint: chrome\nflow: xtls-rprx-vision\nreality-opts:\n  public-key: {sb_pub}\n  short-id: '0123456789abcdef'\n"
    )).unwrap();
    let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();

    // 1. Live sing-box REALITY + Vision + Inner TLS 1.3 (128 KiB direct splice!)
    {
        let meta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], inner_tls_port))),
        );
        let dialed = ob.dial_tcp(&meta).await.unwrap_or_else(|e| {
            let log = std::fs::read_to_string(&sb_log_path).unwrap_or_default();
            panic!("live sing-box REALITY handshake failed: {e}\nsing-box log:\n{log}");
        });
        let inner_tls = fletch::transport::tls::connect_tls(
            dialed.stream,
            &fletch::transport::tls::TlsOptions { sni: "inner.singbox.test".into(), alpn: vec![], skip_cert_verify: true },
            Duration::from_secs(5),
        ).await.unwrap_or_else(|e| {
            let log = std::fs::read_to_string(&sb_log_path).unwrap_or_default();
            panic!("inner TLS 1.3 handshake over live sing-box REALITY+Vision failed: {e}\nsing-box log:\n{log}");
        });
        let payload: Vec<u8> = (0..(128 * 1024))
            .map(|i| ((i * 29 + 11) & 0xff) as u8)
            .collect();
        let (mut r, mut w) = tokio::io::split(inner_tls);
        let p_tx = payload.clone();
        let tx = tokio::spawn(async move {
            w.write_all(&p_tx).await.unwrap();
            w.flush().await.unwrap();
        });
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(5), r.read_exact(&mut got))
            .await
            .unwrap_or_else(|_| {
                let log = std::fs::read_to_string(&sb_log_path).unwrap_or_default();
                panic!("stage 1 timed out waiting for 128 KiB echo\nsing-box log:\n{log}");
            })
            .unwrap();
        tx.await.unwrap();
        assert_eq!(
            got, payload,
            "live sing-box REALITY+Vision 128 KiB inner TLS 1.3 payload mismatch"
        );
    }

    // 2. Live sing-box REALITY + Vision plain TCP (CMD_END 0x01)
    {
        let meta =
            Metadata::from_target(Network::Tcp, "test", None, TargetAddr::Ip(plain_echo_addr));
        let mut dialed = ob.dial_tcp(&meta).await.unwrap();
        let req = b"PLAIN-SINGBOX-VISION-ECHO-0123456789-ABCDEF";
        dialed.stream.write_all(req).await.unwrap();
        dialed.stream.flush().await.unwrap();
        let mut got = vec![0u8; req.len()];
        tokio::time::timeout(Duration::from_secs(5), dialed.stream.read_exact(&mut got))
            .await
            .unwrap_or_else(|_| {
                let log = std::fs::read_to_string(&sb_log_path).unwrap_or_default();
                panic!("stage 2 plain TCP timed out\nsing-box log:\n{log}");
            })
            .unwrap();
        assert_eq!(&got, req, "live sing-box REALITY+Vision plain TCP mismatch");
    }

    // 3. Live sing-box REALITY + Vision + multi-target XUDP
    {
        let meta = Metadata::from_target(Network::Udp, "test", None, TargetAddr::Ip(udp_echo_1));
        let dialed = ob.dial_udp(&meta).await.unwrap();
        let mut rbuf = [0u8; 256];
        let mut got1 = None;
        for _ in 0..4 {
            dialed
                .conn
                .send_to(b"sb-xudp-1", &TargetAddr::Ip(udp_echo_1))
                .await
                .unwrap();
            if let Ok(res) =
                tokio::time::timeout(Duration::from_millis(600), dialed.conn.recv_from(&mut rbuf))
                    .await
            {
                got1 = Some(res.unwrap());
                break;
            }
        }
        let (n1, src1) = got1.unwrap_or_else(|| {
            let log = std::fs::read_to_string(&sb_log_path).unwrap_or_default();
            panic!("stage 3 XUDP #1 timed out after retries\nsing-box log:\n{log}");
        });
        assert_eq!(&rbuf[..n1], b"sb-xudp-1");
        assert_eq!(src1, TargetAddr::Ip(udp_echo_1));

        let mut got2 = None;
        for _ in 0..4 {
            dialed
                .conn
                .send_to(b"sb-xudp-2", &TargetAddr::Ip(udp_echo_2))
                .await
                .unwrap();
            if let Ok(res) =
                tokio::time::timeout(Duration::from_millis(600), dialed.conn.recv_from(&mut rbuf))
                    .await
            {
                got2 = Some(res.unwrap());
                break;
            }
        }
        let (n2, src2) = got2.unwrap_or_else(|| {
            let log = std::fs::read_to_string(&sb_log_path).unwrap_or_default();
            panic!("stage 3 XUDP #2 timed out after retries\nsing-box log:\n{log}");
        });
        assert_eq!(&rbuf[..n2], b"sb-xudp-2");
        assert_eq!(src2, TargetAddr::Ip(udp_echo_2));
    }

    // 4. Live sing-box wrong short-id -> decoy fallback rejected cleanly
    {
        let bad_cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
            "name: sb-bad-sid\ntype: vless\nserver: 127.0.0.1\nport: {sb_port}\nuuid: {sb_uuid}\ntls: true\nservername: www.example.com\nflow: xtls-rprx-vision\nreality-opts:\n  public-key: {sb_pub}\n  short-id: 'ffffffff'\n"
        )).unwrap();
        let bad_ob = fletch::proxy::outbound::build_outbound(&bad_cfg, dns.clone(), true).unwrap();
        let meta =
            Metadata::from_target(Network::Tcp, "test", None, TargetAddr::Ip(plain_echo_addr));
        let err = bad_ob
            .dial_tcp(&meta)
            .await
            .err()
            .expect("sing-box decoy fallback must be rejected");
        assert!(
            err.to_string().contains("REALITY"),
            "unexpected decoy rejection error: {err}"
        );
    }
}

#[tokio::test]
async fn regression_v0161_anytls_fin_order_http_uri_hub_host_relay_lb_and_smart() {
    use fletch::proxy::group::smart::SmartGroup;
    use fletch::proxy::group::smart_engine::SmartNetwork;
    use fletch::proxy::group::MemberSource;
    use fletch::proxy::outbound::direct::DirectOutbound;
    use fletch::proxy::OutboundHandler;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio_util::sync::CancellationToken;

    async fn send_raw_http(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            match tokio::time::timeout(Duration::from_secs(2), s.read(&mut tmp)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => out.extend_from_slice(&tmp[..n]),
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let dns = DnsResolver::new(&Default::default(), &Default::default(), geo.clone(), false);

    // A. AnyTLS rapid write + immediate shutdown(): CMD_FIN must NEVER overtake CMD_SYN/CMD_PSH
    {
        let (cert, key) = generate_self_signed_tls();
        let srv_tls = Arc::new(
            fletch::ring_server_config_builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        );
        let acc = TlsAcceptor::from(srv_tls);
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = ln.local_addr().unwrap().port();
        let violations = Arc::new(AtomicUsize::new(0));
        let v_srv = violations.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = ln.accept().await {
                let acc = acc.clone();
                let v = v_srv.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let mut pw = [0u8; 32];
                    if tls.read_exact(&mut pw).await.is_err() {
                        return;
                    }
                    let Ok(plen) = tls.read_u16().await else {
                        return;
                    };
                    let mut pad = vec![0u8; plen as usize];
                    if tls.read_exact(&mut pad).await.is_err() {
                        return;
                    }
                    let mut opened = std::collections::HashSet::<u32>::new();
                    let mut got_payload = std::collections::HashMap::<u32, Vec<u8>>::new();
                    let mut seen_addr = std::collections::HashSet::<u32>::new();
                    let mut hdr = [0u8; 7];
                    while tls.read_exact(&mut hdr).await.is_ok() {
                        let cmd = hdr[0];
                        let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                        let dlen = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                        let mut body = vec![0u8; dlen];
                        if dlen > 0 && tls.read_exact(&mut body).await.is_err() {
                            break;
                        }
                        match cmd {
                            1 => {
                                opened.insert(sid);
                            }
                            2 => {
                                if !opened.contains(&sid) {
                                    v.fetch_add(1, Ordering::SeqCst);
                                }
                                if seen_addr.insert(sid) {
                                    // First PSH carries SOCKS5 target address (+ possibly coalesced payload)
                                    let (_, off) = TargetAddr::parse_socks5_slice(&body).unwrap();
                                    got_payload
                                        .entry(sid)
                                        .or_default()
                                        .extend_from_slice(&body[off..]);
                                } else {
                                    got_payload.entry(sid).or_default().extend_from_slice(&body);
                                }
                            }
                            3 => {
                                // CMD_FIN must arrive AFTER CMD_SYN and full "HELLO-ANYTLS" payload!
                                let buf = got_payload.remove(&sid).unwrap_or_default();
                                if !opened.remove(&sid) || buf != b"HELLO-ANYTLS" {
                                    v.fetch_add(1, Ordering::SeqCst);
                                }
                                let mut resp = Vec::with_capacity(16);
                                resp.push(2);
                                resp.extend_from_slice(&sid.to_be_bytes());
                                resp.extend_from_slice(&2u16.to_be_bytes());
                                resp.extend_from_slice(b"OK");
                                resp.push(3);
                                resp.extend_from_slice(&sid.to_be_bytes());
                                resp.extend_from_slice(&0u16.to_be_bytes());
                                let _ = tls.write_all(&resp).await;
                                let _ = tls.flush().await;
                            }
                            _ => {}
                        }
                    }
                });
            }
        });
        let cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
            "name: any-ord\ntype: anytls\nserver: 127.0.0.1\nport: {port}\npassword: pw\nskip-cert-verify: true\n"
        )).unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let meta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Ip("127.0.0.1:80".parse().unwrap()),
        );
        for _ in 0..16 {
            let mut d = ob.dial_tcp(&meta).await.unwrap();
            d.stream.write_all(b"HELLO-ANYTLS").await.unwrap();
            d.stream.shutdown().await.unwrap();
            let mut ok = [0u8; 2];
            tokio::time::timeout(Duration::from_secs(3), d.stream.read_exact(&mut ok))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&ok, b"OK");
        }
        assert_eq!(
            violations.load(Ordering::SeqCst),
            0,
            "AnyTLS CMD_FIN overtook CMD_SYN/CMD_PSH"
        );
    }

    // B. Mixed HTTP inbound origin-form query containing `://` + port 0 rejection
    {
        let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = up_ln.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 512];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let first = std::str::from_utf8(&buf)
                        .unwrap_or("")
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{first}",
                        first.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        let cfg =
            parse_and_validate_yaml("mixed-port: 0\nmode: direct\nlog-level: silent\n").unwrap();
        let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let sd = CancellationToken::new();
        let mixed_addr = fletch::inbound::mixed::start_mixed_listener(
            "127.0.0.1:0".parse().unwrap(),
            tun,
            sd.clone(),
        )
        .await
        .unwrap();
        let req = format!("GET /cb?url=https://example.com/a HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nConnection: close\r\n\r\n");
        let resp = send_raw_http(mixed_addr, &req).await;
        assert!(
            resp.contains("GET /cb?url=https://example.com/a HTTP/1.1"),
            "origin-form query with :// dropped: {resp}"
        );
        let mut s0 = TcpStream::connect(mixed_addr).await.unwrap();
        s0.write_all(b"CONNECT 127.0.0.1:0 HTTP/1.1\r\nHost: 127.0.0.1:0\r\n\r\n")
            .await
            .unwrap();
        let mut b0 = [0u8; 64];
        let n0 = tokio::time::timeout(Duration::from_secs(2), s0.read(&mut b0))
            .await
            .unwrap()
            .unwrap_or(0);
        assert!(
            !std::str::from_utf8(&b0[..n0]).unwrap_or("").contains("200"),
            "port 0 CONNECT must be rejected"
        );
        sd.cancel();
    }

    // C. Hub API unauthenticated DNS-rebinding Host header guard
    {
        let cfg = parse_and_validate_yaml("mixed-port: 0\nlog-level: silent\n").unwrap();
        let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let sd = CancellationToken::new();
        let ctl = fletch::hub::start_controller(
            "127.0.0.1:0",
            String::new(),
            None,
            tun,
            None,
            sd.clone(),
        )
        .await
        .unwrap();
        let bad = send_raw_http(ctl, "GET /version HTTP/1.1\r\nHost: evil.attacker.example:9090\r\nConnection: close\r\n\r\n").await;
        assert!(
            bad.starts_with("HTTP/1.1 403"),
            "DNS-rebinding Host must be 403: {bad}"
        );
        let ok_ip = send_raw_http(
            ctl,
            &format!(
                "GET /version HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                ctl.port()
            ),
        )
        .await;
        assert!(
            ok_ip.starts_with("HTTP/1.1 200"),
            "loopback IP Host must be 200: {ok_ip}"
        );
        let ok_lh = send_raw_http(
            ctl,
            &format!(
                "GET /version HTTP/1.1\r\nHost: localhost:{}\r\nConnection: close\r\n\r\n",
                ctl.port()
            ),
        )
        .await;
        assert!(
            ok_lh.starts_with("HTTP/1.1 200"),
            "localhost Host must be 200: {ok_lh}"
        );
        sd.cancel();
    }

    // D. RelayGroup with LoadBalanceGroup (round-robin) as Hop 1: TCP target & auth handshake must hit same node
    {
        async fn spawn_auth_socks5(expected_user: &'static str) -> u16 {
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = ln.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = ln.accept().await {
                    tokio::spawn(async move {
                        let mut g = [0u8; 2];
                        if s.read_exact(&mut g).await.is_err() {
                            return;
                        }
                        let mut m = vec![0u8; g[1] as usize];
                        if s.read_exact(&mut m).await.is_err() {
                            return;
                        }
                        if !m.contains(&0x02) {
                            let _ = s.write_all(&[0x05, 0xff]).await;
                            return;
                        }
                        let _ = s.write_all(&[0x05, 0x02]).await;
                        let mut uh = [0u8; 2];
                        if s.read_exact(&mut uh).await.is_err() {
                            return;
                        }
                        let mut u = vec![0u8; uh[1] as usize];
                        if s.read_exact(&mut u).await.is_err() {
                            return;
                        }
                        let Ok(pl) = s.read_u8().await else { return };
                        let mut p = vec![0u8; pl as usize];
                        if s.read_exact(&mut p).await.is_err() {
                            return;
                        }
                        if u != expected_user.as_bytes() {
                            let _ = s.write_all(&[0x01, 0x01]).await;
                            return;
                        }
                        let _ = s.write_all(&[0x01, 0x00]).await;
                        let mut req = [0u8; 3];
                        if s.read_exact(&mut req).await.is_err() {
                            return;
                        }
                        let Ok(tgt) = TargetAddr::read_socks5(&mut s).await else {
                            return;
                        };
                        let Ok(mut up) = TcpStream::connect(tgt.to_string()).await else {
                            return;
                        };
                        let _ = s
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                    });
                }
            });
            port
        }
        let echo_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_ln.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_ln.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 32];
                    if let Ok(n) = s.read(&mut b).await {
                        let _ = s.write_all(&b[..n]).await;
                    }
                });
            }
        });
        let entry_port = spawn_auth_socks5("entry").await;
        let exit_a = spawn_auth_socks5("exit-a").await;
        let exit_b = spawn_auth_socks5("exit-b").await;
        let relay_yaml = format!(
            r#"
mixed-port: 0
log-level: silent
proxies:
  - {{ name: Entry, type: socks5, server: 127.0.0.1, port: {entry_port}, username: entry, password: p }}
  - {{ name: ExitA, type: socks5, server: 127.0.0.1, port: {exit_a}, username: exit-a, password: p }}
  - {{ name: ExitB, type: socks5, server: 127.0.0.1, port: {exit_b}, username: exit-b, password: p }}
proxy-groups:
  - name: ExitLB
    type: load-balance
    strategy: round-robin
    proxies: [ExitA, ExitB]
  - name: Chain
    type: relay
    proxies: [Entry, ExitLB]
"#
        );
        let cfg = parse_and_validate_yaml(&relay_yaml).unwrap();
        let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let chain_ob = tun.get_proxy("Chain").unwrap();
        let meta = Metadata::from_target(Network::Tcp, "test", None, TargetAddr::Ip(echo_addr));
        for i in 0..6 {
            let mut d = chain_ob
                .dial_tcp(&meta)
                .await
                .unwrap_or_else(|e| panic!("relay hop #{i} mismatched: {e:#}"));
            d.stream.write_all(b"RELAY-OK").await.unwrap();
            let mut got = [0u8; 8];
            d.stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"RELAY-OK");
        }
    }

    // E. SmartGroup deferred-handshake slow origin TTFB must record Success (0 false SoftFail)
    {
        struct DeferredOriginOutbound {
            call: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl fletch::proxy::OutboundHandler for DeferredOriginOutbound {
            fn name(&self) -> &str {
                "DeferredNode"
            }
            fn proto_type(&self) -> &str {
                "Vless"
            }
            fn support_udp(&self) -> bool {
                false
            }
            async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<fletch::proxy::DialedTcp> {
                let n = self.call.fetch_add(1, Ordering::SeqCst);
                let delay_ms = if n < 2 { 15 } else { 350 };
                let (cli, mut srv) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let mut b = [0u8; 4];
                    if srv.read_exact(&mut b).await.is_ok() {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        let _ = srv.write_all(&b).await;
                    }
                });
                Ok(fletch::proxy::DialedTcp {
                    stream: Box::new(cli),
                    chain: vec!["DeferredNode".into()],
                    needs_handshake_on_first_write: true,
                })
            }
            async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<fletch::proxy::DialedUdp> {
                anyhow::bail!("no udp")
            }
        }
        let ob: Arc<dyn fletch::proxy::OutboundHandler> = Arc::new(DeferredOriginOutbound {
            call: AtomicUsize::new(0),
        });
        let reg = Arc::new(parking_lot::RwLock::new(std::collections::HashMap::from([
            ("DeferredNode".to_string(), ob.clone()),
        ])));
        let src = MemberSource::new(
            vec!["DeferredNode".into()],
            vec![],
            false,
            false,
            vec![],
            None,
            None,
            None,
            reg,
            Arc::new(parking_lot::RwLock::new(None)),
        );
        let smart = SmartGroup::new(
            "SmartSlowOrigin".into(),
            "balanced".into(),
            String::new(),
            false,
            false,
            None,
            src,
            DirectOutbound::new("DIRECT", dns, true),
        );
        let meta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Domain("slow.origin.test".into(), 443),
        );
        for _ in 0..3 {
            let mut d = smart.dial_tcp(&meta).await.unwrap();
            d.stream.write_all(b"ping").await.unwrap();
            let mut out = [0u8; 4];
            d.stream.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, b"ping");
        }
        let snap = smart.engine().snapshot(SmartNetwork::Tcp);
        assert_eq!(
            snap[0].consecutive_fails, 0,
            "slow origin TTFB on deferred proxy must NOT trigger SoftFail"
        );
        assert_eq!(
            snap[0].penalty, 0.0,
            "slow origin TTFB must not add penalty"
        );
    }
}
