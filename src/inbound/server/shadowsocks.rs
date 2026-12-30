use super::{
    bind_server_tcp, bind_server_udp, make_server_meta, spawn_tcp_accept_loop, ServerUdpDispatcher,
    HS_TIMEOUT,
};
use crate::{
    common::{
        stream::{BoxedStream as BoxS, PrefixedStream},
        Network, TargetAddr,
    },
    config::ListenerConfig,
    proxy::outbound::{
        inc_nonce_le,
        shadowsocks::{
            b3_subkey, be64, check_udp_replay_window, encrypt_classic_ss_udp, AesEcb, SsAeadKey,
            SsCipherKind, SsState, MAX_CHUNK_2022, MAX_CHUNK_CLASSIC,
        },
        AeadChunkCore, AeadCodec, AeadStream, RingAead, AEAD_TAG_LEN, WRITE_BATCH_SIZE,
    },
    transport::{arr, be16, eof_err, oth_err, rand_bytes, timed, unix_secs},
    tunnel::Tunnel,
};
use anyhow::{anyhow, bail, Result};
use bytes::{BufMut, BytesMut};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    Tag as XTag, XChaCha20Poly1305, XNonce,
};
use lru::LruCache;
use parking_lot::Mutex;
use std::{
    collections::HashMap, io::Result as IoRes, net::SocketAddr, num::NonZeroUsize, sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, ReadBuf},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
};
use tokio_util::sync::CancellationToken;

#[inline]
fn salt_key(salt: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 32];
    let n = salt.len().min(32);
    k[..n].copy_from_slice(&salt[..n]);
    k
}

struct SsServerAuth {
    kind: SsCipherKind,
    server_key: Option<Arc<SsAeadKey>>,
    users: Vec<(String, Arc<SsAeadKey>)>,
    eih_users: HashMap<[u8; 16], (String, Arc<SsAeadKey>)>,
    udp_ecb: Option<AesEcb>,
    udp_xchacha: Option<XChaCha20Poly1305>,
    salt_replay: Mutex<LruCache<[u8; 32], u64>>,
    udp_salt_replay: Option<Mutex<LruCache<[u8; 32], ()>>>,
}

impl SsServerAuth {
    fn from_listener(cfg: &ListenerConfig) -> Result<Self> {
        let kind = SsCipherKind::parse(cfg.cipher.as_deref().unwrap_or("aes-128-gcm"))?;
        let server_key = cfg
            .password
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|pw| SsAeadKey::from_password(kind, pw).map(Arc::new))
            .transpose()?;
        let mut users = Vec::new();
        let mut eih_users = HashMap::new();
        for u in &cfg.users {
            if u.password.is_empty() {
                continue;
            }
            let k = Arc::new(SsAeadKey::from_password(kind, &u.password)?);
            if kind.is_2022() && kind != SsCipherKind::Ss2022ChaCha20Poly1305 {
                let id_hash: [u8; 16] = arr(blake3::hash(&k.master).as_bytes());
                eih_users.insert(id_hash, (u.username.clone(), k.clone()));
            }
            users.push((u.username.clone(), k));
        }
        if server_key.is_none() && users.is_empty() {
            bail!(
                "Shadowsocks listener '{}' has no password or users",
                cfg.name
            );
        }
        let primary = server_key
            .as_ref()
            .or_else(|| users.first().map(|(_, k)| k));
        let udp_ecb = if kind.is_2022() && kind != SsCipherKind::Ss2022ChaCha20Poly1305 {
            primary.map(|k| AesEcb::new(kind, &k.master)).transpose()?
        } else {
            None
        };
        let udp_xchacha = if kind == SsCipherKind::Ss2022ChaCha20Poly1305 {
            primary
                .map(|k| {
                    XChaCha20Poly1305::new_from_slice(&k.master)
                        .map_err(|_| anyhow!("bad XChaCha key"))
                })
                .transpose()?
        } else {
            None
        };
        let replay_cap = if kind.is_2022() { 16_384 } else { 65_536 };
        let udp_salt_replay = (!kind.is_2022())
            .then(|| Mutex::new(LruCache::new(NonZeroUsize::new(65_536).unwrap())));
        Ok(Self {
            kind,
            server_key,
            users,
            eih_users,
            udp_ecb,
            udp_xchacha,
            salt_replay: Mutex::new(LruCache::new(NonZeroUsize::new(replay_cap).unwrap())),
            udp_salt_replay,
        })
    }

    fn candidate_keys(&self) -> impl Iterator<Item = (Option<&str>, &Arc<SsAeadKey>)> {
        self.server_key
            .iter()
            .map(|k| (None, k))
            .chain(self.users.iter().map(|(u, k)| (Some(u.as_str()), k)))
    }

    /// Record an authenticated client salt to prevent replay.
    /// Must only be invoked AFTER AEAD tag verification succeeds so unauthenticated
    /// peers cannot evict legitimate entries from the replay cache.
    fn record_salt(&self, salt: &[u8]) -> bool {
        let now = unix_secs();
        let key = salt_key(salt);
        let mut cache = self.salt_replay.lock();
        if let Some(&ts) = cache.get(&key) {
            // SS2022 headers carry a +/-30s authenticated timestamp, so a 60s salt window suffices.
            // Classic Shadowsocks has no timestamp, so salts must remain blocked until LRU eviction.
            if !self.kind.is_2022() || now.saturating_sub(ts) <= 60 {
                return false;
            }
        }
        cache.put(key, now);
        true
    }

    /// Record an authenticated Classic AEAD UDP packet salt in a dedicated UDP replay cache
    /// so high UDP packet rates cannot evict TCP salts.
    /// Must only be invoked AFTER AEAD tag verification succeeds.
    fn record_udp_salt(&self, salt: &[u8]) -> bool {
        let Some(cache) = &self.udp_salt_replay else {
            return true;
        };
        let key = salt_key(salt);
        let mut cache = cache.lock();
        if cache.get(&key).is_some() {
            return false;
        }
        cache.put(key, ());
        true
    }
}

struct SsServerState {
    key: Arc<SsAeadKey>,
    client_salt: [u8; 32],
    enc: Option<RingAead>,
    en: [u8; 12],
    dec: RingAead,
    dn: [u8; 12],
    sent: bool,
}

impl SsServerState {
    fn init_resp(&mut self, wb: &mut BytesMut, init: &[u8]) -> IoRes<()> {
        let slen = self.key.kind.key_len();
        let mut ssalt = [0u8; 32];
        loop {
            rand_bytes(&mut ssalt[..slen]);
            if ssalt[..slen] != self.client_salt[..slen] {
                break;
            }
        }
        let salt = &ssalt[..slen];
        let cipher = self.key.aead(salt).map_err(oth_err)?;
        wb.extend_from_slice(salt);
        if self.key.kind.is_2022() {
            let mut fixed = [0u8; 43];
            let plen = 11 + slen;
            fixed[0] = 1;
            fixed[1..9].copy_from_slice(&unix_secs().to_be_bytes());
            fixed[9..9 + slen].copy_from_slice(&self.client_salt[..slen]);
            fixed[9 + slen..11 + slen].copy_from_slice(&(init.len() as u16).to_be_bytes());
            wb.reserve(plen + AEAD_TAG_LEN + init.len() + AEAD_TAG_LEN);
            let o = wb.len();
            wb.extend_from_slice(&fixed[..plen]);
            cipher
                .seal_in_place_append(self.en, &[], wb, o)
                .map_err(oth_err)?;
            inc_nonce_le(&mut self.en);
            if !init.is_empty() {
                let bo = wb.len();
                wb.extend_from_slice(init);
                cipher
                    .seal_in_place_append(self.en, &[], wb, bo)
                    .map_err(oth_err)?;
                inc_nonce_le(&mut self.en);
            }
        } else if !init.is_empty() {
            SsState::seal_chunks(self.key.kind, &cipher, &mut self.en, init, wb)?;
        }
        self.enc = Some(cipher);
        self.sent = true;
        Ok(())
    }
}

impl AeadCodec for SsServerState {
    const TAG_EXTRA: usize = AEAD_TAG_LEN;
    fn process_incoming(
        &mut self,
        core: &mut AeadChunkCore,
        dst: &mut ReadBuf<'_>,
        init: usize,
    ) -> IoRes<()> {
        SsState::open_chunks(self.key.kind, &self.dec, &mut self.dn, core, dst, init)
    }

    fn on_raw_eof(&mut self, core: &AeadChunkCore) -> IoRes<()> {
        if !core.raw_in.is_empty() || core.pend_len.is_some() {
            return Err(eof_err("Shadowsocks server stream truncated"));
        }
        Ok(())
    }

    fn encode_write(&mut self, buf: &[u8], wb: &mut BytesMut) -> IoRes<usize> {
        if !self.sent {
            let max_i = if self.key.kind.is_2022() {
                MAX_CHUNK_2022
            } else {
                MAX_CHUNK_CLASSIC
            };
            let t = buf.len().min(max_i);
            self.init_resp(wb, &buf[..t])?;
            return Ok(t);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let (t, cipher, mut n) = (
            buf.len().min(WRITE_BATCH_SIZE),
            self.enc.as_ref().unwrap(),
            self.en,
        );
        SsState::seal_chunks(self.key.kind, cipher, &mut n, &buf[..t], wb)?;
        self.en = n;
        Ok(t)
    }

    fn on_before_flush(&mut self, wb: &mut BytesMut) -> IoRes<()> {
        if !self.sent {
            self.init_resp(wb, &[])?;
        }
        Ok(())
    }
}

async fn handle_ss_tcp(
    mut tcp: TcpStream,
    peer: SocketAddr,
    auth: Arc<SsServerAuth>,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
) -> Result<()> {
    let slen = auth.kind.key_len();
    let (target, user, key, csalt, dec, dn, init_plain) = timed(
        HS_TIMEOUT,
        async {
            let mut csalt = [0u8; 32];
            tcp.read_exact(&mut csalt[..slen]).await?;
            if auth.kind.is_2022() {
                let (user, key) = if !auth.eih_users.is_empty() {
                    let srv = auth
                        .server_key
                        .as_ref()
                        .ok_or_else(|| anyhow!("SS2022 multi-user requires server password"))?;
                    let mut eih = [0u8; 16];
                    tcp.read_exact(&mut eih).await?;
                    let id_sub = b3_subkey(
                        "shadowsocks 2022 identity subkey",
                        &srv.master,
                        &csalt[..slen],
                    );
                    let mut blk = *aes::Block::from_slice(&eih);
                    AesEcb::new(auth.kind, &id_sub[..slen])?.dec(&mut blk);
                    let id_hash: [u8; 16] = blk.into();
                    let (uname, ukey) = auth
                        .eih_users
                        .get(&id_hash)
                        .ok_or_else(|| anyhow!("unknown SS2022 EIH user"))?;
                    (Some(uname.clone()), ukey.clone())
                } else {
                    let k = auth
                        .server_key
                        .clone()
                        .or_else(|| auth.users.first().map(|(_, k)| k.clone()))
                        .ok_or_else(|| anyhow!("missing SS2022 key"))?;
                    (None, k)
                };
                let dec = key.aead(&csalt[..slen])?;
                let mut dn = [0u8; 12];
                let mut fixed_ct = [0u8; 11 + AEAD_TAG_LEN];
                tcp.read_exact(&mut fixed_ct).await?;
                let fixed = dec.open_in_place(dn, &[], &mut fixed_ct)?;
                inc_nonce_le(&mut dn);
                if fixed[0] != 0 || be64(&fixed[1..]).abs_diff(unix_secs()) > 30 {
                    bail!("invalid SS2022 request header");
                }
                if !auth.record_salt(&csalt[..slen]) {
                    bail!("replayed Shadowsocks salt");
                }
                let var_len = be16(&fixed[9..]) as usize;
                let mut var_ct = vec![0u8; var_len + AEAD_TAG_LEN];
                tcp.read_exact(&mut var_ct).await?;
                let var = dec.open_in_place(dn, &[], &mut var_ct)?;
                inc_nonce_le(&mut dn);
                let (target, consumed) = TargetAddr::parse_socks5_slice(var)?;
                if consumed + 2 > var.len() {
                    bail!("SS2022 variable header missing padding len");
                }
                let pad_len = be16(&var[consumed..]) as usize;
                let data_off = consumed + 2 + pad_len;
                if data_off > var.len() {
                    bail!("SS2022 padding out of bounds");
                }
                Ok::<_, anyhow::Error>((
                    target,
                    user,
                    key,
                    csalt,
                    dec,
                    dn,
                    var[data_off..].to_vec(),
                ))
            } else {
                let mut len_ct = [0u8; 2 + AEAD_TAG_LEN];
                tcp.read_exact(&mut len_ct).await?;
                let mut matched = None;
                for (uname, k) in auth.candidate_keys() {
                    let dec = k.aead(&csalt[..slen])?;
                    let mut try_ct = len_ct;
                    if let Ok(pl) = dec.open_in_place([0u8; 12], &[], &mut try_ct) {
                        let raw_len = be16(pl);
                        if (raw_len & 0xc000) != 0 {
                            bail!("invalid Shadowsocks AEAD chunk length");
                        }
                        let clen = raw_len as usize;
                        matched = Some((uname.map(str::to_string), k.clone(), dec, clen));
                        break;
                    }
                }
                let (user, key, dec, clen) =
                    matched.ok_or_else(|| anyhow!("Shadowsocks auth failed"))?;
                let mut dn = [0u8; 12];
                inc_nonce_le(&mut dn);
                let mut body_ct = vec![0u8; clen + AEAD_TAG_LEN];
                tcp.read_exact(&mut body_ct).await?;
                let body = dec.open_in_place(dn, &[], &mut body_ct)?;
                inc_nonce_le(&mut dn);
                if !auth.record_salt(&csalt[..slen]) {
                    bail!("replayed Shadowsocks salt");
                }
                let (target, consumed) = TargetAddr::parse_socks5_slice(body)?;
                Ok((target, user, key, csalt, dec, dn, body[consumed..].to_vec()))
            }
        },
        "Shadowsocks server handshake timeout",
    )
    .await?;

    let stream = AeadStream::new_stream(
        Box::new(tcp) as BoxS,
        SsServerState {
            key,
            client_salt: csalt,
            enc: None,
            en: [0; 12],
            dec,
            dn,
            sent: false,
        },
    );
    let cli: BoxS = if init_plain.is_empty() {
        Box::new(stream)
    } else {
        Box::new(PrefixedStream::new(init_plain, stream))
    };
    let meta = make_server_meta(Network::Tcp, "Shadowsocks", &cfg, peer, user, target);
    tun.handle_tcp_stream(cli, meta).await
}

struct Ss2022AesState {
    tx_ecb: AesEcb,
    tx_body: RingAead,
    rx_body: RingAead,
}

enum SsUdpSessCrypto {
    Classic,
    XChaCha,
    Aes2022(Box<Ss2022AesState>),
}

const MAX_SS_UDP_SESSIONS: usize = 2048;
const SS2022_UDP_REPLAY_CAP: usize = 16_384;
// SS-2022 UDP packets carry an authenticated +/-30s timestamp (60s total acceptance span).
// Retain replay windows for at least 65s independent of session eviction or idle expiry.
#[doc(hidden)]
pub const SS2022_UDP_REPLAY_TTL_SECS: u64 = 65;

#[inline]
fn ss_key_id(key: &Arc<SsAeadKey>) -> usize {
    Arc::as_ptr(key) as usize
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum SsUdpSessionKey {
    Classic(SocketAddr),
    Ss2022 { key_id: usize, csid: u64 },
}

struct Ss2022ReplayEntry {
    window: (u64, u64),
    last_seen: u64,
}

#[doc(hidden)]
pub struct Ss2022ReplayCache {
    cache: LruCache<(usize, u64), Ss2022ReplayEntry>,
    ttl_secs: u64,
}

impl Ss2022ReplayCache {
    pub fn new(cap: usize, ttl_secs: u64) -> Self {
        Self {
            cache: LruCache::new(NonZeroUsize::new(cap.max(1)).unwrap()),
            ttl_secs,
        }
    }

    pub fn check_at(&mut self, key_id: usize, csid: u64, pid: u64, now: u64) -> bool {
        let rkey = (key_id, csid);
        if let Some(entry) = self.cache.peek_mut(&rkey) {
            if now.saturating_sub(entry.last_seen) > self.ttl_secs {
                entry.window = (0, 0);
            }
            if !check_udp_replay_window(&mut entry.window, pid) {
                return false;
            }
            entry.last_seen = now;
            self.cache.promote(&rkey);
            return true;
        }
        let mut window = (0, 0);
        let ok = check_udp_replay_window(&mut window, pid);
        debug_assert!(ok);
        self.cache.put(
            rkey,
            Ss2022ReplayEntry {
                window,
                last_seen: now,
            },
        );
        true
    }

    fn check(&mut self, key_id: usize, csid: u64, pid: u64) -> bool {
        self.check_at(key_id, csid, pid, unix_secs())
    }

    pub fn sweep_expired(&mut self, now: u64) {
        while let Some((_, entry)) = self.cache.peek_lru() {
            if now.saturating_sub(entry.last_seen) > self.ttl_secs {
                self.cache.pop_lru();
            } else {
                break;
            }
        }
    }
}

type DecryptedSsUdpReq<'a> = (
    Option<String>,
    Arc<SsAeadKey>,
    u64,
    u64,
    TargetAddr,
    &'a [u8],
);

struct SsUdpSession {
    disp: ServerUdpDispatcher<SsUdpSessionKey>,
    peer: SocketAddr,
    user: Option<String>,
    key: Arc<SsAeadKey>,
    crypto: SsUdpSessCrypto,
    srv_sid: u64,
    srv_pid: u64,
}

fn parse_ss2022_udp_req_body(body: &[u8]) -> Result<(TargetAddr, &[u8])> {
    if body.len() < 11 || body[0] != 0 || be64(&body[1..9]).abs_diff(unix_secs()) > 30 {
        bail!("bad SS2022 UDP header");
    }
    let aoff = 11 + be16(&body[9..11]) as usize;
    if aoff >= body.len() {
        bail!("SS2022 UDP pad OOB");
    }
    let (addr, c) = TargetAddr::parse_socks5_slice(&body[aoff..])?;
    Ok((addr, &body[aoff + c..]))
}

fn encrypt_ss_udp_resp(
    auth: &SsServerAuth,
    sess: &SsUdpSession,
    srv_pid: u64,
    cli_sid: u64,
    src: &TargetAddr,
    payload: &[u8],
    out: &mut BytesMut,
) -> Result<()> {
    out.clear();
    match &sess.crypto {
        SsUdpSessCrypto::Classic => encrypt_classic_ss_udp(&sess.key, src, payload, out),
        SsUdpSessCrypto::XChaCha => {
            let cipher = auth
                .udp_xchacha
                .as_ref()
                .ok_or_else(|| anyhow!("missing XChaCha cipher"))?;
            out.reserve(120 + payload.len() + AEAD_TAG_LEN);
            out.resize(24, 0);
            rand_bytes(&mut out[..24]);
            let nonce = *XNonce::from_slice(&out[..24]);
            out.put_u64(sess.srv_sid);
            out.put_u64(srv_pid);
            out.put_u8(1);
            out.put_u64(unix_secs());
            out.put_u64(cli_sid);
            out.put_u16(0);
            src.write_socks5(out)?;
            out.extend_from_slice(payload);
            let tag = cipher
                .encrypt_in_place_detached(&nonce, b"", &mut out[24..])
                .map_err(|_| anyhow!("SS2022 XChaCha UDP enc"))?;
            out.extend_from_slice(&tag);
            Ok(())
        }
        SsUdpSessCrypto::Aes2022(st) => {
            let mut hdr = [0u8; 16];
            hdr[..8].copy_from_slice(&sess.srv_sid.to_be_bytes());
            hdr[8..16].copy_from_slice(&srv_pid.to_be_bytes());
            let mut hblk = aes::Block::from(hdr);
            st.tx_ecb.enc(&mut hblk);
            out.reserve(96 + payload.len() + AEAD_TAG_LEN);
            out.extend_from_slice(&hblk);
            let bo = out.len();
            out.put_u8(1);
            out.put_u64(unix_secs());
            out.put_u64(cli_sid);
            out.put_u16(0);
            src.write_socks5(out)?;
            out.extend_from_slice(payload);
            st.tx_body
                .seal_in_place_append(arr(&hdr[4..]), &[], out, bo)?;
            Ok(())
        }
    }
}

fn decrypt_ss_udp_req<'a>(
    auth: &SsServerAuth,
    sessions: &HashMap<SsUdpSessionKey, SsUdpSession>,
    peer: SocketAddr,
    pkt: &'a mut [u8],
    scratch: &'a mut Vec<u8>,
) -> Result<DecryptedSsUdpReq<'a>> {
    match auth.kind {
        k if !k.is_2022() => {
            let sl = k.key_len();
            if pkt.len() <= sl + AEAD_TAG_LEN {
                bail!("short classic SS UDP");
            }
            let (salt, rest) = pkt.split_at_mut(sl);
            let single = auth.server_key.is_some() as usize + auth.users.len() == 1;
            let cached = sessions.get(&SsUdpSessionKey::Classic(peer));
            let cached_key = cached.map(|s| &s.key);
            let candidates = cached
                .into_iter()
                .map(|s| (s.user.as_deref(), &s.key))
                .chain(
                    auth.candidate_keys()
                        .filter(|(_, k)| !cached_key.is_some_and(|ck| Arc::ptr_eq(k, ck))),
                );
            let mut matched = None;
            for (uname, key) in candidates {
                let buf: &mut [u8] = if single {
                    rest
                } else {
                    scratch.clear();
                    scratch.extend_from_slice(rest);
                    scratch.as_mut_slice()
                };
                if let Ok(p) = key.aead(salt)?.open_in_place([0u8; 12], &[], buf) {
                    if !auth.record_udp_salt(salt) {
                        bail!("replayed Shadowsocks UDP salt");
                    }
                    let (addr, c) = TargetAddr::parse_socks5_slice(p)?;
                    matched = Some((uname.map(str::to_string), key.clone(), addr, c, p.len()));
                    break;
                }
            }
            if let Some((user, key, addr, start, end)) = matched {
                let payload = if single {
                    &rest[start..end]
                } else {
                    &scratch[start..end]
                };
                return Ok((user, key, 0, 0, addr, payload));
            }
            bail!("classic SS UDP auth failed")
        }
        SsCipherKind::Ss2022ChaCha20Poly1305 => {
            if pkt.len() <= 24 + AEAD_TAG_LEN {
                bail!("short SS2022 XChaCha UDP");
            }
            let key = auth
                .server_key
                .clone()
                .or_else(|| auth.users.first().map(|(_, k)| k.clone()))
                .ok_or_else(|| anyhow!("missing SS2022 XChaCha key"))?;
            let cipher = auth
                .udp_xchacha
                .as_ref()
                .ok_or_else(|| anyhow!("missing XChaCha cipher"))?;
            let nonce = *XNonce::from_slice(&pkt[..24]);
            let clen = pkt.len() - 24 - AEAD_TAG_LEN;
            let (ct, tag) = pkt[24..].split_at_mut(clen);
            cipher
                .decrypt_in_place_detached(&nonce, b"", ct, XTag::from_slice(tag))
                .map_err(|_| anyhow!("SS2022 XChaCha UDP dec"))?;
            if ct.len() < 27 {
                bail!("short SS2022 XChaCha body");
            }
            let (csid, pid) = (be64(&ct[..8]), be64(&ct[8..16]));
            let (addr, payload) = parse_ss2022_udp_req_body(&ct[16..])?;
            Ok((None, key, csid, pid, addr, payload))
        }
        _ => {
            let has_eih = !auth.eih_users.is_empty();
            let min_len = 16 + if has_eih { 16 } else { 0 } + AEAD_TAG_LEN;
            if pkt.len() <= min_len {
                bail!("short SS2022 AES UDP");
            }
            let srv = auth
                .server_key
                .as_ref()
                .or_else(|| auth.users.first().map(|(_, k)| k))
                .ok_or_else(|| anyhow!("missing SS2022 key"))?;
            let ecb = auth
                .udp_ecb
                .as_ref()
                .ok_or_else(|| anyhow!("missing SS2022 ECB"))?;
            let mut hblk = *aes::Block::from_slice(&pkt[..16]);
            ecb.dec(&mut hblk);
            let hdr: [u8; 16] = hblk.into();
            let (csid, pid) = (be64(&hdr[..8]), be64(&hdr[8..16]));
            let (user, key, body_off) = if has_eih {
                let mut eblk = *aes::Block::from_slice(&pkt[16..32]);
                ecb.dec(&mut eblk);
                let mut uh = [0u8; 16];
                for i in 0..16 {
                    uh[i] = eblk[i] ^ hdr[i];
                }
                let (uname, ukey) = auth
                    .eih_users
                    .get(&uh)
                    .ok_or_else(|| anyhow!("unknown SS2022 UDP EIH user"))?;
                (Some(uname.clone()), ukey.clone(), 32)
            } else {
                (None, srv.clone(), 16)
            };
            let nonce: [u8; 12] = arr(&hdr[4..]);
            let skey = SsUdpSessionKey::Ss2022 {
                key_id: ss_key_id(&key),
                csid,
            };
            let body = if let Some(SsUdpSessCrypto::Aes2022(st)) = sessions
                .get(&skey)
                .filter(|s| Arc::ptr_eq(&s.key, &key))
                .map(|s| &s.crypto)
            {
                st.rx_body.open_in_place(nonce, &[], &mut pkt[body_off..])?
            } else {
                key.aead(&hdr[..8])?
                    .open_in_place(nonce, &[], &mut pkt[body_off..])?
            };
            let (addr, payload) = parse_ss2022_udp_req_body(body)?;
            Ok((user, key, csid, pid, addr, payload))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_ss_udp_session(
    tun: &Arc<Tunnel>,
    cfg: &ListenerConfig,
    peer: SocketAddr,
    user: Option<String>,
    key: Arc<SsAeadKey>,
    csid: u64,
    skey: SsUdpSessionKey,
    resp_tx: &mpsc::Sender<(SsUdpSessionKey, Vec<u8>, TargetAddr)>,
    cancel: &CancellationToken,
) -> Option<SsUdpSession> {
    let srv_sid: u64 = loop {
        let s: u64 = rand::random();
        if s != csid {
            break s;
        }
    };
    let crypto = match key.kind {
        k if !k.is_2022() => SsUdpSessCrypto::Classic,
        SsCipherKind::Ss2022ChaCha20Poly1305 => SsUdpSessCrypto::XChaCha,
        k => {
            let (Ok(tx_ecb), Ok(tx_body), Ok(rx_body)) = (
                AesEcb::new(k, &key.master),
                key.aead(&srv_sid.to_be_bytes()),
                key.aead(&csid.to_be_bytes()),
            ) else {
                return None;
            };
            SsUdpSessCrypto::Aes2022(Box::new(Ss2022AesState {
                tx_ecb,
                tx_body,
                rx_body,
            }))
        }
    };
    Some(SsUdpSession {
        disp: ServerUdpDispatcher::with_tx(
            tun.clone(),
            cfg.clone(),
            "Shadowsocks",
            peer,
            user.clone(),
            skey,
            resp_tx.clone(),
            cancel.child_token(),
        ),
        peer,
        user,
        key,
        crypto,
        srv_sid,
        srv_pid: 0,
    })
}

pub async fn start_shadowsocks_listener(
    bind: SocketAddr,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let auth = Arc::new(SsServerAuth::from_listener(&cfg)?);
    let tcp_ln = bind_server_tcp(bind)?;
    let udp_sock = if cfg.udp.unwrap_or(true) {
        Some(Arc::new(UdpSocket::from_std(bind_server_udp(
            bind, false,
        )?)?))
    } else {
        None
    };

    let (t_auth, t_cfg, t_tun) = (auth.clone(), cfg.clone(), tun.clone());
    spawn_tcp_accept_loop(tcp_ln, "SS", cancel.clone(), move |s, peer| {
        handle_ss_tcp(s, peer, t_auth.clone(), t_cfg.clone(), t_tun.clone())
    });

    if let Some(udp) = udp_sock {
        tokio::spawn(async move {
            let (resp_tx, mut resp_rx) =
                mpsc::channel::<(SsUdpSessionKey, Vec<u8>, TargetAddr)>(256);
            let mut sessions: HashMap<SsUdpSessionKey, SsUdpSession> = HashMap::new();
            let mut ss2022_replay = Ss2022ReplayCache::new(
                if auth.kind.is_2022() {
                    SS2022_UDP_REPLAY_CAP
                } else {
                    1
                },
                SS2022_UDP_REPLAY_TTL_SECS,
            );
            let mut buf = vec![0u8; 65535];
            let mut scratch = Vec::new();
            let mut enc_buf = BytesMut::new();
            let mut sweep = tokio::time::interval(cfg.udp_sweep_interval());
            sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = sweep.tick() => {
                        sessions.retain(|_, s| {
                            s.disp.sweep_dead();
                            !s.disp.is_idle_expired()
                        });
                        if auth.kind.is_2022() {
                            ss2022_replay.sweep_expired(unix_secs());
                        }
                    }
                    Some((skey, data, src)) = resp_rx.recv() => {
                        if let Some(s) = sessions.get_mut(&skey) {
                            let p = s.srv_pid;
                            s.srv_pid = s.srv_pid.wrapping_add(1);
                            let csid = match skey {
                                SsUdpSessionKey::Classic(_) => 0,
                                SsUdpSessionKey::Ss2022 { csid, .. } => csid,
                            };
                            if encrypt_ss_udp_resp(&auth, s, p, csid, &src, &data, &mut enc_buf).is_ok() {
                                let _ = udp.send_to(&enc_buf, s.peer).await;
                            }
                        }
                    }
                    r = udp.recv_from(&mut buf) => {
                        let Ok((n, peer)) = r else { continue };
                        let Ok((user, key, csid, pid, target, payload)) =
                            decrypt_ss_udp_req(&auth, &sessions, peer, &mut buf[..n], &mut scratch)
                        else {
                            continue;
                        };
                        let skey = if auth.kind.is_2022() {
                            let key_id = ss_key_id(&key);
                            if !ss2022_replay.check(key_id, csid, pid) {
                                continue;
                            }
                            SsUdpSessionKey::Ss2022 { key_id, csid }
                        } else {
                            SsUdpSessionKey::Classic(peer)
                        };
                        if !sessions.contains_key(&skey) && sessions.len() >= MAX_SS_UDP_SESSIONS {
                            sessions.retain(|_, s| {
                                s.disp.sweep_dead();
                                !s.disp.is_idle_expired()
                            });
                            if sessions.len() >= MAX_SS_UDP_SESSIONS {
                                if let Some(old) = sessions
                                    .iter()
                                    .max_by_key(|(_, s)| s.disp.idle_ms())
                                    .map(|(k, _)| *k)
                                {
                                    sessions.remove(&old);
                                }
                            }
                        }
                        let entry = match sessions.entry(skey) {
                            std::collections::hash_map::Entry::Occupied(mut e) => {
                                if matches!(skey, SsUdpSessionKey::Classic(_))
                                    && !Arc::ptr_eq(&e.get().key, &key)
                                {
                                    let Some(new_sess) = build_ss_udp_session(
                                        &tun, &cfg, peer, user, key, csid, skey, &resp_tx, &cancel,
                                    ) else {
                                        continue;
                                    };
                                    *e.get_mut() = new_sess;
                                    e.into_mut()
                                } else {
                                    let sess = e.into_mut();
                                    // Update reply target only after AEAD and replay checks pass,
                                    // preserving legitimate SS-2022 NAT rebinding.
                                    sess.peer = peer;
                                    sess
                                }
                            }
                            std::collections::hash_map::Entry::Vacant(v) => {
                                let Some(new_sess) = build_ss_udp_session(
                                    &tun, &cfg, peer, user, key, csid, skey, &resp_tx, &cancel,
                                ) else {
                                    continue;
                                };
                                v.insert(new_sess)
                            }
                        };
                        entry.disp.touch();
                        let _ = entry.disp.send(target, payload).await;
                    }
                }
            }
            sessions.clear();
        });
    }
    Ok(())
}

#[doc(hidden)]
pub fn check_ss_salt_replay_for_test(
    cfg: &ListenerConfig,
    salt: &[u8],
) -> Result<(bool, bool, bool, bool)> {
    let auth = SsServerAuth::from_listener(cfg)?;
    Ok((
        auth.record_udp_salt(salt),
        auth.record_udp_salt(salt),
        auth.record_salt(salt),
        auth.record_salt(salt),
    ))
}

#[doc(hidden)]
pub struct ClassicSsUdpBenchHarness {
    auth: SsServerAuth,
    sessions: HashMap<SsUdpSessionKey, SsUdpSession>,
    scratch: Vec<u8>,
    enc_buf: BytesMut,
}

#[doc(hidden)]
impl ClassicSsUdpBenchHarness {
    pub fn new(cfg: &ListenerConfig) -> Result<Self> {
        Ok(Self {
            auth: SsServerAuth::from_listener(cfg)?,
            sessions: HashMap::new(),
            scratch: Vec::new(),
            enc_buf: BytesMut::new(),
        })
    }

    pub fn encrypt_for_user(
        &self,
        user_idx: usize,
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        let (_, key) = self
            .auth
            .users
            .get(user_idx)
            .ok_or_else(|| anyhow!("user_idx {user_idx} out of range"))?;
        let mut out = BytesMut::new();
        encrypt_classic_ss_udp(key, target, payload, &mut out)?;
        Ok(out.to_vec())
    }

    pub fn cache_peer(
        &mut self,
        tun: Arc<Tunnel>,
        cfg: &ListenerConfig,
        peer: SocketAddr,
        user_idx: usize,
    ) -> Result<()> {
        let (uname, key) = self
            .auth
            .users
            .get(user_idx)
            .ok_or_else(|| anyhow!("user_idx {user_idx} out of range"))?;
        let (resp_tx, _resp_rx) = mpsc::channel(1);
        let cancel = CancellationToken::new();
        let skey = SsUdpSessionKey::Classic(peer);
        let sess = build_ss_udp_session(
            &tun,
            cfg,
            peer,
            Some(uname.clone()),
            key.clone(),
            0,
            skey,
            &resp_tx,
            &cancel,
        )
        .ok_or_else(|| anyhow!("failed to build Classic SS UDP session"))?;
        self.sessions.insert(skey, sess);
        Ok(())
    }

    pub fn cache_single_key_session(
        &mut self,
        tun: Arc<Tunnel>,
        cfg: &ListenerConfig,
        peer: SocketAddr,
        csid: u64,
    ) -> Result<()> {
        let key = self
            .auth
            .server_key
            .clone()
            .or_else(|| self.auth.users.first().map(|(_, k)| k.clone()))
            .ok_or_else(|| anyhow!("missing Shadowsocks key"))?;
        let (resp_tx, _resp_rx) = mpsc::channel(1);
        let cancel = CancellationToken::new();
        let skey = if self.auth.kind.is_2022() {
            SsUdpSessionKey::Ss2022 {
                key_id: ss_key_id(&key),
                csid,
            }
        } else {
            SsUdpSessionKey::Classic(peer)
        };
        let sess = build_ss_udp_session(&tun, cfg, peer, None, key, csid, skey, &resp_tx, &cancel)
            .ok_or_else(|| anyhow!("failed to build SS UDP session"))?;
        self.sessions.insert(skey, sess);
        Ok(())
    }

    /// Pre-fill Classic UDP salt LRU cache to capacity so steady-state benchmarks
    /// measure per-packet allocations rather than initial LRU node growth.
    pub fn warm_udp_salt_cache(&self) {
        if let Some(cache) = &self.auth.udp_salt_replay {
            let mut c = cache.lock();
            let cap = c.cap().get();
            for i in 0..cap {
                let mut k = [0u8; 32];
                k[..8].copy_from_slice(&(i as u64).to_le_bytes());
                k[31] = 0xFF;
                c.put(k, ());
            }
        }
    }

    /// Baseline: uncached linear scan with a fresh per-packet scratch Vec.
    pub fn decrypt_uncached_fresh_scratch(
        &self,
        peer: SocketAddr,
        pkt: &mut [u8],
    ) -> Result<(Option<String>, TargetAddr, Vec<u8>)> {
        let mut scratch = Vec::new();
        let (user, _, _, _, addr, payload) =
            decrypt_ss_udp_req(&self.auth, &HashMap::new(), peer, pkt, &mut scratch)?;
        Ok((user, addr, payload.to_vec()))
    }

    /// Optimized: cached peer key fast-path with loop-scoped scratch buffer reuse.
    pub fn decrypt_cached_reused_scratch(
        &mut self,
        peer: SocketAddr,
        pkt: &mut [u8],
    ) -> Result<(Option<String>, TargetAddr, Vec<u8>)> {
        let (user, _, _, _, addr, payload) =
            decrypt_ss_udp_req(&self.auth, &self.sessions, peer, pkt, &mut self.scratch)?;
        Ok((user, addr, payload.to_vec()))
    }

    /// Baseline: decrypt with fresh scratch and copy payload into a newly allocated Vec.
    pub fn decrypt_allocating(
        &self,
        peer: SocketAddr,
        pkt: &mut [u8],
    ) -> Result<(TargetAddr, Vec<u8>)> {
        let mut scratch = Vec::new();
        let (_, _, _, _, addr, payload) =
            decrypt_ss_udp_req(&self.auth, &self.sessions, peer, pkt, &mut scratch)?;
        Ok((addr, payload.to_vec()))
    }

    /// Optimized: decrypt with borrowed payload slice directly from `pkt` or `self.scratch`.
    pub fn decrypt_borrowed<'a>(
        &'a mut self,
        peer: SocketAddr,
        pkt: &'a mut [u8],
    ) -> Result<(TargetAddr, &'a [u8])> {
        let (_, _, _, _, addr, payload) =
            decrypt_ss_udp_req(&self.auth, &self.sessions, peer, pkt, &mut self.scratch)?;
        Ok((addr, payload))
    }

    /// Baseline: encrypt server UDP response into a freshly allocated BytesMut.
    pub fn encrypt_resp_fresh(
        &self,
        peer: SocketAddr,
        csid: u64,
        srv_pid: u64,
        src: &TargetAddr,
        payload: &[u8],
    ) -> Result<BytesMut> {
        let skey = self.session_key(peer, csid)?;
        let sess = self
            .sessions
            .get(&skey)
            .ok_or_else(|| anyhow!("session not cached"))?;
        let mut out = BytesMut::new();
        encrypt_ss_udp_resp(&self.auth, sess, srv_pid, csid, src, payload, &mut out)?;
        Ok(out)
    }

    /// Optimized: encrypt server UDP response reusing `self.enc_buf`.
    pub fn encrypt_resp_reused(
        &mut self,
        peer: SocketAddr,
        csid: u64,
        srv_pid: u64,
        src: &TargetAddr,
        payload: &[u8],
    ) -> Result<&[u8]> {
        let skey = self.session_key(peer, csid)?;
        let sess = self
            .sessions
            .get(&skey)
            .ok_or_else(|| anyhow!("session not cached"))?;
        encrypt_ss_udp_resp(
            &self.auth,
            sess,
            srv_pid,
            csid,
            src,
            payload,
            &mut self.enc_buf,
        )?;
        Ok(&self.enc_buf)
    }

    fn session_key(&self, peer: SocketAddr, csid: u64) -> Result<SsUdpSessionKey> {
        if self.auth.kind.is_2022() {
            let key = self
                .auth
                .server_key
                .as_ref()
                .or_else(|| self.auth.users.first().map(|(_, k)| k))
                .ok_or_else(|| anyhow!("missing Shadowsocks key"))?;
            Ok(SsUdpSessionKey::Ss2022 {
                key_id: ss_key_id(key),
                csid,
            })
        } else {
            Ok(SsUdpSessionKey::Classic(peer))
        }
    }
}
