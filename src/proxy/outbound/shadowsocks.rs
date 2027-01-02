use super::{
    inc_nonce_le, prelude::*, AeadChunkCore, AeadCodec, AeadStream, RingAead, AEAD_TAG_LEN,
    WRITE_BATCH_SIZE,
};
use chacha20poly1305::{aead::AeadInPlace, Tag as XTag, XChaCha20Poly1305, XNonce};
use {
    aes::{
        cipher::{BlockDecrypt, BlockEncrypt, KeyInit},
        Aes128, Aes256,
    },
    base64::Engine,
};
use {
    md5::{Digest, Md5},
    ring::{
        aead::{Algorithm, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305},
        hkdf::{KeyType, Salt, HKDF_SHA1_FOR_LEGACY_USE_ONLY},
    },
};
use {
    std::sync::atomic::{AtomicU64, Ordering},
    tokio::{net::UdpSocket, sync::Mutex},
};
pub(crate) const MAX_CHUNK_CLASSIC: usize = 0x3fff;
pub(crate) const MAX_CHUNK_2022: usize = 65_535;
#[inline]
pub(crate) fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes(arr(b))
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsCipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    Ss2022Aes128Gcm,
    Ss2022Aes256Gcm,
    Ss2022ChaCha20Poly1305,
}
impl SsCipherKind {
    pub fn parse(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Ss2022Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Ss2022Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Ss2022ChaCha20Poly1305),
            o => bail!("unsupported SS cipher '{o}'"),
        }
    }
    pub fn key_len(&self) -> usize {
        if matches!(self, Self::Aes128Gcm | Self::Ss2022Aes128Gcm) {
            16
        } else {
            32
        }
    }
    pub fn is_2022(&self) -> bool {
        matches!(
            self,
            Self::Ss2022Aes128Gcm | Self::Ss2022Aes256Gcm | Self::Ss2022ChaCha20Poly1305
        )
    }
    fn alg(self) -> &'static Algorithm {
        match self {
            Self::Aes128Gcm | Self::Ss2022Aes128Gcm => &AES_128_GCM,
            Self::Aes256Gcm | Self::Ss2022Aes256Gcm => &AES_256_GCM,
            _ => &CHACHA20_POLY1305,
        }
    }
}
#[inline]
pub(crate) fn b3_subkey(ctx: &str, k: &[u8], s: &[u8]) -> [u8; 32] {
    let (mut mat, tot) = ([0u8; 64], k.len() + s.len());
    mat[..k.len()].copy_from_slice(k);
    mat[k.len()..tot].copy_from_slice(s);
    blake3::derive_key(ctx, &mat[..tot])
}
pub(crate) struct SsAeadKey {
    pub(crate) kind: SsCipherKind,
    pub(crate) ipsks: Vec<Vec<u8>>,
    pub(crate) master: Vec<u8>,
}
impl SsAeadKey {
    pub(crate) fn from_password(kind: SsCipherKind, pw: &str) -> Result<Self> {
        let kl = kind.key_len();
        if !kind.is_2022() {
            let (mut key, mut prev) = (Vec::with_capacity(kl + 16), Vec::new());
            while key.len() < kl {
                let mut h = Md5::new();
                h.update(&prev);
                h.update(pw.as_bytes());
                prev = h.finalize().to_vec();
                key.extend_from_slice(&prev);
            }
            key.truncate(kl);
            return Ok(Self {
                kind,
                ipsks: Vec::new(),
                master: key,
            });
        }
        let parts: Vec<&str> = pw.split(':').map(str::trim).collect();
        if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
            bail!("invalid SS2022 PSK");
        }
        if parts.len() > 1 && kind == SsCipherKind::Ss2022ChaCha20Poly1305 {
            bail!("SS2022 ChaCha20 has no EIH");
        }
        let mut keys = parts
            .into_iter()
            .map(|p| {
                let d = base64::engine::general_purpose::STANDARD
                    .decode(p)
                    .map_err(|e| anyhow!("SS2022 PSK: {e}"))?;
                if d.len() != kl {
                    bail!("SS2022 PSK len {} != {kl}", d.len());
                }
                Ok(d)
            })
            .collect::<Result<Vec<_>>>()?;
        let master = keys.pop().unwrap();
        Ok(Self {
            kind,
            ipsks: keys,
            master,
        })
    }
    pub(crate) fn aead(&self, salt: &[u8]) -> Result<RingAead> {
        let (mut out, kl) = ([0u8; 32], self.kind.key_len());
        if self.kind.is_2022() {
            out = b3_subkey("shadowsocks 2022 session subkey", &self.master, salt);
        } else {
            struct SsKeyLen(usize);
            impl KeyType for SsKeyLen {
                fn len(&self) -> usize {
                    self.0
                }
            }
            Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt)
                .extract(&self.master)
                .expand(&[b"ss-subkey"], SsKeyLen(kl))
                .and_then(|okm| okm.fill(&mut out[..kl]))
                .map_err(|_| anyhow!("HKDF"))?;
        }
        RingAead::new(self.kind.alg(), &out[..kl])
    }
}
#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum AesEcb {
    A128(Aes128),
    A256(Aes256),
}
impl AesEcb {
    pub(crate) fn new(kind: SsCipherKind, key: &[u8]) -> Result<Self> {
        match kind {
            SsCipherKind::Ss2022Aes128Gcm => Ok(Self::A128(
                Aes128::new_from_slice(key).map_err(|_| anyhow!("bad AES-128 key"))?,
            )),
            SsCipherKind::Ss2022Aes256Gcm => Ok(Self::A256(
                Aes256::new_from_slice(key).map_err(|_| anyhow!("bad AES-256 key"))?,
            )),
            _ => bail!("AES-ECB N/A for {kind:?}"),
        }
    }
    pub(crate) fn enc(&self, b: &mut aes::Block) {
        match self {
            Self::A128(c) => c.encrypt_block(b),
            Self::A256(c) => c.encrypt_block(b),
        }
    }
    pub(crate) fn dec(&self, b: &mut aes::Block) {
        match self {
            Self::A128(c) => c.decrypt_block(b),
            Self::A256(c) => c.decrypt_block(b),
        }
    }
}
fn write_ss2022_udp_body(buf: &mut BytesMut, target: &TargetAddr, payload: &[u8]) -> Result<()> {
    buf.put_u8(0);
    buf.put_u64(unix_secs());
    buf.put_u16(0);
    target.write_socks5(buf)?;
    buf.extend_from_slice(payload);
    Ok(())
}
pub struct SsState {
    key: Arc<SsAeadKey>,
    target: TargetAddr,
    enc: Option<RingAead>,
    en: [u8; 12],
    esalt: [u8; 32],
    sent: bool,
    frd: bool,
    timer: ReadFlushTimer,
    dec: Option<RingAead>,
    dn: [u8; 12],
    hdr_ok: bool,
}
impl SsState {
    pub(crate) fn open_chunks(
        kind: SsCipherKind,
        cipher: &RingAead,
        nonce: &mut [u8; 12],
        core: &mut AeadChunkCore,
        dst: &mut ReadBuf<'_>,
        init: usize,
    ) -> IoRes<()> {
        let ri = &mut core.raw_in;
        while dst.remaining() > 0 {
            if let Some(clen) = core.pend_len {
                if clen > dst.remaining() && dst.filled().len() > init {
                    break;
                }
                let need = clen + AEAD_TAG_LEN;
                if ri.len() < need {
                    break;
                }
                let p = cipher
                    .open_in_place(*nonce, &[], &mut ri[..need])
                    .map_err(inv_err)?;
                inc_nonce_le(nonce);
                put_or_spill(p, &mut core.plain_in, dst);
                ri.advance(need);
                core.pend_len = None;
            } else {
                let need = 2 + AEAD_TAG_LEN;
                if ri.len() < need {
                    break;
                }
                let pl = cipher
                    .open_in_place(*nonce, &[], &mut ri[..need])
                    .map_err(inv_err)?;
                inc_nonce_le(nonce);
                let raw = be16(pl);
                ri.advance(need);
                if !kind.is_2022() && (raw & 0xc000) != 0 {
                    return Err(inv_err("invalid Shadowsocks AEAD chunk length"));
                }
                core.pend_len = Some(raw as usize);
            }
        }
        Ok(())
    }
    pub(crate) fn seal_chunks(
        kind: SsCipherKind,
        cipher: &RingAead,
        nonce: &mut [u8; 12],
        plain: &[u8],
        out: &mut BytesMut,
    ) -> IoRes<()> {
        if plain.is_empty() {
            return Ok(());
        }
        let max_c = if kind.is_2022() {
            MAX_CHUNK_2022
        } else {
            MAX_CHUNK_CLASSIC
        };
        let (nc, tc) = AeadChunkCore::balanced_chunk_size(plain.len(), max_c);
        out.reserve(plain.len() + nc * (2 + AEAD_TAG_LEN * 2));
        for ch in plain.chunks(tc) {
            let lo = out.len();
            out.put_u16(ch.len() as u16);
            cipher
                .seal_in_place_append(*nonce, &[], out, lo)
                .map_err(oth_err)?;
            inc_nonce_le(nonce);
            let bo = out.len();
            out.extend_from_slice(ch);
            cipher
                .seal_in_place_append(*nonce, &[], out, bo)
                .map_err(oth_err)?;
            inc_nonce_le(nonce);
        }
        Ok(())
    }
    fn init_hdr(&mut self, wb: &mut BytesMut, init: &[u8]) -> IoRes<()> {
        let slen = self.key.kind.key_len();
        rand_bytes(&mut self.esalt[..slen]);
        let salt = &self.esalt[..slen];
        let cipher = self.key.aead(salt).map_err(oth_err)?;
        wb.extend_from_slice(salt);
        if self.key.kind.is_2022() {
            for (i, ipsk) in self.key.ipsks.iter().enumerate() {
                let next = self.key.ipsks.get(i + 1).unwrap_or(&self.key.master);
                let id_sub = b3_subkey("shadowsocks 2022 identity subkey", ipsk, salt);
                let mut blk = *aes::Block::from_slice(&blake3::hash(next).as_bytes()[..16]);
                AesEcb::new(self.key.kind, &id_sub[..slen])
                    .map_err(oth_err)?
                    .enc(&mut blk);
                wb.extend_from_slice(&blk);
            }
            let mut var = BytesMut::with_capacity(64 + init.len());
            self.target
                .write_socks5(&mut var)
                .map_err(|e| io_err(K::InvalidInput, e))?;
            let pad: u16 = if init.is_empty() { 16 } else { 0 };
            var.put_u16(pad);
            if pad > 0 {
                let mut p = [0u8; 16];
                rand_bytes(&mut p);
                var.extend_from_slice(&p);
            }
            var.extend_from_slice(init);
            let mut fixed = [0u8; 11];
            fixed[1..9].copy_from_slice(&unix_secs().to_be_bytes());
            fixed[9..11].copy_from_slice(&(var.len() as u16).to_be_bytes());
            wb.reserve(11 + var.len() + AEAD_TAG_LEN * 2);
            for sl in [&fixed[..], &var[..]] {
                let o = wb.len();
                wb.extend_from_slice(sl);
                cipher
                    .seal_in_place_append(self.en, &[], wb, o)
                    .map_err(oth_err)?;
                inc_nonce_le(&mut self.en);
            }
        } else {
            let mut first = BytesMut::with_capacity(64 + init.len());
            self.target
                .write_socks5(&mut first)
                .map_err(|e| io_err(K::InvalidInput, e))?;
            first.extend_from_slice(init);
            Self::seal_chunks(self.key.kind, &cipher, &mut self.en, &first, wb)?;
        }
        self.enc = Some(cipher);
        self.sent = true;
        Ok(())
    }
}
impl AeadCodec for SsState {
    const TAG_EXTRA: usize = AEAD_TAG_LEN;
    fn process_incoming(
        &mut self,
        core: &mut AeadChunkCore,
        dst: &mut ReadBuf<'_>,
        init: usize,
    ) -> IoRes<()> {
        let (ri, slen) = (&mut core.raw_in, self.key.kind.key_len());
        if self.dec.is_none() {
            if ri.len() < slen {
                return Ok(());
            }
            if self.sent && ri[..slen] == self.esalt[..slen] {
                return Err(inv_err("reflected Shadowsocks salt"));
            }
            self.dec = Some(self.key.aead(&ri[..slen]).map_err(inv_err)?);
            ri.advance(slen);
        }
        if !self.hdr_ok {
            let (plen, elen) = (11 + slen, 11 + slen + AEAD_TAG_LEN);
            if ri.len() < elen {
                return Ok(());
            }
            let p = self
                .dec
                .as_ref()
                .unwrap()
                .open_in_place(self.dn, &[], &mut ri[..elen])
                .map_err(inv_err)?;
            inc_nonce_le(&mut self.dn);
            let ok = p[0] == 1
                && self.sent
                && p[9..9 + slen] == self.esalt[..slen]
                && be64(&p[1..]).abs_diff(unix_secs()) <= 30;
            let init_len = be16(&p[plen - 2..]) as usize;
            ri.advance(elen);
            if !ok {
                return Err(inv_err("invalid SS2022 response header"));
            }
            self.hdr_ok = true;
            if init_len > 0 {
                core.pend_len = Some(init_len);
            }
        }
        let cipher = self.dec.as_ref().unwrap();
        Self::open_chunks(self.key.kind, cipher, &mut self.dn, core, dst, init)
    }
    fn poll_pre_read<S: AsyncWrite + Unpin>(
        &mut self,
        core: &mut AeadChunkCore,
        inner: &mut S,
        cx: &mut Ctx<'_>,
    ) -> IoRes<()> {
        if !self.sent && self.timer.poll_ready(cx) {
            self.timer.disarm();
            self.init_hdr(&mut core.write_buf, &[])?;
            self.frd = true;
        }
        if self.frd
            && poll_drain_tx(inner, &mut core.write_buf, cx)?.is_ready()
            && Pin::new(inner).poll_flush(cx)?.is_ready()
        {
            self.frd = false;
        }
        Ok(())
    }
    fn on_raw_eof(&mut self, core: &AeadChunkCore) -> IoRes<()> {
        if !core.raw_in.is_empty()
            || core.pend_len.is_some()
            || (self.dec.is_some() && !self.hdr_ok)
        {
            return Err(eof_err("Shadowsocks stream truncated"));
        }
        Ok(())
    }
    fn on_before_write(&mut self) {
        self.frd = false;
        self.timer.disarm();
    }
    fn encode_write(&mut self, buf: &[u8], wb: &mut BytesMut) -> IoRes<usize> {
        if !self.sent {
            let t = buf.len().min(MAX_CHUNK_CLASSIC);
            self.init_hdr(wb, &buf[..t])?;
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
        Self::seal_chunks(self.key.kind, cipher, &mut n, &buf[..t], wb)?;
        self.en = n;
        Ok(t)
    }
    fn on_before_flush(&mut self, wb: &mut BytesMut) -> IoRes<()> {
        self.timer.disarm();
        if !self.sent {
            self.init_hdr(wb, &[])?;
        }
        Ok(())
    }
}
pub type ShadowsocksStream = AeadStream<SsState>;
impl ShadowsocksStream {
    fn from_key(inner: BoxS, key: Arc<SsAeadKey>, target: TargetAddr) -> Self {
        let hdr_ok = !key.kind.is_2022();
        Self::new_stream(
            inner,
            SsState {
                key,
                target,
                enc: None,
                en: [0; 12],
                esalt: [0; 32],
                sent: false,
                frd: false,
                timer: ReadFlushTimer::new(),
                dec: None,
                dn: [0; 12],
                hdr_ok,
            },
        )
    }
}
#[allow(clippy::large_enum_variant)]
enum SsUdpCrypto {
    Classic,
    XChaCha {
        sid: u64,
        cipher: XChaCha20Poly1305,
    },
    Aes2022 {
        sid: u64,
        tx_body: RingAead,
        tx_hdr: AesEcb,
        rx_hdr: AesEcb,
        eih: Vec<(AesEcb, [u8; 16])>,
        rx_cache: parking_lot::Mutex<Option<(u64, RingAead)>>,
    },
}
struct SsUdpRelay {
    sock: UdpSocket,
    server: SocketAddr,
    key: Arc<SsAeadKey>,
    crypto: SsUdpCrypto,
    pkt_id: AtomicU64,
    recv_buf: Mutex<Vec<u8>>,
    send_buf: Mutex<BytesMut>,
    replay: parking_lot::Mutex<(u64, u64, u64)>,
}
impl SsUdpCrypto {
    fn new(key: &SsAeadKey) -> Result<Self> {
        match key.kind {
            k if !k.is_2022() => Ok(SsUdpCrypto::Classic),
            SsCipherKind::Ss2022ChaCha20Poly1305 => Ok(SsUdpCrypto::XChaCha {
                sid: rand::random(),
                cipher: XChaCha20Poly1305::new_from_slice(&key.master)
                    .map_err(|_| anyhow!("bad XChaCha key"))?,
            }),
            k => {
                let sid: u64 = rand::random();
                let eih = key
                    .ipsks
                    .iter()
                    .enumerate()
                    .map(|(i, ipsk)| {
                        let next = key.ipsks.get(i + 1).unwrap_or(&key.master);
                        Ok((AesEcb::new(k, ipsk)?, arr(blake3::hash(next).as_bytes())))
                    })
                    .collect::<Result<_>>()?;
                Ok(SsUdpCrypto::Aes2022 {
                    sid,
                    tx_body: key.aead(&sid.to_be_bytes())?,
                    tx_hdr: AesEcb::new(k, key.ipsks.first().unwrap_or(&key.master))?,
                    rx_hdr: AesEcb::new(k, &key.master)?,
                    eih,
                    rx_cache: parking_lot::Mutex::new(None),
                })
            }
        }
    }
}
impl SsUdpRelay {
    fn new(sock: UdpSocket, server: SocketAddr, key: Arc<SsAeadKey>) -> Result<Self> {
        let crypto = SsUdpCrypto::new(&key)?;
        Ok(Self {
            sock,
            server,
            key,
            crypto,
            pkt_id: AtomicU64::new(0),
            recv_buf: Mutex::new(Vec::new()),
            send_buf: Mutex::new(BytesMut::new()),
            replay: parking_lot::Mutex::new((0, 0, 0)),
        })
    }
}
pub(crate) fn encrypt_classic_ss_udp(
    key: &SsAeadKey,
    target: &TargetAddr,
    payload: &[u8],
    out: &mut BytesMut,
) -> Result<()> {
    out.clear();
    let sl = key.kind.key_len();
    out.reserve(sl + 64 + payload.len() + AEAD_TAG_LEN);
    out.resize(sl, 0);
    rand_bytes(&mut out[..sl]);
    let c = key.aead(&out[..sl])?;
    target.write_socks5(out)?;
    out.extend_from_slice(payload);
    c.seal_in_place_append([0; 12], &[], out, sl)?;
    Ok(())
}
#[inline]
pub(crate) fn check_udp_replay_window(state: &mut (u64, u64), pid: u64) -> bool {
    if state.1 == 0 {
        *state = (pid, 1);
        return true;
    }
    if pid > state.0 {
        let s = pid - state.0;
        state.1 = if s >= 64 { 1 } else { (state.1 << s) | 1 };
        state.0 = pid;
        true
    } else {
        let d = state.0 - pid;
        if d >= 64 || (state.1 & (1u64 << d)) != 0 {
            return false;
        }
        state.1 |= 1u64 << d;
        true
    }
}
fn encrypt_ss_udp_req(
    key: &SsAeadKey,
    crypto: &SsUdpCrypto,
    pkt_id: &AtomicU64,
    target: &TargetAddr,
    payload: &[u8],
    out: &mut BytesMut,
) -> Result<()> {
    out.clear();
    match crypto {
        SsUdpCrypto::Classic => encrypt_classic_ss_udp(key, target, payload, out),
        SsUdpCrypto::XChaCha { sid, cipher } => {
            out.reserve(104 + payload.len() + AEAD_TAG_LEN);
            out.resize(24, 0);
            rand_bytes(&mut out[..24]);
            let nonce = *XNonce::from_slice(&out[..24]);
            out.put_u64(*sid);
            out.put_u64(pkt_id.fetch_add(1, Ordering::Relaxed));
            write_ss2022_udp_body(out, target, payload)?;
            let tag = cipher
                .encrypt_in_place_detached(&nonce, b"", &mut out[24..])
                .map_err(|_| anyhow!("XChaCha enc"))?;
            out.extend_from_slice(&tag);
            Ok(())
        }
        SsUdpCrypto::Aes2022 {
            sid,
            tx_body,
            tx_hdr,
            eih,
            ..
        } => {
            let mut hdr = [0u8; 16];
            hdr[..8].copy_from_slice(&sid.to_be_bytes());
            hdr[8..16].copy_from_slice(&pkt_id.fetch_add(1, Ordering::Relaxed).to_be_bytes());
            out.reserve(80 + eih.len() * 16 + payload.len() + AEAD_TAG_LEN);
            let mut hblk = aes::Block::from(hdr);
            tx_hdr.enc(&mut hblk);
            out.extend_from_slice(&hblk);
            for (ecb, nh) in eih {
                let mut blk =
                    aes::Block::from(std::array::from_fn::<u8, 16, _>(|j| nh[j] ^ hdr[j]));
                ecb.enc(&mut blk);
                out.extend_from_slice(&blk);
            }
            let bo = out.len();
            write_ss2022_udp_body(out, target, payload)?;
            tx_body.seal_in_place_append(arr(&hdr[4..]), &[], out, bo)?;
            Ok(())
        }
    }
}
impl SsUdpRelay {
    fn encrypt(&self, target: &TargetAddr, payload: &[u8], out: &mut BytesMut) -> Result<()> {
        encrypt_ss_udp_req(&self.key, &self.crypto, &self.pkt_id, target, payload, out)
    }
    fn decrypt_into(&self, pkt: &mut [u8], out: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let (my_sid, srv_sid, pid, body): (u64, u64, u64, &[u8]) = match &self.crypto {
            SsUdpCrypto::Classic => {
                let sl = self.key.kind.key_len();
                if pkt.len() <= sl + AEAD_TAG_LEN {
                    bail!("short SS UDP");
                }
                let p = self
                    .key
                    .aead(&pkt[..sl])?
                    .open_in_place([0; 12], &[], &mut pkt[sl..])?;
                let (addr, c) = TargetAddr::parse_socks5_slice(p)?;
                return Ok((copy_out(&p[c..], out), addr));
            }
            SsUdpCrypto::XChaCha { sid, cipher } => {
                if pkt.len() <= 24 + AEAD_TAG_LEN {
                    bail!("short SS2022 XChaCha UDP");
                }
                let (nonce, clen) = (
                    *XNonce::from_slice(&pkt[..24]),
                    pkt.len() - 24 - AEAD_TAG_LEN,
                );
                let (ct, tag) = pkt[24..].split_at_mut(clen);
                cipher
                    .decrypt_in_place_detached(&nonce, b"", ct, XTag::from_slice(tag))
                    .map_err(|_| anyhow!("XChaCha dec"))?;
                if ct.len() < 16 {
                    bail!("short SS2022 UDP hdr");
                }
                (*sid, be64(ct), be64(&ct[8..]), &ct[16..])
            }
            SsUdpCrypto::Aes2022 {
                sid,
                rx_hdr,
                rx_cache,
                ..
            } => {
                if pkt.len() <= 16 + AEAD_TAG_LEN {
                    bail!("short SS2022 AES UDP");
                }
                let mut blk = *aes::Block::from_slice(&pkt[..16]);
                rx_hdr.dec(&mut blk);
                let (rsid, pid) = (be64(&blk[..]), be64(&blk[8..]));
                let mut cache = rx_cache.lock();
                if cache.as_ref().map(|(s, _)| *s) != Some(rsid) {
                    *cache = Some((rsid, self.key.aead(&blk[..8])?));
                }
                let p =
                    cache
                        .as_ref()
                        .unwrap()
                        .1
                        .open_in_place(arr(&blk[4..]), &[], &mut pkt[16..])?;
                (*sid, rsid, pid, p)
            }
        };
        if srv_sid == my_sid
            || body.len() < 19
            || body[0] != 1
            || be64(&body[1..]).abs_diff(unix_secs()) > 30
            || be64(&body[9..]) != my_sid
        {
            bail!("bad SS2022 UDP resp");
        }
        let aoff = 19 + be16(&body[17..]) as usize;
        if aoff >= body.len() {
            bail!("SS2022 UDP pad OOB");
        }
        let (addr, c) = TargetAddr::parse_socks5_slice(&body[aoff..])?;
        let mut rw = self.replay.lock();
        if rw.0 != srv_sid {
            *rw = (srv_sid, pid, 1);
        } else {
            let mut st = (rw.1, rw.2);
            if !check_udp_replay_window(&mut st, pid) {
                bail!("SS2022 UDP replay");
            }
            (rw.1, rw.2) = st;
        }
        Ok((copy_out(&body[aoff + c..], out), addr))
    }
}
#[async_trait]
impl PacketRelay for SsUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let mut pkt = self.send_buf.lock().await;
        self.encrypt(target, data, &mut pkt)?;
        self.sock.send_to(&pkt, self.server).await?;
        Ok(data.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut raw = self.recv_buf.lock().await;
        if raw.is_empty() {
            raw.resize(65535, 0);
        }
        loop {
            match self.sock.recv_from(&mut raw).await {
                Ok((n, src)) if src == self.server => {
                    if let Ok(r) = self.decrypt_into(&mut raw[..n], buf) {
                        return Ok(r);
                    }
                }
                Ok(_) => {}
                Err(e) if is_transient_udp_err(&e) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
}
pub struct ShadowsocksOutbound {
    core: OutboundCore,
    key: Arc<SsAeadKey>,
    tcp_conc: bool,
    dns: Arc<DnsResolver>,
}
impl ShadowsocksOutbound {
    pub(crate) fn validate_config(cfg: &ProxyConfig) -> Result<SsAeadKey> {
        if let Some(p) = cfg
            .plugin
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            bail!(
                "Shadowsocks proxy '{}' uses unsupported SIP003 plugin '{p}'",
                cfg.name
            );
        }
        let kind = SsCipherKind::parse(cfg.cipher.as_deref().unwrap_or("aes-128-gcm"))?;
        SsAeadKey::from_password(kind, cfg.password.as_deref().unwrap_or(""))
    }
    pub fn from_config_with_concurrency(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        tcp_conc: bool,
    ) -> Result<Arc<Self>> {
        let key = Arc::new(Self::validate_config(cfg)?);
        Ok(Arc::new(Self {
            core: OutboundCore::from_config(cfg, true),
            key,
            tcp_conc,
            dns,
        }))
    }
    fn wrap(&self, s: BoxS, meta: &Metadata) -> DialedTcp {
        self.core.lazy_tcp(Box::new(ShadowsocksStream::from_key(
            s,
            self.key.clone(),
            meta.target_addr(),
        )))
    }
}
#[async_trait]
impl OutboundHandler for ShadowsocksOutbound {
    impl_outbound_core!(relay core, "Shadowsocks");
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        Ok(self.wrap(
            Box::new(
                self.core
                    .dial_tcp(&self.dns, self.tcp_conc, secs(8))
                    .await?,
            ),
            meta,
        ))
    }
    async fn dial_tcp_over(&self, s: BoxS, meta: &Metadata) -> Result<DialedTcp> {
        Ok(self.wrap(s, meta))
    }
    async fn dial_udp(&self, _: &Metadata) -> Result<DialedUdp> {
        self.core.require_udp("Shadowsocks")?;
        let sa = self.core.resolve_first(&self.dns, "SS").await?;
        let sock = self
            .dns
            .egress()
            .create_udp_socket_for_ip(sa.is_ipv6(), sa.ip().is_loopback())?;
        Ok(DialedUdp::simple(
            Arc::new(SsUdpRelay::new(sock, sa, self.key.clone())?),
            &self.core.name,
        ))
    }
}

#[doc(hidden)]
pub struct SsUdpOutboundBenchHarness {
    key: SsAeadKey,
    crypto: SsUdpCrypto,
    pkt_id: AtomicU64,
    send_buf: BytesMut,
}

#[doc(hidden)]
impl SsUdpOutboundBenchHarness {
    pub fn new(cipher: &str, password: &str) -> Result<Self> {
        let kind = SsCipherKind::parse(cipher)?;
        let key = SsAeadKey::from_password(kind, password)?;
        let crypto = SsUdpCrypto::new(&key)?;
        Ok(Self {
            key,
            crypto,
            pkt_id: AtomicU64::new(0),
            send_buf: BytesMut::new(),
        })
    }

    pub fn client_sid(&self) -> u64 {
        match &self.crypto {
            SsUdpCrypto::Classic => 0,
            SsUdpCrypto::XChaCha { sid, .. } | SsUdpCrypto::Aes2022 { sid, .. } => *sid,
        }
    }

    pub fn encrypt_fresh(&self, target: &TargetAddr, payload: &[u8]) -> Result<BytesMut> {
        let mut out = BytesMut::new();
        encrypt_ss_udp_req(
            &self.key,
            &self.crypto,
            &self.pkt_id,
            target,
            payload,
            &mut out,
        )?;
        Ok(out)
    }

    pub fn encrypt_reused(&mut self, target: &TargetAddr, payload: &[u8]) -> Result<&[u8]> {
        encrypt_ss_udp_req(
            &self.key,
            &self.crypto,
            &self.pkt_id,
            target,
            payload,
            &mut self.send_buf,
        )?;
        Ok(&self.send_buf)
    }
}
