use super::{
    inc_nonce_le, is_transient_udp_err, AeadChunkCore, AeadCodec, AeadStream, ReadFlushTimer,
    RingAead, AEAD_TAG_LEN, WRITE_BATCH_SIZE,
};
use crate::{
    common::{stream::BoxedStream, Metadata, TargetAddr}, config::ProxyConfig,
    dns::{create_udp_socket_for_ip, DnsResolver},
    proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay},
    transport::{io_err, tcp::dial_proxy_tcp},
};
use aes::{cipher::{BlockDecrypt, BlockEncrypt, KeyInit as AesKeyInit}, Aes128, Aes256};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use base64::Engine;
use bytes::{Buf, BufMut, BytesMut};
use chacha20poly1305::{aead::AeadInPlace, Tag as XTag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use md5::{Digest, Md5};
use rand::RngCore;
use ring::aead::{Algorithm, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};
use sha1::Sha1;
use std::{
    io, net::SocketAddr, sync::{atomic::{AtomicU64, Ordering}, Arc},
    task::Context, time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{io::{AsyncWrite, ReadBuf}, net::UdpSocket, sync::Mutex};

const MAX_CHUNK_CLASSIC: usize = 0x3fff;
const MAX_CHUNK_2022: usize = 65_280;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsCipherKind { Aes128Gcm, Aes256Gcm, ChaCha20Poly1305, Ss2022Aes128Gcm, Ss2022Aes256Gcm, Ss2022ChaCha20Poly1305 }
impl SsCipherKind {
    pub fn parse(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Ss2022Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Ss2022Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Ss2022ChaCha20Poly1305),
            other => bail!("unsupported Shadowsocks cipher '{other}'"),
        }
    }
    pub fn key_len(&self) -> usize { if matches!(self, Self::Aes128Gcm | Self::Ss2022Aes128Gcm) { 16 } else { 32 } }
    pub fn salt_len(&self) -> usize { self.key_len() }
    pub fn is_2022(&self) -> bool { matches!(self, Self::Ss2022Aes128Gcm | Self::Ss2022Aes256Gcm | Self::Ss2022ChaCha20Poly1305) }
    fn ring_alg(self) -> &'static Algorithm {
        match self { Self::Aes128Gcm | Self::Ss2022Aes128Gcm => &AES_128_GCM, Self::Aes256Gcm | Self::Ss2022Aes256Gcm => &AES_256_GCM, _ => &CHACHA20_POLY1305 }
    }
}

#[derive(Clone)]
enum AesEcb { Aes128(Aes128), Aes256(Aes256) }
impl AesEcb {
    fn new(kind: SsCipherKind, key: &[u8]) -> Result<Self> {
        match kind {
            SsCipherKind::Ss2022Aes128Gcm => Ok(Self::Aes128(Aes128::new_from_slice(key).map_err(|_| anyhow!("bad AES-128 key"))?)),
            SsCipherKind::Ss2022Aes256Gcm => Ok(Self::Aes256(Aes256::new_from_slice(key).map_err(|_| anyhow!("bad AES-256 key"))?)),
            _ => bail!("AES-ECB not applicable to {kind:?}"),
        }
    }
    #[inline] fn encrypt(&self, b: &mut aes::Block) { match self { Self::Aes128(c) => c.encrypt_block(b), Self::Aes256(c) => c.encrypt_block(b) } }
    #[inline] fn decrypt(&self, b: &mut aes::Block) { match self { Self::Aes128(c) => c.decrypt_block(b), Self::Aes256(c) => c.decrypt_block(b) } }
}

fn derive_keys(kind: SsCipherKind, password: &str) -> Result<(Vec<Vec<u8>>, Vec<u8>)> {
    if !kind.is_2022() {
        let (mut key, mut prev) = (Vec::with_capacity(kind.key_len() + 16), Vec::new());
        while key.len() < kind.key_len() {
            let mut h = Md5::new(); h.update(&prev); h.update(password.as_bytes());
            prev = h.finalize().to_vec();
            key.extend_from_slice(&prev);
        }
        key.truncate(kind.key_len());
        return Ok((Vec::new(), key));
    }
    let parts: Vec<&str> = password.split(':').map(str::trim).collect();
    if parts.is_empty() || parts.iter().any(|p| p.is_empty()) { bail!("invalid SS2022 PSK"); }
    if parts.len() > 1 && kind == SsCipherKind::Ss2022ChaCha20Poly1305 { bail!("2022-blake3-chacha20-poly1305 does not support EIH"); }
    let mut keys = Vec::with_capacity(parts.len());
    for part in parts {
        let d = base64::engine::general_purpose::STANDARD.decode(part).map_err(|e| anyhow!("invalid SS2022 PSK: {e}"))?;
        if d.len() != kind.key_len() { bail!("SS2022 PSK len mismatch: {} != {}", d.len(), kind.key_len()); }
        keys.push(d);
    }
    let master = keys.pop().unwrap();
    Ok((keys, master))
}

fn derive_subkey(kind: SsCipherKind, master: &[u8], salt: &[u8]) -> Result<[u8; 32]> {
    if kind.is_2022() {
        let (mut mat, total) = ([0u8; 64], master.len() + salt.len());
        if total <= 64 {
            mat[..master.len()].copy_from_slice(master);
            mat[master.len()..total].copy_from_slice(salt);
            Ok(blake3::derive_key("shadowsocks 2022 session subkey", &mat[..total]))
        } else {
            let mut v = Vec::with_capacity(total);
            v.extend_from_slice(master); v.extend_from_slice(salt);
            Ok(blake3::derive_key("shadowsocks 2022 session subkey", &v))
        }
    } else {
        let mut out = [0u8; 32];
        Hkdf::<Sha1>::new(Some(salt), master).expand(b"ss-subkey", &mut out[..kind.key_len()]).map_err(|_| anyhow!("HKDF failed"))?;
        Ok(out)
    }
}

#[inline]
fn unix_ts_u64() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() }

fn write_ss2022_udp_body(buf: &mut BytesMut, target: &TargetAddr, payload: &[u8]) -> Result<()> {
    buf.put_u8(0x00); buf.put_u64(unix_ts_u64()); buf.put_u16(0);
    target.write_socks5(buf)?;
    buf.extend_from_slice(payload);
    Ok(())
}

pub struct SsState {
    kind: SsCipherKind, ipsks: Vec<Vec<u8>>, master_key: Vec<u8>, target: TargetAddr,
    enc_cipher: Option<RingAead>, enc_nonce: [u8; 12], enc_salt: Vec<u8>,
    header_sent: bool, header_flush_by_read: bool, init_read_flush: ReadFlushTimer,
    dec_cipher: Option<RingAead>, dec_nonce: [u8; 12], dec_header_done: bool,
}

impl SsState {
    fn seal_chunk_into(kind: SsCipherKind, cipher: &RingAead, nonce: &mut [u8; 12], plain: &[u8], out: &mut BytesMut) -> io::Result<()> {
        if plain.is_empty() { return Ok(()); }
        let io_e = |e: anyhow::Error| io_err(io::ErrorKind::Other, e);
        let (n_chunks, target_c) = AeadChunkCore::balanced_chunk_size(plain.len(), if kind.is_2022() { MAX_CHUNK_2022 } else { MAX_CHUNK_CLASSIC });
        out.reserve(plain.len() + n_chunks * (2 + AEAD_TAG_LEN * 2));
        for chunk in plain.chunks(target_c) {
            let loff = out.len();
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            cipher.seal_in_place_append(*nonce, &[], out, loff).map_err(io_e)?;
            inc_nonce_le(nonce);
            let boff = out.len();
            out.extend_from_slice(chunk);
            cipher.seal_in_place_append(*nonce, &[], out, boff).map_err(io_e)?;
            inc_nonce_le(nonce);
        }
        Ok(())
    }

    fn init_write_header(&mut self, wb: &mut BytesMut, init_payload: &[u8]) -> io::Result<()> {
        let io_e = |e: anyhow::Error| io_err(io::ErrorKind::Other, e);
        let mut salt = vec![0u8; self.kind.salt_len()];
        rand::thread_rng().fill_bytes(&mut salt);
        let sub = derive_subkey(self.kind, &self.master_key, &salt).map_err(io_e)?;
        let cipher = RingAead::new(self.kind.ring_alg(), &sub[..self.kind.key_len()]).map_err(io_e)?;
        self.enc_salt = salt.clone();
        wb.extend_from_slice(&salt);
        if self.kind.is_2022() {
            for (i, ipsk) in self.ipsks.iter().enumerate() {
                let next_psk = self.ipsks.get(i + 1).unwrap_or(&self.master_key);
                let (mut mat, total) = ([0u8; 64], ipsk.len() + salt.len());
                mat[..ipsk.len()].copy_from_slice(ipsk); mat[ipsk.len()..total].copy_from_slice(&salt);
                let id_sub = blake3::derive_key("shadowsocks 2022 identity subkey", &mat[..total]);
                let mut blk = *aes::Block::from_slice(&blake3::hash(next_psk).as_bytes()[..16]);
                AesEcb::new(self.kind, &id_sub[..self.kind.key_len()]).map_err(io_e)?.encrypt(&mut blk);
                wb.extend_from_slice(&blk);
            }
            let mut var = BytesMut::with_capacity(64 + init_payload.len());
            self.target.write_socks5(&mut var).map_err(|e| io_err(io::ErrorKind::InvalidInput, e))?;
            let pad_len: u16 = if init_payload.is_empty() { 16 } else { 0 };
            var.put_u16(pad_len);
            if pad_len > 0 { let mut p = [0u8; 16]; rand::thread_rng().fill_bytes(&mut p); var.extend_from_slice(&p); }
            var.extend_from_slice(init_payload);
            let mut fixed = [0u8; 11];
            fixed[1..9].copy_from_slice(&unix_ts_u64().to_be_bytes());
            fixed[9..11].copy_from_slice(&(var.len() as u16).to_be_bytes());
            wb.reserve(11 + var.len() + AEAD_TAG_LEN * 2);
            let foff = wb.len();
            wb.extend_from_slice(&fixed);
            cipher.seal_in_place_append(self.enc_nonce, &[], wb, foff).map_err(io_e)?;
            inc_nonce_le(&mut self.enc_nonce);
            let voff = wb.len();
            wb.extend_from_slice(&var);
            cipher.seal_in_place_append(self.enc_nonce, &[], wb, voff).map_err(io_e)?;
            inc_nonce_le(&mut self.enc_nonce);
        } else {
            let mut first = BytesMut::with_capacity(64 + init_payload.len());
            self.target.write_socks5(&mut first).map_err(|e| io_err(io::ErrorKind::InvalidInput, e))?;
            first.extend_from_slice(init_payload);
            Self::seal_chunk_into(self.kind, &cipher, &mut self.enc_nonce, &first, wb)?;
        }
        self.enc_cipher = Some(cipher);
        self.header_sent = true;
        Ok(())
    }
}

impl AeadCodec for SsState {
    const TAG_EXTRA: usize = AEAD_TAG_LEN;
    fn process_incoming(&mut self, core: &mut AeadChunkCore, dst: &mut ReadBuf<'_>, init_filled: usize) -> io::Result<()> {
        let inv = |e: anyhow::Error| io_err(io::ErrorKind::InvalidData, e);
        let salt_len = self.kind.salt_len();
        if self.dec_cipher.is_none() {
            if core.raw_in.len() < salt_len { return Ok(()); }
            if self.header_sent && self.enc_salt.len() == salt_len && core.raw_in[..salt_len] == self.enc_salt[..] {
                return Err(io_err(io::ErrorKind::InvalidData, "reflected Shadowsocks salt"));
            }
            let sub = derive_subkey(self.kind, &self.master_key, &core.raw_in[..salt_len]).map_err(inv)?;
            core.raw_in.advance(salt_len);
            self.dec_cipher = Some(RingAead::new(self.kind.ring_alg(), &sub[..self.kind.key_len()]).map_err(inv)?);
        }
        if !self.dec_header_done {
            let (plain_len, enc_len) = (11 + salt_len, 11 + salt_len + AEAD_TAG_LEN);
            if core.raw_in.len() < enc_len { return Ok(()); }
            let plain = self.dec_cipher.as_ref().unwrap().open_in_place(self.dec_nonce, &[], &mut core.raw_in[..enc_len]).map_err(inv)?;
            inc_nonce_le(&mut self.dec_nonce);
            let ok = plain[0] == 0x01 && self.enc_salt.len() == salt_len && plain[9..9 + salt_len] == self.enc_salt[..]
                && u64::from_be_bytes(plain[1..9].try_into().unwrap()).abs_diff(unix_ts_u64()) <= 30;
            let init_len = u16::from_be_bytes([plain[plain_len - 2], plain[plain_len - 1]]) as usize;
            core.raw_in.advance(enc_len);
            if !ok { return Err(io_err(io::ErrorKind::InvalidData, "invalid SS2022 response header")); }
            self.dec_header_done = true;
            if init_len > 0 { core.pending_chunk_len = Some(init_len); }
        }
        while dst.remaining() > 0 {
            let cipher = self.dec_cipher.as_ref().unwrap();
            if let Some(clen) = core.pending_chunk_len {
                if clen > dst.remaining() && dst.filled().len() > init_filled { break; }
                let need = clen + AEAD_TAG_LEN;
                if core.raw_in.len() < need { break; }
                let plain = cipher.open_in_place(self.dec_nonce, &[], &mut core.raw_in[..need]).map_err(inv)?;
                inc_nonce_le(&mut self.dec_nonce);
                let direct = plain.len().min(dst.remaining());
                if direct > 0 { dst.put_slice(&plain[..direct]); }
                if plain.len() > direct { core.plain_in.extend_from_slice(&plain[direct..]); }
                core.raw_in.advance(need);
                core.pending_chunk_len = None;
            } else {
                let need = 2 + AEAD_TAG_LEN;
                if core.raw_in.len() < need { break; }
                let plen = cipher.open_in_place(self.dec_nonce, &[], &mut core.raw_in[..need]).map_err(inv)?;
                inc_nonce_le(&mut self.dec_nonce);
                let raw = u16::from_be_bytes([plen[0], plen[1]]);
                core.raw_in.advance(need);
                core.pending_chunk_len = Some(if self.kind.is_2022() { raw as usize } else { (raw & 0x3fff) as usize });
            }
        }
        Ok(())
    }
    fn poll_pre_read<S: AsyncWrite + Unpin>(&mut self, core: &mut AeadChunkCore, inner: &mut S, cx: &mut Context<'_>) -> io::Result<()> {
        if !self.header_sent && self.init_read_flush.poll_ready(cx) {
            self.init_read_flush.disarm();
            self.init_write_header(&mut core.write_buf, &[])?;
            self.header_flush_by_read = true;
        }
        if self.header_flush_by_read && core.try_drain_and_flush(inner, cx, "write zero")? {
            self.header_flush_by_read = false;
        }
        Ok(())
    }
    fn on_raw_eof(&mut self, core: &AeadChunkCore) -> io::Result<()> {
        if !core.raw_in.is_empty() || core.pending_chunk_len.is_some() || (self.dec_cipher.is_some() && !self.dec_header_done) {
            return Err(io_err(io::ErrorKind::UnexpectedEof, "Shadowsocks stream truncated"));
        }
        Ok(())
    }
    fn on_before_write(&mut self) { self.header_flush_by_read = false; self.init_read_flush.disarm(); }
    fn encode_write(&mut self, buf: &[u8], wb: &mut BytesMut) -> io::Result<usize> {
        if !self.header_sent {
            let take = buf.len().min(MAX_CHUNK_CLASSIC);
            self.init_write_header(wb, &buf[..take])?;
            return Ok(take);
        }
        if buf.is_empty() { return Ok(0); }
        let take = buf.len().min(WRITE_BATCH_SIZE);
        let (cipher, mut nonce) = (self.enc_cipher.as_ref().unwrap(), self.enc_nonce);
        Self::seal_chunk_into(self.kind, cipher, &mut nonce, &buf[..take], wb)?;
        self.enc_nonce = nonce;
        Ok(take)
    }
    fn on_before_flush(&mut self, wb: &mut BytesMut) -> io::Result<()> {
        self.init_read_flush.disarm();
        if !self.header_sent { self.init_write_header(wb, &[])?; }
        Ok(())
    }
}

pub type ShadowsocksStream = AeadStream<SsState>;
impl ShadowsocksStream {
    pub fn new(inner: BoxedStream, kind: SsCipherKind, master_key: Vec<u8>, target: TargetAddr) -> Self {
        Self::with_ipsks(inner, kind, Vec::new(), master_key, target)
    }
    pub fn with_ipsks(inner: BoxedStream, kind: SsCipherKind, ipsks: Vec<Vec<u8>>, master_key: Vec<u8>, target: TargetAddr) -> Self {
        Self::new_stream(inner, SsState {
            kind, ipsks, master_key, target, enc_cipher: None, enc_nonce: [0u8; 12], enc_salt: Vec::new(),
            header_sent: false, header_flush_by_read: false, init_read_flush: ReadFlushTimer::new(),
            dec_cipher: None, dec_nonce: [0u8; 12], dec_header_done: !kind.is_2022(),
        })
    }
}

enum SsUdpCrypto {
    Classic,
    Ss2022XChaCha { session_id: u64, cipher: XChaCha20Poly1305 },
    Ss2022Aes {
        session_id: u64, tx_body: RingAead, tx_hdr: AesEcb, rx_hdr: AesEcb,
        eih: Vec<(AesEcb, [u8; 16])>, rx_body_cache: parking_lot::Mutex<Option<(u64, RingAead)>>,
    },
}

struct SsUdpRelay {
    sock: UdpSocket, server_addr: SocketAddr, kind: SsCipherKind, master_key: Vec<u8>,
    crypto: SsUdpCrypto, packet_id: AtomicU64, recv_buf: Mutex<Vec<u8>>, replay_window: parking_lot::Mutex<(u64, u64, u64)>,
}

impl SsUdpRelay {
    fn new(sock: UdpSocket, server_addr: SocketAddr, kind: SsCipherKind, ipsks: &[Vec<u8>], master_key: Vec<u8>) -> Result<Self> {
        let crypto = match kind {
            k if !k.is_2022() => SsUdpCrypto::Classic,
            SsCipherKind::Ss2022ChaCha20Poly1305 => SsUdpCrypto::Ss2022XChaCha {
                session_id: rand::random(),
                cipher: XChaCha20Poly1305::new_from_slice(&master_key).map_err(|_| anyhow!("bad XChaCha20 key"))?,
            },
            _ => {
                let session_id = rand::random::<u64>();
                let derived = derive_subkey(kind, &master_key, &session_id.to_be_bytes())?;
                let mut eih = Vec::with_capacity(ipsks.len());
                for (i, ipsk) in ipsks.iter().enumerate() {
                    let next = ipsks.get(i + 1).unwrap_or(&master_key);
                    eih.push((AesEcb::new(kind, ipsk)?, blake3::hash(next).as_bytes()[..16].try_into().unwrap()));
                }
                SsUdpCrypto::Ss2022Aes {
                    session_id, tx_body: RingAead::new(kind.ring_alg(), &derived[..kind.key_len()])?,
                    tx_hdr: AesEcb::new(kind, ipsks.first().unwrap_or(&master_key))?, rx_hdr: AesEcb::new(kind, &master_key)?,
                    eih, rx_body_cache: parking_lot::Mutex::new(None),
                }
            }
        };
        Ok(Self {
            sock, server_addr, kind, master_key, crypto, packet_id: AtomicU64::new(0),
            recv_buf: Mutex::new(Vec::new()), replay_window: parking_lot::Mutex::new((0, 0, 0)),
        })
    }

    fn encrypt_udp(&self, target: &TargetAddr, payload: &[u8]) -> Result<BytesMut> {
        match &self.crypto {
            SsUdpCrypto::Classic => {
                let slen = self.kind.salt_len();
                let mut pkt = BytesMut::with_capacity(slen + 64 + payload.len() + AEAD_TAG_LEN);
                pkt.resize(slen, 0);
                rand::thread_rng().fill_bytes(&mut pkt[..slen]);
                let sub = derive_subkey(self.kind, &self.master_key, &pkt[..slen])?;
                let c = RingAead::new(self.kind.ring_alg(), &sub[..self.kind.key_len()])?;
                target.write_socks5(&mut pkt)?;
                pkt.extend_from_slice(payload);
                c.seal_in_place_append([0u8; 12], &[], &mut pkt, slen)?;
                Ok(pkt)
            }
            SsUdpCrypto::Ss2022XChaCha { session_id, cipher } => {
                let mut pkt = BytesMut::with_capacity(24 + 80 + payload.len() + AEAD_TAG_LEN);
                pkt.resize(24, 0);
                rand::thread_rng().fill_bytes(&mut pkt[..24]);
                let nonce = *XNonce::from_slice(&pkt[..24]);
                pkt.put_u64(*session_id); pkt.put_u64(self.packet_id.fetch_add(1, Ordering::Relaxed));
                write_ss2022_udp_body(&mut pkt, target, payload)?;
                let tag = cipher.encrypt_in_place_detached(&nonce, b"", &mut pkt[24..])
                    .map_err(|_| anyhow!("XChaCha encrypt failed"))?;
                pkt.extend_from_slice(&tag);
                Ok(pkt)
            }
            SsUdpCrypto::Ss2022Aes { session_id, tx_body, tx_hdr, eih, .. } => {
                let mut hdr = [0u8; 16];
                hdr[0..8].copy_from_slice(&session_id.to_be_bytes());
                hdr[8..16].copy_from_slice(&self.packet_id.fetch_add(1, Ordering::Relaxed).to_be_bytes());
                let mut pkt = BytesMut::with_capacity(16 + eih.len() * 16 + 64 + payload.len() + AEAD_TAG_LEN);
                let mut hblk = aes::Block::from(hdr);
                tx_hdr.encrypt(&mut hblk);
                pkt.extend_from_slice(&hblk);
                for (ecb, nh16) in eih {
                    let mut ep = [0u8; 16];
                    for j in 0..16 { ep[j] = nh16[j] ^ hdr[j]; }
                    let mut blk = aes::Block::from(ep);
                    ecb.encrypt(&mut blk);
                    pkt.extend_from_slice(&blk);
                }
                let boff = pkt.len();
                write_ss2022_udp_body(&mut pkt, target, payload)?;
                tx_body.seal_in_place_append(hdr[4..16].try_into().unwrap(), &[], &mut pkt, boff)?;
                Ok(pkt)
            }
        }
    }

    fn decrypt_udp_into(&self, pkt: &mut [u8], out: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let (my_sid, srv_sid, pkt_id, body): (u64, u64, u64, &[u8]) = match &self.crypto {
            SsUdpCrypto::Classic => {
                let slen = self.kind.salt_len();
                if pkt.len() <= slen + AEAD_TAG_LEN { bail!("truncated SS UDP"); }
                let sub = derive_subkey(self.kind, &self.master_key, &pkt[..slen])?;
                let plain = RingAead::new(self.kind.ring_alg(), &sub[..self.kind.key_len()])?.open_in_place([0u8; 12], &[], &mut pkt[slen..])?;
                let (addr, c) = TargetAddr::parse_socks5_slice(plain)?;
                let n = (plain.len() - c).min(out.len());
                out[..n].copy_from_slice(&plain[c..c + n]);
                return Ok((n, addr));
            }
            SsUdpCrypto::Ss2022XChaCha { session_id, cipher } => {
                if pkt.len() <= 24 + AEAD_TAG_LEN { bail!("truncated SS2022 XChaCha UDP"); }
                let nonce = *XNonce::from_slice(&pkt[..24]);
                let ct_len = pkt.len() - 24 - AEAD_TAG_LEN;
                let (ct, tag) = pkt[24..].split_at_mut(ct_len);
                cipher.decrypt_in_place_detached(&nonce, b"", ct, XTag::from_slice(tag)).map_err(|_| anyhow!("XChaCha decrypt failed"))?;
                if ct.len() < 16 { bail!("truncated SS2022 UDP hdr"); }
                (*session_id, u64::from_be_bytes(ct[0..8].try_into().unwrap()), u64::from_be_bytes(ct[8..16].try_into().unwrap()), &ct[16..])
            }
            SsUdpCrypto::Ss2022Aes { session_id, rx_hdr, rx_body_cache, .. } => {
                if pkt.len() <= 16 + AEAD_TAG_LEN { bail!("truncated SS2022 AES UDP"); }
                let mut blk = *aes::Block::from_slice(&pkt[..16]);
                rx_hdr.decrypt(&mut blk);
                let (sid, pid) = (u64::from_be_bytes(blk[0..8].try_into().unwrap()), u64::from_be_bytes(blk[8..16].try_into().unwrap()));
                let plain = {
                    let mut cache = rx_body_cache.lock();
                    if cache.as_ref().map(|(s, _)| *s) != Some(sid) {
                        let sub = derive_subkey(self.kind, &self.master_key, &blk[0..8])?;
                        *cache = Some((sid, RingAead::new(self.kind.ring_alg(), &sub[..self.kind.key_len()])?));
                    }
                    cache.as_ref().unwrap().1.open_in_place(blk[4..16].try_into().unwrap(), &[], &mut pkt[16..])?
                };
                (*session_id, sid, pid, plain)
            }
        };
        if srv_sid == my_sid || body.len() < 19 || body[0] != 0x01
            || u64::from_be_bytes(body[1..9].try_into().unwrap()).abs_diff(unix_ts_u64()) > 30
            || u64::from_be_bytes(body[9..17].try_into().unwrap()) != my_sid
        {
            bail!("invalid SS2022 UDP response");
        }
        let addr_start = 19 + u16::from_be_bytes([body[17], body[18]]) as usize;
        if addr_start >= body.len() { bail!("SS2022 UDP padding OOB"); }
        let (addr, c) = TargetAddr::parse_socks5_slice(&body[addr_start..])?;
        {
            let mut rw = self.replay_window.lock();
            if rw.0 != srv_sid || rw.2 == 0 { *rw = (srv_sid, pkt_id, 1); }
            else if pkt_id > rw.1 {
                let s = pkt_id - rw.1;
                rw.2 = if s >= 64 { 1 } else { (rw.2 << s) | 1 };
                rw.1 = pkt_id;
            } else {
                let d = rw.1 - pkt_id;
                if d >= 64 || (rw.2 & (1u64 << d)) != 0 { bail!("SS2022 UDP replay"); }
                rw.2 |= 1u64 << d;
            }
        }
        let p = &body[addr_start + c..];
        let n = p.len().min(out.len());
        out[..n].copy_from_slice(&p[..n]);
        Ok((n, addr))
    }
}

#[async_trait]
impl PacketRelay for SsUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let out_pkt = self.encrypt_udp(target, data)?;
        self.sock.send_to(&out_pkt, self.server_addr).await?;
        Ok(data.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut raw = self.recv_buf.lock().await;
        if raw.is_empty() { raw.resize(65535, 0); }
        loop {
            match self.sock.recv_from(&mut raw).await {
                Ok((n, src)) if src == self.server_addr => {
                    if let Ok(res) = self.decrypt_udp_into(&mut raw[..n], buf) { return Ok(res); }
                }
                Ok(_) => {}
                Err(e) if is_transient_udp_err(&e) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
}

pub struct ShadowsocksOutbound {
    name: String, server: String, port: u16, kind: SsCipherKind,
    ipsks: Vec<Vec<u8>>, master_key: Vec<u8>, udp: bool, tcp_concurrent: bool, dns: Arc<DnsResolver>, history: DelayHistory,
}
impl ShadowsocksOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Result<Arc<Self>> { Self::from_config_with_concurrency(cfg, dns, true) }
    pub fn from_config_with_concurrency(cfg: &ProxyConfig, dns: Arc<DnsResolver>, tcp_concurrent: bool) -> Result<Arc<Self>> {
        let kind = SsCipherKind::parse(cfg.cipher.as_deref().unwrap_or("aes-128-gcm"))?;
        let (ipsks, master_key) = derive_keys(kind, cfg.password.as_deref().unwrap_or(""))?;
        Ok(Arc::new(Self {
            name: cfg.name.clone(), server: cfg.server.clone(), port: cfg.port, kind, ipsks, master_key,
            udp: cfg.udp.unwrap_or(true), tcp_concurrent, dns, history: DelayHistory::default(),
        }))
    }
    fn wrap(&self, s: BoxedStream, meta: &Metadata) -> DialedTcp {
        let ss = ShadowsocksStream::with_ipsks(s, self.kind, self.ipsks.clone(), self.master_key.clone(), meta.target_addr());
        DialedTcp { stream: Box::new(ss), chain: vec![self.name.clone()], needs_handshake_on_first_write: true }
    }
}

#[async_trait]
impl OutboundHandler for ShadowsocksOutbound {
    fn name(&self) -> &str { &self.name }
    fn proto_type(&self) -> &str { "Shadowsocks" }
    fn support_udp(&self) -> bool { self.udp }
    fn delay_history(&self) -> Option<&DelayHistory> { Some(&self.history) }
    fn relay_endpoint(&self, _: &Metadata) -> Option<(String, u16)> { Some((self.server.clone(), self.port)) }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        Ok(self.wrap(Box::new(dial_proxy_tcp(&self.dns, &self.server, self.port, self.tcp_concurrent, Duration::from_secs(8)).await?), meta))
    }
    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> { Ok(self.wrap(stream, meta)) }
    async fn dial_udp(&self, _: &Metadata) -> Result<DialedUdp> {
        if !self.udp { bail!("UDP disabled on Shadowsocks outbound '{}'", self.name); }
        let ips = self.dns.resolve_proxy_server(&self.server).await?;
        let sa = SocketAddr::new(*ips.first().ok_or_else(|| anyhow!("no IP for SS server {}", self.server))?, self.port);
        let sock = create_udp_socket_for_ip(sa.is_ipv6(), sa.ip().is_loopback())?;
        Ok(DialedUdp::simple(Arc::new(SsUdpRelay::new(sock, sa, self.kind, &self.ipsks, self.master_key.clone())?), &self.name))
    }
}
