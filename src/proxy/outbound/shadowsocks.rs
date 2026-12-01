use crate::common::stream::BoxedStream;
use crate::common::{Metadata, TargetAddr};
use crate::config::ProxyConfig;
use crate::dns::{create_udp_socket_for_ip, DnsResolver};
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
use crate::transport::tcp::dial_proxy_tcp;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as AesKeyInit};
use aes::{Aes128, Aes256};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use base64::Engine;
use bytes::{Buf, BufMut, BytesMut};
use chacha20poly1305::aead::{Aead, AeadInPlace};
use chacha20poly1305::{Tag as XTag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use md5::{Digest, Md5};
use rand::RngCore;
use ring::aead::{
    Aad, LessSafeKey, Nonce as RingNonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305,
};
use sha1::Sha1;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio_util::io::poll_read_buf;

const MAX_CHUNK_SIZE_CLASSIC: usize = 0x3fff;
/// SIP022 Shadowsocks-2022 supports full 16-bit chunk lengths (up to 65,535 B).
/// Sealing one 65,280 B chunk per 64 KiB relay batch yields 65,314 B wire size (<= 65,536 B OS
/// socket buffer) while cutting AEAD length-tag encryptions and nonce steps in half.
const MAX_CHUNK_SIZE_2022: usize = 65_280;
const WRITE_BATCH_SIZE: usize = 64 * 1024 - 256;
/// Pipelined write coalescing high-water mark: allows sealing the next batch while a partial
/// previous write is draining so `WSASend` coalesces tail bytes instead of blocking per-remnant.
const WRITE_HIGH_WATER: usize = 64 * 1024;
const MIN_READ_RESERVE_SIZE: usize = 16 * 1024;
const MAX_READ_RESERVE_SIZE: usize = 64 * 1024;
const BULK_READ_RESERVE_SIZE: usize = 128 * 1024;
const BULK_READ_THRESHOLD: u64 = 256 * 1024;
const TAG_LEN: usize = 16;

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
            other => bail!("unsupported Shadowsocks cipher '{other}'"),
        }
    }

    pub fn key_len(&self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Ss2022Aes128Gcm => 16,
            Self::Aes256Gcm
            | Self::ChaCha20Poly1305
            | Self::Ss2022Aes256Gcm
            | Self::Ss2022ChaCha20Poly1305 => 32,
        }
    }

    pub fn salt_len(&self) -> usize {
        self.key_len()
    }

    pub fn is_2022(&self) -> bool {
        matches!(
            self,
            Self::Ss2022Aes128Gcm | Self::Ss2022Aes256Gcm | Self::Ss2022ChaCha20Poly1305
        )
    }
}

/// Hardware-accelerated AEAD backed by BoringSSL/`ring` assembly (AES-NI + PCLMULQDQ / AVX2).
struct AeadBox {
    key: LessSafeKey,
}

impl AeadBox {
    fn new(kind: SsCipherKind, key: &[u8]) -> Result<Self> {
        let alg = match kind {
            SsCipherKind::Aes128Gcm | SsCipherKind::Ss2022Aes128Gcm => &AES_128_GCM,
            SsCipherKind::Aes256Gcm | SsCipherKind::Ss2022Aes256Gcm => &AES_256_GCM,
            SsCipherKind::ChaCha20Poly1305 | SsCipherKind::Ss2022ChaCha20Poly1305 => {
                &CHACHA20_POLY1305
            }
        };
        let unbound = UnboundKey::new(alg, key).map_err(|_| anyhow!("invalid AEAD key length"))?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
        })
    }

    #[inline]
    fn encrypt_in_place_append(
        &self,
        nonce: &[u8; 12],
        buf: &mut BytesMut,
        plain_offset: usize,
    ) -> Result<()> {
        let tag = self
            .key
            .seal_in_place_separate_tag(
                RingNonce::assume_unique_for_key(*nonce),
                Aad::empty(),
                &mut buf[plain_offset..],
            )
            .map_err(|_| anyhow!("AEAD encrypt failed"))?;
        buf.extend_from_slice(tag.as_ref());
        Ok(())
    }

    #[inline]
    fn decrypt_in_place<'a>(&self, nonce: &[u8; 12], chunk: &'a mut [u8]) -> Result<&'a [u8]> {
        if chunk.len() < TAG_LEN {
            bail!("AEAD chunk shorter than tag");
        }
        let plain = self
            .key
            .open_in_place(
                RingNonce::assume_unique_for_key(*nonce),
                Aad::empty(),
                chunk,
            )
            .map_err(|_| anyhow!("AEAD decrypt failed"))?;
        Ok(plain)
    }

    fn encrypt(&self, nonce: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
        out.extend_from_slice(plaintext);
        let tag = self
            .key
            .seal_in_place_separate_tag(
                RingNonce::assume_unique_for_key(*nonce),
                Aad::empty(),
                &mut out,
            )
            .map_err(|_| anyhow!("AEAD encrypt failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }
}

fn inc_nonce_le(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        let (next, overflow) = b.overflowing_add(1);
        *b = next;
        if !overflow {
            break;
        }
    }
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while key.len() < key_len {
        let mut hasher = Md5::new();
        hasher.update(&prev);
        hasher.update(password);
        prev = hasher.finalize().to_vec();
        key.extend_from_slice(&prev);
    }
    key.truncate(key_len);
    key
}

fn derive_master_key(kind: SsCipherKind, password: &str) -> Result<Vec<u8>> {
    if kind.is_2022() {
        // Support multi-user colon-separated PSK by taking the last key for single-hop client auth
        let last_key = password.split(':').last().unwrap_or(password).trim();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(last_key)
            .map_err(|e| anyhow!("invalid Shadowsocks-2022 base64 PSK: {e}"))?;
        if decoded.len() != kind.key_len() {
            bail!(
                "Shadowsocks-2022 PSK length mismatch: got {}, expected {}",
                decoded.len(),
                kind.key_len()
            );
        }
        Ok(decoded)
    } else {
        Ok(evp_bytes_to_key(password.as_bytes(), kind.key_len()))
    }
}

fn derive_subkey(kind: SsCipherKind, master_key: &[u8], salt: &[u8]) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    if kind.is_2022() {
        let mut material = [0u8; 64];
        let total = master_key.len() + salt.len();
        if total <= material.len() {
            material[..master_key.len()].copy_from_slice(master_key);
            material[master_key.len()..total].copy_from_slice(salt);
            out = blake3::derive_key("shadowsocks 2022 session subkey", &material[..total]);
        } else {
            let mut v = Vec::with_capacity(total);
            v.extend_from_slice(master_key);
            v.extend_from_slice(salt);
            out = blake3::derive_key("shadowsocks 2022 session subkey", &v);
        }
        Ok(out)
    } else {
        let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
        hk.expand(b"ss-subkey", &mut out[..kind.key_len()])
            .map_err(|_| anyhow!("HKDF ss-subkey failed"))?;
        Ok(out)
    }
}

fn unix_timestamp_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub struct ShadowsocksStream {
    inner: BoxedStream,
    kind: SsCipherKind,
    master_key: Vec<u8>,
    target: TargetAddr,
    // Write state
    enc_cipher: Option<AeadBox>,
    enc_nonce: [u8; 12],
    enc_salt: Vec<u8>,
    write_buf: BytesMut,
    header_sent: bool,
    header_flush_by_read: bool,
    // Read state
    dec_cipher: Option<AeadBox>,
    dec_nonce: [u8; 12],
    dec_header_done: bool,
    raw_in: BytesMut,
    plain_in: BytesMut,
    pending_chunk_len: Option<usize>,
    bytes_read_total: u64,
}

impl ShadowsocksStream {
    pub fn new(
        inner: BoxedStream,
        kind: SsCipherKind,
        master_key: Vec<u8>,
        target: TargetAddr,
    ) -> Self {
        Self {
            inner,
            kind,
            master_key,
            target,
            enc_cipher: None,
            enc_nonce: [0u8; 12],
            enc_salt: Vec::new(),
            write_buf: BytesMut::new(),
            header_sent: false,
            header_flush_by_read: false,
            dec_cipher: None,
            dec_nonce: [0u8; 12],
            dec_header_done: !kind.is_2022(),
            raw_in: BytesMut::new(),
            plain_in: BytesMut::new(),
            pending_chunk_len: None,
            bytes_read_total: 0,
        }
    }

    fn init_write_header(&mut self, initial_payload: &[u8]) -> io::Result<()> {
        let salt_len = self.kind.salt_len();
        let mut salt = vec![0u8; salt_len];
        rand::thread_rng().fill_bytes(&mut salt);
        let subkey = derive_subkey(self.kind, &self.master_key, &salt)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let cipher = AeadBox::new(self.kind, &subkey[..self.kind.key_len()])
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.enc_salt = salt.clone();
        self.write_buf.extend_from_slice(&salt);

        if self.kind.is_2022() {
            // SS2022 client TCP request header:
            // Fixed header (11B): type(0) + timestamp(8B BE) + var_header_len(2B BE) -> AEAD (27B)
            // Variable header: SOCKS5 target addr + padding_len(2B BE) + padding + initial payload
            let mut var_hdr = BytesMut::with_capacity(64 + initial_payload.len());
            self.target
                .write_socks5(&mut var_hdr)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let pad_len: u16 = if initial_payload.is_empty() { 16 } else { 0 };
            var_hdr.put_u16(pad_len);
            if pad_len > 0 {
                let mut pad = vec![0u8; pad_len as usize];
                rand::thread_rng().fill_bytes(&mut pad);
                var_hdr.extend_from_slice(&pad);
            }
            var_hdr.extend_from_slice(initial_payload);

            let mut fixed = [0u8; 11];
            fixed[0] = 0x00; // Client stream type
            fixed[1..9].copy_from_slice(&unix_timestamp_u64().to_be_bytes());
            fixed[9..11].copy_from_slice(&(var_hdr.len() as u16).to_be_bytes());

            let fixed_off = self.write_buf.len();
            self.write_buf.reserve(fixed.len() + TAG_LEN + var_hdr.len() + TAG_LEN);
            self.write_buf.extend_from_slice(&fixed);
            cipher
                .encrypt_in_place_append(&self.enc_nonce, &mut self.write_buf, fixed_off)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            inc_nonce_le(&mut self.enc_nonce);

            let var_off = self.write_buf.len();
            self.write_buf.extend_from_slice(&var_hdr);
            cipher
                .encrypt_in_place_append(&self.enc_nonce, &mut self.write_buf, var_off)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            inc_nonce_le(&mut self.enc_nonce);
        } else {
            // Classic Shadowsocks AEAD: prepend SOCKS5 target address to first chunk
            let mut first = BytesMut::with_capacity(64 + initial_payload.len());
            self.target
                .write_socks5(&mut first)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            first.extend_from_slice(initial_payload);
            Self::seal_chunk_into(self.kind, &cipher, &mut self.enc_nonce, &first, &mut self.write_buf)?;
        }

        self.enc_cipher = Some(cipher);
        self.header_sent = true;
        Ok(())
    }

    fn seal_chunk_into(
        kind: SsCipherKind,
        cipher: &AeadBox,
        nonce: &mut [u8; 12],
        plaintext: &[u8],
        out: &mut BytesMut,
    ) -> io::Result<()> {
        if plaintext.is_empty() {
            return Ok(());
        }
        let max_chunk = if kind.is_2022() {
            MAX_CHUNK_SIZE_2022
        } else {
            MAX_CHUNK_SIZE_CLASSIC
        };
        // Balanced split avoids emitting tiny trailing runt chunks (e.g. a 4-byte chunk after 4x16383).
        let n_chunks = (plaintext.len() + max_chunk - 1) / max_chunk;
        let target_chunk = (plaintext.len() + n_chunks - 1) / n_chunks;
        out.reserve(plaintext.len() + n_chunks * (2 + TAG_LEN + TAG_LEN));
        for chunk in plaintext.chunks(target_chunk) {
            let len_off = out.len();
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            cipher
                .encrypt_in_place_append(nonce, out, len_off)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            inc_nonce_le(nonce);

            let body_off = out.len();
            out.extend_from_slice(chunk);
            cipher
                .encrypt_in_place_append(nonce, out, body_off)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            inc_nonce_le(nonce);
        }
        Ok(())
    }

    fn process_incoming_into(&mut self, dst: &mut ReadBuf<'_>, initial_filled: usize) -> io::Result<()> {
        let salt_len = self.kind.salt_len();
        if self.dec_cipher.is_none() {
            if self.raw_in.len() < salt_len {
                return Ok(());
            }
            let subkey = derive_subkey(self.kind, &self.master_key, &self.raw_in[..salt_len])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            self.raw_in.advance(salt_len);
            let cipher = AeadBox::new(self.kind, &subkey[..self.kind.key_len()])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            self.dec_cipher = Some(cipher);
        }

        if !self.dec_header_done {
            // SS2022 server response fixed header: type(1) + ts(8) + req_salt(salt_len) + init_len(2) + tag(16)
            let fixed_plain_len = 1 + 8 + salt_len + 2;
            let fixed_enc_len = fixed_plain_len + TAG_LEN;
            if self.raw_in.len() < fixed_enc_len {
                return Ok(());
            }
            let cipher = self.dec_cipher.as_ref().unwrap();
            let plain = cipher
                .decrypt_in_place(&self.dec_nonce, &mut self.raw_in[..fixed_enc_len])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            inc_nonce_le(&mut self.dec_nonce);
            let hdr_type = plain[0];
            let init_len =
                u16::from_be_bytes([plain[fixed_plain_len - 2], plain[fixed_plain_len - 1]])
                    as usize;
            self.raw_in.advance(fixed_enc_len);
            if hdr_type != 0x01 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid SS2022 response header type",
                ));
            }
            self.dec_header_done = true;
            if init_len > 0 {
                self.pending_chunk_len = Some(init_len);
            }
        }

        while dst.remaining() > 0 {
            if let Some(chunk_len) = self.pending_chunk_len {
                // Avoid spilling a full chunk into `plain_in` when we already delivered data to `dst`;
                // leave the ciphertext chunk in `raw_in` so the next `poll_read` decrypts directly into `dst`.
                if chunk_len > dst.remaining() && dst.filled().len() > initial_filled {
                    break;
                }
                let need = chunk_len + TAG_LEN;
                if self.raw_in.len() < need {
                    break;
                }
                let cipher = self.dec_cipher.as_ref().unwrap();
                let plain = cipher
                    .decrypt_in_place(&self.dec_nonce, &mut self.raw_in[..need])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                inc_nonce_le(&mut self.dec_nonce);
                // Copy directly into caller's ReadBuf (zero intermediate plain_in copy on hot path)
                let direct = plain.len().min(dst.remaining());
                if direct > 0 {
                    dst.put_slice(&plain[..direct]);
                }
                if plain.len() > direct {
                    self.plain_in.extend_from_slice(&plain[direct..]);
                }
                self.raw_in.advance(need);
                self.pending_chunk_len = None;
            } else {
                let need = 2 + TAG_LEN;
                if self.raw_in.len() < need {
                    break;
                }
                let cipher = self.dec_cipher.as_ref().unwrap();
                let plain_len = cipher
                    .decrypt_in_place(&self.dec_nonce, &mut self.raw_in[..need])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                inc_nonce_le(&mut self.dec_nonce);
                let raw_len = u16::from_be_bytes([plain_len[0], plain_len[1]]);
                self.raw_in.advance(need);
                // Classic Shadowsocks AEAD caps chunk length to 14 bits (0x3fff), whereas SIP022
                // Shadowsocks-2022 uses full 16-bit chunk lengths (e.g. 0x4000 / 0x8000).
                let len = if self.kind.is_2022() {
                    raw_len as usize
                } else {
                    (raw_len & 0x3fff) as usize
                };
                self.pending_chunk_len = Some(len);
            }
        }
        Ok(())
    }

    fn try_drain_write_nonblocking(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        while !self.write_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Pending => return Ok(false),
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Ready(Ok(0)) => {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "write zero"))
                }
                Poll::Ready(Ok(n)) => {
                    self.write_buf.advance(n);
                }
            }
        }
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => Ok(false),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Ready(Ok(())) => Ok(true),
        }
    }
}

impl AsyncRead for ShadowsocksStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let initial_filled = buf.filled().len();
        if !this.plain_in.is_empty() {
            let n = this.plain_in.len().min(buf.remaining());
            buf.put_slice(&this.plain_in[..n]);
            this.plain_in.advance(n);
            if buf.remaining() > 0 && !this.raw_in.is_empty() {
                this.process_incoming_into(buf, initial_filled)?;
            }
            return Poll::Ready(Ok(()));
        }

        // Server-speaks-first safety (SSH/SMTP/FTP): if client reads before any write,
        // emit and flush the Shadowsocks target address header immediately without
        // ever interfering with `poll_write`'s waker slot once normal writes begin.
        if !this.header_sent {
            this.init_write_header(&[])?;
            this.header_flush_by_read = true;
        }
        if this.header_flush_by_read {
            if this.try_drain_write_nonblocking(cx)? {
                this.header_flush_by_read = false;
            }
        }

        if !this.raw_in.is_empty() {
            this.process_incoming_into(buf, initial_filled)?;
            if buf.filled().len() > initial_filled {
                return Poll::Ready(Ok(()));
            }
        }

        let target_reserve = if this.bytes_read_total >= BULK_READ_THRESHOLD {
            BULK_READ_RESERVE_SIZE
        } else {
            buf.remaining()
                .clamp(MIN_READ_RESERVE_SIZE, MAX_READ_RESERVE_SIZE)
        };
        loop {
            let need = this
                .pending_chunk_len
                .map(|l| (l + TAG_LEN).saturating_sub(this.raw_in.len()))
                .unwrap_or(0)
                .max(target_reserve);
            this.raw_in.reserve(need);
            match poll_read_buf(Pin::new(&mut this.inner), cx, &mut this.raw_in) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                Poll::Ready(Ok(n)) => {
                    this.bytes_read_total += n as u64;
                    this.process_incoming_into(buf, initial_filled)?;
                    if buf.filled().len() > initial_filled {
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for ShadowsocksStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.header_flush_by_read = false;
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => {
                    if this.write_buf.len() >= WRITE_HIGH_WATER || !this.header_sent {
                        return Poll::Pending;
                    }
                    break;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    this.write_buf.advance(n);
                }
            }
        }

        if !this.header_sent {
            // Keep SS2022 initial variable header bounded to <= 16 KiB (addr + pad + initial payload <= u16::MAX)
            let take = buf.len().min(MAX_CHUNK_SIZE_CLASSIC);
            this.init_write_header(&buf[..take])?;
            while !this.write_buf.is_empty() {
                match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                    Poll::Pending => break,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => break,
                    Poll::Ready(Ok(n)) => {
                        this.write_buf.advance(n);
                    }
                }
            }
            return Poll::Ready(Ok(take));
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(WRITE_BATCH_SIZE);
        let cipher = this.enc_cipher.as_ref().unwrap();
        let mut nonce = this.enc_nonce;
        Self::seal_chunk_into(this.kind, cipher, &mut nonce, &buf[..take], &mut this.write_buf)?;
        this.enc_nonce = nonce;
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => {
                    this.write_buf.advance(n);
                }
            }
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.header_sent {
            this.init_write_header(&[])?;
        }
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on flush",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    this.write_buf.advance(n);
                }
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

struct SsUdpRelay {
    sock: UdpSocket,
    server_addr: SocketAddr,
    kind: SsCipherKind,
    master_key: Vec<u8>,
    session_id: u64,
    packet_id: AtomicU64,
    recv_buf: Mutex<Vec<u8>>,
}

impl SsUdpRelay {
    fn encrypt_udp(&self, target: &TargetAddr, payload: &[u8]) -> Result<Vec<u8>> {
        if !self.kind.is_2022() {
            let salt_len = self.kind.salt_len();
            let mut salt = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut salt[..salt_len]);
            let subkey = derive_subkey(self.kind, &self.master_key, &salt[..salt_len])?;
            let cipher = AeadBox::new(self.kind, &subkey[..self.kind.key_len()])?;
            let mut plain = BytesMut::with_capacity(64 + payload.len());
            target.write_socks5(&mut plain)?;
            plain.extend_from_slice(payload);
            let enc = cipher.encrypt(&[0u8; 12], &plain)?;
            let mut pkt = Vec::with_capacity(salt_len + enc.len());
            pkt.extend_from_slice(&salt[..salt_len]);
            pkt.extend_from_slice(&enc);
            return Ok(pkt);
        }

        let pid = self.packet_id.fetch_add(1, Ordering::Relaxed);
        let mut body = BytesMut::with_capacity(64 + payload.len());
        body.put_u8(0x00); // client packet type
        body.put_u64(unix_timestamp_u64());
        body.put_u16(0); // padding len = 0
        target.write_socks5(&mut body)?;
        body.extend_from_slice(payload);

        match self.kind {
            SsCipherKind::Ss2022ChaCha20Poly1305 => {
                let mut nonce = [0u8; 24];
                rand::thread_rng().fill_bytes(&mut nonce);
                let mut full_body = BytesMut::with_capacity(16 + body.len());
                full_body.put_u64(self.session_id);
                full_body.put_u64(pid);
                full_body.extend_from_slice(&body);
                let cipher = XChaCha20Poly1305::new_from_slice(&self.master_key)?;
                let enc = cipher
                    .encrypt(XNonce::from_slice(&nonce), full_body.as_ref())
                    .map_err(|_| anyhow!("SS2022 UDP XChaCha20 encrypt failed"))?;
                let mut pkt = Vec::with_capacity(24 + enc.len());
                pkt.extend_from_slice(&nonce);
                pkt.extend_from_slice(&enc);
                Ok(pkt)
            }
            SsCipherKind::Ss2022Aes128Gcm | SsCipherKind::Ss2022Aes256Gcm => {
                let mut hdr = [0u8; 16];
                hdr[0..8].copy_from_slice(&self.session_id.to_be_bytes());
                hdr[8..16].copy_from_slice(&pid.to_be_bytes());

                let mut subkey_in = [0u8; 40];
                let mlen = self.master_key.len();
                subkey_in[..mlen].copy_from_slice(&self.master_key);
                subkey_in[mlen..mlen + 8].copy_from_slice(&hdr[0..8]);
                let derived =
                    blake3::derive_key("shadowsocks 2022 session subkey", &subkey_in[..mlen + 8]);
                let body_cipher = AeadBox::new(self.kind, &derived[..self.kind.key_len()])?;

                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&hdr[4..16]);
                let enc_body = body_cipher.encrypt(&nonce, &body)?;

                let mut block = aes::Block::from(hdr);
                if self.kind == SsCipherKind::Ss2022Aes128Gcm {
                    Aes128::new_from_slice(&self.master_key)?.encrypt_block(&mut block);
                } else {
                    Aes256::new_from_slice(&self.master_key)?.encrypt_block(&mut block);
                }
                let mut pkt = Vec::with_capacity(16 + enc_body.len());
                pkt.extend_from_slice(&block);
                pkt.extend_from_slice(&enc_body);
                Ok(pkt)
            }
            _ => unreachable!(),
        }
    }

    fn decrypt_udp_into(&self, pkt: &mut [u8], out_buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        if !self.kind.is_2022() {
            let salt_len = self.kind.salt_len();
            if pkt.len() <= salt_len + TAG_LEN {
                bail!("truncated SS UDP packet");
            }
            let subkey = derive_subkey(self.kind, &self.master_key, &pkt[..salt_len])?;
            let cipher = AeadBox::new(self.kind, &subkey[..self.kind.key_len()])?;
            let plain = cipher.decrypt_in_place(&[0u8; 12], &mut pkt[salt_len..])?;
            let (addr, consumed) = TargetAddr::parse_socks5_slice(plain)?;
            let payload = &plain[consumed..];
            let copy_len = payload.len().min(out_buf.len());
            out_buf[..copy_len].copy_from_slice(&payload[..copy_len]);
            return Ok((copy_len, addr));
        }

        let body: &[u8] = match self.kind {
            SsCipherKind::Ss2022ChaCha20Poly1305 => {
                if pkt.len() <= 24 + TAG_LEN {
                    bail!("truncated SS2022 XChaCha UDP packet");
                }
                let nonce = *XNonce::from_slice(&pkt[..24]);
                let ct_len = pkt.len() - 24 - TAG_LEN;
                let (ct, tag_slice) = pkt[24..].split_at_mut(ct_len);
                let cipher = XChaCha20Poly1305::new_from_slice(&self.master_key)?;
                cipher
                    .decrypt_in_place_detached(&nonce, b"", ct, XTag::from_slice(tag_slice))
                    .map_err(|_| anyhow!("SS2022 XChaCha UDP decrypt failed"))?;
                if ct.len() < 16 {
                    bail!("truncated SS2022 UDP header");
                }
                &ct[16..]
            }
            SsCipherKind::Ss2022Aes128Gcm | SsCipherKind::Ss2022Aes256Gcm => {
                if pkt.len() <= 16 + TAG_LEN {
                    bail!("truncated SS2022 AES UDP packet");
                }
                let mut block = *aes::Block::from_slice(&pkt[..16]);
                if self.kind == SsCipherKind::Ss2022Aes128Gcm {
                    Aes128::new_from_slice(&self.master_key)?.decrypt_block(&mut block);
                } else {
                    Aes256::new_from_slice(&self.master_key)?.decrypt_block(&mut block);
                }
                let mut subkey_in = [0u8; 40];
                let mlen = self.master_key.len();
                subkey_in[..mlen].copy_from_slice(&self.master_key);
                subkey_in[mlen..mlen + 8].copy_from_slice(&block[0..8]);
                let derived =
                    blake3::derive_key("shadowsocks 2022 session subkey", &subkey_in[..mlen + 8]);
                let body_cipher = AeadBox::new(self.kind, &derived[..self.kind.key_len()])?;
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&block[4..16]);
                body_cipher.decrypt_in_place(&nonce, &mut pkt[16..])?
            }
            _ => unreachable!(),
        };

        // Server response body: type(1=0x01) + ts(8) + client_session_id(8) + pad_len(2) + pad + addr + payload
        if body.len() < 19 {
            bail!("truncated SS2022 UDP response body");
        }
        let pad_len = u16::from_be_bytes([body[17], body[18]]) as usize;
        let addr_start = 19 + pad_len;
        if addr_start >= body.len() {
            bail!("SS2022 UDP padding out of bounds");
        }
        let (addr, consumed) = TargetAddr::parse_socks5_slice(&body[addr_start..])?;
        let payload = &body[addr_start + consumed..];
        let copy_len = payload.len().min(out_buf.len());
        out_buf[..copy_len].copy_from_slice(&payload[..copy_len]);
        Ok((copy_len, addr))
    }
}

#[async_trait]
impl PacketRelay for SsUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let pkt = self.encrypt_udp(target, data)?;
        self.sock.send_to(&pkt, self.server_addr).await?;
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut raw = self.recv_buf.lock().await;
        if raw.is_empty() {
            raw.resize(65535, 0);
        }
        loop {
            let (n, src) = self.sock.recv_from(&mut raw).await?;
            if src != self.server_addr {
                continue;
            }
            match self.decrypt_udp_into(&mut raw[..n], buf) {
                Ok(res) => return Ok(res),
                Err(_) => continue,
            }
        }
    }
}

pub struct ShadowsocksOutbound {
    name: String,
    server: String,
    port: u16,
    kind: SsCipherKind,
    master_key: Vec<u8>,
    udp: bool,
    dns: Arc<DnsResolver>,
    history: DelayHistory,
}

impl ShadowsocksOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Result<Arc<Self>> {
        let cipher_name = cfg.cipher.as_deref().unwrap_or("aes-128-gcm");
        let kind = SsCipherKind::parse(cipher_name)?;
        let password = cfg.password.as_deref().unwrap_or("");
        let master_key = derive_master_key(kind, password)?;
        Ok(Arc::new(Self {
            name: cfg.name.clone(),
            server: cfg.server.clone(),
            port: cfg.port,
            kind,
            master_key,
            udp: cfg.udp.unwrap_or(true),
            dns,
            history: DelayHistory::default(),
        }))
    }
}

#[async_trait]
impl OutboundHandler for ShadowsocksOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "Shadowsocks"
    }

    fn support_udp(&self) -> bool {
        self.udp
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let tcp =
            dial_proxy_tcp(&self.dns, &self.server, self.port, true, Duration::from_secs(8))
                .await?;
        let ss = ShadowsocksStream::new(
            Box::new(tcp),
            self.kind,
            self.master_key.clone(),
            meta.target_addr(),
        );
        Ok(DialedTcp {
            stream: Box::new(ss),
            chain: vec![self.name.clone()],
            needs_handshake_on_first_write: true,
        })
    }

    async fn dial_udp(&self, _meta: &Metadata) -> Result<DialedUdp> {
        if !self.udp {
            bail!("UDP disabled on Shadowsocks outbound '{}'", self.name);
        }
        let ips = self.dns.resolve_proxy_server(&self.server).await?;
        let ip = *ips
            .first()
            .ok_or_else(|| anyhow!("no IP for SS server {}", self.server))?;
        let server_addr = SocketAddr::new(ip, self.port);
        let sock = create_udp_socket_for_ip(server_addr.is_ipv6(), server_addr.ip().is_loopback())?;
        Ok(DialedUdp::simple(
            Arc::new(SsUdpRelay {
                sock,
                server_addr,
                kind: self.kind,
                master_key: self.master_key.clone(),
                session_id: rand::random::<u64>(),
                packet_id: AtomicU64::new(0),
                recv_buf: Mutex::new(Vec::new()),
            }),
            &self.name,
        ))
    }
}
