use super::{
    is_delay_probe, prelude::*, AeadChunkCore, AeadCodec, AeadStream, PerTargetStreamUdpRelay,
    RingAead, StreamStandby, SubstreamDialer,
};
use {
    super::{AEAD_TAG_LEN, WRITE_BATCH_SIZE},
    aes::{
        cipher::{BlockEncrypt, KeyInit},
        Aes128,
    },
};
use {
    crate::transport::StreamTransportOptions,
    md5::{Digest, Md5},
    ring::aead::{AES_128_GCM, CHACHA20_POLY1305},
};
use {
    sha3::{
        digest::{ExtendableOutput, Update, XofReader},
        Shake128, Shake128Reader,
    },
    std::collections::VecDeque,
    uuid::Uuid,
};
pub(crate) const VMESS_MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
pub(crate) const CHUNK_SIZE: usize = 16 * 1024;
pub(crate) const SALTS: [&[u8]; 9] = [
    b"AES Auth ID Encryption",
    b"VMess Header AEAD Key_Length",
    b"VMess Header AEAD Nonce_Length",
    b"VMess Header AEAD Key",
    b"VMess Header AEAD Nonce",
    b"AEAD Resp Header Len Key",
    b"AEAD Resp Header Len IV",
    b"AEAD Resp Header Key",
    b"AEAD Resp Header IV",
];
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessSecurity {
    Aes128Gcm = 3,
    ChaCha20Poly1305 = 4,
    None = 5,
    Zero = 6,
}
impl VmessSecurity {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" | "" | "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "none" => Ok(Self::None),
            "zero" => Ok(Self::Zero),
            "chacha20-poly1305" | "chacha20-ietf-poly1305" => Ok(Self::ChaCha20Poly1305),
            o => bail!("VMess cipher '{o}'"),
        }
    }
}
pub(crate) const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const fn sha256_compress(h: [u32; 8], b: [u8; 64]) -> [u32; 8] {
    let (mut w, mut i) = ([0u32; 64], 0);
    while i < 16 {
        w[i] = u32::from_be_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
        i += 1;
    }
    while i < 64 {
        let (x, y) = (w[i - 15], w[i - 2]);
        let (s0, s1) = (
            x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3),
            y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10),
        );
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
        i += 1;
    }
    let [mut a, mut b0, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
    i = 0;
    while i < 64 {
        let t1 = hh
            .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
            .wrapping_add((e & f) ^ ((!e) & g))
            .wrapping_add(K256[i])
            .wrapping_add(w[i]);
        let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
            .wrapping_add((a & b0) ^ (a & c) ^ (b0 & c));
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b0;
        b0 = a;
        a = t1.wrapping_add(t2);
        i += 1;
    }
    let v = [a, b0, c, d, e, f, g, hh];
    let mut o = h;
    i = 0;
    while i < 8 {
        o[i] = o[i].wrapping_add(v[i]);
        i += 1;
    }
    o
}
const fn hmac_pad(salt: &[u8], byte: u8) -> [u8; 64] {
    let (mut p, mut i) = ([byte; 64], 0);
    while i < salt.len() {
        p[i] ^= salt[i];
        i += 1;
    }
    p
}
const BASE_I: [u32; 8] = sha256_compress(SHA256_IV, hmac_pad(b"VMess AEAD KDF", 0x36));
const BASE_O: [u32; 8] = sha256_compress(SHA256_IV, hmac_pad(b"VMess AEAD KDF", 0x5c));
pub(crate) const MIDS: [([u32; 8], [u32; 8]); 9] = {
    let (mut m, mut i) = ([([0u32; 8], [0u32; 8]); 9], 0);
    while i < 9 {
        m[i] = (
            sha256_compress(BASE_I, hmac_pad(SALTS[i], 0x36)),
            sha256_compress(BASE_I, hmac_pad(SALTS[i], 0x5c)),
        );
        i += 1;
    }
    m
};
#[cfg(target_arch = "x86_64")]
mod shani {
    use {
        super::{BASE_O, K256},
        core::arch::x86_64::*,
    };
    #[target_feature(enable = "sha,sse4.1,ssse3")]
    #[inline]
    unsafe fn blk(
        mut s0: __m128i,
        mut s1: __m128i,
        mut m0: __m128i,
        mut m1: __m128i,
        mut m2: __m128i,
        mut m3: __m128i,
    ) -> (__m128i, __m128i) {
        let (sv0, sv1) = (s0, s1);
        macro_rules! r4 {
            ($m:ident, $k:expr) => {{
                let mk = _mm_add_epi32($m, _mm_loadu_si128(K256[$k..].as_ptr() as *const __m128i));
                s1 = _mm_sha256rnds2_epu32(s1, s0, mk);
                s0 = _mm_sha256rnds2_epu32(s0, s1, _mm_shuffle_epi32(mk, 0x0e));
            }};
        }
        macro_rules! nm {
            ($a:ident, $b:ident, $c:ident, $d:ident) => {
                $a = _mm_sha256msg2_epu32(
                    _mm_add_epi32(_mm_sha256msg1_epu32($a, $b), _mm_alignr_epi8($d, $c, 4)),
                    $d,
                );
            };
        }
        r4!(m0, 0);
        r4!(m1, 4);
        r4!(m2, 8);
        r4!(m3, 12);
        for b in [16usize, 32, 48] {
            nm!(m0, m1, m2, m3);
            r4!(m0, b);
            nm!(m1, m2, m3, m0);
            r4!(m1, b + 4);
            nm!(m2, m3, m0, m1);
            r4!(m2, b + 8);
            nm!(m3, m0, m1, m2);
            r4!(m3, b + 12);
        }
        (_mm_add_epi32(s0, sv0), _mm_add_epi32(s1, sv1))
    }
    #[target_feature(enable = "sha,sse4.1,ssse3")]
    pub(super) unsafe fn kdf16(mi: &[u32; 8], mo: &[u32; 8], data: &[u8]) -> [u8; 32] {
        let (bs, p80) = (
            _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3),
            _mm_set_epi32(0, 0, 0, 0x8000_0000u32 as i32),
        );
        macro_rules! lst {
            ($h:expr) => {
                (
                    _mm_set_epi32($h[0] as i32, $h[1] as i32, $h[4] as i32, $h[5] as i32),
                    _mm_set_epi32($h[2] as i32, $h[3] as i32, $h[6] as i32, $h[7] as i32),
                )
            };
        }
        macro_rules! tw {
            ($a:expr, $b:expr) => {{
                let (t0, t1) = (_mm_shuffle_epi32($a, 0x1b), _mm_shuffle_epi32($b, 0x1b));
                (_mm_unpacklo_epi64(t0, t1), _mm_unpackhi_epi64(t0, t1))
            }};
        }
        let (d0, (mut s0, mut s1)) = (
            _mm_shuffle_epi8(_mm_loadu_si128(data.as_ptr() as *const _), bs),
            lst!(mi),
        );
        (s0, s1) = blk(
            s0,
            s1,
            d0,
            p80,
            _mm_setzero_si128(),
            _mm_set_epi32(1152, 0, 0, 0),
        );
        let ((bo0, bo1), (mo0, mo1), l96) = (lst!(&BASE_O), lst!(mo), _mm_set_epi32(768, 0, 0, 0));
        for (h0, h1, l) in [
            (bo0, bo1, l96),
            (mo0, mo1, _mm_set_epi32(1280, 0, 0, 0)),
            (bo0, bo1, l96),
        ] {
            let (x, y) = tw!(s0, s1);
            (s0, s1) = blk(h0, h1, x, y, p80, l);
        }
        let ((r0, r1), mut out) = (tw!(s0, s1), [0u8; 32]);
        _mm_storeu_si128(out.as_mut_ptr() as *mut _, _mm_shuffle_epi8(r0, bs));
        _mm_storeu_si128(out.as_mut_ptr().add(16) as *mut _, _mm_shuffle_epi8(r1, bs));
        out
    }
}
pub(crate) fn sha256_soft(mut h: [u32; 8], pref: u64, data: &[u8]) -> [u8; 32] {
    let (chunks, rem) = data.as_chunks::<64>();
    for &c in chunks {
        h = sha256_compress(h, c);
    }
    let mut b = [0u8; 64];
    b[..rem.len()].copy_from_slice(rem);
    b[rem.len()] = 0x80;
    if rem.len() > 55 {
        h = sha256_compress(h, b);
        b = [0u8; 64];
    }
    b[56..64].copy_from_slice(&((pref + data.len() as u64) * 8).to_be_bytes());
    h = sha256_compress(h, b);
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}
#[inline(always)]
pub(crate) fn kdf_mid(mi: &[u32; 8], mo: &[u32; 8], data: &[u8]) -> [u8; 32] {
    #[cfg(target_arch = "x86_64")]
    if data.len() == 16 {
        use std::sync::atomic::{AtomicU8, Ordering::Relaxed};
        static HAS: AtomicU8 = AtomicU8::new(0);
        let f = match HAS.load(Relaxed) {
            0 => {
                let v = if std::arch::is_x86_feature_detected!("sha")
                    && std::arch::is_x86_feature_detected!("sse4.1")
                    && std::arch::is_x86_feature_detected!("ssse3")
                {
                    1
                } else {
                    2
                };
                HAS.store(v, Relaxed);
                v
            }
            v => v,
        };
        if f == 1 {
            return unsafe { shani::kdf16(mi, mo, data) };
        }
    }
    sha256_soft(
        BASE_O,
        64,
        &sha256_soft(
            *mo,
            128,
            &sha256_soft(BASE_O, 64, &sha256_soft(*mi, 128, data)),
        ),
    )
}
#[inline]
pub fn vmess_kdf(data: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let Some((&k, rest)) = path.split_last() else {
        return sha256_soft(BASE_O, 64, &sha256_soft(BASE_I, 64, data));
    };
    if rest.is_empty() {
        if let Some(i) = SALTS.iter().position(|&s| s == k) {
            return kdf_mid(&MIDS[i].0, &MIDS[i].1, data);
        }
    }
    let mut blk = [0u8; 64];
    if k.len() > 64 {
        blk[..32].copy_from_slice(&vmess_kdf(k, rest));
    } else {
        blk[..k.len()].copy_from_slice(k);
    }
    let (ipad, opad) = (hmac_pad(&blk, 0x36), hmac_pad(&blk, 0x5c));
    if rest.is_empty() {
        return kdf_mid(
            &sha256_compress(BASE_I, ipad),
            &sha256_compress(BASE_I, opad),
            data,
        );
    }
    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&opad);
    outer[64..].copy_from_slice(&vmess_kdf(&[&ipad[..], data].concat(), rest));
    vmess_kdf(&outer, rest)
}
pub(crate) fn make_aead(sec: VmessSecurity, k: &[u8; 16]) -> Result<Option<RingAead>> {
    match sec {
        VmessSecurity::None | VmessSecurity::Zero => Ok(None),
        VmessSecurity::Aes128Gcm => Ok(Some(RingAead::new(&AES_128_GCM, k)?)),
        VmessSecurity::ChaCha20Poly1305 => {
            let a: [u8; 16] = Md5::digest(k).into();
            Ok(Some(RingAead::new(
                &CHACHA20_POLY1305,
                &[a, Md5::digest(a).into()].concat(),
            )?))
        }
    }
}
#[inline]
pub(crate) fn vmess_nonce(c: u16, iv: &[u8; 16]) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..2].copy_from_slice(&c.to_be_bytes());
    n[2..12].copy_from_slice(&iv[2..12]);
    n
}
#[inline]
pub(crate) fn fnv1a_32(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5u32, |h, &b| {
        (h ^ b as u32).wrapping_mul(0x0100_0193)
    })
}
pub(crate) fn vmess_cmd_key_and_aes(uuid: &[u8; 16]) -> ([u8; 16], Aes128) {
    let mut h = Md5::new();
    Digest::update(&mut h, uuid);
    Digest::update(&mut h, VMESS_MAGIC);
    let cmd_key: [u8; 16] = h.finalize().into();
    let auth_c =
        Aes128::new_from_slice(&kdf_mid(&MIDS[0].0, &MIDS[0].1, &cmd_key)[..16]).expect("16B");
    (cmd_key, auth_c)
}
#[inline]
fn next_shake_u16(sh: &mut Shake128Reader) -> u16 {
    let mut b = [0u8; 2];
    sh.read(&mut b);
    u16::from_be_bytes(b)
}
#[inline]
fn make_shake(iv: &[u8; 16]) -> Shake128Reader {
    let mut sh = Shake128::default();
    Update::update(&mut sh, iv);
    sh.finalize_xof()
}
pub struct VmessState {
    enc: Option<RingAead>,
    dec: Option<RingAead>,
    tx_iv: [u8; 16],
    rx_iv: [u8; 16],
    skey: [u8; 16],
    rv: u8,
    ec: u16,
    dc: u16,
    rdone: bool,
    rhl: Option<usize>,
    resp_hdr: Option<Vec<u8>>,
    rx_mask: Option<Shake128Reader>,
    tx_mask: Option<Shake128Reader>,
    global_pad: bool,
    pend_pad: usize,
    udp: VecDeque<Vec<u8>>,
    dgram: bool,
    zero: bool,
    eof: bool,
    es: bool,
}
impl VmessState {
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(not(feature = "server"), allow(dead_code))]
    pub(crate) fn new_server(
        sec: VmessSecurity,
        rkey: &[u8; 16],
        riv: [u8; 16],
        skey: [u8; 16],
        siv: [u8; 16],
        resp_hdr: Vec<u8>,
        use_mask: bool,
        global_pad: bool,
        dgram: bool,
        zero: bool,
    ) -> Result<Self> {
        Ok(Self {
            enc: make_aead(sec, &skey)?,
            dec: make_aead(sec, rkey)?,
            tx_iv: siv,
            rx_iv: riv,
            skey,
            rv: 0,
            ec: 0,
            dc: 0,
            rdone: true,
            rhl: None,
            resp_hdr: Some(resp_hdr),
            rx_mask: use_mask.then(|| make_shake(&riv)),
            tx_mask: use_mask.then(|| make_shake(&siv)),
            global_pad,
            pend_pad: 0,
            udp: VecDeque::new(),
            dgram,
            zero,
            eof: false,
            es: false,
        })
    }
    fn flush_resp_hdr(&mut self, wb: &mut BytesMut) {
        if let Some(h) = self.resp_hdr.take() {
            wb.extend_from_slice(&h);
        }
    }
    #[inline]
    fn seal_chunk(&mut self, plain: &[u8], out: &mut BytesMut) -> IoRes<()> {
        let ov = self.enc.is_some() as usize * AEAD_TAG_LEN;
        let pad_len = if self.global_pad {
            self.tx_mask
                .as_mut()
                .map(|m| (next_shake_u16(m) % 64) as usize)
                .unwrap_or(0)
        } else {
            0
        };
        let wire_len = (plain.len() + ov + pad_len) as u16;
        let enc_len = match &mut self.tx_mask {
            Some(m) => wire_len ^ next_shake_u16(m),
            None => wire_len,
        };
        out.reserve(2 + plain.len() + ov + pad_len);
        out.put_u16(enc_len);
        let off = out.len();
        out.put_slice(plain);
        if let Some(k) = &self.enc {
            k.seal_in_place_append(vmess_nonce(self.ec, &self.tx_iv), &[], out, off)
                .map_err(oth_err)?;
        }
        self.ec = self.ec.wrapping_add(1);
        if pad_len > 0 {
            let st = out.len();
            out.resize(st + pad_len, 0);
            rand_bytes(&mut out[st..]);
        }
        Ok(())
    }
    pub(crate) fn max_udp_payload(&self) -> usize {
        CHUNK_SIZE
            - self.enc.is_some() as usize * AEAD_TAG_LEN
            - if self.global_pad { 64 } else { 0 }
    }
    fn open_hdr<'a>(
        rk: &[u8; 16],
        ri: &[u8; 16],
        ki: usize,
        ii: usize,
        buf: &'a mut [u8],
    ) -> IoRes<&'a [u8]> {
        let (k, iv) = (
            kdf_mid(&MIDS[ki].0, &MIDS[ki].1, rk),
            kdf_mid(&MIDS[ii].0, &MIDS[ii].1, ri),
        );
        RingAead::new(&AES_128_GCM, &k[..16])
            .map_err(inv_err)?
            .open_in_place(arr(&iv), &[], buf)
            .map_err(inv_err)
    }
    fn decrypt_resp_hdr(&mut self, ri: &mut BytesMut) -> IoRes<bool> {
        if self.rhl.is_none() {
            if ri.len() < 18 {
                return Ok(false);
            }
            let p = Self::open_hdr(&self.skey, &self.rx_iv, 5, 6, &mut ri[..18])?;
            if p.len() < 2 {
                return Err(inv_err("short VMess resp len"));
            }
            self.rhl = Some(be16(p) as usize);
            ri.advance(18);
        }
        let need = self.rhl.unwrap() + AEAD_TAG_LEN;
        if ri.len() < need {
            return Ok(false);
        }
        let p = Self::open_hdr(&self.skey, &self.rx_iv, 7, 8, &mut ri[..need])?;
        let (ok, opt) = (
            p.len() >= 4 && p[0] == self.rv,
            p.get(1).copied().unwrap_or(0),
        );
        ri.advance(need);
        if !ok {
            return Err(inv_err("VMess resp auth mismatch"));
        }
        if !self.zero && (opt & 0x04) != 0 {
            self.rx_mask = Some(make_shake(&self.rx_iv));
        }
        self.rdone = true;
        Ok(true)
    }
}
impl AeadCodec for VmessState {
    const TAG_EXTRA: usize = 0;
    fn is_udp(&self) -> bool {
        self.dgram
    }
    fn is_eof(&self) -> bool {
        self.eof
    }
    fn pop_udp(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        let Some(p) = self.udp.pop_front() else {
            return false;
        };
        buf.put_slice(&p[..p.len().min(buf.remaining())]);
        true
    }
    fn process_incoming(
        &mut self,
        core: &mut AeadChunkCore,
        dst: &mut ReadBuf<'_>,
        init: usize,
    ) -> IoRes<()> {
        let ri = &mut core.raw_in;
        if !self.rdone && !self.decrypt_resp_hdr(ri)? {
            return Ok(());
        }
        if self.zero {
            let n = ri.len().min(dst.remaining());
            if n > 0 {
                dst.put_slice(&ri[..n]);
                ri.advance(n);
            }
            return Ok(());
        }
        let ov = self.dec.is_some() as usize * AEAD_TAG_LEN;
        while self.dgram || dst.remaining() > 0 {
            if let Some(clen) = core.pend_len {
                let data_len = clen.saturating_sub(self.pend_pad);
                let rem = dst.remaining();
                if (!self.dgram && data_len.saturating_sub(ov) > rem && dst.filled().len() > init)
                    || ri.len() < clen
                {
                    break;
                }
                let plain = match &self.dec {
                    None => &ri[..data_len],
                    Some(k) => k
                        .open_in_place(vmess_nonce(self.dc, &self.rx_iv), &[], &mut ri[..data_len])
                        .map_err(inv_err)?,
                };
                self.dc = self.dc.wrapping_add(1);
                core.pend_len = None;
                self.pend_pad = 0;
                let done = plain.is_empty() || self.dgram;
                if plain.is_empty() {
                    self.eof = true;
                } else if self.dgram {
                    if self.udp.is_empty() && dst.filled().len() == init {
                        dst.put_slice(&plain[..plain.len().min(dst.remaining())]);
                    } else {
                        self.udp.push_back(plain.to_vec());
                    }
                } else {
                    put_or_spill(plain, &mut core.plain_in, dst);
                }
                ri.advance(clen);
                if done {
                    break;
                }
            } else {
                if ri.len() < 2 {
                    break;
                }
                let mut raw = be16(ri);
                ri.advance(2);
                let pad_len = if self.global_pad {
                    self.rx_mask
                        .as_mut()
                        .map(|m| (next_shake_u16(m) % 64) as usize)
                        .unwrap_or(0)
                } else {
                    0
                };
                if let Some(ref mut m) = self.rx_mask {
                    raw ^= next_shake_u16(m);
                }
                let clen = raw as usize;
                if clen == pad_len && ov == 0 {
                    if pad_len > 0 {
                        core.pend_len = Some(clen);
                        self.pend_pad = pad_len;
                        continue;
                    }
                    self.eof = true;
                    break;
                }
                if clen < ov + pad_len {
                    return Err(inv_err(format!("VMess short chunk: {clen}")));
                }
                core.pend_len = Some(clen);
                self.pend_pad = pad_len;
            }
        }
        Ok(())
    }
    fn on_raw_eof(&mut self, core: &AeadChunkCore) -> IoRes<()> {
        if !self.rdone || (!self.zero && (!core.raw_in.is_empty() || core.pend_len.is_some())) {
            return Err(eof_err("VMess stream truncated"));
        }
        self.eof = true;
        Ok(())
    }
    fn encode_write(&mut self, buf: &[u8], wb: &mut BytesMut) -> IoRes<usize> {
        self.flush_resp_hdr(wb);
        if buf.is_empty() {
            return Ok(0);
        }
        if self.zero {
            let t = buf.len().min(WRITE_BATCH_SIZE);
            wb.put_slice(&buf[..t]);
            return Ok(t);
        }
        let ov = self.enc.is_some() as usize * AEAD_TAG_LEN;
        let max_pad = if self.global_pad { 64 } else { 0 };
        let max_p = self.max_udp_payload();
        if self.dgram {
            if buf.len() > max_p {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "VMess UDP payload {}B exceeds single-chunk limit {}B",
                        buf.len(),
                        max_p
                    ),
                ));
            }
            wb.reserve(buf.len() + 2 + ov + max_pad);
            self.seal_chunk(buf, wb)?;
            return Ok(buf.len());
        }
        let t = buf.len().min(WRITE_BATCH_SIZE);
        let (nc, tc) = AeadChunkCore::balanced_chunk_size(t, max_p);
        wb.reserve(t + nc * (2 + ov + max_pad));
        for c in buf[..t].chunks(tc) {
            self.seal_chunk(c, wb)?;
        }
        Ok(t)
    }
    fn on_before_flush(&mut self, wb: &mut BytesMut) -> IoRes<()> {
        self.flush_resp_hdr(wb);
        Ok(())
    }
    fn on_before_shutdown(&mut self, wb: &mut BytesMut) -> IoRes<()> {
        self.flush_resp_hdr(wb);
        if !self.es {
            self.es = true;
            if !self.zero {
                self.seal_chunk(&[], wb)?;
            }
        }
        Ok(())
    }
}
pub type VmessStream = AeadStream<VmessState>;
impl VmessStream {
    pub async fn connect(
        s: BoxS,
        k: &[u8; 16],
        sec: VmessSecurity,
        t: &TargetAddr,
        dg: bool,
    ) -> Result<Self> {
        Self::connect_with(
            s,
            k,
            &Aes128::new_from_slice(&kdf_mid(&MIDS[0].0, &MIDS[0].1, k)[..16]).expect("16B"),
            sec,
            t,
            dg,
        )
        .await
    }
    async fn connect_with(
        mut inner: BoxS,
        cmd_key: &[u8; 16],
        auth_c: &Aes128,
        sec: VmessSecurity,
        target: &TargetAddr,
        dgram: bool,
    ) -> Result<Self> {
        let mut rb = [0u8; 34];
        rand_bytes(&mut rb);
        let (riv, rkey, rv, pad_len): ([u8; 16], [u8; 16], u8, usize) =
            (arr(&rb), arr(&rb[16..]), rb[32], (rb[33] & 15) as usize);
        let (skey, siv) = (
            arr(&sha256_soft(SHA256_IV, 0, &rkey)),
            arr(&sha256_soft(SHA256_IV, 0, &riv)),
        );
        let (zero, ws) = (
            sec == VmessSecurity::Zero && !dgram,
            if sec == VmessSecurity::Zero {
                5
            } else {
                sec as u8
            },
        );
        let mut hdr = BytesMut::with_capacity(96);
        hdr.put_u8(1);
        hdr.put_slice(&riv);
        hdr.put_slice(&rkey);
        hdr.put_slice(&[
            rv,
            !zero as u8,
            ((pad_len as u8) << 4) | ws,
            0,
            1 + dgram as u8,
        ]);
        target.write_vless(&mut hdr)?;
        if pad_len > 0 {
            let mut pad = [0u8; 15];
            rand_bytes(&mut pad[..pad_len]);
            hdr.put_slice(&pad[..pad_len]);
        }
        hdr.put_u32(fnv1a_32(&hdr));
        let mut p = [0u8; 16];
        p[..8].copy_from_slice(&(unix_secs() as i64).to_be_bytes());
        rand_bytes(&mut p[8..12]);
        let c = crc32fast::hash(&p[..12]).to_be_bytes();
        p[12..16].copy_from_slice(&c);
        let mut blk = aes::Block::from(p);
        auth_c.encrypt_block(&mut blk);
        let (aid, mut n): ([u8; 16], [u8; 8]) = (blk.into(), [0; 8]);
        rand_bytes(&mut n);
        let mut out = BytesMut::with_capacity(42 + hdr.len() + AEAD_TAG_LEN);
        out.put_slice(&aid);
        for (i, sl) in [(1, &(hdr.len() as u16).to_be_bytes()[..]), (3, &hdr[..])] {
            let (k, iv) = (
                vmess_kdf(cmd_key, &[SALTS[i], &aid, &n]),
                vmess_kdf(cmd_key, &[SALTS[i + 1], &aid, &n]),
            );
            if i == 3 {
                out.put_slice(&n);
            }
            let o = out.len();
            out.put_slice(sl);
            RingAead::new(&AES_128_GCM, &k[..16])?.seal_in_place_append(
                arr(&iv),
                &aid,
                &mut out,
                o,
            )?;
        }
        inner.write_all(&out).await?;
        inner.flush().await?;
        Ok(Self::new_stream(
            inner,
            VmessState {
                enc: make_aead(sec, &rkey)?,
                dec: make_aead(sec, &skey)?,
                tx_iv: riv,
                rx_iv: siv,
                skey,
                rv,
                ec: 0,
                dc: 0,
                rdone: false,
                rhl: None,
                resp_hdr: None,
                rx_mask: None,
                tx_mask: None,
                global_pad: false,
                pend_pad: 0,
                udp: VecDeque::new(),
                dgram,
                zero,
                eof: false,
                es: false,
            },
        ))
    }
}
struct VmessDial {
    core: OutboundCore,
    cmd_key: [u8; 16],
    auth_c: Aes128,
    sec: VmessSecurity,
    tr: StreamTransportOptions,
    dns: Arc<DnsResolver>,
    standby: Option<StreamStandby>,
}
impl VmessDial {
    async fn open(&self, t: &TargetAddr, udp: bool, replenish: bool) -> Result<VmessStream> {
        let s = match &self.standby {
            Some(sb) => sb.dial(replenish).await?,
            None => self.core.dial_stream(&self.dns, &self.tr).await?,
        };
        VmessStream::connect_with(s, &self.cmd_key, &self.auth_c, self.sec, t, udp).await
    }
}
pub struct VmessOutbound {
    p: Arc<VmessDial>,
}
impl VmessOutbound {
    pub(crate) fn validate_config(
        cfg: &ProxyConfig,
        conc: bool,
    ) -> Result<(Uuid, StreamTransportOptions, VmessSecurity)> {
        let u = cfg.uuid.as_deref().unwrap_or("");
        let id = Uuid::parse_str(u.trim()).map_err(|e| anyhow!("invalid VMess UUID '{u}': {e}"))?;
        let (tr, sec) = (
            StreamTransportOptions::from_proxy_with_concurrency(cfg, false, conc),
            VmessSecurity::parse(cfg.cipher.as_deref().unwrap_or("auto"))?,
        );
        tr.validate_network()?;
        Ok((id, tr, sec))
    }
    pub fn from_config_with_concurrency(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        conc: bool,
    ) -> Result<Arc<Self>> {
        let (id, tr, sec) = Self::validate_config(cfg, conc)?;
        let (cmd_key, auth_c) = vmess_cmd_key_and_aes(id.as_bytes());
        let core = OutboundCore::from_config(cfg, true);
        let standby = StreamStandby::for_proxy(cfg, &core, &tr, &dns);
        Ok(Arc::new(Self {
            p: Arc::new(VmessDial {
                core,
                cmd_key,
                auth_c,
                sec,
                tr,
                dns,
                standby,
            }),
        }))
    }
}
#[async_trait]
impl OutboundHandler for VmessOutbound {
    impl_outbound_core!(relay p.core, "Vmess");
    async fn dial_tcp(&self, m: &Metadata) -> Result<DialedTcp> {
        Ok(DialedTcp::simple(
            Box::new(
                self.p
                    .open(&m.target_addr(), false, !is_delay_probe(m))
                    .await?,
            ),
            &self.p.core.name,
        ))
    }
    async fn dial_tcp_over(&self, s: BoxS, m: &Metadata) -> Result<DialedTcp> {
        let s = self.p.core.wrap_stream(s, &self.p.tr).await?;
        let vs = VmessStream::connect_with(
            s,
            &self.p.cmd_key,
            &self.p.auth_c,
            self.p.sec,
            &m.target_addr(),
            false,
        )
        .await?;
        Ok(DialedTcp::simple(Box::new(vs), &self.p.core.name))
    }
    async fn dial_udp(&self, m: &Metadata) -> Result<DialedUdp> {
        self.p.core.require_udp("VMess")?;
        let (target, p) = (m.target_addr(), self.p.clone());
        let init = self.p.open(&target, true, true).await?;
        let max_p = init.st.max_udp_payload();
        let d: SubstreamDialer<_> = Box::new(move |t| {
            let p = p.clone();
            Box::pin(async move { p.open(&t, true, true).await })
        });
        Ok(DialedUdp::simple(
            Arc::new(PerTargetStreamUdpRelay::new_with_initial(
                d, target, init, false, max_p, "VMess",
            )),
            &self.p.core.name,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_udp_pair(sec: VmessSecurity) -> (VmessState, VmessState) {
        let rkey = [0x11u8; 16];
        let riv = [0x22u8; 16];
        let skey = [0x33u8; 16];
        let siv = [0x44u8; 16];
        let sender = VmessState::new_server(
            sec,
            &rkey,
            riv,
            skey,
            siv,
            Vec::new(),
            false,
            false,
            true,
            false,
        )
        .unwrap();
        let receiver = VmessState {
            enc: make_aead(sec, &rkey).unwrap(),
            dec: make_aead(sec, &skey).unwrap(),
            tx_iv: riv,
            rx_iv: siv,
            skey,
            rv: 0,
            ec: 0,
            dc: 0,
            rdone: true,
            rhl: None,
            resp_hdr: None,
            rx_mask: None,
            tx_mask: None,
            global_pad: false,
            pend_pad: 0,
            udp: VecDeque::new(),
            dgram: true,
            zero: false,
            eof: false,
            es: false,
        };
        (sender, receiver)
    }

    #[tokio::test]
    async fn udp_single_datagram_direct_delivery() {
        let (mut sender, receiver) = make_udp_pair(VmessSecurity::Aes128Gcm);
        let (c, mut s) = tokio::io::duplex(4096);
        let mut wire = BytesMut::new();
        sender.seal_chunk(b"hello-vmess-udp", &mut wire).unwrap();
        s.write_all(&wire).await.unwrap();
        s.flush().await.unwrap();

        let mut stream = AeadStream::new_stream(Box::new(c), receiver);
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello-vmess-udp");
        assert!(
            stream.st.udp.is_empty(),
            "first datagram should copy directly into caller buffer without queueing"
        );
    }

    #[tokio::test]
    async fn udp_back_to_back_datagrams_in_one_read_buffer() {
        let (mut sender, receiver) = make_udp_pair(VmessSecurity::Aes128Gcm);
        let (c, mut s) = tokio::io::duplex(4096);
        let mut wire = BytesMut::new();
        sender.seal_chunk(b"first-pkt", &mut wire).unwrap();
        sender.seal_chunk(b"second-pkt-longer", &mut wire).unwrap();
        sender.seal_chunk(b"third", &mut wire).unwrap();
        s.write_all(&wire).await.unwrap();
        s.flush().await.unwrap();

        let mut stream = AeadStream::new_stream(Box::new(c), receiver);
        let mut buf = [0u8; 64];
        for expected in [&b"first-pkt"[..], &b"second-pkt-longer"[..], &b"third"[..]] {
            let n = stream.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], expected);
            assert!(stream.st.udp.is_empty());
        }
    }

    #[tokio::test]
    async fn udp_caller_buffer_smaller_than_payload_truncates_and_advances() {
        let (mut sender, receiver) = make_udp_pair(VmessSecurity::Aes128Gcm);
        let (c, mut s) = tokio::io::duplex(4096);
        let mut wire = BytesMut::new();
        sender.seal_chunk(b"0123456789abcdef", &mut wire).unwrap();
        sender.seal_chunk(b"next-ok", &mut wire).unwrap();
        s.write_all(&wire).await.unwrap();
        s.flush().await.unwrap();

        let mut stream = AeadStream::new_stream(Box::new(c), receiver);
        let mut small = [0u8; 6];
        let n1 = stream.read(&mut small).await.unwrap();
        assert_eq!(&small[..n1], b"012345");
        assert!(stream.st.udp.is_empty());

        let mut full = [0u8; 32];
        let n2 = stream.read(&mut full).await.unwrap();
        assert_eq!(&full[..n2], b"next-ok");
        assert!(stream.st.udp.is_empty());
    }

    #[tokio::test]
    async fn udp_empty_chunk_eof() {
        let (mut sender, receiver) = make_udp_pair(VmessSecurity::Aes128Gcm);
        let (c, mut s) = tokio::io::duplex(4096);
        let mut wire = BytesMut::new();
        sender.seal_chunk(b"before-eof", &mut wire).unwrap();
        sender.seal_chunk(b"", &mut wire).unwrap();
        s.write_all(&wire).await.unwrap();
        s.flush().await.unwrap();

        let mut stream = AeadStream::new_stream(Box::new(c), receiver);
        let mut buf = [0u8; 64];
        let n1 = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], b"before-eof");
        let n2 = stream.read(&mut buf).await.unwrap();
        assert_eq!(n2, 0);
        assert!(stream.st.is_eof());
        assert!(stream.st.udp.is_empty());
    }

    #[test]
    fn udp_fallback_queues_when_queue_non_empty_or_dst_already_written() {
        let (mut sender, mut receiver) = make_udp_pair(VmessSecurity::Aes128Gcm);
        let mut core = AeadChunkCore::default();

        // Case 1: self.udp is already non-empty -> newly decoded datagram queues behind it
        receiver.udp.push_back(b"queued-0".to_vec());
        sender.seal_chunk(b"queued-1", &mut core.raw_in).unwrap();
        let mut backing = [0u8; 32];
        let mut rb = ReadBuf::new(&mut backing);
        receiver.process_incoming(&mut core, &mut rb, 0).unwrap();
        assert_eq!(rb.filled().len(), 0);
        assert_eq!(receiver.udp.len(), 2);
        assert!(receiver.pop_udp(&mut rb));
        assert_eq!(rb.filled(), b"queued-0");
        let mut backing2 = [0u8; 32];
        let mut rb2 = ReadBuf::new(&mut backing2);
        assert!(receiver.pop_udp(&mut rb2));
        assert_eq!(rb2.filled(), b"queued-1");

        // Case 2: dst already has bytes written after init -> queues instead of appending
        sender.seal_chunk(b"overflow", &mut core.raw_in).unwrap();
        let mut backing3 = [0u8; 32];
        let mut rb3 = ReadBuf::new(&mut backing3);
        rb3.put_slice(b"prev");
        receiver.process_incoming(&mut core, &mut rb3, 0).unwrap();
        assert_eq!(rb3.filled(), b"prev");
        assert_eq!(receiver.udp.len(), 1);
        let mut backing4 = [0u8; 32];
        let mut rb4 = ReadBuf::new(&mut backing4);
        assert!(receiver.pop_udp(&mut rb4));
        assert_eq!(rb4.filled(), b"overflow");
    }
}
