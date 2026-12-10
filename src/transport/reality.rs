use super::{arr, be16, inv_err, io_err, oth_err, put_or_spill, rand_bytes, read_hs_record, timed};
use super::{
    tls::normalize_tls_sni, unix_secs, RecordBufs, TlsRecordEngine, TlsRecordStream,
    RECORD_SLAB_CAP,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use {
    anyhow::{anyhow, bail, Result},
    base64::{engine::general_purpose as b64, Engine},
};
use {
    bytes::{Buf, BufMut, BytesMut},
    rand::RngCore,
    std::{
        io::{ErrorKind as K, Result as IoRes},
        net::IpAddr,
    },
};
use {
    ring::{
        aead::*,
        digest, hkdf, hmac,
        signature::{UnparsedPublicKey, ED25519},
    },
    std::time::Duration,
};
type Fe5 = [u64; 5];
const M51: u64 = (1u64 << 51) - 1;
const A24: Fe5 = [121665, 0, 0, 0, 0];
#[inline]
fn hs_len(b: &[u8]) -> usize {
    ((b[1] as usize) << 16) | ((b[2] as usize) << 8) | b[3] as usize
}
#[inline]
fn fe_add(a: &Fe5, b: &Fe5) -> Fe5 {
    std::array::from_fn(|i| a[i] + b[i])
}
#[inline]
fn fe_sub(a: &Fe5, b: &Fe5) -> Fe5 {
    std::array::from_fn(|i| {
        a[i] + if i == 0 {
            0x1f_ffff_ffff_ffb4
        } else {
            0x1f_ffff_ffff_fffc
        } - b[i]
    })
}
#[inline]
fn fe_cswap(p: &mut Fe5, q: &mut Fe5, bit: u64) {
    let m = 0u64.wrapping_sub(bit);
    for i in 0..5 {
        let t = m & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}
#[inline]
fn fe_mul(a: &Fe5, b: &Fe5) -> Fe5 {
    let ([a0, a1, a2, a3, a4], [b0, b1, b2, b3, b4]) = (a.map(|v| v as u128), b.map(|v| v as u128));
    let (c1, c2, c3, c4) = (b1 * 19, b2 * 19, b3 * 19, b4 * 19);
    let t0 = a0 * b0 + a1 * c4 + a2 * c3 + a3 * c2 + a4 * c1;
    let t1 = a0 * b1 + a1 * b0 + a2 * c4 + a3 * c3 + a4 * c2 + (t0 >> 51);
    let t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * c4 + a4 * c3 + (t1 >> 51);
    let t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * c4 + (t2 >> 51);
    let t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0 + (t3 >> 51);
    let w = ((t0 as u64 & M51) as u128) + (t4 >> 51) * 19;
    [
        w as u64 & M51,
        (t1 as u64 & M51) + (w >> 51) as u64,
        t2 as u64 & M51,
        t3 as u64 & M51,
        t4 as u64 & M51,
    ]
}
fn fe_inv(z: &Fe5) -> Fe5 {
    let mut c = *z;
    for bit in (0..=253).rev() {
        c = fe_mul(&c, &c);
        if bit != 2 && bit != 4 {
            c = fe_mul(&c, z);
        }
    }
    c
}
fn fe_unpack(b: &[u8; 32]) -> Fe5 {
    let (w0, w1, w2, w3) = (
        u64::from_le_bytes(arr(b)),
        u64::from_le_bytes(arr(&b[8..])),
        u64::from_le_bytes(arr(&b[16..])),
        u64::from_le_bytes(arr(&b[24..])) & 0x7fff_ffff_ffff_ffff,
    );
    [
        w0 & M51,
        ((w0 >> 51) | (w1 << 13)) & M51,
        ((w1 >> 38) | (w2 << 26)) & M51,
        ((w2 >> 25) | (w3 << 39)) & M51,
        (w3 >> 12) & M51,
    ]
}
fn fe_pack(n: &Fe5) -> [u8; 32] {
    let cy = |v: &mut Fe5| {
        for i in 0..4 {
            v[i + 1] += v[i] >> 51;
            v[i] &= M51;
        }
    };
    let mut t = *n;
    for _ in 0..2 {
        cy(&mut t);
        let c = t[4] >> 51;
        t[4] &= M51;
        t[0] += c * 19;
    }
    cy(&mut t);
    let mut u = t;
    u[0] += 19;
    cy(&mut u);
    let m = 0u64.wrapping_sub(u[4] >> 51);
    u[4] &= M51;
    let r = [0, 1, 2, 3, 4].map(|i| (t[i] & !m) | (u[i] & m));
    let ws = [
        r[0] | (r[1] << 51),
        (r[1] >> 13) | (r[2] << 38),
        (r[2] >> 26) | (r[3] << 25),
        (r[3] >> 39) | (r[4] << 12),
    ];
    let mut o = [0u8; 32];
    for (i, v) in ws.iter().enumerate() {
        o[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    o
}
pub fn x25519(mut scalar: [u8; 32], u_bytes: [u8; 32]) -> [u8; 32] {
    scalar[0] &= 248;
    scalar[31] = (scalar[31] & 127) | 64;
    let (x, mut a, mut c, mut d) = (
        fe_unpack(&u_bytes),
        [1, 0, 0, 0, 0],
        [0; 5],
        [1, 0, 0, 0, 0],
    );
    let mut b = x;
    for pos in (0..=254).rev() {
        let bit = ((scalar[pos >> 3] >> (pos & 7)) & 1) as u64;
        fe_cswap(&mut a, &mut b, bit);
        fe_cswap(&mut c, &mut d, bit);
        let e = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        c = fe_add(&b, &d);
        b = fe_sub(&b, &d);
        d = fe_mul(&e, &e);
        let f = fe_mul(&a, &a);
        a = fe_mul(&c, &a);
        c = fe_mul(&b, &e);
        let e2 = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        b = fe_mul(&a, &a);
        c = fe_sub(&d, &f);
        a = fe_add(&fe_mul(&c, &A24), &d);
        c = fe_mul(&c, &a);
        a = fe_mul(&d, &f);
        d = fe_mul(&b, &x);
        b = fe_mul(&e2, &e2);
        fe_cswap(&mut a, &mut b, bit);
        fe_cswap(&mut c, &mut d, bit);
    }
    fe_pack(&fe_mul(&a, &fe_inv(&c)))
}
pub fn x25519_basepoint(scalar: [u8; 32]) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = 9;
    x25519(scalar, b)
}
pub fn x25519_checked(scalar: [u8; 32], peer_pub: [u8; 32]) -> Result<[u8; 32]> {
    let out = x25519(scalar, peer_pub);
    if out.iter().fold(0u8, |a, &b| a | b) == 0 {
        bail!("REALITY X25519 low-order zero");
    }
    Ok(out)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserFingerprint {
    Chrome,
    Firefox,
    Safari,
    Edge,
    Random,
}
impl BrowserFingerprint {
    pub fn from_opt(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("firefox") => Self::Firefox,
            Some("safari" | "ios") => Self::Safari,
            Some("edge") => Self::Edge,
            Some("random" | "randomized") => Self::Random,
            _ => Self::Chrome,
        }
    }
}
#[derive(Debug, Clone)]
pub struct RealityClientOptions {
    pub sni: String,
    pub alpn: Vec<String>,
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub fingerprint: BrowserFingerprint,
}
pub fn parse_reality_public_key(raw: &str) -> Result<[u8; 32]> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("REALITY public-key empty");
    }
    for eng in [
        &b64::URL_SAFE_NO_PAD,
        &b64::URL_SAFE,
        &b64::STANDARD_NO_PAD,
        &b64::STANDARD,
    ] {
        if let Ok(b) = eng.decode(s) {
            if let Ok(k) = <[u8; 32]>::try_from(b.as_slice()) {
                return Ok(k);
            }
        }
    }
    bail!("invalid REALITY public-key '{s}'")
}
pub fn parse_reality_short_id(raw: &str) -> Result<[u8; 8]> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok([0u8; 8]);
    }
    if s.len() > 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid REALITY short-id '{s}'");
    }
    let dec = hex::decode(if s.len() % 2 == 1 {
        format!("{s}0")
    } else {
        s.into()
    })
    .map_err(|e| anyhow!("invalid REALITY short-id: {e}"))?;
    let mut sid = [0u8; 8];
    sid[..dec.len()].copy_from_slice(&dec);
    Ok(sid)
}
const CS_FF: &[u16] = &[
    0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013,
    0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
];
const CS_SAF: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014,
    0xc013, 0x009d, 0x009c, 0x0035, 0x002f,
];
const CS_CHR: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];
const EXT_MID: &[u8] = &[
    0, 5, 0, 5, 1, 0, 0, 0, 0, 0, 0x0d, 0, 20, 0, 18, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6,
    1, 8, 7, 0, 0x12, 0, 0,
];
fn push_ext_u16s(dst: &mut BytesMut, ty: u16, u8_l: bool, gr: Option<u16>, items: &[u16]) {
    let bl = (items.len() + usize::from(gr.is_some())) * 2;
    dst.put_u16(ty);
    dst.put_u16((bl + if u8_l { 1 } else { 2 }) as u16);
    if u8_l {
        dst.put_u8(bl as u8);
    } else {
        dst.put_u16(bl as u16);
    }
    if let Some(g) = gr {
        dst.put_u16(g);
    }
    for &v in items {
        dst.put_u16(v);
    }
}
fn build_client_hello(
    opts: &RealityClientOptions,
    priv_c: [u8; 32],
) -> Result<(Vec<u8>, [u8; 32])> {
    use BrowserFingerprint::*;
    let (mut rng, mut rnd, pub_c) = (rand::thread_rng(), [0u8; 32], x25519_basepoint(priv_c));
    rng.fill_bytes(&mut rnd);
    let fp = match opts.fingerprint {
        Random => [Chrome, Firefox, Safari][(rnd[0] % 3) as usize],
        o => o,
    };
    let (gr, mut g) = (fp != Firefox, [0u16; 5]);
    for i in 0..5 {
        loop {
            let x = ((rng.next_u32() as u8 & 0xf) << 4) | 0xa;
            let v = u16::from_be_bytes([x, x]);
            if !g[..i].contains(&v) {
                g[i] = v;
                break;
            }
        }
    }
    let mut ch = BytesMut::with_capacity(560);
    ch.put_slice(&[0x01, 0, 0, 0, 0x03, 0x03]);
    ch.put_slice(&rnd);
    ch.put_u8(0x20);
    ch.put_bytes(0, 32);
    let cs = match fp {
        Firefox => CS_FF,
        Safari => CS_SAF,
        _ => CS_CHR,
    };
    ch.put_u16(((cs.len() + usize::from(gr)) * 2) as u16);
    if gr {
        ch.put_u16(g[0]);
    }
    for &c in cs {
        ch.put_u16(c);
    }
    ch.put_slice(&[0x01, 0x00]);
    let ep = ch.len();
    ch.put_u16(0);
    if gr {
        ch.put_u16(g[1]);
        ch.put_u16(0);
    }
    let sni = normalize_tls_sni(&opts.sni);
    if sni.len() > 253 {
        bail!("REALITY SNI > 253B");
    }
    if !sni.is_empty() && sni.parse::<IpAddr>().is_err() {
        let sb = sni.as_bytes();
        ch.put_u16(0);
        ch.put_u16((sb.len() + 5) as u16);
        ch.put_u16((sb.len() + 3) as u16);
        ch.put_u8(0);
        ch.put_u16(sb.len() as u16);
        ch.put_slice(sb);
    }
    ch.put_slice(&[0, 0x17, 0, 0, 0xff, 1, 0, 1, 0]);
    push_ext_u16s(
        &mut ch,
        0x000a,
        false,
        gr.then_some(g[2]),
        &[0x001d, 0x0017, 0x0018],
    );
    ch.put_slice(&[0, 0x0b, 0, 2, 1, 0, 0, 0x23, 0, 0]);
    let cust: Vec<&str> = opts
        .alpn
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 255)
        .collect();
    let alpns: &[&str] = if cust.is_empty() {
        &["h2", "http/1.1"]
    } else {
        &cust
    };
    let ll: usize = alpns.iter().map(|s| 1 + s.len()).sum();
    if ll > 4096 {
        bail!("REALITY ALPN > 4096B");
    }
    ch.put_u16(0x0010);
    ch.put_u16((2 + ll) as u16);
    ch.put_u16(ll as u16);
    for p in alpns {
        ch.put_u8(p.len() as u8);
        ch.put_slice(p.as_bytes());
    }
    ch.put_slice(EXT_MID);
    let ksl = 36 + if gr { 5 } else { 0 };
    ch.put_u16(0x0033);
    ch.put_u16((2 + ksl) as u16);
    ch.put_u16(ksl as u16);
    if gr {
        ch.put_u16(g[2]);
        ch.put_slice(&[0, 1, 0]);
    }
    ch.put_slice(&[0, 0x1d, 0, 0x20]);
    ch.put_slice(&pub_c);
    ch.put_slice(&[0, 0x2d, 0, 2, 1, 1]);
    push_ext_u16s(&mut ch, 0x002b, true, gr.then_some(g[3]), &[0x0304, 0x0303]);
    if gr {
        ch.put_u16(g[4]);
        ch.put_slice(&[0, 1, 0]);
    }
    if (256..512).contains(&ch.len()) {
        let pad = 517usize.saturating_sub(ch.len() + 4);
        ch.put_u16(0x0015);
        ch.put_u16(pad as u16);
        ch.put_bytes(0, pad);
    }
    let (el, bl) = ((ch.len() - ep - 2) as u16, ch.len() - 4);
    ch[ep..ep + 2].copy_from_slice(&el.to_be_bytes());
    ch[1..4].copy_from_slice(&[(bl >> 16) as u8, (bl >> 8) as u8, bl as u8]);
    let mut ak = [0u8; 32];
    hkdf::Salt::new(hkdf::HKDF_SHA256, &rnd[0..20])
        .extract(&x25519_checked(priv_c, opts.public_key)?)
        .expand(&[b"REALITY".as_slice()], HkdfLen(32))
        .and_then(|o| o.fill(&mut ak))
        .map_err(|_| anyhow!("REALITY HKDF failed"))?;
    let mut sid = [0u8; 32];
    sid[..4].copy_from_slice(&[1, 8, 4, 0]);
    sid[4..8].copy_from_slice(&(unix_secs() as u32).to_be_bytes());
    sid[8..16].copy_from_slice(&opts.short_id);
    let seal =
        LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &ak).map_err(|_| anyhow!("REALITY key"))?);
    let tag = seal
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(arr(&rnd[20..])),
            Aad::from(&ch[..]),
            &mut sid[..16],
        )
        .map_err(|_| anyhow!("REALITY SID seal failed"))?;
    sid[16..32].copy_from_slice(tag.as_ref());
    ch[39..71].copy_from_slice(&sid);
    Ok((ch.to_vec(), ak))
}
fn read_der_tlv(inp: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    let (&tag, &lb) = (
        inp.first().ok_or_else(|| anyhow!("DER EOF"))?,
        inp.get(1).ok_or_else(|| anyhow!("DER len"))?,
    );
    let (len, hl) = if lb < 0x80 {
        (lb as usize, 2)
    } else {
        let n = (lb & 0x7f) as usize;
        if n == 0 || n > 3 || inp.len() < 2 + n {
            bail!("DER len 0x{lb:02x}");
        }
        (
            inp[2..2 + n]
                .iter()
                .fold(0usize, |a, &b| (a << 8) | b as usize),
            2 + n,
        )
    };
    let end = hl
        .checked_add(len)
        .filter(|&e| e <= inp.len())
        .ok_or_else(|| anyhow!("DER truncated"))?;
    Ok((tag, &inp[hl..end], &inp[end..]))
}
pub fn extract_ed25519_cert_pubkey_and_sig(der: &[u8]) -> Result<([u8; 32], [u8; 64])> {
    let (t, seq, _) = read_der_tlv(der)?;
    if t != 0x30 {
        bail!("DER not SEQUENCE");
    }
    let (t_tbs, tbs, r1) = read_der_tlv(seq)?;
    let (t_alg, _, r2) = read_der_tlv(r1)?;
    let (t_sig, sig, _) = read_der_tlv(r2)?;
    if t_tbs != 0x30 || t_alg != 0x30 || t_sig != 0x03 || sig.len() != 65 || sig[0] != 0 {
        bail!("DER sig");
    }
    let (t0, _, mut rest) = read_der_tlv(tbs)?;
    for _ in 0..(if t0 == 0xa0 { 5 } else { 4 }) {
        rest = read_der_tlv(rest)?.2;
    }
    let (t_sp, spki, _) = read_der_tlv(rest)?;
    let (t_sa, sa, r_pk) = read_der_tlv(spki)?;
    let ((t_o, oid, _), (t_pk, pk, _)) = (read_der_tlv(sa)?, read_der_tlv(r_pk)?);
    if t_sp != 0x30
        || t_sa != 0x30
        || t_o != 0x06
        || oid != [0x2b, 0x65, 0x70]
        || t_pk != 0x03
        || pk.len() != 33
        || pk[0] != 0
    {
        bail!("DER bad Ed25519 cert");
    }
    Ok((arr(&pk[1..]), arr(&sig[1..])))
}
#[derive(Clone, Copy)]
struct Suite {
    aead: &'static Algorithm,
    kl: usize,
    hl: usize,
    dig: &'static digest::Algorithm,
    hkdf: hkdf::Algorithm,
    hmac: hmac::Algorithm,
}
impl Suite {
    fn from_u16(v: u16) -> Result<Self> {
        let (aead, kl, s384) = match v {
            0x1301 => (&AES_128_GCM, 16, false),
            0x1302 => (&AES_256_GCM, 32, true),
            0x1303 => (&CHACHA20_POLY1305, 32, false),
            _ => bail!("REALITY bad suite 0x{v:04x}"),
        };
        Ok(if s384 {
            Self {
                aead,
                kl,
                hl: 48,
                dig: &digest::SHA384,
                hkdf: hkdf::HKDF_SHA384,
                hmac: hmac::HMAC_SHA384,
            }
        } else {
            Self {
                aead,
                kl,
                hl: 32,
                dig: &digest::SHA256,
                hkdf: hkdf::HKDF_SHA256,
                hmac: hmac::HMAC_SHA256,
            }
        })
    }
}
struct HkdfLen(usize);
impl hkdf::KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}
fn hkdf_label(prk: &hkdf::Prk, label: &[u8], ctx: &[u8], len: usize) -> Result<Vec<u8>> {
    let (hdr, clen, mut out) = (
        [(len >> 8) as u8, len as u8, (6 + label.len()) as u8],
        [ctx.len() as u8],
        vec![0u8; len],
    );
    prk.expand(
        &[hdr.as_slice(), b"tls13 ", label, &clen, ctx],
        HkdfLen(len),
    )
    .and_then(|o| o.fill(&mut out))
    .map_err(|_| anyhow!("REALITY HKDF-Expand failed"))?;
    Ok(out)
}
struct Tls13Cipher {
    suite: Suite,
    prk: hkdf::Prk,
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}
impl Tls13Cipher {
    fn from_secret(s: Suite, sec: &[u8]) -> Result<Self> {
        let prk = hkdf::Prk::new_less_safe(s.hkdf, sec);
        let (kb, ivb) = (
            hkdf_label(&prk, b"key", &[], s.kl)?,
            hkdf_label(&prk, b"iv", &[], 12)?,
        );
        let key =
            LessSafeKey::new(UnboundKey::new(s.aead, &kb).map_err(|_| anyhow!("REALITY key"))?);
        Ok(Self {
            suite: s,
            prk,
            key,
            iv: arr(&ivb),
            seq: 0,
        })
    }
    fn key_update(&mut self) -> Result<()> {
        *self = Self::from_secret(
            self.suite,
            &hkdf_label(&self.prk, b"traffic upd", &[], self.suite.hl)?,
        )?;
        Ok(())
    }
    fn next_nonce(&mut self) -> IoRes<[u8; 12]> {
        if self.seq == u64::MAX {
            return Err(inv_err("TLS 1.3 seq overflow"));
        }
        let mut n = self.iv;
        for (d, &b) in n[4..12].iter_mut().zip(&self.seq.to_be_bytes()) {
            *d ^= b;
        }
        self.seq += 1;
        Ok(n)
    }
    fn seal(&mut self, inner: u8, pl: &[u8], out: &mut BytesMut) -> IoRes<()> {
        let (el, nonce) = (pl.len() + 17, self.next_nonce()?);
        let hdr = [0x17, 0x03, 0x03, (el >> 8) as u8, el as u8];
        out.reserve(5 + el);
        out.put_slice(&hdr);
        let st = out.len();
        out.put_slice(pl);
        out.put_u8(inner);
        let tag = self
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&hdr),
                &mut out[st..],
            )
            .map_err(|_| oth_err("TLS 1.3 encrypt"))?;
        out.put_slice(tag.as_ref());
        Ok(())
    }
    fn open<'a>(&mut self, hdr: [u8; 5], body: &'a mut [u8]) -> IoRes<(u8, &'a [u8])> {
        if body.len() < 17 {
            return Err(inv_err("TLS 1.3 short record"));
        }
        let n = self.next_nonce()?;
        let p = self
            .key
            .open_in_place(Nonce::assume_unique_for_key(n), Aad::from(&hdr), body)
            .map_err(|_| inv_err("TLS 1.3 MAC"))?;
        let i = p
            .iter()
            .rposition(|&b| b != 0)
            .ok_or_else(|| inv_err("TLS 1.3 no inner"))?;
        Ok((p[i], &p[..i]))
    }
}
const HRR_RND: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
fn parse_server_hello(b: &[u8]) -> Result<(Suite, [u8; 32])> {
    if b.len() < 38 || b[2..34] == HRR_RND {
        bail!("REALITY bad/HRR ServerHello");
    }
    let mut pos = 35 + b[34] as usize;
    if pos + 5 > b.len() {
        bail!("REALITY short ServerHello");
    }
    let (suite, end) = (
        Suite::from_u16(be16(&b[pos..]))?,
        pos + 5 + be16(&b[pos + 3..]) as usize,
    );
    pos += 5;
    if end > b.len() {
        bail!("REALITY short SH ext");
    }
    let (mut tls13, mut spub) = (false, None);
    while pos + 4 <= end {
        let (et, el) = (be16(&b[pos..]), be16(&b[pos + 2..]) as usize);
        pos += 4;
        if pos + el > end {
            bail!("REALITY short ext 0x{et:04x}");
        }
        let eb = &b[pos..pos + el];
        pos += el;
        match et {
            0x002b if eb == [0x03, 0x04] => tls13 = true,
            0x0033 if eb.len() == 36 && eb[..4] == [0, 0x1d, 0, 0x20] => spub = Some(arr(&eb[4..])),
            _ => {}
        }
    }
    if !tls13 {
        bail!("REALITY not TLS 1.3");
    }
    Ok((
        suite,
        spub.ok_or_else(|| anyhow!("REALITY missing key_share"))?,
    ))
}
async fn read_hs_msg<S: AsyncRead + Unpin>(
    s: &mut S,
    raw: &mut BytesMut,
    hs: &mut BytesMut,
    mut cipher: Option<&mut Tls13Cipher>,
) -> Result<BytesMut> {
    loop {
        if hs.len() >= 4 {
            let ml = hs_len(hs);
            if ml > 262_144 {
                bail!("REALITY hs msg > 256KiB");
            }
            if hs.len() >= 4 + ml {
                return Ok(hs.split_to(4 + ml));
            }
        }
        let rl = read_hs_record(s, raw).await?;
        let hdr: [u8; 5] = arr(raw);
        match (hdr[0], &mut cipher) {
            (0x14, _) => {}
            (0x16, None) => hs.put_slice(&raw[5..5 + rl]),
            (0x15, None) => bail!("REALITY alert: {:02x?}", &raw[5..5 + rl]),
            (0x17, Some(c)) => match c.open(hdr, &mut raw[5..5 + rl])? {
                (0x16, p) => hs.put_slice(p),
                (0x15, p) => bail!("REALITY alert: {p:02x?}"),
                (it, _) => bail!("REALITY inner 0x{it:02x}"),
            },
            (t, _) => bail!("REALITY record 0x{t:02x}"),
        }
        raw.advance(5 + rl);
    }
}
pub struct RealityEngine {
    post_hs: BytesMut,
    rx: Tls13Cipher,
    tx: Tls13Cipher,
}
pub type RealityTlsStream<S> = TlsRecordStream<RealityEngine, S>;
impl RealityEngine {
    fn process_post_hs(&mut self, b: &mut RecordBufs) -> IoRes<()> {
        while self.post_hs.len() >= 4 {
            let (mt, ml) = (self.post_hs[0], hs_len(&self.post_hs));
            if !matches!((mt, ml), (0x04, 0..=131_342) | (0x18, 1)) {
                return Err(inv_err(format!("post-hs 0x{mt:02x}")));
            }
            if self.post_hs.len() < 4 + ml {
                break;
            }
            let msg = self.post_hs.split_to(4 + ml);
            if mt == 0x18 {
                if msg[4] > 1 {
                    return Err(inv_err("invalid KeyUpdate"));
                }
                if !self.post_hs.is_empty() {
                    return Err(inv_err("KeyUpdate not record-aligned"));
                }
                self.rx.key_update().map_err(inv_err)?;
                if msg[4] == 1 && !b.tx_raw {
                    self.tx.seal(0x16, &[0x18, 0, 0, 1, 0], &mut b.wb)?;
                    self.tx.key_update().map_err(inv_err)?;
                }
            }
        }
        Ok(())
    }
}
impl TlsRecordEngine for RealityEngine {
    fn on_record(&mut self, rl: usize, b: &mut RecordBufs, dst: &mut ReadBuf<'_>) -> IoRes<bool> {
        let (tot, hdr): (usize, [u8; 5]) = (5 + rl, arr(&b.raw));
        match hdr[0] {
            0x14 => {
                b.raw.advance(tot);
                Ok(false)
            }
            0x15 => {
                let close = rl >= 2 && b.raw[6] == 0;
                b.raw.advance(tot);
                if close {
                    b.eof = true;
                    Ok(true)
                } else {
                    Err(inv_err("plaintext TLS alert"))
                }
            }
            0x17 => {
                let mut act = 0u8;
                let res = self
                    .rx
                    .open(hdr, &mut b.raw[5..tot])
                    .and_then(|(it, c)| match it {
                        0x17 if !c.is_empty() => {
                            put_or_spill(c, &mut b.plain, dst);
                            act = 1;
                            Ok(())
                        }
                        0x17 => Ok(()),
                        0x16 => {
                            self.post_hs.put_slice(c);
                            act = 2;
                            Ok(())
                        }
                        0x15 if c.len() >= 2 && c[1] == 0 => {
                            act = 3;
                            Ok(())
                        }
                        0x15 => Err(io_err(
                            K::ConnectionReset,
                            format!("TLS 1.3 alert {}", c.get(1).copied().unwrap_or(0xff)),
                        )),
                        o => Err(inv_err(format!("TLS 1.3 inner 0x{o:02x}"))),
                    });
                b.raw.advance(tot);
                res?;
                if act == 2 {
                    self.process_post_hs(b)?;
                } else if act == 3 {
                    b.eof = true;
                }
                Ok(act == 1 || act == 3)
            }
            o => {
                b.raw.advance(tot);
                Err(inv_err(format!("TLS 1.3 outer 0x{o:02x}")))
            }
        }
    }
    fn write_app(&mut self, buf: &[u8], out: &mut BytesMut) -> IoRes<usize> {
        let n = buf.len().min(16384);
        self.tx.seal(0x17, &buf[..n], out)?;
        Ok(n)
    }
    fn close_notify(&mut self, out: &mut BytesMut) -> IoRes<()> {
        self.tx.seal(0x15, &[0x01, 0x00], out)
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> RealityTlsStream<S> {
    pub async fn connect(mut inner: S, opts: &RealityClientOptions, to: Duration) -> Result<Self> {
        let (raw, rx, tx) = timed(
            to,
            Self::handshake(&mut inner, opts),
            &format!("REALITY hs timeout {}", opts.sni),
        )
        .await?;
        Ok(TlsRecordStream::new(
            inner,
            RealityEngine {
                post_hs: BytesMut::new(),
                rx,
                tx,
            },
            raw,
        ))
    }
    async fn handshake(
        stream: &mut S,
        opts: &RealityClientOptions,
    ) -> Result<(BytesMut, Tls13Cipher, Tls13Cipher)> {
        let mut priv_c = [0u8; 32];
        rand_bytes(&mut priv_c);
        let (ch, ak) = build_client_hello(opts, priv_c)?;
        let mut rec = BytesMut::with_capacity(5 + ch.len());
        rec.put_slice(&[0x16, 0x03, 0x01, (ch.len() >> 8) as u8, ch.len() as u8]);
        rec.put_slice(&ch);
        stream.write_all(&rec).await?;
        stream.flush().await?;
        let (mut raw, mut hs) = (
            BytesMut::with_capacity(RECORD_SLAB_CAP),
            BytesMut::with_capacity(4096),
        );
        let sh = read_hs_msg(stream, &mut raw, &mut hs, None).await?;
        if sh[0] != 0x02 {
            bail!("REALITY expected SH, got 0x{:02x}", sh[0]);
        }
        let (s, srv_pub) = parse_server_hello(&sh[4..])?;
        let mut tr = digest::Context::new(s.dig);
        tr.update(&ch);
        tr.update(&sh);
        let lbl = |p: &hkdf::Prk, l, c| hkdf_label(p, l, c, s.hl);
        let ext = |salt: &[u8], ikm: &[u8]| hkdf::Salt::new(s.hkdf, salt).extract(ikm);
        let (ecdh, z, eh) = (
            x25519_checked(priv_c, srv_pub)?,
            &[0u8; 48][..s.hl],
            digest::digest(s.dig, &[]),
        );
        let hs_sec = ext(&lbl(&ext(z, z), b"derived", eh.as_ref())?, &ecdh);
        let th_sh = tr.clone().finish();
        let mut s_hs =
            Tls13Cipher::from_secret(s, &lbl(&hs_sec, b"s hs traffic", th_sh.as_ref())?)?;
        let mut c_hs =
            Tls13Cipher::from_secret(s, &lbl(&hs_sec, b"c hs traffic", th_sh.as_ref())?)?;
        hs.clear();
        let (mut got_ee, mut ed_pub, mut got_cv) = (false, None::<[u8; 32]>, false);
        loop {
            let msg = read_hs_msg(stream, &mut raw, &mut hs, Some(&mut s_hs)).await?;
            let b = &msg[4..];
            match msg[0] {
                0x08 => got_ee = true,
                0x0b => {
                    if !got_ee {
                        bail!("REALITY Cert before EE");
                    }
                    let pos = 1 + *b.first().ok_or_else(|| anyhow!("REALITY empty Cert"))? as usize;
                    if pos + 6 > b.len() {
                        bail!("REALITY short Cert");
                    }
                    let (ll, cl, st) = (hs_len(&b[pos - 1..]), hs_len(&b[pos + 2..]), pos + 6);
                    if ll < 3 || cl == 0 || pos + 3 + ll > b.len() || st + cl > b.len() {
                        bail!("REALITY leaf cert");
                    }
                    let (pk, sig) = extract_ed25519_cert_pubkey_and_sig(&b[st..st + cl])
                        .map_err(|e| anyhow!("REALITY auth: {e}"))?;
                    hmac::verify(&hmac::Key::new(hmac::HMAC_SHA512, &ak), &pk, &sig)
                        .map_err(|_| anyhow!("REALITY cert HMAC"))?;
                    ed_pub = Some(pk);
                }
                0x0f => {
                    let pk = ed_pub.ok_or_else(|| anyhow!("REALITY CV before Cert"))?;
                    if b.len() < 4 || be16(b) != 0x0807 || 4 + be16(&b[2..]) as usize != b.len() {
                        bail!("REALITY CV");
                    }
                    let th = tr.clone().finish();
                    let mut sm = Vec::with_capacity(98 + th.as_ref().len());
                    sm.extend_from_slice(&[0x20u8; 64]);
                    sm.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                    sm.extend_from_slice(th.as_ref());
                    UnparsedPublicKey::new(&ED25519, &pk)
                        .verify(&sm, &b[4..])
                        .map_err(|_| anyhow!("REALITY CV failed"))?;
                    got_cv = true;
                }
                0x14 => {
                    if !got_cv {
                        bail!("REALITY SFin before CV");
                    }
                    hmac::verify(
                        &hmac::Key::new(s.hmac, &lbl(&s_hs.prk, b"finished", &[])?),
                        tr.clone().finish().as_ref(),
                        b,
                    )
                    .map_err(|_| anyhow!("REALITY SFin mismatch"))?;
                    tr.update(&msg);
                    break;
                }
                0x0d => bail!("REALITY CertRequest (decoy)"),
                o => bail!("REALITY unexpected hs 0x{o:02x}"),
            }
            tr.update(&msg);
        }
        let th_sf = tr.finish();
        let master = ext(&lbl(&hs_sec, b"derived", eh.as_ref())?, z);
        let (c_ap, s_ap) = (
            lbl(&master, b"c ap traffic", th_sf.as_ref())?,
            lbl(&master, b"s ap traffic", th_sf.as_ref())?,
        );
        let c_fd = hmac::sign(
            &hmac::Key::new(s.hmac, &lbl(&c_hs.prk, b"finished", &[])?),
            th_sf.as_ref(),
        );
        let fd = c_fd.as_ref();
        let mut c_fin = [0u8; 52];
        c_fin[0] = 0x14;
        c_fin[3] = fd.len() as u8;
        c_fin[4..4 + fd.len()].copy_from_slice(fd);
        let mut fl = BytesMut::with_capacity(128);
        fl.put_slice(&[0x14, 0x03, 0x03, 0, 1, 1]);
        c_hs.seal(0x16, &c_fin[..4 + fd.len()], &mut fl)?;
        stream.write_all(&fl).await?;
        stream.flush().await?;
        Ok((
            raw,
            Tls13Cipher::from_secret(s, &s_ap)?,
            Tls13Cipher::from_secret(s, &c_ap)?,
        ))
    }
}
