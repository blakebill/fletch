use super::{
    arr, be16, inv_err, io_err, oth_err, put_or_spill, rand_bytes, read_hs_record,
    relay_tcp_fallback, timed,
};
use super::{
    tls::normalize_tls_sni, unix_secs, RecordBufs, TlsRecordEngine, TlsRecordStream,
    RECORD_SLAB_CAP,
};
use crate::{
    common::{stream::BoxedStream, TargetAddr},
    dns::DnsResolver,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};
use {
    anyhow::{anyhow, bail, Result},
    lru::LruCache,
    parking_lot::Mutex,
};
use {
    bytes::{Buf, BufMut, BytesMut},
    rand::RngCore,
    std::{
        io::{ErrorKind as K, Result as IoRes},
        net::IpAddr,
        num::NonZeroUsize,
    },
};
use {
    ring::{
        aead::*,
        digest, hkdf, hmac,
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519},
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
#[inline]
fn fe_sqn(mut x: Fe5, n: u32) -> Fe5 {
    for _ in 0..n {
        x = fe_mul(&x, &x);
    }
    x
}
fn fe_inv(z: &Fe5) -> Fe5 {
    let t0 = fe_mul(z, z);
    let t1 = fe_mul(&fe_sqn(t0, 2), z);
    let t0 = fe_mul(&t0, &t1);
    let t1 = fe_mul(&t1, &fe_mul(&t0, &t0));
    let t1 = fe_mul(&fe_sqn(t1, 5), &t1);
    let t2 = fe_mul(&fe_sqn(t1, 10), &t1);
    let t2 = fe_mul(&fe_sqn(t2, 20), &t2);
    let t1 = fe_mul(&fe_sqn(t2, 10), &t1);
    let t2 = fe_mul(&fe_sqn(t1, 50), &t1);
    let t2 = fe_mul(&fe_sqn(t2, 100), &t2);
    let t1 = fe_mul(&fe_sqn(t2, 50), &t1);
    fe_mul(&fe_sqn(t1, 5), &t0)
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
pub fn parse_reality_key(raw: &str) -> Result<[u8; 32]> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("REALITY key empty");
    }
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(b) = hex::decode(s) {
            if let Ok(k) = <[u8; 32]>::try_from(b.as_slice()) {
                return Ok(k);
            }
        }
    }
    if let Ok(b) = crate::common::decode_base64_flex(s) {
        if let Ok(k) = <[u8; 32]>::try_from(b.as_slice()) {
            return Ok(k);
        }
    }
    bail!("invalid REALITY key '{s}'")
}
pub fn parse_reality_public_key(raw: &str) -> Result<[u8; 32]> {
    parse_reality_key(raw)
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
    let ak = derive_reality_auth_key(&x25519_checked(priv_c, opts.public_key)?, &rnd)?;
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
fn derive_reality_auth_key(shared: &[u8; 32], client_random: &[u8; 32]) -> Result<[u8; 32]> {
    let mut ak = [0u8; 32];
    hkdf::Salt::new(hkdf::HKDF_SHA256, &client_random[..20])
        .extract(shared)
        .expand(&[b"REALITY".as_slice()], HkdfLen(32))
        .and_then(|o| o.fill(&mut ak))
        .map_err(|_| anyhow!("REALITY HKDF failed"))?;
    Ok(ak)
}
fn derive_tls13_hs(
    s: Suite,
    ecdh: &[u8; 32],
    th_sh: &[u8],
) -> Result<(hkdf::Prk, Tls13Cipher, Tls13Cipher)> {
    let z = &[0u8; 48][..s.hl];
    let eh = digest::digest(s.dig, &[]);
    let early = hkdf::Salt::new(s.hkdf, z).extract(z);
    let derived = hkdf_label(&early, b"derived", eh.as_ref(), s.hl)?;
    let hs_sec = hkdf::Salt::new(s.hkdf, &derived).extract(ecdh);
    let c_hs = Tls13Cipher::from_secret(s, &hkdf_label(&hs_sec, b"c hs traffic", th_sh, s.hl)?)?;
    let s_hs = Tls13Cipher::from_secret(s, &hkdf_label(&hs_sec, b"s hs traffic", th_sh, s.hl)?)?;
    Ok((hs_sec, c_hs, s_hs))
}
fn derive_tls13_app(
    s: Suite,
    hs_sec: &hkdf::Prk,
    th_sf: &[u8],
) -> Result<(Tls13Cipher, Tls13Cipher)> {
    let z = &[0u8; 48][..s.hl];
    let eh = digest::digest(s.dig, &[]);
    let derived = hkdf_label(hs_sec, b"derived", eh.as_ref(), s.hl)?;
    let master = hkdf::Salt::new(s.hkdf, &derived).extract(z);
    let c_ap = Tls13Cipher::from_secret(s, &hkdf_label(&master, b"c ap traffic", th_sf, s.hl)?)?;
    let s_ap = Tls13Cipher::from_secret(s, &hkdf_label(&master, b"s ap traffic", th_sf, s.hl)?)?;
    Ok((c_ap, s_ap))
}
fn tls13_finished_mac(s: Suite, prk: &hkdf::Prk, th: &[u8]) -> Result<hmac::Tag> {
    let fk = hkdf_label(prk, b"finished", &[], s.hl)?;
    Ok(hmac::sign(&hmac::Key::new(s.hmac, &fk), th))
}
fn verify_tls13_finished(s: Suite, prk: &hkdf::Prk, th: &[u8], tag: &[u8]) -> Result<()> {
    let fk = hkdf_label(prk, b"finished", &[], s.hl)?;
    hmac::verify(&hmac::Key::new(s.hmac, &fk), th, tag)
        .map_err(|_| anyhow!("REALITY Finished mismatch"))
}
fn build_tls13_cert_verify_msg(th: &[u8]) -> Vec<u8> {
    let mut sm = Vec::with_capacity(98 + th.len());
    sm.extend_from_slice(&[0x20u8; 64]);
    sm.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    sm.extend_from_slice(th);
    sm
}
fn put_hs_msg(typ: u8, body: &[u8], out: &mut BytesMut) {
    let n = body.len();
    out.reserve(4 + n);
    out.put_slice(&[typ, (n >> 16) as u8, (n >> 8) as u8, (n & 0xff) as u8]);
    out.put_slice(body);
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
        let total = buf.len().min(65536);
        out.reserve(total + total.div_ceil(16384) * 22);
        let mut off = 0;
        while off < total {
            let chunk = (total - off).min(16384);
            self.tx.seal(0x17, &buf[off..off + chunk], out)?;
            off += chunk;
        }
        Ok(total)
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
        let th_sh = tr.clone().finish();
        let ecdh = x25519_checked(priv_c, srv_pub)?;
        let (hs_sec, mut c_hs, mut s_hs) = derive_tls13_hs(s, &ecdh, th_sh.as_ref())?;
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
                    let sm = build_tls13_cert_verify_msg(th.as_ref());
                    UnparsedPublicKey::new(&ED25519, &pk)
                        .verify(&sm, &b[4..])
                        .map_err(|_| anyhow!("REALITY CV failed"))?;
                    got_cv = true;
                }
                0x14 => {
                    if !got_cv {
                        bail!("REALITY SFin before CV");
                    }
                    verify_tls13_finished(s, &s_hs.prk, tr.clone().finish().as_ref(), b)?;
                    tr.update(&msg);
                    break;
                }
                0x0d => bail!("REALITY CertRequest (decoy)"),
                o => bail!("REALITY unexpected hs 0x{o:02x}"),
            }
            tr.update(&msg);
        }
        let th_sf = tr.finish();
        let (c_ap, s_ap) = derive_tls13_app(s, &hs_sec, th_sf.as_ref())?;
        let c_fd = tls13_finished_mac(s, &c_hs.prk, th_sf.as_ref())?;
        let mut c_fin = BytesMut::with_capacity(4 + c_fd.as_ref().len());
        put_hs_msg(0x14, c_fd.as_ref(), &mut c_fin);
        let mut fl = BytesMut::with_capacity(128);
        fl.put_slice(&[0x14, 0x03, 0x03, 0, 1, 1]);
        c_hs.seal(0x16, &c_fin, &mut fl)?;
        stream.write_all(&fl).await?;
        stream.flush().await?;
        Ok((raw, s_ap, c_ap))
    }
}

#[derive(Debug, Clone)]
pub struct RealityServerOptions {
    pub private_key: [u8; 32],
    pub short_ids: Vec<[u8; 8]>,
    pub server_names: Vec<String>,
    pub dest: String,
    pub alpn: Vec<String>,
    pub max_time_diff: u64,
}

pub struct RealityServerState {
    opts: RealityServerOptions,
    replay: Mutex<LruCache<[u8; 32], u64>>,
}

impl RealityServerState {
    pub fn new(mut opts: RealityServerOptions) -> Self {
        if opts.short_ids.is_empty() {
            opts.short_ids.push([0u8; 8]);
        }
        opts.server_names = opts
            .server_names
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if opts.max_time_diff == 0 {
            opts.max_time_diff = 120;
        }
        Self {
            opts,
            replay: Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap())),
        }
    }

    fn check_and_record_replay(&self, sid: [u8; 32], now: u64) -> bool {
        let mut cache = self.replay.lock();
        if cache.contains(&sid) {
            return false;
        }
        cache.put(sid, now);
        true
    }
}

#[allow(clippy::large_enum_variant)]
pub enum RealityAcceptOutcome<S> {
    Authenticated(RealityTlsStream<S>),
    FallbackHandled,
}

struct ParsedRealityCh {
    client_random: [u8; 32],
    sealed_sid: [u8; 32],
    suite_id: u16,
    suite: Suite,
    client_pub: [u8; 32],
    sni: String,
    client_alpn: Vec<String>,
}

fn parse_client_hello_for_reality(ch: &[u8]) -> Option<ParsedRealityCh> {
    if ch.len() < 76 || ch[0] != 0x01 || 4 + hs_len(ch) != ch.len() {
        return None;
    }
    let client_random: [u8; 32] = arr(&ch[6..38]);
    if ch[38] != 0x20 {
        return None;
    }
    let sealed_sid: [u8; 32] = arr(&ch[39..71]);
    let mut pos = 71;
    if pos + 2 > ch.len() {
        return None;
    }
    let cs_len = be16(&ch[pos..]) as usize;
    pos += 2;
    if cs_len < 2 || !cs_len.is_multiple_of(2) || pos + cs_len > ch.len() {
        return None;
    }
    let mut offered_suites = [false; 3];
    for c in ch[pos..pos + cs_len].as_chunks::<2>().0 {
        match be16(c) {
            0x1301 => offered_suites[0] = true,
            0x1303 => offered_suites[1] = true,
            0x1302 => offered_suites[2] = true,
            _ => {}
        }
    }
    let suite_id = if offered_suites[0] {
        0x1301
    } else if offered_suites[1] {
        0x1303
    } else if offered_suites[2] {
        0x1302
    } else {
        return None;
    };
    let suite = Suite::from_u16(suite_id).ok()?;
    pos += cs_len;
    if pos >= ch.len() {
        return None;
    }
    let comp_len = ch[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > ch.len() {
        return None;
    }
    let ext_len = be16(&ch[pos..]) as usize;
    pos += 2;
    let ext_end = pos.checked_add(ext_len)?;
    if ext_end > ch.len() {
        return None;
    }
    let (mut sni, mut client_alpn, mut tls13, mut client_pub) =
        (String::new(), Vec::new(), false, None::<[u8; 32]>);
    while pos + 4 <= ext_end {
        let et = be16(&ch[pos..]);
        let el = be16(&ch[pos + 2..]) as usize;
        pos += 4;
        if pos + el > ext_end {
            return None;
        }
        let eb = &ch[pos..pos + el];
        pos += el;
        match et {
            0x0000 if eb.len() >= 5 => {
                let list_len = be16(eb) as usize;
                let mut sp = 2;
                let se = (2 + list_len).min(eb.len());
                while sp + 3 <= se {
                    let nt = eb[sp];
                    let nl = be16(&eb[sp + 1..]) as usize;
                    sp += 3;
                    if sp + nl > se {
                        break;
                    }
                    if nt == 0 {
                        if let Ok(h) = std::str::from_utf8(&eb[sp..sp + nl]) {
                            sni = h.to_ascii_lowercase();
                        }
                        break;
                    }
                    sp += nl;
                }
            }
            0x0010 if eb.len() >= 2 => {
                let list_len = be16(eb) as usize;
                let mut ap = 2;
                let ae = (2 + list_len).min(eb.len());
                while ap < ae {
                    let l = eb[ap] as usize;
                    ap += 1;
                    if ap + l > ae {
                        break;
                    }
                    if let Ok(p) = std::str::from_utf8(&eb[ap..ap + l]) {
                        client_alpn.push(p.to_string());
                    }
                    ap += l;
                }
            }
            0x002b if eb.len() >= 3 => {
                let vl = eb[0] as usize;
                if vl < eb.len() && vl.is_multiple_of(2) {
                    for v in eb[1..1 + vl].as_chunks::<2>().0 {
                        if be16(v) == 0x0304 {
                            tls13 = true;
                            break;
                        }
                    }
                }
            }
            0x0033 if eb.len() >= 2 => {
                let kl = be16(eb) as usize;
                let mut kp = 2;
                let ke = (2 + kl).min(eb.len());
                while kp + 4 <= ke {
                    let grp = be16(&eb[kp..]);
                    let len = be16(&eb[kp + 2..]) as usize;
                    kp += 4;
                    if kp + len > ke {
                        break;
                    }
                    if grp == 0x001d && len == 32 {
                        client_pub = Some(arr(&eb[kp..kp + 32]));
                        break;
                    }
                    kp += len;
                }
            }
            _ => {}
        }
    }
    if !tls13 {
        return None;
    }
    Some(ParsedRealityCh {
        client_random,
        sealed_sid,
        suite_id,
        suite,
        client_pub: client_pub?,
        sni,
        client_alpn,
    })
}

fn der_wrap(out: &mut Vec<u8>, tag: u8, body: impl FnOnce(&mut Vec<u8>)) {
    let hdr_pos = out.len();
    out.push(tag);
    out.push(0);
    let start = out.len();
    body(out);
    let len = out.len() - start;
    if len < 0x80 {
        out[hdr_pos + 1] = len as u8;
    } else if len <= 0xff {
        out[hdr_pos + 1] = 0x81;
        out.insert(start, len as u8);
    } else {
        out[hdr_pos + 1] = 0x82;
        out.splice(start..start, [(len >> 8) as u8, (len & 0xff) as u8]);
    }
}

fn build_reality_ed25519_cert(cn_host: &str, ed_pub: &[u8; 32], sig64: &[u8; 64]) -> Vec<u8> {
    const VER_SERIAL_ALG: &[u8] = &[
        0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
    ];
    const ALG_ED: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
    const VALIDITY: &[u8] = &[
        0x30, 0x1e, 0x17, 0x0d, b'2', b'4', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
        b'0', b'Z', 0x17, 0x0d, b'3', b'5', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
        b'0', b'Z',
    ];
    let host = if cn_host.is_empty() || cn_host.len() > 64 {
        "www.example.com"
    } else {
        cn_host
    };
    let push_cn = |out: &mut Vec<u8>| {
        der_wrap(out, 0x30, |o| {
            der_wrap(o, 0x31, |o| {
                der_wrap(o, 0x30, |o| {
                    o.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, host.len() as u8]);
                    o.extend_from_slice(host.as_bytes());
                });
            });
        });
    };
    let mut out = Vec::with_capacity(280 + host.len() * 2);
    der_wrap(&mut out, 0x30, |o| {
        der_wrap(o, 0x30, |o| {
            o.extend_from_slice(VER_SERIAL_ALG);
            push_cn(o);
            o.extend_from_slice(VALIDITY);
            push_cn(o);
            der_wrap(o, 0x30, |o| {
                o.extend_from_slice(ALG_ED);
                o.extend_from_slice(&[0x03, 33, 0x00]);
                o.extend_from_slice(ed_pub);
            });
        });
        o.extend_from_slice(ALG_ED);
        o.extend_from_slice(&[0x03, 65, 0x00]);
        o.extend_from_slice(sig64);
    });
    out
}

async fn fallback_to_dest(
    client: TcpStream,
    raw: BytesMut,
    dest: &str,
    dns: &DnsResolver,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<()> {
    let target = TargetAddr::parse_host_port(dest)
        .or_else(|_| TargetAddr::parse_host_port(&format!("{dest}:443")))?;
    relay_tcp_fallback(client, &raw, &target, dns, cancel).await
}

async fn read_initial_record(
    stream: &mut TcpStream,
    raw: &mut BytesMut,
    to: Duration,
) -> Result<Option<usize>> {
    let dl = tokio::time::Instant::now() + to;
    let mut tmp = [0u8; 2048];
    loop {
        if raw.len() >= 5 {
            if raw[0] != 0x16 || raw[1] != 0x03 {
                return Ok(None);
            }
            let rl = be16(&raw[3..]) as usize;
            if !(76..=16_384).contains(&rl) {
                return Ok(None);
            }
            if raw.len() >= 5 + rl {
                return Ok(Some(rl));
            }
        } else if !raw.is_empty() && raw[0] != 0x16 {
            return Ok(None);
        }
        let rem = dl.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Ok(None);
        }
        let n = match tokio::time::timeout(rem, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => return Ok(None),
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => return Ok(None),
        };
        raw.extend_from_slice(&tmp[..n]);
        if raw.len() > 16_645 {
            return Ok(None);
        }
    }
}

pub async fn accept_reality(
    mut stream: TcpStream,
    state: &RealityServerState,
    dns: &DnsResolver,
    to: Duration,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<RealityAcceptOutcome<BoxedStream>> {
    let mut raw = BytesMut::with_capacity(RECORD_SLAB_CAP);
    let Some(rl) = read_initial_record(&mut stream, &mut raw, to).await? else {
        if !raw.is_empty() {
            let _ = fallback_to_dest(stream, raw, &state.opts.dest, dns, cancel).await;
        }
        return Ok(RealityAcceptOutcome::FallbackHandled);
    };

    let ch_slice = &raw[5..5 + rl];
    let parsed = parse_client_hello_for_reality(ch_slice);
    let auth_key: Option<[u8; 32]> = parsed.as_ref().and_then(|p| {
        if !state.opts.server_names.is_empty()
            && !state.opts.server_names.iter().any(|s| s == &p.sni)
        {
            return None;
        }
        let shared = x25519_checked(state.opts.private_key, p.client_pub).ok()?;
        let ak = derive_reality_auth_key(&shared, &p.client_random).ok()?;
        let mut aad = ch_slice.to_vec();
        aad[39..71].fill(0);
        let mut sid_ct = p.sealed_sid;
        let open_key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &ak).ok()?);
        let pt = open_key
            .open_in_place(
                Nonce::assume_unique_for_key(arr(&p.client_random[20..])),
                Aad::from(&aad),
                &mut sid_ct,
            )
            .ok()?;
        if pt.len() != 16 {
            return None;
        }
        let ts = u32::from_be_bytes(arr(&pt[4..8])) as u64;
        let now = unix_secs();
        if ts.abs_diff(now) > state.opts.max_time_diff {
            return None;
        }
        let sid: [u8; 8] = arr(&pt[8..16]);
        if !state.opts.short_ids.contains(&sid) {
            return None;
        }
        if !state.check_and_record_replay(p.sealed_sid, now) {
            return None;
        }
        Some(ak)
    });

    let (Some(p), Some(ak)) = (parsed, auth_key) else {
        let _ = fallback_to_dest(stream, raw, &state.opts.dest, dns, cancel).await;
        return Ok(RealityAcceptOutcome::FallbackHandled);
    };

    let ch = raw[5..5 + rl].to_vec();
    raw.advance(5 + rl);

    let (rx, tx) = timed(
        to,
        complete_reality_server_handshake(&mut stream, &mut raw, &ch, &p, &ak, &state.opts.alpn),
        "REALITY server handshake timeout",
    )
    .await?;

    Ok(RealityAcceptOutcome::Authenticated(TlsRecordStream::new(
        Box::new(stream),
        RealityEngine {
            post_hs: BytesMut::new(),
            rx,
            tx,
        },
        raw,
    )))
}

async fn complete_reality_server_handshake(
    stream: &mut TcpStream,
    raw: &mut BytesMut,
    ch: &[u8],
    p: &ParsedRealityCh,
    auth_key: &[u8; 32],
    server_alpn: &[String],
) -> Result<(Tls13Cipher, Tls13Cipher)> {
    let s = p.suite;
    let (mut srv_eph_priv, mut srv_rand) = ([0u8; 32], [0u8; 32]);
    rand_bytes(&mut srv_eph_priv);
    rand_bytes(&mut srv_rand);
    let srv_eph_pub = x25519_basepoint(srv_eph_priv);

    let mut sh_body = BytesMut::with_capacity(128);
    sh_body.put_slice(&[0x03, 0x03]);
    sh_body.put_slice(&srv_rand);
    sh_body.put_u8(0x20);
    sh_body.put_slice(&p.sealed_sid);
    sh_body.put_u16(p.suite_id);
    sh_body.put_u8(0x00);
    let sh_exts_len: u16 = 6 + 40;
    sh_body.put_u16(sh_exts_len);
    sh_body.put_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    sh_body.put_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    sh_body.put_slice(&srv_eph_pub);

    let mut sh = BytesMut::with_capacity(4 + sh_body.len());
    put_hs_msg(0x02, &sh_body, &mut sh);

    let mut tr = digest::Context::new(s.dig);
    tr.update(ch);
    tr.update(&sh);
    let th_sh = tr.clone().finish();
    let ecdh = x25519_checked(srv_eph_priv, p.client_pub)?;
    let (hs_sec, mut c_hs, mut s_hs) = derive_tls13_hs(s, &ecdh, th_sh.as_ref())?;

    let mut plain_flight = BytesMut::with_capacity(512);
    let mut push_flight = |typ: u8, body: &[u8], tr: &mut digest::Context| {
        let start = plain_flight.len();
        put_hs_msg(typ, body, &mut plain_flight);
        tr.update(&plain_flight[start..]);
    };

    // EncryptedExtensions (optionally negotiating ALPN)
    let chosen_alpn = (!server_alpn.is_empty())
        .then(|| {
            server_alpn
                .iter()
                .find(|a| p.client_alpn.iter().any(|c| c == *a))
                .map(String::as_str)
        })
        .flatten();
    let mut ee_body = BytesMut::with_capacity(32);
    if let Some(proto) = chosen_alpn {
        let pb = proto.as_bytes();
        ee_body.put_u16((4 + 2 + 1 + pb.len()) as u16);
        ee_body.put_u16(0x0010);
        ee_body.put_u16((2 + 1 + pb.len()) as u16);
        ee_body.put_u16((1 + pb.len()) as u16);
        ee_body.put_u8(pb.len() as u8);
        ee_body.put_slice(pb);
    } else {
        ee_body.put_u16(0);
    }
    push_flight(0x08, &ee_body, &mut tr);

    // Ephemeral Ed25519 Certificate with HMAC-SHA512(auth_key, ed_pub) signature
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| anyhow!("Ed25519 keygen failed"))?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| anyhow!("Ed25519 PKCS8 parse failed"))?;
    let ed_pub: [u8; 32] = arr(kp.public_key().as_ref());
    let sig64: [u8; 64] =
        arr(hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, auth_key), &ed_pub).as_ref());
    let cert_der = build_reality_ed25519_cert(&p.sni, &ed_pub, &sig64);
    let entry_len = 3 + cert_der.len() + 2;
    let mut cert_body = BytesMut::with_capacity(4 + entry_len);
    cert_body.put_u8(0x00);
    cert_body.put_slice(&[
        (entry_len >> 16) as u8,
        (entry_len >> 8) as u8,
        (entry_len & 0xff) as u8,
        (cert_der.len() >> 16) as u8,
        (cert_der.len() >> 8) as u8,
        (cert_der.len() & 0xff) as u8,
    ]);
    cert_body.put_slice(&cert_der);
    cert_body.put_u16(0);
    push_flight(0x0b, &cert_body, &mut tr);

    // CertificateVerify (Ed25519 scheme 0x0807)
    let th_cert = tr.clone().finish();
    let cv_sig = kp.sign(&build_tls13_cert_verify_msg(th_cert.as_ref()));
    let mut cv_body = BytesMut::with_capacity(4 + cv_sig.as_ref().len());
    cv_body.put_u16(0x0807);
    cv_body.put_u16(cv_sig.as_ref().len() as u16);
    cv_body.put_slice(cv_sig.as_ref());
    push_flight(0x0f, &cv_body, &mut tr);

    // Server Finished
    let th_cv = tr.clone().finish();
    let s_fin_tag = tls13_finished_mac(s, &s_hs.prk, th_cv.as_ref())?;
    push_flight(0x14, s_fin_tag.as_ref(), &mut tr);
    let th_sfin = tr.finish();

    let mut wire = BytesMut::with_capacity(16 + sh.len() + plain_flight.len() + 32);
    wire.put_slice(&[0x16, 0x03, 0x03, (sh.len() >> 8) as u8, sh.len() as u8]);
    wire.put_slice(&sh);
    wire.put_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    s_hs.seal(0x16, &plain_flight, &mut wire)?;
    stream.write_all(&wire).await?;
    stream.flush().await?;

    // Read & verify Client Finished
    let mut hs = BytesMut::with_capacity(128);
    let c_fin = read_hs_msg(stream, raw, &mut hs, Some(&mut c_hs)).await?;
    if c_fin[0] != 0x14 {
        bail!("REALITY expected client Finished, got 0x{:02x}", c_fin[0]);
    }
    verify_tls13_finished(s, &c_hs.prk, th_sfin.as_ref(), &c_fin[4..])?;

    derive_tls13_app(s, &hs_sec, th_sfin.as_ref())
}
