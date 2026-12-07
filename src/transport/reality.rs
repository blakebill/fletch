use crate::transport::{copy_bytes_to_read_buf, io_err, tls::normalize_tls_sni};
use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose as b64, Engine};
use bytes::{Buf, BufMut, BytesMut};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use ring::aead::{Aad, Algorithm, LessSafeKey, Nonce as RingNonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};
use ring::signature::{UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::{io, net::IpAddr, pin::Pin, task::{ready, Context, Poll}, time::{Duration, SystemTime, UNIX_EPOCH}};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

// ==================== Constant-Time 5-Limb Radix-2^51 RFC 7748 X25519 ====================
type Fe5 = [u64; 5];
const M51: u64 = (1u64 << 51) - 1;
const A24: Fe5 = [121665, 0, 0, 0, 0];

#[inline] fn fe_add(a: &Fe5, b: &Fe5) -> Fe5 { [a[0] + b[0], a[1] + b[1], a[2] + b[2], a[3] + b[3], a[4] + b[4]] }
#[inline] fn fe_sub(a: &Fe5, b: &Fe5) -> Fe5 {
    // Add 4p in radix 2^51 so b[i] < 2^52 never underflows and outputs stay < 2^54.
    [a[0] + 0x1f_ffff_ffff_ffb4 - b[0], a[1] + 0x1f_ffff_ffff_fffc - b[1],
     a[2] + 0x1f_ffff_ffff_fffc - b[2], a[3] + 0x1f_ffff_ffff_fffc - b[3], a[4] + 0x1f_ffff_ffff_fffc - b[4]]
}
#[inline] fn fe_cswap(p: &mut Fe5, q: &mut Fe5, bit: u64) {
    let m = 0u64.wrapping_sub(bit);
    for i in 0..5 { let t = m & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; }
}
#[inline] fn fe_mul(a: &Fe5, b: &Fe5) -> Fe5 {
    let [a0, a1, a2, a3, a4] = a.map(|v| v as u128);
    let [b0, b1, b2, b3, b4] = b.map(|v| v as u128);
    let (b1_19, b2_19, b3_19, b4_19) = (b1 * 19, b2 * 19, b3 * 19, b4 * 19);
    let t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
    let t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19 + (t0 >> 51);
    let t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19 + (t1 >> 51);
    let t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19 + (t2 >> 51);
    let t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0 + (t3 >> 51);
    let w = ((t0 as u64 & M51) as u128) + (t4 >> 51) * 19;
    [(w as u64) & M51, (t1 as u64 & M51) + (w >> 51) as u64, t2 as u64 & M51, t3 as u64 & M51, t4 as u64 & M51]
}
fn fe_inv(z: &Fe5) -> Fe5 {
    let mut c = *z;
    for bit in (0..=253).rev() { c = fe_mul(&c, &c); if bit != 2 && bit != 4 { c = fe_mul(&c, z); } }
    c
}
fn fe_unpack(b: &[u8; 32]) -> Fe5 {
    let w = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    let (w0, w1, w2, w3) = (w(0), w(8), w(16), w(24) & 0x7fff_ffff_ffff_ffff);
    [w0 & M51, ((w0 >> 51) | (w1 << 13)) & M51, ((w1 >> 38) | (w2 << 26)) & M51,
     ((w2 >> 25) | (w3 << 39)) & M51, (w3 >> 12) & M51]
}
fn fe_pack(n: &Fe5) -> [u8; 32] {
    let mut t = *n;
    for _ in 0..2 {
        for i in 0..4 { t[i + 1] += t[i] >> 51; t[i] &= M51; }
        let c = t[4] >> 51; t[4] &= M51; t[0] += c * 19;
    }
    for i in 0..4 { t[i + 1] += t[i] >> 51; t[i] &= M51; }
    let mut u = t; u[0] += 19;
    for i in 0..4 { u[i + 1] += u[i] >> 51; u[i] &= M51; }
    let m = 0u64.wrapping_sub(u[4] >> 51); u[4] &= M51;
    let r = [0, 1, 2, 3, 4].map(|i| (t[i] & !m) | (u[i] & m));
    let mut o = [0u8; 32];
    o[0..8].copy_from_slice(&(r[0] | (r[1] << 51)).to_le_bytes());
    o[8..16].copy_from_slice(&((r[1] >> 13) | (r[2] << 38)).to_le_bytes());
    o[16..24].copy_from_slice(&((r[2] >> 26) | (r[3] << 25)).to_le_bytes());
    o[24..32].copy_from_slice(&((r[3] >> 39) | (r[4] << 12)).to_le_bytes());
    o
}
/// Constant-time RFC 7748 X25519 scalar multiplication.
pub fn x25519(mut scalar: [u8; 32], u_bytes: [u8; 32]) -> [u8; 32] {
    scalar[0] &= 248; scalar[31] = (scalar[31] & 127) | 64;
    let x = fe_unpack(&u_bytes);
    let (mut a, mut b, mut c, mut d) = ([1, 0, 0, 0, 0], x, [0; 5], [1, 0, 0, 0, 0]);
    for pos in (0..=254).rev() {
        let bit = ((scalar[pos >> 3] >> (pos & 7)) & 1) as u64;
        fe_cswap(&mut a, &mut b, bit); fe_cswap(&mut c, &mut d, bit);
        let e = fe_add(&a, &c); a = fe_sub(&a, &c); c = fe_add(&b, &d); b = fe_sub(&b, &d);
        d = fe_mul(&e, &e); let f = fe_mul(&a, &a); a = fe_mul(&c, &a); c = fe_mul(&b, &e);
        let e2 = fe_add(&a, &c); a = fe_sub(&a, &c); b = fe_mul(&a, &a); c = fe_sub(&d, &f);
        a = fe_add(&fe_mul(&c, &A24), &d); c = fe_mul(&c, &a); a = fe_mul(&d, &f);
        d = fe_mul(&b, &x); b = fe_mul(&e2, &e2);
        fe_cswap(&mut a, &mut b, bit); fe_cswap(&mut c, &mut d, bit);
    }
    fe_pack(&fe_mul(&a, &fe_inv(&c)))
}
pub fn x25519_basepoint(scalar: [u8; 32]) -> [u8; 32] { let mut b = [0u8; 32]; b[0] = 9; x25519(scalar, b) }
pub fn x25519_checked(scalar: [u8; 32], peer_pub: [u8; 32]) -> Result<[u8; 32]> {
    let out = x25519(scalar, peer_pub);
    if out.iter().fold(0u8, |a, &b| a | b) == 0 { bail!("X25519 low-order all-zero secret"); }
    Ok(out)
}

// ==================== Config & Key Parsers ====================
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserFingerprint { Chrome, Firefox, Safari, Edge, Random }
impl BrowserFingerprint {
    pub fn from_opt(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("firefox") => Self::Firefox, Some("safari" | "ios") => Self::Safari,
            Some("edge") => Self::Edge, Some("random" | "randomized") => Self::Random, _ => Self::Chrome,
        }
    }
}
#[derive(Debug, Clone)]
pub struct RealityClientOptions {
    pub sni: String, pub alpn: Vec<String>, pub public_key: [u8; 32],
    pub short_id: [u8; 8], pub fingerprint: BrowserFingerprint,
}
pub fn parse_reality_public_key(raw: &str) -> Result<[u8; 32]> {
    let s = raw.trim();
    if s.is_empty() { bail!("REALITY public-key cannot be empty"); }
    for eng in [&b64::URL_SAFE_NO_PAD, &b64::URL_SAFE, &b64::STANDARD_NO_PAD, &b64::STANDARD] {
        if let Ok(b) = eng.decode(s) { if let Ok(k) = <[u8; 32]>::try_from(b.as_slice()) { return Ok(k); } }
    }
    bail!("invalid REALITY public-key '{s}': expected 32-byte base64 X25519 public key")
}
pub fn parse_reality_short_id(raw: &str) -> Result<[u8; 8]> {
    let s = raw.trim();
    if s.is_empty() { return Ok([0u8; 8]); }
    if s.len() > 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) { bail!("invalid REALITY short-id '{s}'"); }
    let pad = if s.len() % 2 == 1 { format!("{s}0") } else { s.into() };
    let dec = hex::decode(&pad).map_err(|e| anyhow!("invalid REALITY short-id hex: {e}"))?;
    let mut sid = [0u8; 8]; sid[..dec.len()].copy_from_slice(&dec);
    Ok(sid)
}

// ==================== uTLS Browser-Fingerprinted ClientHello ====================
const CS_FF: &[u16] = &[0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035];
const CS_SAFARI: &[u16] = &[0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f];
const CS_CHROME: &[u16] = &[0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035];
const SIG_ALGS: &[u16] = &[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807];

fn next_grease(rng: &mut impl RngCore, used: &mut [u16; 5], n: &mut usize) -> u16 {
    loop {
        let mut b = [0u8; 1]; rng.fill_bytes(&mut b);
        let nib = ((b[0] & 0x0f) << 4) | 0x0a;
        let g = ((nib as u16) << 8) | (nib as u16);
        if !used[..*n].contains(&g) { used[*n] = g; *n += 1; return g; }
    }
}
fn push_ext(dst: &mut BytesMut, ty: u16, body: &[u8]) {
    dst.put_u16(ty); dst.put_u16(body.len() as u16); dst.put_slice(body);
}
fn push_ext_u16s(dst: &mut BytesMut, ty: u16, u8_len: bool, grease: Option<u16>, items: &[u16]) {
    let bl = (items.len() + usize::from(grease.is_some())) * 2;
    dst.put_u16(ty); dst.put_u16((bl + if u8_len { 1 } else { 2 }) as u16);
    if u8_len { dst.put_u8(bl as u8); } else { dst.put_u16(bl as u16); }
    if let Some(g) = grease { dst.put_u16(g); }
    for &v in items { dst.put_u16(v); }
}

fn build_reality_client_hello(opts: &RealityClientOptions, priv_c: [u8; 32]) -> Result<(Vec<u8>, [u8; 32])> {
    let mut rng = rand::thread_rng();
    let mut random = [0u8; 32]; rng.fill_bytes(&mut random);
    let pub_c = x25519_basepoint(priv_c);
    let fp = match opts.fingerprint {
        BrowserFingerprint::Random => [BrowserFingerprint::Chrome, BrowserFingerprint::Firefox, BrowserFingerprint::Safari][(random[0] % 3) as usize],
        other => other,
    };
    let grease = !matches!(fp, BrowserFingerprint::Firefox);
    let (mut used, mut un) = ([0u16; 5], 0usize);
    let [g_cs, g_e1, g_grp, g_ver, g_e2] = [0; 5].map(|_| next_grease(&mut rng, &mut used, &mut un));

    let mut ch = BytesMut::with_capacity(560);
    ch.put_slice(&[0x01, 0, 0, 0, 0x03, 0x03]); ch.put_slice(&random); ch.put_u8(0x20); ch.put_slice(&[0u8; 32]);
    let cs = match fp { BrowserFingerprint::Firefox => CS_FF, BrowserFingerprint::Safari => CS_SAFARI, _ => CS_CHROME };
    ch.put_u16(((cs.len() + usize::from(grease)) * 2) as u16);
    if grease { ch.put_u16(g_cs); }
    for &c in cs { ch.put_u16(c); }
    ch.put_slice(&[0x01, 0x00]);

    let ext_pos = ch.len(); ch.put_u16(0);
    if grease { push_ext(&mut ch, g_e1, &[]); }
    let sni = normalize_tls_sni(&opts.sni);
    if !sni.is_empty() && sni.parse::<IpAddr>().is_err() {
        let sb = sni.as_bytes();
        ch.put_u16(0); ch.put_u16((sb.len() + 5) as u16); ch.put_u16((sb.len() + 3) as u16);
        ch.put_u8(0); ch.put_u16(sb.len() as u16); ch.put_slice(sb);
    }
    push_ext(&mut ch, 0x0017, &[]); push_ext(&mut ch, 0xff01, &[0]);
    push_ext_u16s(&mut ch, 0x000a, false, grease.then_some(g_grp), &[0x001d, 0x0017, 0x0018]);
    push_ext(&mut ch, 0x000b, &[1, 0]); push_ext(&mut ch, 0x0023, &[]);
    let custom: Vec<&str> = opts.alpn.iter().map(String::as_str).filter(|s| !s.is_empty() && s.len() <= 255).collect();
    let alpns: &[&str] = if custom.is_empty() { &["h2", "http/1.1"] } else { &custom };
    let ll: usize = alpns.iter().map(|s| 1 + s.len()).sum();
    ch.put_u16(0x0010); ch.put_u16((2 + ll) as u16); ch.put_u16(ll as u16);
    for p in alpns { ch.put_u8(p.len() as u8); ch.put_slice(p.as_bytes()); }
    push_ext(&mut ch, 0x0005, &[1, 0, 0, 0, 0]);
    push_ext_u16s(&mut ch, 0x000d, false, None, SIG_ALGS);
    push_ext(&mut ch, 0x0012, &[]);
    let ksl = 36 + if grease { 5 } else { 0 };
    ch.put_u16(0x0033); ch.put_u16((2 + ksl) as u16); ch.put_u16(ksl as u16);
    if grease { ch.put_u16(g_grp); ch.put_slice(&[0, 1, 0]); }
    ch.put_slice(&[0x00, 0x1d, 0x00, 0x20]); ch.put_slice(&pub_c);
    push_ext(&mut ch, 0x002d, &[1, 1]);
    push_ext_u16s(&mut ch, 0x002b, true, grease.then_some(g_ver), &[0x0304, 0x0303]);
    if grease { push_ext(&mut ch, g_e2, &[0]); }
    if (256..512).contains(&ch.len()) {
        let pad = 517usize.saturating_sub(ch.len() + 4);
        ch.put_u16(0x0015); ch.put_u16(pad as u16); ch.resize(ch.len() + pad, 0);
    }
    let (el, bl) = ((ch.len() - ext_pos - 2) as u16, ch.len() - 4);
    ch[ext_pos..ext_pos + 2].copy_from_slice(&el.to_be_bytes());
    ch[1..4].copy_from_slice(&[(bl >> 16) as u8, (bl >> 8) as u8, bl as u8]);

    let mut auth_key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&random[0..20]), &x25519_checked(priv_c, opts.public_key)?)
        .expand(b"REALITY", &mut auth_key).map_err(|_| anyhow!("REALITY HKDF expand failed"))?;
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as u32;
    let mut sid = [0u8; 32];
    sid[..4].copy_from_slice(&[1, 8, 4, 0]); sid[4..8].copy_from_slice(&ts.to_be_bytes()); sid[8..16].copy_from_slice(&opts.short_id);
    let seal = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &auth_key).map_err(|_| anyhow!("REALITY key"))?);
    let tag = seal.seal_in_place_separate_tag(RingNonce::assume_unique_for_key(random[20..32].try_into().unwrap()), Aad::from(&ch[..]), &mut sid[..16])
        .map_err(|_| anyhow!("REALITY SessionID seal failed"))?;
    sid[16..32].copy_from_slice(tag.as_ref());
    ch[39..71].copy_from_slice(&sid);
    Ok((ch.to_vec(), auth_key))
}

// ==================== X.509 DER Ed25519 Extractor ====================
fn read_der_tlv(inp: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    let (&tag, &lb) = (inp.first().ok_or_else(|| anyhow!("DER EOF"))?, inp.get(1).ok_or_else(|| anyhow!("DER len"))?);
    let (len, hl) = if lb < 0x80 { (lb as usize, 2) } else {
        let n = (lb & 0x7f) as usize;
        if n == 0 || n > 3 || inp.len() < 2 + n { bail!("DER bad len 0x{lb:02x}"); }
        (inp[2..2 + n].iter().fold(0usize, |a, &b| (a << 8) | (b as usize)), 2 + n)
    };
    let end = hl.checked_add(len).filter(|&e| e <= inp.len()).ok_or_else(|| anyhow!("DER truncated"))?;
    Ok((tag, &inp[hl..end], &inp[end..]))
}
pub fn extract_ed25519_cert_pubkey_and_sig(der: &[u8]) -> Result<([u8; 32], [u8; 64])> {
    let (t, seq, _) = read_der_tlv(der)?;
    if t != 0x30 { bail!("DER Certificate not SEQUENCE"); }
    let ((t_tbs, tbs, _), (t_alg, _, r2)) = { let a = read_der_tlv(seq)?; (a, read_der_tlv(a.2)?) };
    let (t_sig, sig, _) = read_der_tlv(r2)?;
    if t_tbs != 0x30 || t_alg != 0x30 || t_sig != 0x03 || sig.len() != 65 || sig[0] != 0 { bail!("DER bad sig"); }
    let (t0, _, mut rest) = read_der_tlv(tbs)?;
    for _ in 0..(if t0 == 0xa0 { 5 } else { 4 }) { rest = read_der_tlv(rest)?.2; }
    let (t_spki, spki, _) = read_der_tlv(rest)?;
    let (t_sa, sa, r_pk) = read_der_tlv(spki)?;
    let (t_oid, oid, _) = read_der_tlv(sa)?;
    if t_spki != 0x30 || t_sa != 0x30 || t_oid != 0x06 || oid != [0x2b, 0x65, 0x70] { bail!("DER cert not Ed25519"); }
    let (t_pk, pk, _) = read_der_tlv(r_pk)?;
    if t_pk != 0x03 || pk.len() != 33 || pk[0] != 0 { bail!("DER Ed25519 pubkey invalid"); }
    Ok((pk[1..33].try_into().unwrap(), sig[1..65].try_into().unwrap()))
}

// ==================== RFC 8446 TLS 1.3 Key Schedule & Record Crypto ====================
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Suite { Aes128Sha256, Aes256Sha384, ChaChaSha256 }
impl Suite {
    fn from_u16(v: u16) -> Result<Self> {
        match v { 0x1301 => Ok(Self::Aes128Sha256), 0x1302 => Ok(Self::Aes256Sha384), 0x1303 => Ok(Self::ChaChaSha256), _ => bail!("unsupported suite 0x{v:04x}") }
    }
    fn sha384(self) -> bool { matches!(self, Self::Aes256Sha384) }
    fn hlen(self) -> usize { if self.sha384() { 48 } else { 32 } }
    fn klen(self) -> usize { if matches!(self, Self::Aes128Sha256) { 16 } else { 32 } }
    fn alg(self) -> &'static Algorithm { match self { Self::Aes128Sha256 => &AES_128_GCM, Self::Aes256Sha384 => &AES_256_GCM, Self::ChaChaSha256 => &CHACHA20_POLY1305 } }
}
enum Transcript { S256(Sha256), S384(Sha384) }
impl Transcript {
    fn new(s: Suite) -> Self { if s.sha384() { Self::S384(Sha384::new()) } else { Self::S256(Sha256::new()) } }
    fn update(&mut self, d: &[u8]) { match self { Self::S256(h) => h.update(d), Self::S384(h) => h.update(d) } }
    fn hash(&self) -> Vec<u8> { match self { Self::S256(h) => h.clone().finalize().to_vec(), Self::S384(h) => h.clone().finalize().to_vec() } }
}
fn hkdf_extract(s: Suite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    if s.sha384() { Hkdf::<Sha384>::extract(Some(salt), ikm).0.to_vec() } else { Hkdf::<Sha256>::extract(Some(salt), ikm).0.to_vec() }
}
fn hkdf_label(s: Suite, secret: &[u8], label: &[u8], ctx: &[u8], len: usize) -> Result<Vec<u8>> {
    let mut info = BytesMut::with_capacity(10 + label.len() + ctx.len());
    info.put_u16(len as u16); info.put_u8((6 + label.len()) as u8); info.put_slice(b"tls13 ");
    info.put_slice(label); info.put_u8(ctx.len() as u8); info.put_slice(ctx);
    let mut out = vec![0u8; len];
    if s.sha384() { Hkdf::<Sha384>::from_prk(secret).and_then(|h| h.expand(&info, &mut out).map_err(|_| hkdf::InvalidPrkLength)) }
    else { Hkdf::<Sha256>::from_prk(secret).and_then(|h| h.expand(&info, &mut out).map_err(|_| hkdf::InvalidPrkLength)) }
        .map_err(|_| anyhow!("TLS 1.3 HKDF-Expand-Label failed"))?;
    Ok(out)
}
fn hmac_fin(s: Suite, key: &[u8], hash: &[u8], verify: Option<&[u8]>) -> Result<Vec<u8>> {
    macro_rules! run { ($h:ty) => {{
        let mut m = <Hmac<$h> as Mac>::new_from_slice(key).map_err(|_| anyhow!("HMAC key"))?; m.update(hash);
        if let Some(exp) = verify { m.verify_slice(exp).map_err(|_| anyhow!("Server Finished mismatch"))?; Ok(Vec::new()) }
        else { Ok(m.finalize().into_bytes().to_vec()) }
    }}; }
    if s.sha384() { run!(Sha384) } else { run!(Sha256) }
}
struct Tls13Cipher { suite: Suite, secret: Vec<u8>, key: LessSafeKey, iv: [u8; 12], seq: u64 }
impl Tls13Cipher {
    fn from_secret(suite: Suite, secret: Vec<u8>) -> Result<Self> {
        let (kb, ivb) = (hkdf_label(suite, &secret, b"key", &[], suite.klen())?, hkdf_label(suite, &secret, b"iv", &[], 12)?);
        let key = LessSafeKey::new(UnboundKey::new(suite.alg(), &kb).map_err(|_| anyhow!("TLS 1.3 key"))?);
        Ok(Self { suite, secret, key, iv: ivb.try_into().unwrap(), seq: 0 })
    }
    fn key_update(&mut self) -> Result<()> {
        *self = Self::from_secret(self.suite, hkdf_label(self.suite, &self.secret, b"traffic upd", &[], self.suite.hlen())?)?; Ok(())
    }
    fn next_nonce(&mut self) -> io::Result<[u8; 12]> {
        if self.seq == u64::MAX { return Err(io_err(io::ErrorKind::InvalidData, "TLS 1.3 seq overflow")); }
        let mut n = self.iv;
        for (dst, &b) in n[4..12].iter_mut().zip(&self.seq.to_be_bytes()) { *dst ^= b; }
        self.seq += 1; Ok(n)
    }
    fn seal(&mut self, inner_type: u8, payload: &[u8], out: &mut BytesMut) -> io::Result<()> {
        let (enc_len, nonce) = (payload.len() + 17, self.next_nonce()?);
        let hdr = [0x17, 0x03, 0x03, (enc_len >> 8) as u8, enc_len as u8];
        out.reserve(5 + enc_len); out.put_slice(&hdr);
        let start = out.len(); out.put_slice(payload); out.put_u8(inner_type);
        let tag = self.key.seal_in_place_separate_tag(RingNonce::assume_unique_for_key(nonce), Aad::from(&hdr), &mut out[start..])
            .map_err(|_| io_err(io::ErrorKind::Other, "TLS 1.3 encrypt failed"))?;
        out.put_slice(tag.as_ref()); Ok(())
    }
    fn open<'a>(&mut self, hdr: [u8; 5], body: &'a mut [u8]) -> io::Result<(u8, &'a [u8])> {
        if body.len() < 17 { return Err(io_err(io::ErrorKind::InvalidData, "TLS 1.3 record too short")); }
        let nonce = self.next_nonce()?;
        let plain = self.key.open_in_place(RingNonce::assume_unique_for_key(nonce), Aad::from(&hdr), body)
            .map_err(|_| io_err(io::ErrorKind::InvalidData, "TLS 1.3 decrypt MAC failure"))?;
        let idx = plain.iter().rposition(|&b| b != 0).ok_or_else(|| io_err(io::ErrorKind::InvalidData, "TLS 1.3 missing inner type"))?;
        Ok((plain[idx], &plain[..idx]))
    }
}

// ==================== Shared Zero-Alloc TLS Record Buffers & Helpers ====================
pub(crate) const MAX_TLS_ENC_RECORD: usize = 16384 + 256;
pub(crate) const RECORD_SLAB_CAP: usize = 18 * 1024;
pub(crate) struct RecordBufs {
    pub raw_in: BytesMut, pub plain_in: BytesMut, pub write_buf: BytesMut,
    pub rx_raw: bool, pub tx_raw: bool, pub eof: bool, pub closed: bool,
}
impl RecordBufs {
    pub(crate) fn with_raw(raw_in: BytesMut, plain_in: BytesMut) -> Self {
        Self { raw_in, plain_in, write_buf: BytesMut::with_capacity(RECORD_SLAB_CAP), rx_raw: false, tx_raw: false, eof: false, closed: false }
    }
    #[inline] pub(crate) fn poll_read_preamble<S: AsyncRead + Unpin>(
        &mut self, inner: &mut S, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>,
    ) -> Option<Poll<io::Result<()>>> {
        if buf.remaining() == 0 || copy_bytes_to_read_buf(&mut self.plain_in, buf) { return Some(Poll::Ready(Ok(()))); }
        if self.rx_raw {
            return Some(if copy_bytes_to_read_buf(&mut self.raw_in, buf) { Poll::Ready(Ok(())) } else { Pin::new(inner).poll_read(cx, buf) });
        }
        self.eof.then_some(Poll::Ready(Ok(())))
    }
    #[inline] pub(crate) fn drain_tx<S: AsyncWrite + Unpin>(&mut self, inner: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_drain_tx(inner, &mut self.write_buf, cx)
    }
    #[inline] pub(crate) fn poll_record<S: AsyncRead + Unpin>(&mut self, inner: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<Option<usize>>> {
        poll_buffer_tls_record(inner, &mut self.raw_in, &mut self.eof, cx)
    }
}
pub(crate) fn poll_drain_tx<S: AsyncWrite + Unpin>(inner: &mut S, buf: &mut BytesMut, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    while !buf.is_empty() {
        match ready!(Pin::new(&mut *inner).poll_write(cx, buf))? {
            0 => return Poll::Ready(Err(io_err(io::ErrorKind::WriteZero, "TLS record write zero"))),
            n => buf.advance(n),
        }
    }
    Poll::Ready(Ok(()))
}
pub(crate) fn poll_buffer_tls_record<S: AsyncRead + Unpin>(
    inner: &mut S, raw_in: &mut BytesMut, eof: &mut bool, cx: &mut Context<'_>,
) -> Poll<io::Result<Option<usize>>> {
    loop {
        let need = if raw_in.len() < 5 { 5 } else {
            let rl = u16::from_be_bytes([raw_in[3], raw_in[4]]) as usize;
            if rl > MAX_TLS_ENC_RECORD { return Poll::Ready(Err(io_err(io::ErrorKind::InvalidData, "TLS record oversized"))); }
            if raw_in.len() >= 5 + rl { return Poll::Ready(Ok(Some(rl))); }
            5 + rl
        };
        if raw_in.capacity() < RECORD_SLAB_CAP || raw_in.len() + 4096 > raw_in.capacity() || need > raw_in.capacity() {
            raw_in.reserve(need.max(RECORD_SLAB_CAP).saturating_sub(raw_in.len()).max(4096));
        }
        if ready!(tokio_util::io::poll_read_buf(Pin::new(&mut *inner), cx, raw_in))? == 0 {
            return if raw_in.is_empty() { *eof = true; Poll::Ready(Ok(None)) }
            else { Poll::Ready(Err(io_err(io::ErrorKind::UnexpectedEof, "truncated TLS record"))) };
        }
    }
}
pub(crate) async fn read_hs_record<S: AsyncRead + Unpin>(stream: &mut S, raw_in: &mut BytesMut) -> Result<usize> {
    let mut eof = false;
    std::future::poll_fn(|cx| poll_buffer_tls_record(stream, raw_in, &mut eof, cx))
        .await?.ok_or_else(|| anyhow!("EOF reading TLS handshake record"))
}

// ==================== REALITY Handshake Parsers & Stream ====================
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
#[inline] fn hs_len(b: &[u8]) -> usize { ((b[1] as usize) << 16) | ((b[2] as usize) << 8) | (b[3] as usize) }

fn parse_server_hello(b: &[u8]) -> Result<(Suite, [u8; 32])> {
    if b.len() < 38 { bail!("truncated ServerHello"); }
    if b[2..34] == HRR_RANDOM { bail!("REALITY rejected: HelloRetryRequest (decoy fallback)"); }
    let mut pos = 35 + b[34] as usize;
    if pos + 5 > b.len() { bail!("truncated ServerHello cipher/ext"); }
    let suite = Suite::from_u16(u16::from_be_bytes([b[pos], b[pos + 1]]))?;
    let end = pos + 5 + u16::from_be_bytes([b[pos + 3], b[pos + 4]]) as usize; pos += 5;
    if end > b.len() { bail!("truncated ServerHello extensions"); }
    let (mut tls13, mut spub) = (false, None);
    while pos + 4 <= end {
        let (et, el) = (u16::from_be_bytes([b[pos], b[pos + 1]]), u16::from_be_bytes([b[pos + 2], b[pos + 3]]) as usize);
        pos += 4; if pos + el > end { bail!("truncated ServerHello ext 0x{et:04x}"); }
        let eb = &b[pos..pos + el]; pos += el;
        match et {
            0x002b if eb == [0x03, 0x04] => tls13 = true,
            0x0033 if eb.len() == 36 && eb[..4] == [0x00, 0x1d, 0x00, 0x20] => spub = Some(eb[4..36].try_into().unwrap()),
            _ => {}
        }
    }
    if !tls13 { bail!("REALITY server did not negotiate TLS 1.3"); }
    Ok((suite, spub.ok_or_else(|| anyhow!("REALITY ServerHello missing X25519 key_share"))?))
}
fn parse_leaf_cert(b: &[u8]) -> Result<&[u8]> {
    let pos = 1 + *b.first().ok_or_else(|| anyhow!("empty Certificate"))? as usize;
    if pos + 6 > b.len() { bail!("truncated Certificate list"); }
    let (ll, cl, start) = (hs_len(&b[pos - 1..]), hs_len(&b[pos + 2..]), pos + 6);
    if ll < 3 || cl == 0 || pos + 3 + ll > b.len() || start + cl > b.len() { bail!("invalid leaf cert len"); }
    Ok(&b[start..start + cl])
}
pub struct RealityTlsStream<S> { inner: S, bufs: RecordBufs, post_hs_buf: BytesMut, rx_cipher: Tls13Cipher, tx_cipher: Tls13Cipher }

impl<S: AsyncRead + AsyncWrite + Unpin> RealityTlsStream<S> {
    pub async fn connect(mut inner: S, opts: &RealityClientOptions, timeout: Duration) -> Result<Self> {
        let (raw_in, rx_cipher, tx_cipher) = tokio::time::timeout(timeout, Self::handshake(&mut inner, opts))
            .await.map_err(|_| anyhow!("REALITY TLS 1.3 handshake timeout for {}", opts.sni))??;
        Ok(Self { inner, bufs: RecordBufs::with_raw(raw_in, BytesMut::new()), post_hs_buf: BytesMut::new(), rx_cipher, tx_cipher })
    }

    async fn handshake(stream: &mut S, opts: &RealityClientOptions) -> Result<(BytesMut, Tls13Cipher, Tls13Cipher)> {
        let mut priv_c = [0u8; 32]; rand::thread_rng().fill_bytes(&mut priv_c);
        let (ch, auth_key) = build_reality_client_hello(opts, priv_c)?;
        let mut ch_rec = BytesMut::with_capacity(5 + ch.len());
        ch_rec.put_slice(&[0x16, 0x03, 0x01, (ch.len() >> 8) as u8, ch.len() as u8]); ch_rec.put_slice(&ch);
        stream.write_all(&ch_rec).await?; stream.flush().await?;
        let (mut raw_in, mut hs) = (BytesMut::with_capacity(RECORD_SLAB_CAP), BytesMut::with_capacity(4096));
        let sh_full = loop {
            if hs.len() >= 4 && hs.len() >= 4 + hs_len(&hs) { let n = 4 + hs_len(&hs); break hs.split_to(n); }
            let rlen = read_hs_record(stream, &mut raw_in).await?;
            match raw_in[0] {
                0x16 => hs.extend_from_slice(&raw_in[5..5 + rlen]), 0x14 => {}
                0x15 => bail!("TLS alert before ServerHello: {:02x?}", &raw_in[5..5 + rlen]),
                t => bail!("unexpected TLS record 0x{t:02x} awaiting ServerHello"),
            }
            raw_in.advance(5 + rlen);
        };
        if sh_full[0] != 0x02 { bail!("expected ServerHello, got 0x{:02x}", sh_full[0]); }
        let (suite, srv_pub) = parse_server_hello(&sh_full[4..])?;
        let mut tr = Transcript::new(suite); tr.update(&ch); tr.update(&sh_full);
        let (ecdh, z) = (x25519_checked(priv_c, srv_pub)?, &[0u8; 48][..suite.hlen()]);
        let eh = if suite.sha384() { Sha384::digest([]).to_vec() } else { Sha256::digest([]).to_vec() };
        let early = hkdf_extract(suite, z, z);
        let hs_sec = hkdf_extract(suite, &hkdf_label(suite, &early, b"derived", &eh, suite.hlen())?, &ecdh);
        let th_sh = tr.hash();
        let c_hs_sec = hkdf_label(suite, &hs_sec, b"c hs traffic", &th_sh, suite.hlen())?;
        let s_hs_sec = hkdf_label(suite, &hs_sec, b"s hs traffic", &th_sh, suite.hlen())?;
        let (mut s_hs, mut c_hs) = (Tls13Cipher::from_secret(suite, s_hs_sec.clone())?, Tls13Cipher::from_secret(suite, c_hs_sec.clone())?);
        hs.clear();
        let (mut got_ee, mut ed_pub, mut got_cv, mut got_sfin) = (false, None::<[u8; 32]>, false, false);
        while !got_sfin {
            while hs.len() < 4 || hs.len() < 4 + hs_len(&hs) {
                let rlen = read_hs_record(stream, &mut raw_in).await?;
                let hdr: [u8; 5] = raw_in[..5].try_into().unwrap();
                match hdr[0] {
                    0x14 => {}
                    0x17 => match s_hs.open(hdr, &mut raw_in[5..5 + rlen])? {
                        (0x16, c) => hs.extend_from_slice(c),
                        (0x15, c) => bail!("TLS alert in REALITY handshake: {c:02x?}"),
                        (it, _) => bail!("unexpected TLS 1.3 inner 0x{it:02x} in handshake"),
                    },
                    t => bail!("unexpected TLS record 0x{t:02x} in encrypted handshake"),
                }
                raw_in.advance(5 + rlen);
            }
            let n = 4 + hs_len(&hs); let msg = hs.split_to(n); let body = &msg[4..];
            match msg[0] {
                0x08 => { got_ee = true; tr.update(&msg); }
                0x0b => {
                    if !got_ee { bail!("REALITY Certificate before EncryptedExtensions"); }
                    let (pk, sig) = extract_ed25519_cert_pubkey_and_sig(parse_leaf_cert(body)?)
                        .map_err(|e| anyhow!("REALITY authentication failed (decoy fallback: {e})"))?;
                    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&auth_key).map_err(|_| anyhow!("HMAC-SHA512 key"))?;
                    mac.update(&pk);
                    if mac.verify_slice(&sig).is_err() { bail!("REALITY authentication failed: cert HMAC-SHA512 mismatch"); }
                    ed_pub = Some(pk); tr.update(&msg);
                }
                0x0f => {
                    let pk = ed_pub.ok_or_else(|| anyhow!("CertificateVerify before REALITY Certificate"))?;
                    if body.len() < 4 || u16::from_be_bytes([body[0], body[1]]) != 0x0807 || 4 + u16::from_be_bytes([body[2], body[3]]) as usize != body.len() {
                        bail!("REALITY CertificateVerify invalid Ed25519");
                    }
                    let th = tr.hash(); let mut sm = Vec::with_capacity(98 + th.len());
                    sm.extend_from_slice(&[0x20u8; 64]); sm.extend_from_slice(b"TLS 1.3, server CertificateVerify\0"); sm.extend_from_slice(&th);
                    UnparsedPublicKey::new(&ED25519, &pk).verify(&sm, &body[4..]).map_err(|_| anyhow!("REALITY CertificateVerify failed"))?;
                    got_cv = true; tr.update(&msg);
                }
                0x14 => {
                    if !got_cv { bail!("Server Finished before REALITY CertificateVerify"); }
                    hmac_fin(suite, &hkdf_label(suite, &s_hs_sec, b"finished", &[], suite.hlen())?, &tr.hash(), Some(body))?;
                    tr.update(&msg); got_sfin = true;
                }
                0x0d => bail!("REALITY handshake aborted: CertificateRequest (decoy fallback)"),
                other => bail!("unexpected TLS 1.3 handshake msg 0x{other:02x}"),
            }
        }
        let th_sfin = tr.hash();
        let master = hkdf_extract(suite, &hkdf_label(suite, &hs_sec, b"derived", &eh, suite.hlen())?, z);
        let c_ap = hkdf_label(suite, &master, b"c ap traffic", &th_sfin, suite.hlen())?;
        let s_ap = hkdf_label(suite, &master, b"s ap traffic", &th_sfin, suite.hlen())?;
        let c_fd = hmac_fin(suite, &hkdf_label(suite, &c_hs_sec, b"finished", &[], suite.hlen())?, &th_sfin, None)?;
        let mut c_fin = Vec::with_capacity(4 + c_fd.len());
        c_fin.extend_from_slice(&[0x14, 0, 0, c_fd.len() as u8]); c_fin.extend_from_slice(&c_fd);
        let mut flight = BytesMut::with_capacity(128);
        flight.put_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]); c_hs.seal(0x16, &c_fin, &mut flight)?;
        stream.write_all(&flight).await?; stream.flush().await?;
        Ok((raw_in, Tls13Cipher::from_secret(suite, s_ap)?, Tls13Cipher::from_secret(suite, c_ap)?))
    }

    pub fn switch_rx_to_raw(&mut self) { self.bufs.rx_raw = true; }
    pub fn switch_tx_to_raw(&mut self) { self.bufs.tx_raw = true; }
    pub fn is_rx_raw(&self) -> bool { self.bufs.rx_raw }
    pub fn is_tx_raw(&self) -> bool { self.bufs.tx_raw }

    fn process_post_hs(&mut self) -> io::Result<()> {
        while self.post_hs_buf.len() >= 4 && self.post_hs_buf.len() >= 4 + hs_len(&self.post_hs_buf) {
            let n = 4 + hs_len(&self.post_hs_buf); let msg = self.post_hs_buf.split_to(n);
            match msg[0] {
                0x04 => {} // NewSessionTicket
                0x18 if msg.len() == 5 && msg[4] <= 1 => {
                    self.rx_cipher.key_update().map_err(|e| io_err(io::ErrorKind::InvalidData, e))?;
                    if msg[4] == 1 && !self.bufs.tx_raw {
                        self.tx_cipher.seal(0x16, &[0x18, 0, 0, 1, 0], &mut self.bufs.write_buf)?;
                        self.tx_cipher.key_update().map_err(|e| io_err(io::ErrorKind::InvalidData, e))?;
                    }
                }
                other => return Err(io_err(io::ErrorKind::InvalidData, format!("invalid post-hs 0x{other:02x}"))),
            }
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RealityTlsStream<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(p) = this.bufs.poll_read_preamble(&mut this.inner, cx, buf) { return p; }
        loop {
            let Some(rlen) = ready!(this.bufs.poll_record(&mut this.inner, cx))? else { return Poll::Ready(Ok(())); };
            let (total, hdr) = (5 + rlen, <[u8; 5]>::try_from(&this.bufs.raw_in[..5]).unwrap());
            match hdr[0] {
                0x14 => { this.bufs.raw_in.advance(total); continue; }
                0x15 => {
                    let close = rlen >= 2 && this.bufs.raw_in[6] == 0; this.bufs.raw_in.advance(total);
                    if close { this.bufs.eof = true; return Poll::Ready(Ok(())); }
                    return Poll::Ready(Err(io_err(io::ErrorKind::InvalidData, "plaintext TLS alert")));
                }
                0x17 => {
                    let act = match this.rx_cipher.open(hdr, &mut this.bufs.raw_in[5..total])? {
                        (0x17, c) if c.is_empty() => Ok(0u8),
                        (0x17, c) => {
                            let n = c.len().min(buf.remaining()); buf.put_slice(&c[..n]);
                            if n < c.len() { this.bufs.plain_in.extend_from_slice(&c[n..]); } Ok(1u8)
                        }
                        (0x16, c) => { this.post_hs_buf.extend_from_slice(c); Ok(2u8) }
                        (0x15, c) if c.len() >= 2 && c[1] == 0 => Ok(3u8),
                        (0x15, c) => Err(io_err(io::ErrorKind::ConnectionReset, format!("TLS 1.3 alert {}", c.get(1).copied().unwrap_or(0xff)))),
                        (o, _) => Err(io_err(io::ErrorKind::InvalidData, format!("TLS 1.3 inner 0x{o:02x}"))),
                    };
                    this.bufs.raw_in.advance(total);
                    match act? {
                        0 => continue, 1 => return Poll::Ready(Ok(())),
                        2 => { this.process_post_hs()?; if !this.bufs.write_buf.is_empty() { let _ = this.bufs.drain_tx(&mut this.inner, cx)?; } }
                        _ => { this.bufs.eof = true; return Poll::Ready(Ok(())); }
                    }
                }
                o => { this.bufs.raw_in.advance(total); return Poll::Ready(Err(io_err(io::ErrorKind::InvalidData, format!("TLS 1.3 outer 0x{o:02x}")))); }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RealityTlsStream<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut(); ready!(this.bufs.drain_tx(&mut this.inner, cx))?;
        if buf.is_empty() { return Poll::Ready(Ok(0)); }
        if this.bufs.tx_raw { return Pin::new(&mut this.inner).poll_write(cx, buf); }
        let take = buf.len().min(16384);
        this.tx_cipher.seal(0x17, &buf[..take], &mut this.bufs.write_buf)?;
        let _ = this.bufs.drain_tx(&mut this.inner, cx)?;
        Poll::Ready(Ok(take))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut(); ready!(this.bufs.drain_tx(&mut this.inner, cx))?; Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut(); ready!(this.bufs.drain_tx(&mut this.inner, cx))?;
        if !this.bufs.tx_raw && !this.bufs.closed {
            this.tx_cipher.seal(0x15, &[0x01, 0x00], &mut this.bufs.write_buf)?; this.bufs.closed = true;
            ready!(this.bufs.drain_tx(&mut this.inner, cx))?;
        }
        ready!(Pin::new(&mut this.inner).poll_flush(cx))?; Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
