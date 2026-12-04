use crate::config::SnifferConfig;
use aes::{cipher::{BlockEncrypt, KeyInit}, Aes128};
use aes_gcm::{aead::AeadInPlace, Aes128Gcm, Nonce};
use hkdf::Hkdf;
use ipnet::IpNet;
use sha2::Sha256;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct PortRange { pub start: u16, pub end: u16 }
impl PortRange {
    pub fn parse_list(specs: &[String]) -> Vec<Self> {
        let mut out = Vec::new();
        for p in specs.iter().flat_map(|s| s.split([',', '/'])).map(str::trim).filter(|p| !p.is_empty()) {
            if let Some((a, b)) = p.split_once('-') {
                if let (Ok(s), Ok(e)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                    out.push(Self { start: s.min(e), end: s.max(e) });
                }
            } else if let Ok(v) = p.parse::<u16>() { out.push(Self { start: v, end: v }); }
        }
        out
    }
    pub fn contains(&self, port: u16) -> bool { port >= self.start && port <= self.end }
}

struct ProtoRule { ports: Vec<PortRange>, ovr: bool }
impl ProtoRule {
    fn new(ovr: bool) -> Self { Self { ports: Vec::new(), ovr } }
    fn matches(&self, port: u16) -> bool { self.ports.iter().any(|r| r.contains(port)) }
}

pub struct Sniffer {
    pub enabled: bool, pub force_dns_mapping: bool,
    pub parse_pure_ip: bool, pub override_destination: bool,
    http: ProtoRule, tls: ProtoRule, quic: ProtoRule,
    skip_domains: Vec<String>, skip_dst_cidrs: Vec<IpNet>,
}
impl Sniffer {
    pub fn from_config(cfg: &SnifferConfig) -> Self {
        let ov = cfg.override_destination;
        let (mut http, mut tls, mut quic) = (ProtoRule::new(ov), ProtoRule::new(ov), ProtoRule::new(ov));
        for (k, v) in &cfg.sniff {
            let slot = match k.trim().to_ascii_uppercase().as_str() {
                "HTTP" => &mut http, "TLS" => &mut tls, "QUIC" => &mut quic, _ => continue,
            };
            slot.ports = PortRange::parse_list(&v.ports);
            if let Some(o) = v.override_destination { slot.ovr = o; }
        }
        Self {
            enabled: cfg.enable, force_dns_mapping: cfg.force_dns_mapping,
            parse_pure_ip: cfg.parse_pure_ip, override_destination: ov, http, tls, quic,
            skip_domains: cfg.skip_domain.iter().map(|s| s.trim().to_ascii_lowercase()).collect(),
            skip_dst_cidrs: cfg.skip_dst_address.iter().filter_map(|s| s.trim().parse().ok()).collect(),
        }
    }
    pub fn should_skip_ip(&self, ip: IpAddr) -> bool { self.skip_dst_cidrs.iter().any(|c| c.contains(&ip)) }
    pub fn should_skip_domain(&self, domain: &str) -> bool {
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        !d.is_empty() && self.skip_domains.iter().any(|p| crate::dns::fakeip::wildcard_domain_match(p, &d))
    }
    pub fn should_sniff_tcp_port(&self, port: u16) -> bool {
        self.enabled && (self.tls.matches(port) || self.http.matches(port))
    }
    pub fn should_sniff_quic_port(&self, port: u16) -> bool { self.enabled && self.quic.matches(port) }
    fn accept(&self, rule: &ProtoRule, host: Option<String>) -> Option<(String, bool)> {
        host.filter(|h| !self.should_skip_domain(h)).map(|h| (h, rule.ovr))
    }
    pub fn sniff_tcp(&self, port: u16, data: &[u8]) -> Option<(String, bool)> {
        if !self.enabled || data.is_empty() { return None; }
        let run = |r: &ProtoRule, f: fn(&[u8]) -> Option<String>| {
            r.matches(port).then(|| self.accept(r, f(data))).flatten()
        };
        run(&self.tls, sniff_tls_sni).or_else(|| run(&self.http, sniff_http_host))
    }
    pub fn sniff_quic(&self, port: u16, data: &[u8]) -> Option<(String, bool)> {
        self.should_sniff_quic_port(port).then(|| self.accept(&self.quic, sniff_quic_sni(data))).flatten()
    }
}

struct Cur<'a>(&'a [u8]);
impl<'a> Cur<'a> {
    fn u8(&mut self) -> Option<u8> { let (&b, r) = self.0.split_first()?; self.0 = r; Some(b) }
    fn u16(&mut self) -> Option<u16> { let b = self.take(2)?; Some(u16::from_be_bytes([b[0], b[1]])) }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (h, t) = self.0.split_at_checked(n)?; self.0 = t; Some(h)
    }
    fn skip(&mut self, n: usize) -> Option<()> { self.take(n).map(|_| ()) }
    fn varint(&mut self) -> Option<u64> {
        let b0 = self.u8()?;
        let r = self.take((1usize << (b0 >> 6)) - 1)?;
        Some(r.iter().fold((b0 & 0x3f) as u64, |v, &b| (v << 8) | b as u64))
    }
    fn varint_usize(&mut self) -> Option<usize> { usize::try_from(self.varint()?).ok() }
}

pub fn sniff_http_host(data: &[u8]) -> Option<String> {
    const METHODS: &[&[u8]] = &[
        b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ",
    ];
    if !METHODS.iter().any(|m| data.starts_with(m)) { return None; }
    let (mut rem, mut first) = (data, true);
    while let Some(nl) = rem.iter().position(|&b| b == b'\n') {
        let line = rem[..nl].strip_suffix(b"\r").unwrap_or(&rem[..nl]);
        rem = &rem[nl + 1..];
        if first { first = false; continue; }
        if line.is_empty() { break; }
        let Some((k, v)) = std::str::from_utf8(line).ok().and_then(|s| s.trim().split_once(':')) else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("host") { continue; }
        let raw = v.trim();
        if raw.starts_with('[') { return None; }
        let host = raw.split(':').next().unwrap_or("").trim().trim_end_matches('.');
        if !host.is_empty()
            && !host.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            && host.parse::<IpAddr>().is_err()
        { return Some(host.to_ascii_lowercase()); }
    }
    None
}

pub fn sniff_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 5 || data[0] != 0x16 || data[1] != 0x03 { return None; }
    let first_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let first_end = data.len().min(5 + first_len);
    let first_payload = &data[5..first_end];
    if let Some(sni) = sniff_tls_handshake_sni(first_payload) { return Some(sni); }
    if first_end < 5 + first_len || first_end + 5 > data.len() { return None; }
    const MAX: usize = 16 * 1024;
    let mut assembled = Vec::with_capacity(first_payload.len().min(MAX) + 512);
    assembled.extend_from_slice(first_payload);
    let mut pos = first_end;
    while pos + 5 <= data.len() && assembled.len() < MAX && data[pos] == 0x16 && data[pos + 1] == 0x03 {
        let rec_len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
        pos += 5;
        let avail = (data.len() - pos).min(rec_len);
        assembled.extend_from_slice(&data[pos..pos + avail.min(MAX - assembled.len())]);
        pos += avail;
        if avail < rec_len { break; }
    }
    sniff_tls_handshake_sni(&assembled)
}

pub fn sniff_tls_handshake_sni(handshake: &[u8]) -> Option<String> {
    let mut c = Cur(handshake);
    if c.u8()? != 0x01 { return None; }
    let lb = c.take(3)?;
    let hs_len = ((lb[0] as usize) << 16) | ((lb[1] as usize) << 8) | (lb[2] as usize);
    let mut body = Cur(&c.0[..c.0.len().min(hs_len)]);
    body.skip(34)?;
    let n = body.u8()? as usize; body.skip(n)?;
    let n = body.u16()? as usize; body.skip(n)?;
    let n = body.u8()? as usize; body.skip(n)?;
    let ext_total = body.u16()? as usize;
    let mut exts = Cur(&body.0[..body.0.len().min(ext_total)]);
    while let (Some(ty), Some(len)) = (exts.u16(), exts.u16().map(usize::from)) {
        let Some(data) = exts.take(len) else { break };
        if ty != 0x0000 || data.len() < 5 { continue; }
        let mut ec = Cur(data);
        let list_len = ec.u16()? as usize;
        let mut list = Cur(&ec.0[..ec.0.len().min(list_len)]);
        while let (Some(nt), Some(nl)) = (list.u8(), list.u16().map(usize::from)) {
            let Some(name) = list.take(nl) else { break };
            if nt != 0x00 { continue; }
            if let Some(clean) = std::str::from_utf8(name).ok().map(|s| s.trim().trim_end_matches('.')) {
                if !clean.is_empty() && clean.parse::<IpAddr>().is_err() {
                    return Some(clean.to_ascii_lowercase());
                }
            }
        }
    }
    None
}
fn hkdf_expand_label(prk: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) -> Option<()> {
    let mut info = [0u8; 32];
    info[..2].copy_from_slice(&(out.len() as u16).to_be_bytes());
    info[2] = (6 + label.len()) as u8;
    info[3..9].copy_from_slice(b"tls13 ");
    info[9..9 + label.len()].copy_from_slice(label);
    prk.expand(&info[..10 + label.len()], out).ok()
}
pub fn sniff_quic_sni(packet: &[u8]) -> Option<String> {
    if packet.len() < 16 { return None; }
    let mut c = Cur(packet);
    let first = c.u8()?;
    if (first & 0xC0) != 0xC0 { return None; }
    const V1: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
        0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    const V2: [u8; 20] = [
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
        0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
    ];
    let (salt, is_v2) = match u32::from_be_bytes(c.take(4)?.try_into().ok()?) {
        1 => (&V1, false), 0x6b33_43cf => (&V2, true), _ => return None,
    };
    if ((first & 0x30) >> 4) != u8::from(is_v2) { return None; }
    let n = c.u8()? as usize; let dcid = c.take(n)?;
    let n = c.u8()? as usize; c.skip(n)?;
    let n = c.varint_usize()?; c.skip(n)?;
    let payload_len = c.varint_usize()?;
    let pn_off = packet.len() - c.0.len();
    let pkt_end = pn_off.checked_add(payload_len).map_or(packet.len(), |e| packet.len().min(e));
    if pn_off.checked_add(20).map_or(true, |e| e > pkt_end) { return None; }
    let mut secret = [0u8; 32];
    hkdf_expand_label(&Hkdf::<Sha256>::new(Some(salt), dcid), b"client in", &mut secret)?;
    let shk = Hkdf::<Sha256>::from_prk(&secret).ok()?;
    let (mut key, mut iv, mut hp) = ([0u8; 16], [0u8; 12], [0u8; 16]);
    let lbls: [&[u8]; 3] = if is_v2 { [b"quicv2 key", b"quicv2 iv", b"quicv2 hp"] }
        else { [b"quic key", b"quic iv", b"quic hp"] };
    for (l, dst) in lbls.into_iter().zip([&mut key[..], &mut iv[..], &mut hp[..]]) {
        hkdf_expand_label(&shk, l, dst)?;
    }
    let sample_off = pn_off + 4;
    if sample_off + 16 > pkt_end { return None; }
    let mut mask = aes::Block::from_slice(&packet[sample_off..sample_off + 16]).clone();
    Aes128::new_from_slice(&hp).ok()?.encrypt_block(&mut mask);
    let unmasked_first = first ^ (mask[0] & 0x0f);
    let pn_len = ((unmasked_first & 0x03) as usize) + 1;
    if pn_off + pn_len + 16 > pkt_end { return None; }
    let mut aad = packet[..pn_off + pn_len].to_vec();
    aad[0] = unmasked_first;
    let mut pn = 0u64;
    for i in 0..pn_len { aad[pn_off + i] ^= mask[1 + i]; pn = (pn << 8) | (aad[pn_off + i] as u64); }
    for (dst, &b) in iv[4..].iter_mut().zip(&pn.to_be_bytes()) { *dst ^= b; }
    let mut ct = packet[pn_off + pn_len..pkt_end].to_vec();
    Aes128Gcm::new_from_slice(&key).ok()?.decrypt_in_place(Nonce::from_slice(&iv), &aad, &mut ct).ok()?;
    let (mut frags, mut fc) = (Vec::<(usize, &[u8])>::new(), Cur(&ct));
    while let Some(ft) = fc.varint() {
        match ft {
            0x00 | 0x01 => continue,
            0x02 | 0x03 => {
                let (Some(_), Some(_), Some(rc), Some(_)) =
                    (fc.varint(), fc.varint(), fc.varint(), fc.varint()) else { break };
                let ok = (0..rc.min(4096)).all(|_| fc.varint().is_some() && fc.varint().is_some())
                    && (ft != 0x03 || (0..3).all(|_| fc.varint().is_some()));
                if !ok { break; }
            }
            0x06 => {
                let (Some(off), Some(len)) = (fc.varint_usize(), fc.varint_usize()) else { break };
                let Some(frag) = fc.take(len) else { break };
                frags.push((off, frag));
            }
            _ => break,
        }
    }
    if frags.is_empty() { return None; }
    if frags.len() == 1 && frags[0].0 == 0 { return sniff_tls_handshake_sni(frags[0].1); }
    frags.sort_by_key(|(off, _)| *off);
    let mut assembled = Vec::new();
    for (off, data) in frags {
        if off > assembled.len() { break; }
        let ov = assembled.len() - off;
        if ov < data.len() { assembled.extend_from_slice(&data[ov..]); }
    }
    sniff_tls_handshake_sni(&assembled)
}
