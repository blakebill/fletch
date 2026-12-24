use {
    crate::{
        common::{wildcard_domain_match, HostLower},
        config::SnifferConfig,
    },
    ipnet::IpNet,
    ring::{
        aead::{
            quic::{HeaderProtectionKey, AES_128 as QUIC_AES_128},
            Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM,
        },
        hkdf::{KeyType, Prk, Salt, HKDF_SHA256},
    },
    std::net::IpAddr,
};

#[derive(Debug, Clone)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}
impl PortRange {
    pub fn parse_list(specs: &[String]) -> Vec<Self> {
        specs
            .iter()
            .flat_map(|s| s.split([',', '/']))
            .map(str::trim)
            .filter_map(|p| {
                if let Some((a, b)) = p.split_once('-') {
                    let (s, e) = (a.trim().parse::<u16>().ok()?, b.trim().parse::<u16>().ok()?);
                    Some(Self {
                        start: s.min(e),
                        end: s.max(e),
                    })
                } else {
                    let v = p.parse::<u16>().ok()?;
                    Some(Self { start: v, end: v })
                }
            })
            .collect()
    }
    pub fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

type Rule = (Vec<PortRange>, bool);
fn rule_hit(r: &Rule, p: u16) -> bool {
    r.0.iter().any(|x| x.contains(p))
}

pub struct Sniffer {
    pub enabled: bool,
    pub force_dns_mapping: bool,
    pub parse_pure_ip: bool,
    pub override_destination: bool,
    http: Rule,
    tls: Rule,
    quic: Rule,
    skip_domains: Vec<String>,
    skip_dst_cidrs: Vec<IpNet>,
}
impl Sniffer {
    pub fn from_config(cfg: &SnifferConfig) -> Self {
        let ov = cfg.override_destination;
        let (mut http, mut tls, mut quic) = ((Vec::new(), ov), (Vec::new(), ov), (Vec::new(), ov));
        for (k, v) in &cfg.sniff {
            let s = match k.trim().to_ascii_uppercase().as_str() {
                "HTTP" => &mut http,
                "TLS" => &mut tls,
                "QUIC" => &mut quic,
                _ => continue,
            };
            s.0 = PortRange::parse_list(&v.ports);
            if let Some(o) = v.override_destination {
                s.1 = o;
            }
        }
        Self {
            enabled: cfg.enable,
            force_dns_mapping: cfg.force_dns_mapping,
            parse_pure_ip: cfg.parse_pure_ip,
            override_destination: ov,
            http,
            tls,
            quic,
            skip_domains: cfg
                .skip_domain
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .collect(),
            skip_dst_cidrs: cfg
                .skip_dst_address
                .iter()
                .filter_map(|s| s.trim().parse().ok())
                .collect(),
        }
    }
    pub fn should_skip_ip(&self, ip: IpAddr) -> bool {
        self.skip_dst_cidrs.iter().any(|c| c.contains(&ip))
    }
    pub fn should_skip_domain(&self, domain: &str) -> bool {
        let d = HostLower::from_raw(domain);
        let s = d.as_str();
        !s.is_empty()
            && self
                .skip_domains
                .iter()
                .any(|p| wildcard_domain_match(p, s))
    }
    pub fn should_sniff_tcp_port(&self, p: u16) -> bool {
        self.enabled && (rule_hit(&self.tls, p) || rule_hit(&self.http, p))
    }
    pub fn should_sniff_quic_port(&self, p: u16) -> bool {
        self.enabled && rule_hit(&self.quic, p)
    }
    fn accept(&self, r: &Rule, h: Option<String>) -> Option<(String, bool)> {
        h.filter(|x| !self.should_skip_domain(x)).map(|x| (x, r.1))
    }
    pub fn sniff_tcp(&self, p: u16, d: &[u8]) -> Option<(String, bool)> {
        if !self.enabled || d.is_empty() {
            return None;
        }
        let run = |r: &Rule, f: fn(&[u8]) -> Option<String>| {
            rule_hit(r, p).then(|| self.accept(r, f(d))).flatten()
        };
        run(&self.tls, sniff_tls_sni).or_else(|| run(&self.http, sniff_http_host))
    }
    pub fn sniff_quic(&self, p: u16, d: &[u8]) -> Option<(String, bool)> {
        self.should_sniff_quic_port(p)
            .then(|| self.accept(&self.quic, sniff_quic_sni(d)))
            .flatten()
    }
}

struct Cur<'a>(&'a [u8]);
impl<'a> Cur<'a> {
    fn u8(&mut self) -> Option<u8> {
        let (&b, r) = self.0.split_first()?;
        self.0 = r;
        Some(b)
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (h, t) = self.0.split_at_checked(n)?;
        self.0 = t;
        Some(h)
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }
    fn varint(&mut self) -> Option<u64> {
        let b0 = self.u8()?;
        let r = self.take((1usize << (b0 >> 6)) - 1)?;
        Some(
            r.iter()
                .fold((b0 & 0x3f) as u64, |v, &b| (v << 8) | b as u64),
        )
    }
    fn varint_usize(&mut self) -> Option<usize> {
        usize::try_from(self.varint()?).ok()
    }
}

fn clean_host(raw: &str) -> Option<String> {
    let h = raw.trim_end_matches('.');
    let ok = !h.is_empty()
        && !h
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b"/\\?#@:".contains(&b));
    (ok && h.parse::<IpAddr>().is_err()).then(|| h.to_ascii_lowercase())
}

pub fn sniff_http_host(data: &[u8]) -> Option<String> {
    const M: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
    ];
    if !M.iter().any(|m| data.starts_with(m)) {
        return None;
    }
    let (mut rem, mut first) = (data, true);
    while let Some(nl) = rem.iter().position(|&b| b == b'\n') {
        let line = rem[..nl].strip_suffix(b"\r").unwrap_or(&rem[..nl]);
        rem = &rem[nl + 1..];
        if first {
            first = false;
            continue;
        }
        if line.is_empty() {
            break;
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            continue;
        }
        let Some((k, v)) = std::str::from_utf8(line)
            .ok()
            .and_then(|s| s.split_once(':'))
        else {
            continue;
        };
        if !k.eq_ignore_ascii_case("host") {
            continue;
        }
        let raw = v.trim();
        if raw.starts_with('[') {
            return None;
        }
        return match raw.split_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => clean_host(h),
            Some(_) => None,
            None => clean_host(raw),
        };
    }
    None
}

pub fn sniff_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 5 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rlen = u16::from_be_bytes([data[3], data[4]]) as usize;
    let end = data.len().min(5 + rlen);
    if let Some(sni) = sniff_tls_handshake_sni(&data[5..end]) {
        return Some(sni);
    }
    if end < 5 + rlen || end + 5 > data.len() {
        return None;
    }
    let (mut buf, mut pos) = (data[5..end].to_vec(), end);
    while pos + 5 <= data.len() && buf.len() < 16384 && data[pos] == 0x16 && data[pos + 1] == 0x03 {
        let rl = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
        pos += 5;
        let av = (data.len() - pos).min(rl);
        buf.extend_from_slice(&data[pos..pos + av.min(16384 - buf.len())]);
        pos += av;
        if av < rl {
            break;
        }
    }
    sniff_tls_handshake_sni(&buf)
}

pub fn sniff_tls_handshake_sni(handshake: &[u8]) -> Option<String> {
    let mut c = Cur(handshake);
    if c.u8()? != 0x01 {
        return None;
    }
    let lb = c.take(3)?;
    let hs_len = ((lb[0] as usize) << 16) | ((lb[1] as usize) << 8) | lb[2] as usize;
    let mut body = Cur(&c.0[..c.0.len().min(hs_len)]);
    body.skip(34)?;
    let n = body.u8()? as usize;
    body.skip(n)?;
    let n = body.u16()? as usize;
    body.skip(n)?;
    let n = body.u8()? as usize;
    body.skip(n)?;
    let el = body.u16()? as usize;
    let mut exts = Cur(&body.0[..body.0.len().min(el)]);
    while let (Some(ty), Some(len)) = (exts.u16(), exts.u16().map(usize::from)) {
        let Some(d) = exts.take(len) else { break };
        if ty != 0 || d.len() < 5 {
            continue;
        }
        let mut ec = Cur(d);
        let ll = ec.u16()? as usize;
        let mut list = Cur(&ec.0[..ec.0.len().min(ll)]);
        while let (Some(nt), Some(nl)) = (list.u8(), list.u16().map(usize::from)) {
            let Some(name) = list.take(nl) else { break };
            if nt == 0 {
                if let Some(h) = std::str::from_utf8(name).ok().and_then(clean_host) {
                    return Some(h);
                }
            }
        }
    }
    None
}

struct HkdfLen(usize);
impl KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_label(prk: &Prk, label: &[u8], out: &mut [u8]) -> Option<()> {
    let hdr = [
        (out.len() >> 8) as u8,
        out.len() as u8,
        (6 + label.len()) as u8,
    ];
    prk.expand(
        &[hdr.as_slice(), b"tls13 ", label, &[0u8]],
        HkdfLen(out.len()),
    )
    .ok()?
    .fill(out)
    .ok()
}

fn decrypt_quic(
    pkt: &[u8],
    pn_off: usize,
    dcid: &[u8],
    salt: &[u8; 20],
    v2: bool,
) -> Option<Vec<u8>> {
    if pn_off.checked_add(20)? > pkt.len() {
        return None;
    }
    let init_prk = Salt::new(HKDF_SHA256, salt).extract(dcid);
    let mut sec = [0u8; 32];
    hkdf_label(&init_prk, b"client in", &mut sec)?;
    let shk = Prk::new_less_safe(HKDF_SHA256, &sec);
    let (mut key, mut iv, mut hp) = ([0u8; 16], [0u8; 12], [0u8; 16]);
    let lbls: [&[u8]; 3] = if v2 {
        [b"quicv2 key", b"quicv2 iv", b"quicv2 hp"]
    } else {
        [b"quic key", b"quic iv", b"quic hp"]
    };
    for (l, dst) in lbls
        .into_iter()
        .zip([&mut key[..], &mut iv[..], &mut hp[..]])
    {
        hkdf_label(&shk, l, dst)?;
    }
    let hpk = HeaderProtectionKey::new(&QUIC_AES_128, &hp).ok()?;
    let mask = hpk.new_mask(&pkt[pn_off + 4..pn_off + 20]).ok()?;
    let first = pkt[0] ^ (mask[0] & 0x0f);
    let pn_len = ((first & 0x03) as usize) + 1;
    if pn_off + pn_len + 16 > pkt.len() {
        return None;
    }
    let (mut aad, mut pn) = (pkt[..pn_off + pn_len].to_vec(), 0u64);
    aad[0] = first;
    for i in 0..pn_len {
        aad[pn_off + i] ^= mask[1 + i];
        pn = (pn << 8) | aad[pn_off + i] as u64;
    }
    for (d, &b) in iv[4..].iter_mut().zip(&pn.to_be_bytes()) {
        *d ^= b;
    }
    let mut ct = pkt[pn_off + pn_len..].to_vec();
    let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).ok()?);
    let pt = aead
        .open_in_place(Nonce::assume_unique_for_key(iv), Aad::from(&aad), &mut ct)
        .ok()?;
    let pt_len = pt.len();
    ct.truncate(pt_len);
    Some(ct)
}

fn parse_quic_pkt(rem: &mut &[u8], frags: &mut Vec<(usize, Vec<u8>)>) -> Option<()> {
    const V1: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    const V2: [u8; 20] = [
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
        0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
    ];
    if rem.len() < 16 {
        return None;
    }
    let mut c = Cur(rem);
    let first = c.u8()?;
    if (first & 0xC0) != 0xC0 {
        return None;
    }
    let (salt, v2) = match u32::from_be_bytes(c.take(4)?.try_into().unwrap()) {
        1 => (&V1, false),
        0x6b33_43cf => (&V2, true),
        _ => return None,
    };
    let ptype = (first & 0x30) >> 4;
    let dlen = c.u8()? as usize;
    let dcid = c.take(dlen)?;
    let slen = c.u8()? as usize;
    c.skip(slen)?;
    if ptype == if v2 { 0 } else { 3 } {
        return None;
    }
    let is_init = ptype == u8::from(v2);
    if is_init {
        let tl = c.varint_usize()?;
        c.skip(tl)?;
    }
    let (plen, pn_off) = (c.varint_usize()?, rem.len() - c.0.len());
    let end = pn_off.checked_add(plen).filter(|&e| e <= rem.len())?;
    let pkt = &rem[..end];
    *rem = &rem[end..];
    if !is_init {
        return Some(());
    }
    if let Some(ct) = decrypt_quic(pkt, pn_off, dcid, salt, v2) {
        let mut fc = Cur(&ct);
        while let Some(ft) = fc.varint() {
            match ft {
                0x00 | 0x01 => continue,
                0x02 | 0x03 => {
                    let (Some(_), Some(_), Some(rc), Some(_)) =
                        (fc.varint(), fc.varint(), fc.varint(), fc.varint())
                    else {
                        break;
                    };
                    if !(0..rc.min(4096) * 2 + if ft == 3 { 3 } else { 0 })
                        .all(|_| fc.varint().is_some())
                    {
                        break;
                    }
                }
                0x06 => {
                    let (Some(off), Some(len)) = (fc.varint_usize(), fc.varint_usize()) else {
                        break;
                    };
                    let Some(frag) = fc.take(len) else { break };
                    frags.push((off, frag.to_vec()));
                }
                _ => break,
            }
        }
    }
    Some(())
}

pub fn sniff_quic_sni(mut packet: &[u8]) -> Option<String> {
    let mut frags = Vec::new();
    while parse_quic_pkt(&mut packet, &mut frags).is_some() {}
    if frags.is_empty() {
        return None;
    }
    if frags.len() == 1 && frags[0].0 == 0 {
        return sniff_tls_handshake_sni(&frags[0].1);
    }
    frags.sort_by_key(|(off, _)| *off);
    let mut buf = Vec::new();
    for (off, data) in frags {
        if off > buf.len() {
            break;
        }
        let ov = buf.len() - off;
        if ov < data.len() {
            buf.extend_from_slice(&data[ov..]);
        }
    }
    sniff_tls_handshake_sni(&buf)
}
