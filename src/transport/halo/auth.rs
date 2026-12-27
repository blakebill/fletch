use super::{
    super::{arr, rand_bytes, unix_secs, vision::xorshift64},
    telemetry::HaloTelemetry,
    wire::{
        AUTH_MODE_0RTT, AUTH_MODE_0RTT_V2, AUTH_MODE_CDN, AUTH_MODE_CDN_V2, AUTH_MODE_EKM,
        AUTH_MODE_EKM_V2, MAX_AUTH_SKEW_SECS, MAX_FRAME_PAYLOAD,
    },
};
use crate::common::{decode_base64_flex, FastMap, IdentityBuildHasher};
use anyhow::{bail, Result};
use base64::{engine::general_purpose as b64, Engine};
use parking_lot::Mutex;
use std::{
    collections::HashSet,
    sync::{atomic::Ordering::*, Arc},
    time::{Duration, Instant},
};
pub const HINT_ENCRYPTED: u8 = 0x01;
pub const HINT_LOW_LATENCY: u8 = 0x02;

pub const DGRAM_COMPACT: u8 = 0x00;
pub const DGRAM_WITH_ADDR: u8 = 0x01;

pub(super) const DECOY_INDEX_HTML: &[u8] = concat!(
    "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">",
    "<title>Welcome</title></head><body><h1>Welcome</h1>",
    "<p>Edge content service is operational.</p></body></html>"
)
.as_bytes();
pub(super) const DECOY_404_HTML: &[u8] = concat!(
    "<!DOCTYPE html><html><head><title>404 Not Found</title></head>",
    "<body><center><h1>404 Not Found</h1></center>",
    "<hr><center>nginx</center></body></html>"
)
.as_bytes();

pub fn derive_master_key(secret: &str) -> [u8; 32] {
    let trimmed = secret.trim();
    let decoded = decode_base64_flex(trimmed).ok().filter(|v| v.len() == 32);
    let ikm: &[u8] = decoded.as_deref().unwrap_or(trimmed.as_bytes());
    blake3::derive_key("halo-v1 master key 2026", ikm)
}

pub fn derive_0rtt_bind_key(sni_or_authority: &str) -> [u8; 32] {
    let host = crate::transport::tls::normalize_tls_sni(sni_or_authority).to_ascii_lowercase();
    blake3::derive_key("halo-v1 0rtt sni bind 2026", host.as_bytes())
}

pub fn derive_key_hint(master_key: &[u8; 32]) -> [u8; 8] {
    let h = blake3::keyed_hash(master_key, b"halo-v2 key hint");
    arr(&h.as_bytes()[..8])
}

#[derive(Debug, Clone)]
pub struct HaloProfile {
    pub default_path: Arc<str>,
    pub buckets: [u16; 4],
    pub morph_budget: usize,
    pub rot_max_age: Duration,
    pub rot_max_bytes: u64,
}

impl HaloProfile {
    pub fn from_master_key(master_key: &[u8; 32]) -> Self {
        const PREFIXES: [&str; 8] = [
            "/api/v1/sync",
            "/api/v2/events",
            "/cdn-cgi/rum",
            "/_next/data/chunk",
            "/v1/telemetry",
            "/assets/bundle",
            "/rpc/v1/stream",
            "/media/segment",
        ];
        let seed = *blake3::keyed_hash(master_key, b"halo-v1 polymorphic profile").as_bytes();
        let default_path: Arc<str> = format!(
            "{}/{}",
            PREFIXES[(seed[0] as usize) & 7],
            hex::encode(&seed[1..5])
        )
        .into();
        let b0 = 160 + (u16::from_le_bytes([seed[8], seed[9]]) % 96);
        let b1 = 528 + (u16::from_le_bytes([seed[10], seed[11]]) % 224);
        let b2 = 1280 + (u16::from_le_bytes([seed[12], seed[13]]) % 512);
        let b3 = 3584 + (u16::from_le_bytes([seed[14], seed[15]]) % 1280);
        Self {
            default_path,
            buckets: [b0, b1, b2, b3],
            morph_budget: (12 + ((seed[16] as usize) % 9)) * 1024,
            rot_max_age: Duration::from_secs(600 + (seed[17] as u64) * 4),
            rot_max_bytes: (512 + (seed[18] as u64) * 2) * 1024 * 1024,
        }
    }

    #[inline]
    pub fn bucket_pad_len(&self, raw_len: usize, prng: &mut u64) -> usize {
        let base = raw_len.saturating_add(2);
        let max_pad = MAX_FRAME_PAYLOAD.saturating_sub(base);
        if max_pad == 0 {
            return 0;
        }
        for &b in &self.buckets[..3] {
            if (b as usize) >= base {
                return ((b as usize) - base).min(max_pad);
            }
        }
        ((xorshift64(prng) as usize) & 31).min(max_pad)
    }
}

#[inline]
fn build_auth_msg(mode: u8, bind_ekm: &[u8; 32], ts_be: &[u8; 8], nonce: &[u8; 8]) -> [u8; 61] {
    let mut msg = [0u8; 61];
    msg[..12].copy_from_slice(b"halo-v1-auth");
    msg[12] = mode;
    msg[13..45].copy_from_slice(bind_ekm);
    msg[45..53].copy_from_slice(ts_be);
    msg[53..61].copy_from_slice(nonce);
    msg
}

#[inline]
fn build_auth_msg_v2(
    mode: u8,
    key_hint: &[u8; 8],
    bind_ekm: &[u8; 32],
    ts_be: &[u8; 8],
    nonce: &[u8; 8],
) -> [u8; 69] {
    let mut msg = [0u8; 69];
    msg[..12].copy_from_slice(b"halo-v2-auth");
    msg[12] = mode;
    msg[13..21].copy_from_slice(key_hint);
    msg[21..53].copy_from_slice(bind_ekm);
    msg[53..61].copy_from_slice(ts_be);
    msg[61..69].copy_from_slice(nonce);
    msg
}

#[inline]
fn pack_auth_token_raw(
    mode: u8,
    master_key: &[u8; 32],
    bind_key: &[u8; 32],
    ts_secs: u64,
    nonce: [u8; 8],
) -> [u8; 49] {
    let ts_be = ts_secs.to_be_bytes();
    let msg = build_auth_msg(mode, bind_key, &ts_be, &nonce);
    let mac = blake3::keyed_hash(master_key, &msg);
    let mut raw = [0u8; 49];
    raw[0] = mode;
    raw[1..9].copy_from_slice(&ts_be);
    raw[9..17].copy_from_slice(&nonce);
    raw[17..49].copy_from_slice(mac.as_bytes());
    raw
}

#[inline]
fn pack_auth_token_v2_raw(
    mode: u8,
    master_key: &[u8; 32],
    bind_key: &[u8; 32],
    ts_secs: u64,
    nonce: [u8; 8],
) -> [u8; 57] {
    let key_hint = derive_key_hint(master_key);
    let ts_be = ts_secs.to_be_bytes();
    let msg = build_auth_msg_v2(mode, &key_hint, bind_key, &ts_be, &nonce);
    let mac = blake3::keyed_hash(master_key, &msg);
    let mut raw = [0u8; 57];
    raw[0] = mode;
    raw[1..9].copy_from_slice(&key_hint);
    raw[9..17].copy_from_slice(&ts_be);
    raw[17..25].copy_from_slice(&nonce);
    raw[25..57].copy_from_slice(mac.as_bytes());
    raw
}

#[inline]
fn encode_auth_token_raw(
    master_key: &[u8; 32],
    conn_ekm: &[u8; 32],
    cdn_mode: bool,
    ts_secs: u64,
    nonce: [u8; 8],
) -> [u8; 49] {
    let (mode, bind_ekm) = if cdn_mode {
        (AUTH_MODE_CDN, &[0u8; 32])
    } else {
        (AUTH_MODE_EKM, conn_ekm)
    };
    pack_auth_token_raw(mode, master_key, bind_ekm, ts_secs, nonce)
}

#[inline]
fn encode_auth_token_v2_raw(
    master_key: &[u8; 32],
    conn_ekm: &[u8; 32],
    cdn_mode: bool,
    ts_secs: u64,
    nonce: [u8; 8],
) -> [u8; 57] {
    let (mode, bind_ekm) = if cdn_mode {
        (AUTH_MODE_CDN_V2, &[0u8; 32])
    } else {
        (AUTH_MODE_EKM_V2, conn_ekm)
    };
    pack_auth_token_v2_raw(mode, master_key, bind_ekm, ts_secs, nonce)
}

pub fn encode_auth_token_at(
    master_key: &[u8; 32],
    conn_ekm: &[u8; 32],
    cdn_mode: bool,
    ts_secs: u64,
    nonce: [u8; 8],
) -> String {
    b64::URL_SAFE_NO_PAD.encode(encode_auth_token_raw(
        master_key, conn_ekm, cdn_mode, ts_secs, nonce,
    ))
}

pub fn encode_auth_token_v2_at(
    master_key: &[u8; 32],
    conn_ekm: &[u8; 32],
    cdn_mode: bool,
    ts_secs: u64,
    nonce: [u8; 8],
) -> String {
    b64::URL_SAFE_NO_PAD.encode(encode_auth_token_v2_raw(
        master_key, conn_ekm, cdn_mode, ts_secs, nonce,
    ))
}

pub fn encode_0rtt_auth_token_at(
    master_key: &[u8; 32],
    sni_bind: &[u8; 32],
    ts_secs: u64,
    nonce: [u8; 8],
) -> String {
    b64::URL_SAFE_NO_PAD.encode(pack_auth_token_raw(
        AUTH_MODE_0RTT,
        master_key,
        sni_bind,
        ts_secs,
        nonce,
    ))
}

pub fn encode_0rtt_auth_token_v2_at(
    master_key: &[u8; 32],
    sni_bind: &[u8; 32],
    ts_secs: u64,
    nonce: [u8; 8],
) -> String {
    b64::URL_SAFE_NO_PAD.encode(pack_auth_token_v2_raw(
        AUTH_MODE_0RTT_V2,
        master_key,
        sni_bind,
        ts_secs,
        nonce,
    ))
}

pub fn encode_0rtt_auth_token(master_key: &[u8; 32], sni_bind: &[u8; 32]) -> String {
    let mut nonce = [0u8; 8];
    rand_bytes(&mut nonce);
    encode_0rtt_auth_token_at(master_key, sni_bind, unix_secs(), nonce)
}

pub fn encode_0rtt_auth_token_v2(master_key: &[u8; 32], sni_bind: &[u8; 32]) -> String {
    let mut nonce = [0u8; 8];
    rand_bytes(&mut nonce);
    encode_0rtt_auth_token_v2_at(master_key, sni_bind, unix_secs(), nonce)
}

pub fn encode_bearer_token_stack(
    master_key: &[u8; 32],
    conn_ekm: &[u8; 32],
    cdn_mode: bool,
) -> [u8; 73] {
    let mut nonce = [0u8; 8];
    rand_bytes(&mut nonce);
    let raw = encode_auth_token_raw(master_key, conn_ekm, cdn_mode, unix_secs(), nonce);
    let mut out = [0u8; 73];
    out[..7].copy_from_slice(b"Bearer ");
    let n = b64::URL_SAFE_NO_PAD
        .encode_slice(raw, &mut out[7..])
        .expect("49B base64url == 66B");
    debug_assert_eq!(n, 66);
    out
}

pub fn encode_bearer_token_v2_stack(
    master_key: &[u8; 32],
    conn_ekm: &[u8; 32],
    cdn_mode: bool,
) -> [u8; 83] {
    let mut nonce = [0u8; 8];
    rand_bytes(&mut nonce);
    let raw = encode_auth_token_v2_raw(master_key, conn_ekm, cdn_mode, unix_secs(), nonce);
    let mut out = [0u8; 83];
    out[..7].copy_from_slice(b"Bearer ");
    let n = b64::URL_SAFE_NO_PAD
        .encode_slice(raw, &mut out[7..])
        .expect("57B base64url == 76B");
    debug_assert_eq!(n, 76);
    out
}

pub fn encode_auth_token(master_key: &[u8; 32], conn_ekm: &[u8; 32], cdn_mode: bool) -> String {
    let mut nonce = [0u8; 8];
    rand_bytes(&mut nonce);
    encode_auth_token_at(master_key, conn_ekm, cdn_mode, unix_secs(), nonce)
}

pub fn encode_auth_token_v2(master_key: &[u8; 32], conn_ekm: &[u8; 32], cdn_mode: bool) -> String {
    let mut nonce = [0u8; 8];
    rand_bytes(&mut nonce);
    encode_auth_token_v2_at(master_key, conn_ekm, cdn_mode, unix_secs(), nonce)
}

pub fn extract_bearer_or_cookie_token<'a>(
    auth_hdr: Option<&'a str>,
    cookie_hdr: Option<&'a str>,
) -> Option<&'a str> {
    if let Some(a) = auth_hdr.map(str::trim) {
        if a.len() > 7 && a[..7].eq_ignore_ascii_case("bearer ") {
            let t = a[7..].trim();
            if !t.is_empty() {
                return Some(t);
            }
        }
    }
    cookie_hdr.and_then(|c| {
        c.split(';')
            .filter_map(|p| p.trim().strip_prefix("__Host-s="))
            .map(str::trim)
            .find(|t| !t.is_empty())
    })
}

pub fn extract_h2_token(headers: &http::HeaderMap) -> Option<&str> {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(tok) = extract_bearer_or_cookie_token(Some(auth), None) {
            return Some(tok);
        }
    }
    for val in headers.get_all("cookie") {
        if let Ok(s) = val.to_str() {
            if let Some(tok) = extract_bearer_or_cookie_token(None, Some(s)) {
                return Some(tok);
            }
        }
    }
    None
}

pub const REPLAY_SHARDS: usize = 16;
pub const REPLAY_BUCKET_SECS: u64 = MAX_AUTH_SKEW_SECS * 2 + 16;
pub const REPLAY_SHARD_CAP: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplayCheck {
    Fresh,
    Duplicate,
    CapacityFull,
}

struct ReplayShard {
    epoch: u64,
    curr: HashSet<u128, IdentityBuildHasher>,
    prev: HashSet<u128, IdentityBuildHasher>,
}

impl ReplayShard {
    fn new(epoch: u64) -> Self {
        Self {
            epoch,
            curr: HashSet::with_capacity_and_hasher(256, IdentityBuildHasher),
            prev: HashSet::with_hasher(IdentityBuildHasher),
        }
    }

    fn check_and_insert(&mut self, now_secs: u64, tag: u128) -> ReplayCheck {
        let now_epoch = now_secs / REPLAY_BUCKET_SECS;
        if now_epoch > self.epoch {
            if now_epoch == self.epoch + 1 {
                self.prev.clear();
                std::mem::swap(&mut self.prev, &mut self.curr);
            } else {
                self.prev.clear();
                self.curr.clear();
            }
            self.epoch = now_epoch;
        }
        if self.curr.contains(&tag) || self.prev.contains(&tag) {
            return ReplayCheck::Duplicate;
        }
        if self.curr.len() >= REPLAY_SHARD_CAP {
            return ReplayCheck::CapacityFull;
        }
        self.curr.insert(tag);
        ReplayCheck::Fresh
    }
}

enum AuthBindPolicy<'a> {
    Http {
        conn_ekm: &'a [u8; 32],
        allow_cdn: bool,
    },
    Quic {
        conn_ekm: Option<&'a [u8; 32]>,
        sni_bind: &'a [u8; 32],
    },
}

pub struct HaloServerAuth {
    users: Vec<(String, [u8; 32], HaloProfile)>,
    hint_index: FastMap<[u8; 8], Vec<usize>>,
    dummy_key: [u8; 32],
    allow_cdn: bool,
    replay: [Mutex<ReplayShard>; REPLAY_SHARDS],
}

impl HaloServerAuth {
    pub fn new(raw_users: Vec<(String, String)>, allow_cdn: bool) -> Result<Self> {
        if raw_users.is_empty() {
            bail!("HALO server requires at least one user password");
        }
        let mut hint_index: FastMap<[u8; 8], Vec<usize>> = FastMap::default();
        hint_index.reserve(raw_users.len());
        let users = raw_users
            .into_iter()
            .enumerate()
            .map(|(idx, (name, pw))| {
                let k = derive_master_key(&pw);
                let hint = derive_key_hint(&k);
                hint_index.entry(hint).or_default().push(idx);
                let p = HaloProfile::from_master_key(&k);
                (name, k, p)
            })
            .collect();
        let mut dummy_key = [0u8; 32];
        rand_bytes(&mut dummy_key);
        let init_epoch = unix_secs() / REPLAY_BUCKET_SECS;
        let replay = std::array::from_fn(|_| Mutex::new(ReplayShard::new(init_epoch)));
        Ok(Self {
            users,
            hint_index,
            dummy_key,
            allow_cdn,
            replay,
        })
    }

    #[doc(hidden)]
    pub fn register_hint_alias_for_test(&mut self, hint: [u8; 8], user_idx: usize, front: bool) {
        if user_idx < self.users.len() {
            let bucket = self.hint_index.entry(hint).or_default();
            if front {
                bucket.insert(0, user_idx);
            } else {
                bucket.push(user_idx);
            }
        }
    }

    pub fn replay_occupancy(&self) -> (usize, usize) {
        let (mut total, mut max_shard) = (0usize, 0usize);
        for shard in &self.replay {
            let g = shard.lock();
            let n = g.curr.len() + g.prev.len();
            total += n;
            max_shard = max_shard.max(g.curr.len());
        }
        (total, max_shard)
    }

    pub fn verify_with_mode(
        &self,
        token: &str,
        conn_ekm: &[u8; 32],
    ) -> Option<(String, HaloProfile, u8)> {
        self.verify_at(token, conn_ekm, unix_secs())
    }

    pub fn verify_with_mode_cached(
        &self,
        token: &str,
        conn_ekm: &[u8; 32],
        cached_user_idx: Option<usize>,
    ) -> Option<(String, HaloProfile, u8, usize)> {
        self.verify_at_cached(token, conn_ekm, unix_secs(), cached_user_idx)
    }

    pub fn verify_at(
        &self,
        token: &str,
        conn_ekm: &[u8; 32],
        now: u64,
    ) -> Option<(String, HaloProfile, u8)> {
        self.verify_at_cached(token, conn_ekm, now, None)
            .map(|(u, p, m, _)| (u, p, m))
    }

    pub fn verify_at_cached(
        &self,
        token: &str,
        conn_ekm: &[u8; 32],
        now: u64,
        cached_user_idx: Option<usize>,
    ) -> Option<(String, HaloProfile, u8, usize)> {
        self.verify_timed(
            token,
            AuthBindPolicy::Http {
                conn_ekm,
                allow_cdn: self.allow_cdn,
            },
            now,
            cached_user_idx,
        )
    }

    pub fn verify_quic_token(
        &self,
        token: &str,
        conn_ekm: Option<&[u8; 32]>,
        sni_bind: &[u8; 32],
    ) -> Option<(String, HaloProfile, u8)> {
        self.verify_quic_token_at(token, conn_ekm, sni_bind, unix_secs())
    }

    pub fn verify_quic_token_at(
        &self,
        token: &str,
        conn_ekm: Option<&[u8; 32]>,
        sni_bind: &[u8; 32],
        now: u64,
    ) -> Option<(String, HaloProfile, u8)> {
        self.verify_timed(
            token,
            AuthBindPolicy::Quic { conn_ekm, sni_bind },
            now,
            None,
        )
        .map(|(u, p, m, _)| (u, p, m))
    }

    fn verify_timed(
        &self,
        token: &str,
        policy: AuthBindPolicy<'_>,
        now: u64,
        cached_user_idx: Option<usize>,
    ) -> Option<(String, HaloProfile, u8, usize)> {
        let t0 = Instant::now();
        let tel = HaloTelemetry::global();
        tel.auth_active_tasks.fetch_add(1, Relaxed);
        let res = self.verify_inner(token, policy, now, cached_user_idx, tel);
        tel.auth_active_tasks.fetch_sub(1, Relaxed);
        tel.auth_hist.record_us(t0.elapsed().as_micros() as u64);
        res
    }

    fn verify_inner(
        &self,
        token: &str,
        policy: AuthBindPolicy<'_>,
        now: u64,
        cached_user_idx: Option<usize>,
        tel: &HaloTelemetry,
    ) -> Option<(String, HaloProfile, u8, usize)> {
        let trimmed = token.trim().trim_end_matches('=');
        let is_v2 = match trimmed.len() {
            66 => false,
            76 => true,
            _ => {
                tel.auth_fail_malformed.fetch_add(1, Relaxed);
                return None;
            }
        };
        let mut raw = [0u8; 60];
        let Ok(n) = b64::URL_SAFE_NO_PAD.decode_slice(trimmed, &mut raw) else {
            tel.auth_fail_malformed.fetch_add(1, Relaxed);
            return None;
        };
        let expected_len = if is_v2 { 57 } else { 49 };
        if n != expected_len {
            tel.auth_fail_malformed.fetch_add(1, Relaxed);
            return None;
        }
        let mode = raw[0];
        let allow_cached_fast_path = matches!(
            (&policy, mode),
            (
                AuthBindPolicy::Http {
                    allow_cdn: false,
                    ..
                },
                AUTH_MODE_EKM | AUTH_MODE_EKM_V2
            )
        );
        let bind_key: &[u8; 32] = match (is_v2, policy, mode) {
            (false, AuthBindPolicy::Http { conn_ekm, .. }, AUTH_MODE_EKM)
            | (true, AuthBindPolicy::Http { conn_ekm, .. }, AUTH_MODE_EKM_V2) => conn_ekm,
            (
                false,
                AuthBindPolicy::Http {
                    allow_cdn: true, ..
                },
                AUTH_MODE_CDN,
            )
            | (
                true,
                AuthBindPolicy::Http {
                    allow_cdn: true, ..
                },
                AUTH_MODE_CDN_V2,
            ) => &[0u8; 32],
            (
                false,
                AuthBindPolicy::Quic {
                    conn_ekm: Some(ekm),
                    ..
                },
                AUTH_MODE_EKM,
            )
            | (
                true,
                AuthBindPolicy::Quic {
                    conn_ekm: Some(ekm),
                    ..
                },
                AUTH_MODE_EKM_V2,
            ) => ekm,
            (false, AuthBindPolicy::Quic { sni_bind, .. }, AUTH_MODE_0RTT)
            | (true, AuthBindPolicy::Quic { sni_bind, .. }, AUTH_MODE_0RTT_V2) => sni_bind,
            _ => {
                tel.auth_fail_malformed.fetch_add(1, Relaxed);
                return None;
            }
        };

        let (ts_be, got_mac, matched_idx) = if is_v2 {
            let key_hint: [u8; 8] = arr(&raw[1..9]);
            let ts_be: [u8; 8] = arr(&raw[9..17]);
            let nonce: [u8; 8] = arr(&raw[17..25]);
            let got_mac = blake3::Hash::from_bytes(arr(&raw[25..57]));
            let msg = build_auth_msg_v2(mode, &key_hint, bind_key, &ts_be, &nonce);

            let mut matched_idx: Option<usize> = None;
            if allow_cached_fast_path {
                if let Some(c_idx) = cached_user_idx {
                    if let Some((_, key, _)) = self.users.get(c_idx) {
                        if blake3::keyed_hash(key, &msg) == got_mac {
                            matched_idx = Some(c_idx);
                        }
                    }
                }
            }
            if matched_idx.is_none() {
                if let Some(bucket) = self.hint_index.get(&key_hint) {
                    for &idx in bucket {
                        if blake3::keyed_hash(&self.users[idx].1, &msg) == got_mac {
                            matched_idx = Some(idx);
                        }
                    }
                } else {
                    std::hint::black_box(blake3::keyed_hash(&self.dummy_key, &msg) == got_mac);
                }
            }
            (ts_be, got_mac, matched_idx)
        } else {
            let ts_be: [u8; 8] = arr(&raw[1..9]);
            let nonce: [u8; 8] = arr(&raw[9..17]);
            let got_mac = blake3::Hash::from_bytes(arr(&raw[17..49]));
            let msg = build_auth_msg(mode, bind_key, &ts_be, &nonce);

            let mut matched_idx: Option<usize> = None;
            if allow_cached_fast_path {
                if let Some(c_idx) = cached_user_idx {
                    if let Some((_, key, _)) = self.users.get(c_idx) {
                        if blake3::keyed_hash(key, &msg) == got_mac {
                            matched_idx = Some(c_idx);
                        }
                    }
                }
            }
            if matched_idx.is_none() {
                for (idx, (_, key, _)) in self.users.iter().enumerate() {
                    if blake3::keyed_hash(key, &msg) == got_mac {
                        matched_idx = Some(idx);
                    }
                }
            }
            (ts_be, got_mac, matched_idx)
        };

        let Some(idx) = matched_idx else {
            tel.auth_fail_mac.fetch_add(1, Relaxed);
            return None;
        };
        if now.abs_diff(u64::from_be_bytes(ts_be)) > MAX_AUTH_SKEW_SECS {
            tel.auth_fail_skew.fetch_add(1, Relaxed);
            return None;
        }
        let tag = u128::from_ne_bytes(arr(&got_mac.as_bytes()[..16]));
        match self.replay[(tag as usize) & (REPLAY_SHARDS - 1)]
            .lock()
            .check_and_insert(now, tag)
        {
            ReplayCheck::Fresh => {}
            ReplayCheck::Duplicate => {
                tel.auth_fail_replay.fetch_add(1, Relaxed);
                return None;
            }
            ReplayCheck::CapacityFull => {
                tel.auth_fail_cap.fetch_add(1, Relaxed);
                return None;
            }
        }
        match mode {
            AUTH_MODE_EKM | AUTH_MODE_EKM_V2 => {
                tel.auth_ok_ekm.fetch_add(1, Relaxed);
            }
            AUTH_MODE_CDN | AUTH_MODE_CDN_V2 => {
                tel.auth_ok_cdn.fetch_add(1, Relaxed);
            }
            _ => {}
        }
        let (name, _, prof) = &self.users[idx];
        Some((name.clone(), prof.clone(), mode, idx))
    }
}
