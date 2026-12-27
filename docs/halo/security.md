# Halo v1 Security Analysis & Threat Model

## 1. Threat Model

Halo v1 is designed against an adversary situated on the network path between client and server who can:
- **Passively observe** packet sizes, inter-arrival timing, SNI/ALPN, and flow durations (DPI / traffic classification).
- **Actively probe** the server endpoint using arbitrary HTTP/1.1, HTTP/2, HTTP/3, TLS, or malformed TCP/UDP packets.
- **Replay or relay** captured tokens across distinct TLS/QUIC connections or across time.
- **Attempt resource exhaustion (DoS)** via concurrent TLS/QUIC handshakes, upstream decoy flooding, replay-cache memory pressure, or fragmented UDP floods.

Out of scope for Halo v1 itself:
- Endpoint compromise (compromised client/server host or stolen `master_key`).
- Traffic analysis against a global adversary correlating entry and exit timestamps at both ends simultaneously (full mixnet anonymity is not a goal).

## 2. Cryptographic & Protocol Defenses

### 2.1 Transport Confidentiality & Backend Policy
- Outer TLS 1.3 and QUIC v1 encryption strictly use `rustls` pinned to the **`ring`** cryptographic backend (never `aws-lc-rs`).
- Inner TLS 1.3 `RawSplice` (`network: tcp`) only engages after verifying inner TLS 1.3 (`supported_versions = 0x0304`), ensuring payload confidentiality and integrity remain protected by inner TLS 1.3 AEAD.

### 2.2 Channel Binding (EKM) vs CDN Mode Tradeoff
- **Default `AUTH_MODE_EKM` (`0x01`) / `AUTH_MODE_EKM_V2` (`0x11`)**: Binds the BLAKE3 authentication MAC to the 32-byte TLS/QUIC Exported Keying Material (`EXPORTER-halo-v1` / `halo-v1`). A token captured from connection `A` **cannot** be replayed on connection `B`, even within the same second.
- **Optional `AUTH_MODE_CDN` (`0x02`) / `AUTH_MODE_CDN_V2` (`0x12`)**: Disabled by default (`allow_cdn = false`). Enabled **only** when the operator explicitly configures `flow: halo-cdn` to pass through TLS-terminating CDNs/reverse proxies.
  - **Security Tradeoff**: Because CDN edges terminate TLS, EKM cannot be shared end-to-end (`bind_ekm = [0u8; 32]`). Protection against replay relies on the `+/-120 s` timestamp window, the 16-shard rolling replay cache, and TLS confidentiality between client-CDN and CDN-origin. Additionally, because v2 tokens carry a deterministic 8-byte per-key `key_hint`, a TLS-terminating CDN can observe the static `key_hint` across requests from the same user (passive network observers still cannot see `key_hint`, as tokens travel strictly inside outer TLS 1.3 or QUIC encryption). Operators **SHOULD** prefer direct EKM mode whenever a CDN is not strictly required.

### 2.3 Timing-Oracle, H2 Caching & Replay Defense
- **O(1) Key-Hint Index & Dummy-Hash Timing Defense (v2)**:
  - For v2 tokens, `HaloServerAuth` looks up the 8-byte `key_hint` in an O(1) `FastMap<[u8; 8], Vec<usize>>` bucket and evaluates `blake3::keyed_hash` across **every** candidate in that bucket without early exit, comparing via `blake3::Hash::eq` (constant-time equality).
  - On a `key_hint` miss, the server executes one dummy `blake3::keyed_hash` against a random per-instance `dummy_key` before incrementing `auth_fail_mac` and returning `None`, keeping miss timing uniform with single-candidate hits.
  - For uncached legacy v1 tokens, `HaloServerAuth` continues to evaluate the BLAKE3 MAC across **every** configured user without early exit.
- **Direct HTTP/2 EKM Connection Caching**:
  - When `allow_cdn = false`, a direct HTTP/2 connection caches the matched user index after an `AUTH_MODE_EKM` / `AUTH_MODE_EKM_V2` stream succeeds and checks that single key first on subsequent streams (still enforcing full MAC, `+/-120 s` skew, and replay checks on every stream).
  - When `allow_cdn = true`, single-user connection caching is **strictly disabled** so a CDN reverse proxy multiplexing multiple users over one backend HTTP/2 connection cannot cause cross-user identity confusion.
- **Fail-Closed Sharded Replay Cache**:
  - `16` independent mutex shards x `8,192` entries per `256 s` epoch = `131,072` tracked tokens per active epoch (`+ 131,072` in `prev`).
  - If a shard fills (`curr.len() >= 8,192`), further authentications mapping to that shard are rejected fail-closed (`auth_fail_cap`) and `/halo/health` reports `status: "degraded"` when occupancy reaches `>= 90%` or `auth_fail_cap > 0`.

### 2.4 Active-Probe & DoS Mitigation
- **Uniform Decoy Surface**: Invalid/missing tokens receive realistic HTTP decoy responses (`200 OK` on `/` or `404 Not Found` on other paths, or proxied from `fallback`) with identical status/headers whether the failure was malformed token, bad MAC, clock skew, or replay.
- **Bounded Handshake Admission**: `MAX_CONCURRENT_HS = 512` (`hs_sem`) limits concurrent unauthenticated TLS/H2/HTTP1 handshakes (`hs_overload_rejects`).
- **Bounded Upstream Decoy Fetches**: `MAX_CONCURRENT_DECOY_FETCH = 16` (`decoy_sem`) prevents an active prober from using the Halo server to amplify load against the upstream `fallback` web server.
- **Strict Frame & Memory Caps**: `MAX_FRAME_PAYLOAD = 16 KiB`, `MAX_CONCURRENT_STREAMS = 256` on H2, `64` fragmented packets / `5 s` TTL in `FragAssembler`, and `4 MiB` byte budget on `HaloQuicUdpRelay`.

### 2.5 Traffic Morphing Boundaries
- Per-user `HaloProfile` derives randomized URL path, 4 length buckets (`160..4863 B`), morph byte budget (`12..20 KiB`), and connection rotation thresholds (`10..27 min`, `512..1022 MiB`).
- **Honest Limitation**: Morphing pads only the initial handshake/bootstrap frames (`<= 4` frames / `<= 20 KiB`) to mask initial protocol signatures without sacrificing bulk throughput. Long-lived bulk transfers still reflect natural application volume and timing patterns.

### 2.6 Controller API Security & Redaction
- All `/halo/*` endpoints are read-only (`GET`) and mounted behind `auth_middleware` (constant-time SHA-256 Bearer/query secret check when `secret` is set; strict localhost `Host` / `Origin` checks when empty) with `Cache-Control: no-store`.
- Pool inspection (`HaloPoolInspect`) deliberately omits server hostnames, IP addresses, user passwords, and raw tokens; automated tests assert zero password or IP leakage across all six `/halo/*` endpoints.
