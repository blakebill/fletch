# Halo v1 Authentication, Profile Derivation & Replay Defense

## 1. Master Key Derivation

Each user secret `S` (trimmed of leading/trailing ASCII whitespace) is normalized into Input Keying Material (`IKM`):

1. Attempt Base64 decoding in order: `URL_SAFE_NO_PAD`, `URL_SAFE`, `STANDARD_NO_PAD`, `STANDARD`.
2. If any decoder succeeds and yields **exactly 32 bytes**, use those 32 raw bytes as `IKM`.
3. Otherwise, use the UTF-8 bytes of trimmed `S` directly as `IKM`.

The 32-byte `master_key` is derived with BLAKE3's domain-separated key derivation mode:

```text
master_key = BLAKE3::derive_key(context = "halo-v1 master key 2026", ikm = IKM)
```

## 2. Deterministic Polymorphic Profile (`HaloProfile`)

From `master_key`, both client and server deterministically derive per-user cover traffic and connection rotation parameters without extra round trips:

```text
seed = BLAKE3::keyed_hash(key = master_key, data = "halo-v1 polymorphic profile")
```

| Field | Derivation Formula | Range |
| --- | --- | --- |
| `default_path` | `PREFIXES[seed[0] & 7] + "/" + hex(seed[1..5])` | 8 realistic web API prefixes + 8 hex chars |
| `buckets[0]` | `160 + (u16_le(seed[8..10]) % 96)` | `160..255 B` |
| `buckets[1]` | `528 + (u16_le(seed[10..12]) % 224)` | `528..751 B` |
| `buckets[2]` | `1280 + (u16_le(seed[12..14]) % 512)` | `1280..1791 B` |
| `buckets[3]` | `3584 + (u16_le(seed[14..16]) % 1280)` | `3584..4863 B` |
| `morph_budget` | `(12 + (seed[16] % 9)) * 1024` | `12 KiB .. 20 KiB` |
| `rot_max_age` | `600 + seed[17] * 4` seconds | `600 .. 1620 s` (`10..27 min`) |
| `rot_max_bytes` | `(512 + seed[18] * 2) * 1 MiB` | `512 .. 1022 MiB` |

`PREFIXES` table (`0..7`):
`/api/v1/sync`, `/api/v2/events`, `/cdn-cgi/rum`, `/_next/data/chunk`, `/v1/telemetry`, `/assets/bundle`, `/rpc/v1/stream`, `/media/segment`.

## 3. Authentication Token Wire Format

Every Halo request/stream carries a 49-byte binary token encoded with **URL-safe Base64 without padding** (`66` ASCII characters):

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     mode (1)  |              timestamp_be (8 bytes)           |
+-+-+-+-+-+-+-+-+                                               +
|                                                               |
+               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|               |                 nonce (8 bytes)               |
+-+-+-+-+-+-+-+-+                                               +
|                                                               |
+               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|               |                                               |
+-+-+-+-+-+-+-+-+               mac (32 bytes)                  +
|                     BLAKE3 keyed hash                         |
+                                                               +
|                         (bytes 17..49)                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **`mode`** (1 byte):
  - `0x01` (`AUTH_MODE_EKM`): Binds the token to the outer TLS 1.3 or QUIC connection's 32-byte Exported Keying Material (`label = "EXPORTER-halo-v1"`, `context = "halo-v1"`).
  - `0x02` (`AUTH_MODE_CDN`): Uses `[0u8; 32]` as `bind_ekm` so reverse proxies/CDNs that terminate TLS can forward HTTP/2 requests to the origin Halo server. **MUST** only be accepted when server explicitly configures `flow: halo-cdn` (`allow_cdn = true`).
- **`timestamp_be`** (8 bytes): Big-endian Unix epoch seconds (UTC).
- **`nonce`** (8 bytes): Cryptographically random per-stream nonce (`OsRng`).
- **`mac`** (32 bytes):
  ```text
  mac = BLAKE3::keyed_hash(
      key  = master_key,
      data = "halo-v1-auth" || mode || bind_ekm[32] || timestamp_be[8] || nonce[8]
  )
  ```

### Token Transport Headers
Servers extract the token using `extract_bearer_or_cookie_token`:
1. `Authorization: Bearer <token>` (case-insensitive scheme `bearer `, preferred).
2. `Cookie: ...; __Host-s=<token>; ...` (fallback for environments stripping `Authorization`).

## 4. Server Verification Algorithm

Given `(token, conn_ekm, now_secs)`:
1. Strip whitespace and optional trailing `=`; reject (`auth_fail_malformed`) if length != `66` or Base64 decode != `49` bytes.
2. Inspect `mode`:
   - `0x01`: `bind_ekm = conn_ekm`.
   - `0x02` if `allow_cdn`: `bind_ekm = [0u8; 32]`.
   - Otherwise reject (`auth_fail_malformed`).
3. **Constant-Time Multi-User Scan**: Iterate through **every** configured user key, compute expected BLAKE3 MAC, and compare via `blake3::Hash::eq` (constant-time). Do **not** short-circuit on the first match. If no user matched, increment `auth_fail_mac` and reject.
4. **Clock Skew Check**: Reject (`auth_fail_skew`) if `|now_secs - ts| > MAX_AUTH_SKEW_SECS` (`120` seconds).
5. **Sharded Replay Cache Check**:
   - Compute 128-bit replay tag from `mac[0..16]`.
   - Select shard `(tag as usize) & (REPLAY_SHARDS - 1)` where `REPLAY_SHARDS = 16`.
   - Compute `now_epoch = now_secs / REPLAY_BUCKET_SECS`, where `REPLAY_BUCKET_SECS = 256` (`MAX_AUTH_SKEW_SECS * 2 + 16`).
   - If `now_epoch == shard.epoch + 1`: clear `prev`, swap `prev <-> curr`, set `epoch = now_epoch`.
   - If `now_epoch >= shard.epoch + 2`: clear both `prev` and `curr`, set `epoch = now_epoch`.
   - If `tag` exists in `curr` or `prev`: increment `auth_fail_replay` and reject.
   - If `curr.len() >= REPLAY_SHARD_CAP` (`8,192`): increment `auth_fail_cap` and reject **fail-closed** (never silently evict valid replay history).
   - Otherwise insert `tag` into `curr`, increment `auth_ok_ekm` or `auth_ok_cdn`, and return `(username, profile, mode)`.

## 5. Multi-User Scaling & Credential Rotation

### Scaling Profile (`v0.17.1` Measured)
Because user authentication evaluates one BLAKE3 keyed hash per configured credential (57-byte input):

| Configured Users | Measured `verify_at` Latency | Throughput |
| --- | --- | --- |
| 1 | `319.4 ns` | `3,130,870 ops/s` |
| 16 | `1,942.0 ns` | `514,933 ops/s` |
| 128 | `14,137.7 ns` | `70,733 ops/s` |
| 1,024 | `111,349.0 ns` (`0.11 ms`) | `8,981 ops/s` |

### Zero-Downtime Credential Rotation Procedure
Because `HaloServerAuth` allows multiple `(username, password)` entries sharing the same logical username:
1. **Stage 1 (Dual-Active)**: Add the new password alongside the old password in `listeners[].users` and trigger `PUT /configs` (or file reload). Both old and new tokens authenticate under the same user identity.
2. **Stage 2 (Client Cutover)**: Roll out the new password to clients.
3. **Stage 3 (Revoke Old)**: Remove the old password entry and reload configuration. Old tokens are immediately rejected with `auth_fail_mac` while existing active streams remain uninterrupted.
