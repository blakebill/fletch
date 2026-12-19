# Halo v1 Deterministic Test Vectors

Every test vector below is verified byte-for-byte in Rust by `halo_m1_to_m7_state_auth_qos_smart_api_and_1000x_reload` (`fletch/tests/server_listeners.rs`). Third-party implementations of `halo-v1` **MUST** reproduce these exact outputs.

## 1. Master Key & Polymorphic Profile

- **Input Secret (UTF-8)**: `halo-v1-rfc-test-vector-secret-2026`
- **KDF Context**: `halo-v1 master key 2026`
- **Derived `master_key` (32 bytes, hex)**:
  ```text
  4071711ba44dcb2c46d22432973a6b10598bcb6f0b2f0c0831d5daefb27e886b
  ```
- **Derived `HaloProfile::from_master_key(&master_key)`**:
  - `default_path`: `/assets/bundle/5633c59d`
  - `buckets`: `[201, 701, 1384, 3836]`
  - `morph_budget`: `18432` bytes (`18 KiB`)
  - `rot_max_age`: `1064` seconds
  - `rot_max_bytes`: `683671552` bytes (`652 MiB`)

## 2. Authentication Tokens (`encode_auth_token_at`)

Common inputs:
- **`conn_ekm` (32 bytes, hex)**:
  ```text
  101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
  ```
- **`ts_secs` (UTC)**: `1760000000` (`0x0000000068e77800`)

### 2.1 EKM Mode (`AUTH_MODE_EKM = 0x01`)
- **`nonce` (8 bytes, hex)**: `0102030405060708`
- **Encoded Token (66 chars, URL-safe Base64 no-pad)**:
  ```text
  AQAAAABo53gAAQIDBAUGBwg9-oErHvNeSAEo1PpxcZ9PrPY2bF9voQjVcP7gJEDWHg
  ```
- **Verification**:
  - `verify_at(token, conn_ekm, 1760000000)` -> `Some(("rfc-user", profile, 0x01))`
  - `verify_at(token, conn_ekm, 1760000120)` -> valid (`+120 s` inclusive skew boundary)
  - `verify_at(token, conn_ekm, 1760000121)` -> `None` (`auth_fail_skew`)
  - `verify_at(token, different_ekm, 1760000000)` -> `None` (`auth_fail_mac`)
  - Immediate duplicate call -> `None` (`auth_fail_replay`)

### 2.2 CDN Mode (`AUTH_MODE_CDN = 0x02`)
- **`nonce` (8 bytes, hex)**: `1122334455667788`
- **Encoded Token (66 chars, URL-safe Base64 no-pad)**:
  ```text
  AgAAAABo53gAESIzRFVmd4gZ3ewp3eRQrpstiyfqbGg6jyceXMGaiwPs_o_T7T_Iig
  ```
- **Verification**:
  - Accepted with any `conn_ekm` when `allow_cdn == true`; rejected (`auth_fail_malformed`) when `allow_cdn == false`.

## 3. Padded Data Frame (`encode_padded_frame`)

- **Inputs**: `flags = 0x00` (+ `FLAG_PADDED = 0x01`), `frame_type = FRAME_DATA (0x02)`, `stream_id = 7`, `payload = b"hello-halo"` (10 bytes), `pad_len = 6`
- **Wire Bytes (26 bytes, hex)**:
  ```text
  0102001200000007000668656c6c6f2d68616c6f000000000000
  ```
  - Header: `01` (`FLAG_PADDED`) | `02` (`FRAME_DATA`) | `0012` (`payload_len = 18`) | `00000007` (`sid = 7`)
  - Body: `0006` (`pad_len = 6`) | `68656c6c6f2d68616c6f` (`"hello-halo"`) | `000000000000` (`6` zero bytes)

## 4. QUIC UDP Datagram (`encode_halo_quic_dgrams`)

Target address: `192.0.2.10:5353` (`ATYP=0x01`, IP `c000020a`, port `14e9`).

### 4.1 Full Address (`DGRAM_WITH_ADDR = 0x01`)
- **Inputs**: `assoc_id = 42` (`0x002a`), `pkt_id = 100` (`0x0064`), `payload = b"halo-udp-vec"`, `max_dgram = 1200`
- **Wire Bytes (26 bytes, hex)**:
  ```text
  01002a0064000101c000020a14e968616c6f2d7564702d766563
  ```

### 4.2 Compact Address (`DGRAM_COMPACT = 0x00`)
- **Inputs**: `assoc_id = 42`, `pkt_id = 101` (`0x0065`), `addr = None`, `payload = b"halo-udp-cmp"`, `max_dgram = 1200`
- **Wire Bytes (19 bytes, hex)**:
  ```text
  00002a0065000168616c6f2d7564702d636d70
  ```

### 4.3 Fragmentation Boundary
- **Inputs**: `300`-byte `0x5a` payload, `addr = Some(192.0.2.10:5353)`, `max_dgram = 256`
- **Result**: Splits into `2` fragments (`frag_cnt = 2`, `frag_id = 0` carrying `242` payload bytes and `frag_id = 1` carrying `58` payload bytes).

## 5. Stream-UDP Frames (`encode_halo_stream_udp`)

### 5.1 Full Address (`flags = 0x00`)
- **Inputs**: `assoc_id = 9`, `addr = Some(192.0.2.10:5353)`, `payload = b"stream-udp-1"`
- **Wire Bytes (27 bytes, hex)**:
  ```text
  000700130000000901c000020a14e973747265616d2d7564702d31
  ```

### 5.2 Compact Address (`flags = FLAG_UDP_COMPACT = 0x08`)
- **Inputs**: `assoc_id = 9`, `addr = None`, `payload = b"stream-udp-2"`
- **Wire Bytes (20 bytes, hex)**:
  ```text
  0807000c0000000973747265616d2d7564702d32
  ```
