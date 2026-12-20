# Halo v1 Wire Format

All multi-byte integers in Halo v1 are encoded in **big-endian** (network byte order) unless explicitly noted.

## 1. Framed Mode Header (`8` Bytes)

In `Framed` mode, every message consists of an 8-byte header followed by `payload_len` bytes:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   flags (1)   | frame_type(1) |        payload_len (2)        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         stream_id (4)                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    payload (payload_len bytes)                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- `FRAME_HDR_LEN = 8`
- `MAX_FRAME_PAYLOAD = 16,384` bytes (`16 KiB`). Any frame with `payload_len > 16,384` **MUST** terminate the stream with `InvalidData`.

## 2. Frame Types

| Value | Constant | Direction | Payload Layout |
| --- | --- | --- | --- |
| `0x01` | `FRAME_OPEN_TCP` | Client -> Server | `[hint_flags:1][TargetAddr (SOCKS5)][initial_data...]` (may be padded) |
| `0x02` | `FRAME_DATA` | Bidirectional | Raw application bytes (may be padded) |
| `0x03` | `FRAME_FIN` | Bidirectional | Empty (`0` unpadded bytes). Half-close signal. |
| `0x04` | *(unassigned)* | — | Removed in `0.19.0`; receivers **MUST** reject `0x04` as `InvalidData`. |
| `0x05` | `FRAME_SWITCH_DIRECT` | Bidirectional | Empty (`0` bytes, **MUST NOT** set `FLAG_PADDED`). Transitions sender TX -> `RawSplice`. |
| `0x06` | `FRAME_OPEN_UDP` | Client -> Server | Empty (`0` bytes, may be padded). Opens a Stream-UDP session. |
| `0x07` | `FRAME_UDP_DGRAM` | Bidirectional | `[TargetAddr?][udp_payload]`, `stream_id = assoc_id as u32`. |
| `0x08` | `FRAME_SWITCH_PASSTHROUGH` | Bidirectional | Empty (`0` bytes, **MUST NOT** set `FLAG_PADDED`). Transitions sender TX -> `Passthrough`. |

## 3. Frame Flags Bitmask

| Bit | Mask | Constant | Semantics |
| --- | --- | --- | --- |
| 0 | `0x01` | `FLAG_PADDED` | Payload begins with `u16_be pad_len`, followed by real body, followed by `pad_len` zero bytes. |
| 1 | `0x02` | `FLAG_FIN` | Piggybacked half-close on `FRAME_DATA` or `FRAME_FIN`. |
| 2 | `0x04` | `FLAG_SPLICE_CAP` | On `FRAME_OPEN_TCP`: client outer transport supports TLS 1.3 `RawSplice`. |
| 3 | `0x08` | `FLAG_UDP_COMPACT` | On `FRAME_UDP_DGRAM`: omits `TargetAddr` (reuses sticky address for `assoc_id`). |

Reserved bits (`0x10`, `0x20`, `0x40`, `0x80`) **MUST** be set to `0` by Halo `0.19.0+` senders.

## 4. Padding Format (`FLAG_PADDED`)

When `(flags & FLAG_PADDED) != 0`:

```text
+----------------+-----------------------------+--------------------------+
| pad_len (2 BE) |     real_payload (N bytes)  |  zero_pad (pad_len B)    |
+----------------+-----------------------------+--------------------------+
|<---------------------------- payload_len ------------------------------>|
```

- Receivers **MUST** verify `payload_len >= 2` and `2 + pad_len <= payload_len`.
- Real payload slice is `payload[2 .. payload_len - pad_len]`.
- Padding is used only during the initial morphing window (`tx_morph_frames <= 4` and `tx_morph_rem <= profile.morph_budget`), targeting the per-user `profile.buckets[0..3]` lengths.

## 5. `FRAME_OPEN_TCP` Hint Flags

The first byte of `FRAME_OPEN_TCP`'s unpadded payload is `hint_flags`:

| Mask | Constant | Meaning |
| --- | --- | --- |
| `0x01` | `HINT_ENCRYPTED` | Client expects encrypted inner traffic (e.g., port `443`, `8443`, `853`). |
| `0x02` | `HINT_LOW_LATENCY` | Client requests interactive / low-latency handling (`traffic-class: interactive` or interactive ports). |

Followed immediately by SOCKS5-encoded `TargetAddr`:
- `ATYP = 0x01`: IPv4 (`4` bytes) + `port` (`2` bytes BE)
- `ATYP = 0x03`: `domain_len` (`1` byte) + UTF-8 domain + `port` (`2` bytes BE)
- `ATYP = 0x04`: IPv6 (`16` bytes) + `port` (`2` bytes BE)

Followed by optional 0-RTT initial application bytes (coalesced on the client's first write, up to `8,192` bytes).

## 6. FastStream Header (`0xfe` Unframed Mode)

After an authenticated QUIC/H3 connection completes its initial auth stream, every subsequent QUIC TCP or Stream-UDP proxy stream bypasses H3 `HEADERS` and 8-byte framing completely by writing a `FAST_STREAM_MAGIC` header:

```text
+-------------+-------------------+------------------------+-------------------+
| 0xfe (1 B)  | frame_type (1 B)  | [hints + TargetAddr]   | raw stream bytes  |
+-------------+-------------------+------------------------+-------------------+
```

- `frame_type = 0x01` (`FRAME_OPEN_TCP`): followed by `hints (1 B)` + `TargetAddr (SOCKS5)` + raw TCP stream bytes.
- `frame_type = 0x06` (`FRAME_OPEN_UDP`): followed immediately by `FRAME_UDP_DGRAM` Stream-UDP frames.
- Because `0xfe` has reserved bits set (`0xfe & 0xf0 != 0`), it is strictly disjoint from every valid framed-mode first byte (`flags` in `0x00..=0x0f`).
- Immediately after `TargetAddr`, both directions carry raw application bytes with **zero per-frame headers**, **zero padding**, and **zero `HaloStream` state machine overhead**.
- Half-close uses the carrier's native FIN (`H2 END_STREAM` or `QUIC FIN`).
