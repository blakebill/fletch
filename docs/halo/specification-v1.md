# Halo Protocol Specification v1 (`halo-v1`)

- **Protocol Version**: `halo-v1` (implemented in Fletch `0.17.0` / `0.17.1`)
- **Status**: Production Normative Specification
- **Conventions**: The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** are to be interpreted as described in RFC 2119 and RFC 8174.

## 1. Layering Architecture

Halo v1 operates strictly inside an authenticated encrypted transport:

```text
+-----------------------------------------------------------------------+
| Application Payload (TCP byte stream or UDP datagrams)                |
+-----------------------------------------------------------------------+
| Halo Stream Layer:                                                    |
|   - Framed mode (8B header, morphing padding, control frames)         |
|   - Passthrough mode (unframed bytes after FRAME_SWITCH_PASSTHROUGH)  |
|   - FastStream mode (0xfe header + raw bytes, negotiated via fast1)   |
|   - RawSplice mode (outer TLS bypass for inner TLS 1.3 over TCP)      |
+-----------------------------------------------------------------------+
| Carrier Framing:                                                      |
|   - QUIC/H3 Extended CONNECT (:protocol = webtransport) + DATAGRAM    |
|   - HTTP/2 POST (ALPN "h2")                                           |
|   - HTTP/1.1 Upgrade: websocket (ALPN "http/1.1")                     |
+-----------------------------------------------------------------------+
| Outer Transport Security: TLS 1.3 (rustls/ring) or QUIC v1 (quinn)    |
+-----------------------------------------------------------------------+
```

Halo v1 **MUST NOT** run over plaintext TCP or unencrypted UDP without outer TLS/QUIC confidentiality and integrity.

## 2. Normative Requirements

### 2.1 Authentication & Decoy Behavior
- Clients **MUST** present a 66-character URL-safe Base64 token (49 raw bytes) in either the `Authorization: Bearer <token>` header or `__Host-s=<token>` Cookie attribute.
- Servers **MUST** perform constant-time MAC verification across configured user keys before checking clock skew or replay state (preventing username/key timing oracles).
- Servers **MUST** reject tokens whose timestamp differs from server UTC time by more than `MAX_AUTH_SKEW_SECS` (`120` seconds).
- Servers **MUST** reject duplicate tokens within the active and previous replay epochs, and **MUST** fail closed when a replay shard reaches `REPLAY_SHARD_CAP` (`8,192` entries).
- On authentication failure, servers **MUST NOT** emit Halo-specific error headers or status text; servers **MUST** serve a plausible HTTP decoy response (`200 OK` on `/` or `404 Not Found` on other paths, or forward to a configured decoy upstream).

### 2.2 Capability Negotiation (`fast1`, `PASSTHROUGH`, `SPLICE`)
Halo v1 uses explicit, backward-compatible capability advertisement so `0.17.0` and `0.17.1+` peers interoperate cleanly without desynchronization:

1. **Server-to-Client Header (`x-halo-cap: fast1`)**:
   - Servers supporting `0.17.1+` fast paths **SHOULD** include the HTTP response header `x-halo-cap: fast1` on HTTP/1.1 `101 Switching Protocols`, HTTP/2 `200 OK`, and HTTP/3 `200` stream responses.
   - Clients **MUST NOT** send `0xfe` FastStream headers or `FRAME_SWITCH_PASSTHROUGH` frames unless the peer has advertised `x-halo-cap: fast1` (on pooled H2/H3 connections or the HTTP/1.1 `101` response).
   - If a response arrives without `x-halo-cap: fast1`, the client **MUST** mark the peer capability as `PEER_CAP_LEGACY` and remain in standard `0.17.0` framed mode for the lifetime of that pooled connection.
2. **Client-to-Server Open Flags**:
   - Clients advertising passthrough support **MUST** set `FLAG_PASSTHROUGH_CAP` (`0x10`) on `FRAME_OPEN_TCP` / `FRAME_OPEN_UDP`.
   - Clients advertising TCP TLS 1.3 raw splice support **MUST** set `FLAG_SPLICE_CAP` (`0x04`) on `FRAME_OPEN_TCP` only when the outer transport is a splice-capable `RustlsRecordStream`.
   - Servers **MUST NOT** emit `FRAME_SWITCH_PASSTHROUGH` or `FLAG_UDP_COMPACT` (`0x08`) on streams where the client did not set `FLAG_PASSTHROUGH_CAP`.
   - Servers **MUST NOT** emit `FRAME_SWITCH_DIRECT` unless both sides negotiated `FLAG_SPLICE_CAP` and the stream uses `AUTH_MODE_EKM` without CDN termination.

### 2.3 Frame Validation & Strict Error Handling
- Receivers **MUST** reject any frame whose `payload_len > 16,384` (`MAX_FRAME_PAYLOAD`) with a fatal stream error (`InvalidData`).
- Receivers **MUST** reject `FRAME_FIN` with non-zero unpadded payload, `FRAME_WINDOW_UPDATE` with `FLAG_PADDED` or `payload_len != 4`, duplicate or padded `FRAME_SWITCH_DIRECT` / `FRAME_SWITCH_PASSTHROUGH`, `FRAME_SWITCH_DIRECT` on non-splice transports, and unnegotiated `FRAME_SWITCH_PASSTHROUGH` from clients.
- Unknown frame types **MUST** be rejected immediately as fatal protocol errors (`InvalidData`).

### 2.4 Transport & Resource Bounds
- HTTP/2 servers **SHOULD** cap `SETTINGS_MAX_CONCURRENT_STREAMS` (default `256`).
- Servers **SHOULD** enforce bounded concurrent handshake admission (`MAX_CONCURRENT_HS = 512`) and bounded upstream decoy fetches (`MAX_CONCURRENT_DECOY_FETCH = 16`).
- QUIC endpoints on Windows **MUST** request `4 MiB` `SO_RCVBUF` / `SO_SNDBUF` to avoid Winsock `64 KiB` UDP buffer drops under burst loads.
- UDP fragmentation reassemblers **MUST** enforce per-association packet count (`64` in-flight packets) and age (`5 s`) limits, and client UDP receive queues **MUST** enforce a bounded byte budget (`4 MiB`).

## 3. Configuration Parameters (Fletch YAML)

| Parameter | Side | Values / Default | Purpose |
| --- | --- | --- | --- |
| `network` | Client / Server | `auto` (default), `quic`, `h2`, `tcp` | Carrier selection (`auto` races QUIC then H2) |
| `flow` | Client / Server | `auto` (default), `halo-splice`, `halo-cdn` | Auth binding & splice policy (`halo-cdn` uses `AUTH_MODE_CDN`) |
| `congestion-controller` | Client / Server | `bbr` (default), `cubic`, `new_reno` | QUIC congestion control algorithm |
| `udp-relay-mode` | Client | `auto` (default), `quic`, `stream` | QUIC DATAGRAM vs Stream-UDP (`FRAME_UDP_DGRAM`) |
| `traffic-class` | Client (`extra`) | `auto` (default), `interactive`, `standard`, `bulk` | 3-tier QoS & QUIC `fast_lane` scheduling |
| `auto-policy` | Client (`extra`) | `dynamic` (default), `fixed` | Adaptive vs static Auto headstart & cooldown |
| `auto-headstart-ms` | Client (`extra`) | `50..2000` (optional override) | Manual QUIC headstart before starting H2 race |
| `auto-cooldown-ms` | Client (`extra`) | `1000..120000` (optional override) | Manual QUIC failure cooldown duration |
| `obfs` / `obfs-password` | Client / Server | `salamander` + shared key (optional) | Optional QUIC UDP packet obfuscation |
| `hop-interval` / `ports` | Client | seconds + port range (optional) | Optional QUIC UDP port hopping |
