# Halo Protocol Specification v1 (`halo-v1`)

- **Protocol Version**: `halo-v1` (Fletch `0.19.0+` baseline wire profile)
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
|   - FastStream mode (0xfe header + raw bytes on authenticated QUIC)     |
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

### 2.2 Stream Mode Baseline & Splice Signaling (`0.19.0+`)
Starting in Fletch `0.19.0`, legacy `0.17.x`/`0.18.x` capability probing (`x-halo-cap: fast1` headers and `FLAG_PASSTHROUGH_CAP = 0x10`) is removed. Both endpoints unconditionally support `FastStream` (`0xfe`), `Passthrough` (`FRAME_SWITCH_PASSTHROUGH = 0x08`), and `FLAG_UDP_COMPACT` (`0x08`):

1. **Zero Custom Capability Headers**:
   - Servers **MUST NOT** emit `x-halo-cap` headers on HTTP/1.1 `101 Switching Protocols`, HTTP/2 `200 OK`, or HTTP/3 `200` responses.
   - Authenticated QUIC proxy streams use `0xfe` `FastStream` directly; H2 and TCP HTTP/1.1 streams transition `Framed -> Passthrough` unconditionally once morphing completes (when not entering `RawSplice`).
2. **TCP Raw Splice Signaling (`FLAG_SPLICE_CAP = 0x04`)**:
   - Clients advertising TCP TLS 1.3 raw splice support **MUST** set `FLAG_SPLICE_CAP` (`0x04`) on `FRAME_OPEN_TCP` only when the outer transport is a splice-capable `RustlsRecordStream`.
   - Servers **MUST NOT** emit `FRAME_SWITCH_DIRECT` unless `FLAG_SPLICE_CAP` was set and the stream uses `AUTH_MODE_EKM` without CDN termination.

### 2.3 Frame Validation & Strict Error Handling
- Receivers **MUST** reject any frame whose `payload_len > 16,384` (`MAX_FRAME_PAYLOAD`) with a fatal stream error (`InvalidData`).
- Receivers **MUST** reject `FRAME_FIN` with non-zero unpadded payload, duplicate/padded/non-empty `FRAME_SWITCH_DIRECT` / `FRAME_SWITCH_PASSTHROUGH`, and `FRAME_SWITCH_DIRECT` on non-splice transports.
- Unknown or unassigned frame types (including removed `0x04`) **MUST** be rejected immediately as fatal protocol errors (`InvalidData`).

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

## 4. Share Link URI (`halo://`) & Client Display Taxonomy

### 4.1 Canonical `halo://` URI Format

```text
halo://<url-encoded-password>@<host>[:<port>][?<query>][#<url-encoded-name>]
```

- **Default Port**: `443` when omitted.
- **Credentials**: URL-encoded master key in userinfo (empty password **MUST** be rejected).
- **Defaults Omitted on Export**: Clients exporting `halo://` links **SHOULD** omit default or redundant parameters (`network=auto`, `flow=auto`, `udp-relay-mode=auto`, `flow=halo-splice` when `network=tcp`, `udp-relay-mode=stream` when `network` is `h2` or `tcp`, and `path=/`).

| Query Key (Canonical / Export) | Accepted Aliases | Values / Normalization | Notes |
| --- | --- | --- | --- |
| `type` *(export)* / `network` | `network`, `type`, `net` | `auto` (default), `quic` (`h3`), `h2`, `tcp` | Defaults to `h2` when `flow=halo-cdn` and omitted |
| `flow` | `flow` | `auto` (default), `halo-splice` (`splice`), `halo-cdn` (`cdn`) | `network: tcp` already uses TLS 1.3 raw splice even with `flow: auto` |
| `udp-relay-mode` | `udp_relay_mode`, `udp-mode`, `udp_mode` | `auto` (default), `quic` (`native`), `stream` (`h2`, `tcp`) | See `docs/halo/udp.md` matrix |
| `sni` | `peer` | Hostname | Omit on export when identical to `<host>` |
| `alpn` | `alpn` | Comma-separated list (e.g. `h3`) | Outer QUIC ALPN override |
| `path` / `host` | `path`, `host` | Custom disguise path (`!= "/"`) + comma-separated H2 hosts | Blank or `/` uses key-derived polymorphic path |
| `obfs` / `obfs-password` | `obfs_password` | `salamander` + shared key | QUIC UDP packet obfuscation |
| `port-hop-interval` | `port_hop_interval` | Non-negative integer seconds (`0` disables) | Optional QUIC port hopping |
| `insecure` | `allowInsecure`, `allow_insecure` | `1`, `true`, `yes` (case-insensitive) | Skip TLS certificate verification |

### 4.2 Canonical Client Display Feature Tags

GUI and CLI clients displaying Halo node summaries **SHOULD** render a uniform uppercase feature-tag list (both in badge strips and address/metadata summaries) without mixing protocol prefixes (`HALO-`) or colons (`UDP:`):

| Effective Configuration | Canonical Feature Tags |
| --- | --- |
| `network: auto`, `flow: auto`, `udp-relay-mode: auto` | `AUTO` |
| `network: auto`, `udp-relay-mode: stream` (hybrid) | `AUTO`, `UDP-STREAM` |
| `network: auto`, `udp-relay-mode: quic` | `AUTO`, `UDP-QUIC` |
| `network: auto`, `flow: halo-splice` | `AUTO`, `SPLICE` |
| `network: quic`, `udp-relay-mode: auto` | `QUIC` |
| `network: quic`, `udp-relay-mode: quic` / `stream` | `QUIC`, `UDP-QUIC` / `QUIC`, `UDP-STREAM` |
| `network: h2`, `flow: auto` | `H2` |
| `network: h2` (or `auto`), `flow: halo-cdn` | `H2`, `CDN` |
| `network: tcp` (`flow: auto` or `halo-splice`) | `TCP` |

- `UDP-STREAM` is omitted when `network` is `h2` or `tcp` (Stream-UDP is already the fixed carrier behavior), and all `UDP-*` tags are omitted when `udp: false`.
- `TLS` is omitted as a separate Halo tag because TLS 1.3 / QUIC encryption is mandatory across all Halo v1 carriers.
