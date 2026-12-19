# Halo v1 UDP Relay (QUIC DATAGRAM & Stream-UDP)

Halo v1 provides two complementary UDP relay mechanisms selectable via `udp-relay-mode`: `auto` (default: QUIC DATAGRAM with automatic Stream-UDP fallback), `quic` (native QUIC DATAGRAM only), and `stream` (always Stream-UDP over H2/TCP/QUIC stream).

## 1. Native QUIC DATAGRAM Mode (RFC 9221)

Used whenever the active carrier is QUIC (`udp-relay-mode: auto` or `quic`) and the server has `udp: true` (default).

### Datagram Wire Format
```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   flags (1)   |          assoc_id (2)         |  pkt_id (2)   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  pkt_id cont  |  frag_id (1)  | frag_cnt (1)  | TargetAddr?   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     UDP payload slice ...                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **`flags`** (1 byte):
  - `0x01` (`DGRAM_WITH_ADDR`): `TargetAddr` (SOCKS5 encoding) immediately follows byte `6`.
  - `0x00` (`DGRAM_COMPACT`): `TargetAddr` is omitted; receiver reuses the sticky `TargetAddr` previously associated with `assoc_id`.
- **`assoc_id`** (2 bytes BE): Client-allocated UDP association identifier (multiplexes independent client UDP sockets over one QUIC connection).
- **`pkt_id`** (2 bytes BE): Monotonically increasing packet ID per association for fragment reassembly.
- **`frag_id`** (`0..frag_cnt-1`) & **`frag_cnt`** (`1..=255`): Fragment index and total fragment count.

### Fragmentation & Memory Bounds
- Senders split UDP payloads exceeding `max_dgram.max(256) - header_len` (`quic_chunks`) into up to `255` fragments.
- Receivers reassemble fragments via shared `FragAssembler` (`src/proxy/outbound/mod.rs`) with hard DoS bounds:
  - Maximum `64` concurrent incomplete fragmented packets per peer.
  - Incomplete fragments expire after `5 seconds`.
  - Oversize or malformed datagrams increment `udp_oversize_drops` and are discarded.
- **Client Demux Byte Budget**: `HaloQuicUdpRelay` enforces `MAX_CLIENT_UDP_QUEUED_BYTES = 4 MiB` across queued incoming datagrams (`udp_queued_bytes`), dropping excess packets (`udp_queue_drops`) and draining queued counts accurately on `Drop`.

## 2. Stream-UDP Mode (`FRAME_OPEN_UDP` / `FRAME_UDP_DGRAM`)

Used when:
- `network` is `h2` or `tcp`,
- `network: auto` has fallen back to H2 (e.g., UDP blocked/blackholed), or
- Client explicitly configures `udp-relay-mode: stream`.

### Handshake & Framing
1. Client opens an authenticated Halo stream and sends `FRAME_OPEN_UDP` (`0x06`, empty payload):
   - `0.17.1+` clients set `FLAG_PASSTHROUGH_CAP` (`0x10`) to indicate support for `FLAG_UDP_COMPACT` (`0x08`).
   - Legacy `0.17.0` clients send `flags = 0x00`.
2. Each UDP datagram is sent as a `FRAME_UDP_DGRAM` (`0x07`) frame with `stream_id = assoc_id as u32`:
   - Maximum payload size: `MAX_STREAM_UDP_PAYLOAD = MAX_FRAME_PAYLOAD - 280 = 16,104` bytes.
   - **Full address (`flags & FLAG_UDP_COMPACT == 0`)**: Payload begins with SOCKS5-encoded `TargetAddr` followed by raw UDP bytes.
   - **Compact address (`flags & FLAG_UDP_COMPACT != 0`)**: Payload contains raw UDP bytes only; receiver uses the sticky address cached for `assoc_id`.
3. **Compatibility Invariant**:
   - The server **MUST NOT** set `FLAG_UDP_COMPACT` on return `FRAME_UDP_DGRAM` frames unless the client advertised `FLAG_PASSTHROUGH_CAP` on `FRAME_OPEN_UDP`.
   - The client **MUST NOT** send `FLAG_UDP_COMPACT` unless the server advertised `x-halo-cap: fast1`.

## 3. Observability Counters

All UDP metrics are exposed read-only via `GET /halo/sessions` (`udp` object) and `GET /halo/health`:
- `opened`, `active`, `dgramsTx`, `dgramsRx`, `fragsReassembled`, `queueDrops`, `oversizeDrops`, `queuedBytes`.
