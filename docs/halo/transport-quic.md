# Halo v1 QUIC / HTTP/3 Transport (`network: quic` & `network: auto`)

The Halo QUIC carrier runs over QUIC v1 (`quinn` + `rustls/ring`, `ALPN: ["h3"]`) using HTTP/3 Extended `CONNECT` (`:protocol = webtransport`, RFC 9220) for bidirectional proxy streams and native QUIC DATAGRAM frames (RFC 9221) for zero-HOL UDP relay.

## 1. QUIC Transport Parameters (`v0.17.1`)

- **Windows UDP Socket Buffers**: Both client and server explicitly configure **`4 MiB`** `SO_RCVBUF` and `SO_SNDBUF` (avoiding Winsock's `64 KiB` default drop threshold under bursts).
- **Congestion Control (`congestion-controller`)**: Configurable independently on client and server via shared `apply_quic_congestion`:
  - `bbr` (default): `quinn::congestion::BbrConfig` — low queuing delay and strong loss resilience.
  - `cubic`: `quinn::congestion::CubicConfig` — aggressive window growth on clean high-BDP links.
  - `new_reno` / `reno`: `quinn::congestion::NewRenoConfig` — conservative AIMD fallback.
- **QUIC Stream & Connection Windows**: Tuned for high BDP + bounded memory (`halo_quic_transport`, `keep_alive_interval`, `max_idle_timeout`, native datagram support).
- **Optional Obfuscation & Port Hopping**:
  - `obfs: salamander` + `obfs-password`: wraps UDP packets in BLAKE2b-256 Salamander obfuscation (`SalamanderUdpSocket`).
  - `ports` + `hop-interval`: periodically rebinds client QUIC sockets across configured UDP port ranges.

## 2. HTTP/3 Extended CONNECT Handshake

1. On connection establishment, client opens the unidirectional HTTP/3 control stream (`open_h3_ctrl_uni`) sending `SETTINGS` with `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` and `SETTINGS_H3_DATAGRAM = 1`.
2. Client opens an initial QUIC bidirectional auth stream writing an HTTP/3 `HEADERS` frame (`:method = POST`, `:scheme = https`, `:authority = <sni>`, `:path = <path>`, `authorization = Bearer <66-char EKM Halo token>`) followed by `FRAME_FIN`.
3. Server responds with an HTTP/3 `HEADERS` frame (`:status = 200`, `content-type = application/octet-stream`, `cache-control = no-store` — no `x-halo-cap` header).
4. **Unconditional FastStream on QUIC (`0.19.0+`)**: Once authenticated, every TCP or Stream-UDP proxy stream opens a QUIC bidirectional stream and writes `0xfe + FRAME_OPEN_TCP + hints + TargetAddr` (or `0xfe + FRAME_OPEN_UDP`) directly, streaming raw bytes through `PriorityQuicBiStream` with zero HTTP/3 `HEADERS` or 8-byte Halo framing overhead!

## 3. Connection Pool, `fast_lane` & 3-Tier QoS

Halo's `HaloQuicPool` prevents bulk downloads from inflating interactive tail latency (jitter):

- **General Pool (`QUIC_POOL_WIDTH = 4`)**: Up to 4 concurrent QUIC connections carry `standard` and `bulk` streams (`active_streams < 64` per connection, rotated on `rot_max_age` / `rot_max_bytes`, evicted after `180 s` idle or `egress_generation` change).
- **Dedicated `fast_lane` Connection**: A separate QUIC connection is reserved for `interactive` traffic (and UDP datagrams), isolating interactive congestion state from bulk download queues.
- **3-Tier `traffic-class` (`PriorityQuicBiStream`)**:
  - `interactive`: Routed to `fast_lane`, QUIC stream priority `PRIORITY_LOW_LAT` (`+10`).
  - `standard` (default `auto` heuristic): Interactive ports (`53`, `80`, `443`, `22`, `853`, etc.) start at high priority and automatically demote to bulk after transferring `256 KiB` (`with_bulk_demotion`).
  - `bulk`: Routed to general pool with immediate low QUIC stream priority (`with_immediate_bulk`), preventing head-of-line starvation of small RPC/DNS/TLS handshakes.

## 4. `network: auto` Dual-Carrier Racing (`dynamic` vs `fixed`)

When `network: auto` is selected, `HaloDial` races QUIC against H2:

| Behavior | `auto-policy: dynamic` (Default in `v0.17.1`) | `auto-policy: fixed` |
| --- | --- | --- |
| QUIC Headstart | Adaptive `[90..600 ms]` from `quic_ewma_ms` / `h2_ewma_ms` (starts `180 ms`, shrinks to `90 ms` on fast/healthy QUIC or degraded links) | Fixed `300 ms` (`AUTO_QUIC_HEADSTART_MS`) |
| Auth Error Handling | **Fail-Fast**: `HaloFailKind::Auth` returns immediately without falling back to H2 or poisoning UDP cooldown | Falls back / generic retry |
| Cooldown on `SlowRace` | Short `10 s` cooldown (keeps probing QUIC recovery) | Fixed `30 s` cooldown |
| Cooldown on Hard QUIC Fail | Exponential backoff `15 s -> 30 s -> 60 s -> 120 s` (`consec_quic_fails`) | Fixed `30 s` cooldown |
| Interface Switch Recovery | Immediately clears cooldown & stale pools on `egress_generation` bump | Clears cooldown on `egress_generation` bump |
| Manual Overrides | Optional `auto-headstart-ms` and `auto-cooldown-ms` in proxy YAML | Optional overrides respected |

### Measured `v0.17.1` Results
- **4x Throughput**: Halo QUIC-BBR `767.35 MB/s`, Halo QUIC-CUBIC `802.99 MB/s`, Halo Auto-Dynamic `812.06 MB/s` (vs Hysteria2 Brutal `524.52 MB/s` and TUIC v5 `572.32 MB/s`).
- **QoS Isolation**: Under `786.79 MB/s` of 4x concurrent `bulk` load, `interactive` P99 latency stays at **`1.46 ms`** (idle P99 `0.55 ms`).
- **Impairment Gain (`Severe 250ms/5% loss`)**: `Auto-Dynamic` P99 `324.19 ms` vs `Auto-Fixed` `727.03 ms` (**-55.4%**).
- **Dynamic Switch Recovery**: `Auto-Dynamic` `186.09 ms` vs `Auto-Fixed` `525.86 ms` (**2.83x faster**).
