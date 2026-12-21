# Halo v1 HTTP/2 Transport (`network: h2`)

The Halo HTTP/2 carrier multiplexes proxy streams as full-duplex HTTP/2 `POST` streams over pooled TLS 1.3 connections (`ALPN: ["h2"]`). It serves as:
- The automatic fallback carrier when UDP/QUIC is blocked or degraded in `network: auto`.
- The primary carrier behind HTTP/2-capable reverse proxies and CDNs (`flow: halo-cdn`).

## 1. Stream Request & Response Format

### Client Request
- **Method**: `POST`
- **URI**: `https://<host><path>` (defaults to `HaloProfile::default_path`, configurable via `h2-opts.path` / `path`)
- **Headers**:
  - `authorization: Bearer <66-char Halo token>` (or `cookie: __Host-s=<token>`)
  - `content-type: application/octet-stream`
  - `user-agent: Mozilla/5.0 ...`
- **Body**: Full-duplex H2 `DATA` frames (`end_of_stream = false`).

### Server Response
- On valid authentication:
  - `:status: 200`
  - `content-type: application/octet-stream`
  - `cache-control: no-store`
  - Optional `alt-svc: h3=":<port>"; ma=86400` when QUIC is also active on the same port.
- On authentication failure:
  - Standard decoy HTTP/2 response (`200` on `/` or `404` on other paths, or proxied from `fallback`), with per-connection unauthenticated decoy limit (`8` direct, `64` in `halo-cdn` mode).

## 2. Server & Client Flow Control and Pooling

| Parameter | Value (`0.19.0+`) | Rationale |
| --- | --- | --- |
| Downlink Flow-Control Windows | `8 MiB` stream / `32 MiB` conn | High-BDP downlink throughput (`400+ Mbps`) across long-haul links |
| Asymmetric Upload Bounds | `2 MiB` server stream RX / `256 KiB` client send buffer | Bounds client-to-server upload queueing on asymmetric uplinks |
| Server `MAX_CONCURRENT_STREAMS` | `256` | Prevents unbounded per-connection stream flooding (`h2_server_handshake`) |
| Client `H2_POOL_WIDTH` | `4` general + `1` dedicated `fast_lane` | Parallelizes TLS/TCP CWND while isolating interactive traffic from bulk flows |
| Client Max Active Streams / Conn | `64` | Avoids head-of-line saturation on a single TCP connection |
| Connection Rotation (`rot_max_age`) | `600..1620 s` (per-key derived) | Limits long-lived flow correlation |
| Connection Rotation (`rot_max_bytes`) | `512..1022 MiB` (per-key derived) | Bounds per-connection byte volume |
| Idle Connection Eviction | `180 s` (`POOL_IDLE_TIMEOUT_MS`) | Reclaims idle H2 sockets and memory automatically |
| Egress Generation Invalidation | `current_egress_generation()` | Immediately retires stale pools on network interface/route changes |

## 3. Unconditional Passthrough Transition (`0.19.0+`)

1. Starting in `0.19.0`, HTTP/2 responses carry no custom `x-halo-cap` header and clients perform zero capability probing (`H2Stream` has no `cap_probe`).
2. Each HTTP/2 TCP stream performs brief initial polymorphic morphing in `Framed` mode and then transitions directly via `FRAME_SWITCH_PASSTHROUGH` (`0x08`) into raw H2 `DATA` byte streaming without waiting for a prior response round trip.

## 4. Measured `v0.17.1` Performance
- Warm TTFB P50 / P99: **0.36 ms / 0.41 ms** (`100%` pool hit rate)
- Single-stream loopback throughput: **1,214.44 MB/s**
- 4x concurrent loopback throughput: **1,703.43 MB/s**
- Stream-UDP echo RTT P50 / Jitter: **0.06 ms / 0.03 ms**
