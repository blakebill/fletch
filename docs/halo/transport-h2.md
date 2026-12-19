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
  - `x-halo-cap: fast1`
  - Optional `alt-svc: h3=":<port>"; ma=86400` when QUIC is also active on the same port.
- On authentication failure:
  - Standard decoy HTTP/2 response (`200` on `/` or `404` on other paths, or proxied from `fallback`), with per-connection unauthenticated decoy limit (`8` direct, `64` in `halo-cdn` mode).

## 2. Server & Client Flow Control and Pooling

| Parameter | Value (`v0.17.1`) | Rationale |
| --- | --- | --- |
| Server `MAX_CONCURRENT_STREAMS` | `256` | Prevents unbounded per-connection stream flooding (`h2_server_handshake`) |
| Client `H2_POOL_WIDTH` | `4` TCP/TLS connections | Parallelizes TLS record encryption & TCP congestion windows |
| Client Max Active Streams / Conn | `64` | Avoids head-of-line saturation on a single TCP connection |
| Connection Rotation (`rot_max_age`) | `600..1620 s` (per-key derived) | Limits long-lived flow correlation |
| Connection Rotation (`rot_max_bytes`) | `512..1022 MiB` (per-key derived) | Bounds per-connection byte volume |
| Idle Connection Eviction | `180 s` (`POOL_IDLE_TIMEOUT_MS`) | Reclaims idle H2 sockets and memory automatically |
| Egress Generation Invalidation | `current_egress_generation()` | Immediately retires stale pools on network interface/route changes |

## 3. FastStream Optimization (`x-halo-cap: fast1`)

1. The first stream on a newly established H2 connection probes `x-halo-cap: fast1` via `H2Stream::with_cap_probe(cap_atomic)`.
2. Once the server responds with `x-halo-cap: fast1`, the pooled `H2ConnEntry::cap` transitions from `PEER_CAP_UNKNOWN` (`0`) to `PEER_CAP_FAST1` (`2`).
3. All subsequent TCP streams on that pooled H2 connection use **FastStream** (`0xfe` + `hints` + `TargetAddr` + raw H2 `DATA` bytes), eliminating 8-byte Halo framing completely.
4. If the server is a legacy `0.17.0` peer (no `x-halo-cap: fast1` header), `cap` transitions to `PEER_CAP_LEGACY` (`1`) and the client stays in `0.17.0`-compatible framed mode.

## 4. Measured `v0.17.1` Performance
- Warm TTFB P50 / P99: **0.36 ms / 0.41 ms** (`100%` pool hit rate)
- Single-stream loopback throughput: **1,214.44 MB/s**
- 4x concurrent loopback throughput: **1,703.43 MB/s**
- Stream-UDP echo RTT P50 / Jitter: **0.06 ms / 0.03 ms**
