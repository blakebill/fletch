# Fletch Controller API & CLI Reference (`v0.22.0`)

This guide documents Fletch's Clash/Mihomo-compatible Controller REST & WebSocket API, Fletch's Smart Selection v2 and Halo v1 observability extensions, and all CLI subcommands (`fletch`, `keygen`, `geodata`, `bench`).

See also: [`configuration.md`](configuration.md) (client config), [`server.md`](server.md) (multi-protocol server listeners & `systemd`), [`smart.md`](smart.md) (Smart Selection v2 architecture), and [`halo/overview.md`](halo/overview.md) (Halo v1 specification & benchmarks).

---

## 1. Controller REST & WebSocket API

### Listener Binding, Authentication, CORS & Web UI

Enable the controller in YAML via `external-controller`, `secret`, and `external-ui` (or override at startup via `--controller`, `--secret`, and `--ui`):

```yaml
external-controller: 127.0.0.1:9090
secret: "your-strong-controller-secret"
external-ui: ui
```

- **Bearer & Query Token Auth**: When `secret` is non-empty, every route except `GET /`, `OPTIONS *`, and static assets under `/ui` requires either:
  - Header: `Authorization: Bearer <secret>`
  - Query parameter (for WebSocket clients): `?token=<url-encoded-secret>`
  - Secret comparison uses constant-time SHA-256 digest matching (`secret_eq`); missing or invalid credentials return `401 Unauthorized`.
- **Loopback Guard When `secret` Is Empty**: If `secret` is unset, Fletch enforces strict local-only `Host` (`localhost`, `127.0.0.1`, `::1`, or any literal IP) and `Origin` checks (allowing `http(s)://localhost|127.0.0.1|[::1]` plus desktop/extension schemes `tauri://`, `app://`, `chrome-extension://`). Cross-origin browser requests or foreign `Host` headers receive `403 Forbidden`.
- **CORS**: Permissive `CorsLayer` (`Allow-Origin: *`, all methods and headers) is attached so local dashboards (Yacd, Metacubexd, Dart UI) work out of the box.
- **Static Web UI (`/ui`)**: When `external-ui` resolves to an existing directory (absolute or relative to `-d`/`--workdir`), Fletch serves it via `ServeDir` at `/ui`.
- **`Cache-Control: no-store`**: All live telemetry and observability endpoints (`/fletch/dns/records`, `/fletch/dial-feedback`, `/dart/dial-feedback`, `/smart/decisions`, `/proxies/{name}/smart`, `/halo/*`, and HTTP NDJSON `/traffic`) emit `Cache-Control: no-store`.

---

### Core & Configuration Endpoints

| Method & Path | Description | Status / Response |
| :--- | :--- | :--- |
| `GET /` | Liveness banner (auth-exempt) | `200` `{"hello":"fletch"}` |
| `GET /version` | Kernel version & Clash Meta compatibility marker | `200` `{"fletch":true,"meta":true,"version":"0.22.0"}` |
| `GET /configs` | Current runtime config (`port`, `socks-port`, `mixed-port`, `allow-lan`, `bind-address`, `mode`, `log-level`, `ipv6`, `tun.{enable,device,stack,mtu}`) | `200` JSON |
| `PATCH /configs` | Incremental runtime update without full reload | `204` on success, `400` `{"message":"..."}` on invalid JSON/values/unknown keys, `403` in service mode for privileged fields, `500` on rebind/TUN error (auto-rolled back) |
| `PUT /configs` | Atomic full YAML hot-reload & provider staging | `204` on success (with `X-Fletch-Config-Generation` and `X-Fletch-Reload-Warnings` headers), `400` `{"message":"..."}` on invalid body, parse/validation error, or empty body without a tracked config path, `403` in service mode, `500` on service error |

#### `PATCH /configs` Fields

All fields are optional (kebab-case). Every field is validated before mutating runtime state; unknown keys (top-level or nested under `tun`) or invalid values fail the entire request with `400 Bad Request` and `{"message":"..."}`, leaving active configuration and listeners unchanged:

- `mode`: `"rule"`, `"global"`, or `"direct"` (case-insensitive)
- `log-level`: `"silent"`, `"off"`, `"error"`, `"fatal"`, `"warn"`, `"warning"`, `"info"`, `"debug"`, or `"trace"` (case-insensitive)
- `bind-address`: `""`, `"*"`, or a valid IPv4/IPv6 address literal (no wildcard fallback on invalid input)
- `tun.stack`: `"gvisor"`, `"system"`, or `"mixed"` (case-insensitive)

```json
{
  "mode": "rule",
  "log-level": "info",
  "allow-lan": false,
  "bind-address": "127.0.0.1",
  "tun-mtu": 9000,
  "keep-alive-idle": 15,
  "keep-alive-interval": 15,
  "tun": {
    "enable": true,
    "stack": "gvisor",
    "device": "Dart TUN",
    "auto-route": true,
    "strict-route": true,
    "auto-detect-interface": true,
    "mtu": 9000
  }
}
```

If rebinding inbound listeners or syncing TUN state fails, Fletch rolls back `allow-lan`, `bind-address`, and `tun` to their previous values automatically.

#### `PUT /configs` Atomic Hot-Reload

Accepts an optional JSON body:

- `{"payload": "<raw YAML>"}`: Parses, validates, and applies YAML directly from memory.
- `{"path": "/path/to/config.yaml"}`: Loads and validates YAML from disk and updates the saved config path.
- Empty body `{}` (or zero-byte body): Reloads the currently tracked config file path from disk, or returns `400 Bad Request` with `{"message":"..."}` if no config file path is tracked.

On success, Fletch stages providers, builds a new `RoutingSnapshot`, increments `configGeneration` (visible in `/fletch/info`, `/connections`, `/halo/health`, and the `X-Fletch-Config-Generation` response header), reports the count of non-fatal reload warnings in `X-Fletch-Reload-Warnings`, transfers live Smart Selection v2 state (`Arc<SmartEngine>`) to same-name `Smart` groups without cold-start loss, and commits atomically via `ArcSwap`.

---

### Proxies, Policy Groups & Delay Probing

| Method & Path | Query / Body | Description |
| :--- | :--- | :--- |
| `GET /proxies` | — | Map of all static proxies, policy groups, built-ins (`DIRECT`, `REJECT`, `REJECT-DROP`, `PASS`, `COMPATIBLE`, `GLOBAL`), and provider proxies (`{"proxies":{...}}`) |
| `GET /proxies/{name}` | — | Single `ProxyInfoJson` (`name`, `type`, `udp`, `alive`, `history`, `now`, `all`, `hidden`, `icon`); `404` `{"message":"..."}` if missing |
| `PUT /proxies/{name}` | `{"name":"<member>"}` | Selects `<member>` on a `Selector` group, or sets a manual soft-pin (`preferred`) on a **Smart Selection v2** group (`204`, `400` `{"message":"..."}` if invalid/non-selectable, `404` `{"message":"..."}` if missing) |
| `GET /proxies/{name}/delay` | `?url=<URL>&timeout=<ms>` | Probes TCP/HTTP latency through `{name}` (defaults: `url=http://www.gstatic.com/generate_204`, `timeout=5000`). Concurrent requests for the same `(proxy, url)` coalesce via singleflight. Returns `200` `{"delay": 42}`, `404` `{"message":"..."}` if proxy is unknown, `400` `{"message":"..."}` if test URL is invalid / uses an unsupported scheme / lacks a host, or `504` `{"message":"..."}` on dial/timeout/probe failure |
| `GET /group/{name}/delay` | `?url=<URL>&timeout=<ms>` | Concurrently probes all members of group `{name}` (concurrency cap `16`) and returns `200` `{"node-a": 31, "node-b": 64}` (`404` if missing, `400` if not a group, `504` if all members fail) |

---

### Rules, Providers, Connections & Live Streams

| Method & Path | Query / Behavior | Response |
| :--- | :--- | :--- |
| `GET /rules` | — | `200` `{"rules":[{"type":"...","payload":"...","proxy":"..."}]}` |
| `GET /providers/proxies` | — | `200` `{"providers":{...}}` proxy provider metadata & member lists |
| `PUT /providers/proxies/{name}` | — | Triggers immediate HTTP refresh of proxy provider `{name}` (`204`, `502` `{"message":"..."}` on upstream error, `404` `{"message":"..."}` if unknown or providers are unavailable) |
| `GET /providers/rules` | — | `200` `{"providers":{...}}` rule provider metadata & rule counts |
| `PUT /providers/rules/{name}` | — | Triggers immediate HTTP refresh of rule provider `{name}` (`204`, `502` `{"message":"..."}` on upstream error, `404` `{"message":"..."}` if unknown or providers are unavailable) |
| `GET /connections` | Optional `?summary=1`, `?limit=<N>&offset=<M>` (`400` on invalid values) | `200` `{"uploadTotal":...,"downloadTotal":...,"activeConnections":...,"connections":[...]}` where each connection includes `id`, `start`, `upload`, `download`, `rule`, `rulePayload`, `chains`, `configGeneration`, and `metadata` (`host`, `destinationIP`, `destinationPort`, `network`, `type`, `sourceIP`, `sourcePort`, `process`, `processPath`). When `summary=1`, returns totals and `activeConnections` with `"connections":[]` |
| `GET /fletch/connections/summary` | Read-only (`Cache-Control: no-store`) | `200` `{"uploadTotal":...,"downloadTotal":...,"activeConnections":...}` compact traffic and active connection count summary |
| `DELETE /connections` | — | Cancels and closes all active connections (`204`) |
| `DELETE /connections/{id}` | — | Cancels and closes a single active connection by numeric ID (`204` on close, `400` `{"message":"..."}` for non-numeric IDs, `404` `{"message":"..."}` when no active connection matches) |
| `GET /traffic` | WebSocket or HTTP NDJSON (`no-store`) | Streams 1-second traffic deltas: `{"up":1024,"down":65536}` |
| `GET /logs` | WebSocket or HTTP NDJSON; `?level=silent\|error\|warning\|info\|debug` | Streams structured log events filtered at or above `level` |

---

### Fletch Extensions (Info, DNS, GeoData & Dial Feedback)

| Method & Path | Query / Behavior | Response |
| :--- | :--- | :--- |
| `GET /fletch/info` | — | Engine capabilities, active TUN/MTU/stack, `configGeneration`, `smartModes` (`["balanced","latency","stable"]`), GeoData `.fgd` backend summary (`geodataBackend`, `fgdGeositeCategories`, `fgdGeoipCategories`, `fgdHasAsn`, `fgdAsnRanges`), and geodata dependency diagnostics (`geodataDegraded`, `geodataDegradedRules`, `geodataDegradedDnsPolicies`, `geodataDependencies`) |
| `GET /fletch/dns/records` | `Cache-Control: no-store` | `DnsRecordsSnapshot`: `fakeIpEnabled`, `cacheCount`, `fakeIpCount`, `totalQueries`, `cacheHits`, `fakeIpHits`, `errorCount`, and recent `records` (`id`, `time`, `domain`, `qtype`, `source`, `answers`, `upstream`, `latencyMs`, `cached`) |
| `DELETE /fletch/dns/records` | — | Clears in-memory DNS query history ring (`204`) |
| `POST /cache/dns/flush` | — | Clears DNS response cache, in-flight deduplication table, upstream health scores, and DoH pool (`204`) |
| `POST /cache/fakeip/flush` | — | Clears Fake-IP pool allocations and bumps the Fast-Path cache epoch (`204`) |
| `POST /fletch/geodata/compile` | — | Compiles `geoip.dat` + `geosite.dat` in `workdir` to `fletch.fgd` v2 and hot-mounts it atomically; returns `200` `FgdCompileStats` (`400` on missing/invalid inputs) |
| `POST /fletch/geodata/reload` | — | Unpacks/activates `fletch.fgd.zst.stage`, `fletch.fgd.stage`, or `ASN.mmdb.stage` (or remounts active `fletch.fgd`), verifies CRC32, and clears Geo caches; returns `200` `FgdInspectReport` (`400` on error) |
| `GET /fletch/dial-feedback` | Alias: `/dart/dial-feedback`; `no-store`; `?since=<u64>&signals=1` | Returns bounded dial telemetry ring (`256` events): `{"instance":"<hex>","sequence":N,"events":[...]}`. Set `signals=1` to include supplemental `first-byte` / `canceled` events alongside legacy `tcp`/`udp`/`handshake` outcomes (`400` on invalid `since`) |

Example `/fletch/info` response:

```json
{
  "engine": "fletch",
  "version": "0.22.0",
  "smart": true,
  "tun": true,
  "mrs": true,
  "fgd": true,
  "smartModes": ["balanced", "latency", "stable"],
  "tunActive": false,
  "tunMtu": 9000,
  "tunStack": "gvisor",
  "configGeneration": 1,
  "geodataBackend": "fgd-mmap",
  "fgdGeositeCategories": 1412,
  "fgdGeoipCategories": 250,
  "fgdHasAsn": true,
  "fgdAsnRanges": 418920
}
```

---

### Smart Selection v2 Observability

Both Smart Selection v2 endpoints are read-only, respect `secret` authentication, and return `Cache-Control: no-store`. For full scoring formulas, bucket tiers, and decision `reason` semantics, see [`smart.md`](smart.md).

#### `GET /smart/decisions`

Returns recent selection, switch, hedge, failover, relay-retry, manual-pin, and egress-reset decisions across Smart Selection groups, sorted newest-first (`timestamp` descending, then `sequence` descending).

- **Query parameters**:
  - `group` (optional): Filter to a single Smart Selection group name.
  - `limit` (optional, default `128`, clamped `1..=512`): Maximum decision entries returned (each Smart Selection group retains a bounded 128-entry ring buffer).

```bash
curl -s -H "Authorization: Bearer $SECRET" \
  "http://127.0.0.1:9090/smart/decisions?group=PROXY&limit=20"
```

```json
{
  "groups": [
    { "name": "PROXY", "now": "halo-hk" }
  ],
  "decisions": [
    {
      "sequence": 42,
      "timestamp": 1766400000123,
      "group": "PROXY",
      "bucket": "@google",
      "rawHost": "rr3---sn-i3b7kn7d.googlevideo.com",
      "network": "tcp",
      "selected": "halo-hk",
      "previous": "vless-jp",
      "reason": "hedged_win",
      "selectedCost": 48.2,
      "previousCost": 182.5,
      "rttMs": 29.4,
      "throughputKbps": 94210.5
    }
  ]
}
```

#### `GET /proxies/{name}/smart`

Inspects live internal state for one Smart Selection group.

- **Query parameters**:
  - `limit` (optional, default `128`, clamped `1..=512`): Maximum decision entries included in `decisions`.
- **Responses**:
  - `200 OK`: `{ "group", "mode", "preferred", "egressGeneration", "members", "buckets", "decisions" }` where `members` reports per-tag RTT (`ewmaRttMs`, `firstByteMs`, `jitterMs`), passive transfer speed (`throughputKbps`, `peakKbps`, `throughputSamples`), health (`alive`, `failureRate`, `consecutiveFails`, `penalty`, `cost`, `samples`, `urlTestLatencyMs`, `udpEwmaRttMs`, `udpAlive`), and `buckets` lists active unexpired sticky bindings (`network`, `bucket`, `selected`, `ttlRemainingMs`).
  - `404 Not Found`: `{"message":"smart proxy group '<name>' not found"}` when `{name}` does not exist or is not a `type: smart` group.

```bash
curl -s -H "Authorization: Bearer $SECRET" \
  "http://127.0.0.1:9090/proxies/PROXY/smart?limit=32"
```

---

### Halo v1 Observability

All 6 Halo telemetry endpoints return `200 OK` JSON with `Cache-Control: no-store` (see [`halo/overview.md`](halo/overview.md) for carrier & protocol details):

| Endpoint | Top-Level JSON Fields |
| :--- | :--- |
| `GET /halo/stats` | `protocol` (`"halo-v1"`), `streams` (`framed`, `passthroughSwitches`, `rawSpliceSwitches`, `fastStreams`, `illegalFrameRejects`), `bytes` (`framed`, `passthrough`, `rawSplice`, `fastStream`, `wireOverhead`, `wireToPayloadRatio`), `auth` (`okEkm`, `okCdn`, `failMalformed`, `failMac`, `failSkew`, `failReplay`, `failCapacity`, `activeTasks`, `decoyResponses`, `hsOverloadRejects`) |
| `GET /halo/carriers` | `totalDials`, `carriers[]` per-carrier (`quic`, `h2`, `tcp_splice`) dial/stream/error counters |
| `GET /halo/pools` | `count`, `pools[]` live per-outbound client pool snapshots (QUIC general/fast-lane connections, H2 conns, TCP standby pool, cooldown, carrier reason) |
| `GET /halo/sessions` | `udp` (`opened`, `active`, `dgramsTx`, `dgramsRx`, `pidsSeen`, `fragsReassembled`, `fragTimeouts`, `dgramsDelivered`, `queueDrops`, `oversizeDrops`, `queuedBytes`), `replay` (`listeners`, `shards`, `shardCap`, `totalEntries`, `maxShardEntries`) |
| `GET /halo/performance` | Dial latency histograms (`quicDial`, `h2Dial`, `tcpSpliceDial`), `serverAuth` histogram, and `quicZeroRttAccepted` |
| `GET /halo/health` | `status` (`"ok"` or `"degraded"` when replay shard usage `>= 90%` or overload/capacity rejects occur), `configGeneration`, `egressGeneration`, `tunActive`, `activeQuicStreams`, `activeH2Streams`, `activeUdpSessions`, `udpQueueDrops`, `replayMaxShardEntries`, `replayShardCap`, `hsOverloadRejects` |

---

## 2. CLI Reference

```text
Usage: fletch [OPTIONS] [CONFIG_FILE]
       fletch geodata <compile|build-raw|inspect|unpack|verify-asn> [OPTIONS]
       fletch keygen <halo|reality|uuid|ss2022-128|ss2022-256>
       fletch bench <live|local|diff> [OPTIONS]
```

### Core Runtime Flags & Signal Handling

| Flag | Aliases | Description |
| :--- | :--- | :--- |
| `-h` | `--help` | Print CLI usage summary and exit `0` |
| `-v` | `-V`, `--version`, `-version` | Print version banner (`Fletch 0.22.0 (<os>/<arch>)`) and exit `0` |
| `-t` | `--test`, `--check` | Parse & validate configuration (including listener schemas, group acyclicity, and `dialer-proxy` acyclicity) and exit `0` on success or `1` on error |
| `-c <FILE>` | `-f`, `--config`, `--file`, positional `[CONFIG_FILE]` | Path to YAML configuration file (defaults to `<workdir>/config.yaml`) |
| `-d <DIR>` | `--workdir`, `--dir` | Working directory for `fletch.fgd`, `.mmdb`/`.dat`, provider caches, Fake-IP cache, and `wintun.dll` (defaults to the config file's parent directory, or `.`) |
| `--controller <ADDR>` | `-ext-ctl`, `--ext-ctl` | Override `external-controller` bind address (e.g., `127.0.0.1:9090`) |
| `--ui <DIR>` | `-ext-ui`, `--ext-ui` | Override `external-ui` static asset directory |
| `--secret <TOKEN>` | `-secret` | Override `external-controller` Bearer secret |
| `--log-format <FMT>` | `--log-format=<text\|json>` | Select plain `text` (default) or structured `json` log output |
| `--graceful-stdin` | — | Watch stdin for `QUIT`, `STOP`, or `EXIT` lines (case-insensitive) to trigger graceful shutdown—useful for desktop/GUI wrapper supervisors |

#### Windows Timer Resolution

On Windows, the kernel requests a 1 ms system timer resolution (`timeBeginPeriod(1)`, plus opting out of Windows 11 background timer-resolution throttling) for its lifetime. Without it, every sub-16 ms Tokio timer (QUIC pacing / ACK delay, first-write header flush, smoltcp TUN poll deadlines) is rounded up to the default 15.625 ms tick. Set the environment variable `FLETCH_HIGH_RES_TIMER=0` to opt out.

#### Process Signals & Lifecycle

- **Unix `SIGHUP`**: Reloads the active config file from disk (`load_config_from_file` -> `reload_config` -> `reload_providers`), preserving Smart Selection v2 learned telemetry and seamlessly rebinding listeners without exiting. Invalid configs are rejected with a warning log while keeping the running generation active.
- **Unix `SIGTERM` / `SIGINT` (`Ctrl+C`) & Windows `Ctrl+C`**: Cancels background tasks, shuts down listeners cleanly, and persists the Fake-IP cache only when client DNS or TUN is enabled (`dns.enable || tun.enable`). Pure server deployments skip Fake-IP persistence.

---

### `fletch keygen`

Generates cryptographically secure credentials for server and client configurations using `rand::thread_rng()` and Fletch's constant-time X25519 implementation:

| Command | Aliases | Output |
| :--- | :--- | :--- |
| `fletch keygen halo` | — | 32-byte URL-safe Base64 (no-pad) master key for Halo v1 |
| `fletch keygen reality` | `x25519` | X25519 `PrivateKey` (clamped, URL-safe Base64), `PublicKey`, and 8-byte hex `ShortId` for VLESS REALITY |
| `fletch keygen uuid` | — | Random RFC 4122 UUID v4 (VLESS, VMess, TUIC) |
| `fletch keygen ss2022-128` | `ss2022-16` | 16-byte standard Base64 PSK for `2022-blake3-aes-128-gcm` |
| `fletch keygen ss2022-256` | `ss2022-32`, `ss2022` | 32-byte standard Base64 PSK for `2022-blake3-aes-256-gcm` / `2022-blake3-chacha20-poly1305` |

Example output:

```bash
$ fletch keygen halo
7xK9pQ2vL8nR4mT1wZ6cB3yF0dH5jN8sA2eG4uV9kM1

$ fletch keygen reality
PrivateKey: aGVsbG93b3JsZDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI
PublicKey: cHVibGlja2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM
ShortId: 9a4f1c2e7b8d0315

$ fletch keygen ss2022-128
4k9R2mP8vN1xQ7sT3wY6zA==
```

---

### `fletch geodata`

Fletch uses **`fletch.fgd` v2** (`FGD\x02`), an 8-byte-aligned, 4-in-1 zero-copy `mmap` binary archive combining:

1. **GeoSite** categories (LOUDS reverse-label suffix trie, exact/keyword/regex tables, and `@attr` bitmasks),
2. **GeoIP** country/service IPv4 & IPv6 merged sorted range tables,
3. **Embedded ASN (`FASN`)** tables (IPv4 `/16` L1-indexed range search + IPv6 binary search), powering both `IP-ASN`/`SRC-IP-ASN` rules and **Smart Selection v2** direct-IP ASN bucketing (`asn:<ASN>`), and
4. **CRC32 integrity checksum**, mounting with near-zero RSS overhead (`~0–4 KB` PrivateUsage delta).

#### Runtime Fallback Chain

At runtime `GeoDatabase::open(workdir)` resolves databases in order:

1. `fletch.fgd` (`fgd-mmap`, zero-copy for GeoSite + GeoIP + ASN when `FGD_FLAG_HAS_ASN` is set),
2. Lazy per-category compilation from `geosite.dat` / `geoip.dat` (`dat-lazy`),
3. Lazy `mmap` MaxMind `.mmdb` fallback: `country.mmdb` / `Country.mmdb` for GeoIP, and `ASN.mmdb` / `GeoLite2-ASN.mmdb` for ASN when `fletch.fgd` is absent or built without an embedded ASN section.

#### GeoData Subcommands

All subcommands print structured JSON to stdout and exit `1` on error (or if `inspect` reports `crc32_ok: false`).

```bash
# 1. Compile existing geoip.dat + geosite.dat in a workdir into fletch.fgd
fletch geodata compile [-d <workdir>] [-o <output.fgd>]

# 2. Build a 4-in-1 fletch.fgd v2 directly from upstream raw sources (GeoSite + GeoIP + ASN)
fletch geodata build-raw \
  [--dlc-dir <v2fly-dlc-data-dir>] \
  [--extra-geosite-dir <dir>] \
  [--country-ipv4-csv <csv>] [--country-ipv6-csv <csv>] \
  [--apnic-file <delegated-apnic-latest>] \
  [--geoip-dir <cidr-lists-dir>] \
  [--asn-ipv4-csv <csv>] [--asn-ipv6-csv <csv>] \
  [-o <output.fgd>]

# 3. Verify CRC32 and inspect format version, category counts, ASN presence, and sample entries
fletch geodata inspect [fletch.fgd]

# 4. Decompress a zstd-compressed release archive (.fgd.zst), verify CRC32, and write atomically
fletch geodata unpack [fletch.fgd.zst] [-o <output.fgd>]

# 5. Verify ASN lookups (1.1.1.1 -> Cloudflare, 8.8.8.8 -> Google) on fletch.fgd or ASN.mmdb
fletch geodata verify-asn [fletch.fgd | ASN.mmdb]
```

Key JSON output fields:

- `compile` / `build-raw` (`FgdCompileStats`): `output_path`, `file_size`, `geosite_categories`, `geoip_categories`, `total_domain_rules`, `total_ip_ranges`, `asn_ranges`, `compile_ms`.
- `inspect` / `unpack` (`FgdInspectReport`): `format_version`, `file_size`, `is_mmap`, `crc32_ok`, `build_unix_sec`, `geosite_categories`, `geoip_categories`, `has_asn`, `asn_ranges`, `sample_geosites`, `sample_geoips`.
- `verify-asn`: `valid`, `format` (`"fgd"` or `"mmdb"`), `path`, `file_size`, `cloudflare_asn`, `google_asn`, plus `asn_ranges` for `.fgd`.

---

### `fletch bench`

Built-in quantitative benchmarking suite for live proxy nodes, reproducible local L4 network impairment sweeps, and baseline regression diffs. Both `-o` (JSON) and `--md` (Markdown) reports are written atomically (`write_bytes_atomic`).

#### 1. `fletch bench live` — Live Server / Subscription / Share-Link Benchmark

Benchmarks cold TTFB, warm TTFB (`P50`/`P95`/`P99`/jitter), 1x & 4x download throughput, 1x upload throughput, idle UDP DNS probe loss/latency/OOO/`1200 B` payload, under-load TCP bufferbloat & UDP loss, Halo pool carrier telemetry, and composite mode score.

```bash
# Benchmark a Halo share link across all 5 carrier modes (auto, hybrid, quic, h2, tcp)
fletch bench live -u "halo://key@example.com:443?sni=example.com#my-halo" \
  -o live_report.json --md live_report.md

# Benchmark a specific node from config.yaml in quick mode and compare against a baseline
fletch bench live -c config.yaml -n "hk-halo" --quick --matrix auto,quic,h2 \
  --baseline prev_live.json -o cur_live.json --md cur_live.md

# Benchmark every supported node in a subscription/config as-is (no Halo matrix expansion)
fletch bench live -c config.yaml --all-nodes --matrix none
```

| Flag | Default / Behavior |
| :--- | :--- |
| `-c, -f, --config <FILE>` | Full YAML config, Clash proxy-provider list, or single-node snippet (also accepted positionally) |
| `-u, --url, --link <URI>` | Share link (`halo://`, `vless://`, `vmess://`, `ss://`, `trojan://`, `anytls://`, `hysteria2://`, `hy2://`, `tuic://`, `socks5://`; also accepted positionally if it contains `://`) |
| `-n, --node <NAME>` | Target node name (default: first non-direct node) |
| `--all-nodes` | Benchmark all supported nodes found in the config/subscription |
| `--matrix <MODES>` | Halo carrier A/B expansion (`auto,hybrid,quic,h2,tcp` by default; pass `none` to test as configured) |
| `--quick` / `--heavy` | Preset payload & probe sizes: default (`8 MiB` DL, `2 MiB` UL, `40` UDP, `16` rounds), `--quick` (`2 MiB` DL, `512 KiB` UL, `20` UDP, `8` rounds), `--heavy` (`32 MiB` DL, `4 MiB` UL, `100` UDP, `32` rounds) |
| `--dl-url`, `--ul-url`, `--ping-url`, `--udp-target` | Custom probe endpoints (defaults: Cloudflare speed/204 endpoints & `1.1.1.1:53`) |
| `--dl-bytes`, `--ul-bytes`, `--udp-count`, `--rounds` | Explicit overrides for payload sizes and probe counts |
| `-o, --output <FILE.json>`, `--md <FILE.md>` | Atomic structured JSON (`BenchReport`) and Markdown summary output |
| `--baseline <FILE.json>` | Compare current run against a prior JSON report inline (prints `Δ%` and embeds `diff` in JSON/Markdown) |
| `-v, --verbose` | Emit info-level kernel logs during benchmarking |

#### 2. `fletch bench local` — Reproducible Loopback & L4 Impairment Matrix

Spins up an isolated in-process Halo v1 server + impairment proxy on loopback and sweeps carriers across deterministic network conditions—ideal for validating congestion control, QoS isolation, and carrier demotion without external Internet variance.

Built-in scenarios (filterable via `-s`/`--scenario <comma-list>`, e.g., `crossregion`, `qos`, `longhaul`, `custom`, `all`):

| Scenario | RTT / Jitter | UDP DL / UL Loss (Burst) | UDP Rate Cap | TCP Loss | UDP Blocked |
| :--- | ---: | ---: | ---: | ---: | :---: |
| `Clean-LAN` | `2 ms ± 0 ms` | `0% / 0%` (`1`) | uncapped | `0.0%` | no |
| `CrossRegion-UdpQoS` | `50 ms ± 5 ms` | `20.0% / 5.0%` (`2`) | uncapped | `0.2%` | no |
| `CrossRegion-BurstQoS` | `80 ms ± 10 ms` | `35.0% / 10.0%` (`4`) | uncapped | `0.8%` | no |
| `CrossRegion-UdpRateCap` | `100 ms ± 6 ms` | `15.0% / 5.0%` (`3`) | `15 Mbps` | `0.3%` | no |
| `CrossRegion-LongHaul` | `180 ms ± 8 ms` | `15.0% / 5.0%` (`2`) | uncapped | `0.5%` | no |
| `HighLoss-Weak` | `120 ms ± 15 ms` | `8.0% / 8.0%` (`2`) | uncapped | `3.0%` | no |
| `UdpBlocked` | `60 ms ± 2 ms` | — | — | `0.0%` | yes |
| `CrossRegion-Custom` | `--rtt` / `--jitter` | `--udp-loss` (`--udp-burst`) | `--udp-rate-mbps` | `--tcp-loss` | no |

Passing any of `--rtt`, `--jitter`, `--udp-loss`, `--tcp-loss`, `--udp-rate-mbps`, `--udp-burst` (or `-s custom`) activates `CrossRegion-Custom`:

```bash
# Quick local impairment sweep across CrossRegion profiles
fletch bench local --quick -s crossregion -o local_v0220.json --md local_v0220.md

# Custom L4 impairment profile (120 ms RTT, 25% burst-3 UDP loss, 20 Mbps UDP cap)
fletch bench local -s custom --rtt 120 --jitter 8 --udp-loss 25 --udp-burst 3 \
  --udp-rate-mbps 20 --tcp-loss 0.5 --matrix quic,auto,hybrid,h2
```

#### 3. `fletch bench diff` — Offline Regression Diff

Compares two saved `BenchReport` JSON files (from either `bench live` or `bench local`, including combined `{report, diff}` outputs) and prints per-mode metric deltas with `IMPROVED` / `REGRESSED` verdicts:

```bash
fletch bench diff baseline_v0190.json candidate_v0220.json \
  -o diff_v0220.json --md diff_v0220.md
```
