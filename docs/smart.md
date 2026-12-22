# Fletch Smart Selection v2

**Smart Selection v2** (`type: smart`) is Fletch's zero-config adaptive proxy selection engine introduced in `v0.22.0`. It upgrades every existing `type: smart` proxy group automatically—requiring no schema changes—with ecosystem- and ASN-aware bucketing, passive transfer throughput scoring, hysteresis anti-flap stickiness, 2-way staggered hedged failover, automatic retries for `relay` / `dialer-proxy` chains, reload state preservation, and real-time decision observability.

---

## 1. Zero-Config Upgrade & Configuration

All existing `type: smart` groups automatically run Smart Selection v2. Three built-in tuning profiles are selected via `mode` (default: `balanced`):

```yaml
proxy-groups:
  - name: PROXY
    type: smart
    mode: balanced          # balanced (default) | latency | stable
    url: http://www.gstatic.com/generate_204
    interval: 300
    lazy: true              # default: skips background probes when group is idle
    use:
      - airport-sub
    proxies:
      - halo-hk
      - halo-sg
      - vless-jp
```

- **URL-Test Priors**: When `url` is configured, periodic delay probe results seed initial member priors (`url_test_latency_ms`) before live traffic accumulates. Once live connections succeed, real dial RTT, first-byte latency, and passive transfer throughput supersede static probes.
- **Lazy Health Checks**: `lazy: true` is enabled by default for `smart` groups; background probes are paused while the group receives no traffic and coalesced via singleflight across groups sharing the same `(node, url)`.
- **Manual Soft-Pin**: Selecting a member via `PUT /proxies/{name}` sets `preferred`, keeping that node pinned at rank `#0` whenever its base cost stays within `2 * min_cost + 50 ms`, while still failing over automatically if it degrades or goes down.

---

## 2. Three-Tier Target Bucketing

Rather than maintaining separate isolated statistics for every transient subdomain or CDN edge IP, Smart v2 normalizes every destination through `derive_smart_bucket(meta, geo)` into a compact, semantically meaningful routing bucket (tracked independently for `tcp` and `udp` networks, bounded to `4,096` sticky host bindings and `1,024` per-target stat buckets with oldest-entry eviction):

### Tier 1 — 14 Built-In Service Ecosystems

Multi-domain services whose web frontend, API endpoints, auth servers, and media CDNs span distinct root domains are unified under a single `@ecosystem` bucket (stack-lowercased zero-alloc fast path for hosts `<= 256 B`, exact domain or `.<suffix>` match):

| Bucket | Unified Domains & Suffixes |
| :--- | :--- |
| `@google` | `google.*` (any TLD/ccSLD with registrable label `google`, e.g., `google.com`, `www.google.co.jp`, `google.com.hk`, `mail.google.cn`), `youtube.com`, `youtu.be`, `googlevideo.com`, `ytimg.com`, `ggpht.com`, `gstatic.com`, `googleapis.com`, `googleusercontent.com`, `gvt1.com`, `gvt2.com`, `1e100.net` |
| `@apple` | `apple.com`, `icloud.com`, `mzstatic.com`, `cdn-apple.com`, `aaplimg.com` |
| `@microsoft` | `microsoft.com`, `live.com`, `office.com`, `office365.com`, `bing.com`, `msn.com`, `microsoftonline.com`, `azureedge.net`, `visualstudio.com` |
| `@github` | `github.com`, `githubusercontent.com`, `githubassets.com`, `ghcr.io` |
| `@openai` | `openai.com`, `chatgpt.com`, `oaistatic.com`, `oaiusercontent.com` |
| `@anthropic` | `anthropic.com`, `claude.ai` |
| `@telegram` | `telegram.org`, `t.me`, `tdesktop.com`, `telegra.ph`, `telesco.pe` |
| `@netflix` | `netflix.com`, `nflxvideo.net`, `nflximg.net`, `nflxso.net`, `nflxext.com` |
| `@meta` | `facebook.com`, `fbcdn.net`, `instagram.com`, `cdninstagram.com`, `whatsapp.com`, `whatsapp.net`, `threads.net` |
| `@x` | `x.com`, `twitter.com`, `twimg.com`, `t.co` |
| `@discord` | `discord.com`, `discordapp.com`, `discordapp.net`, `discord.gg` |
| `@spotify` | `spotify.com`, `scdn.co`, `spotifycdn.com` |
| `@twitch` | `twitch.tv`, `ttvnw.net`, `jtvnw.net` |
| `@steam` | `steampowered.com`, `steamcommunity.com`, `steamstatic.com`, `steamcontent.com` |

**Why it matters**: Visiting `www.youtube.com`, loading thumbnails from `i.ytimg.com`, calling `youtubei.googleapis.com`, and streaming video chunks from `rr3---sn-i3b7kn7d.googlevideo.com` all share the single `@google` bucket—sharing exit IP affinity, learned throughput, and failover history without splitting state across dozens of ephemeral CDN hostnames.

### Tier 2 — Registrable Domain (`eTLD+1`) Normalization

Any domain not matched by an ecosystem collapses to its registrable `eTLD+1` domain, with built-in awareness of common two-part ccSLDs (`co.jp`, `co.uk`, `com.hk`, `com.tw`, `com.sg`, `com.au`, `com.cn`, `net.cn`, `org.cn`, `co.kr`, `com.br`, `co.in`, `com.mx`, `com.nz`, `org.uk`, `gov.uk`, `ac.uk`, `ne.jp`, `or.jp`):

- `cdn1.sub.example.co.jp` -> `example.co.jp`
- `img.sub.mysite.com` -> `mysite.com`
- Single-label hosts (e.g., `localhost`) remain unchanged.

### Tier 3 — Direct-IP ASN Grouping & Subnet Fallback

For pure-IP connections (no domain host, or literal IP destination):

1. **Zero-copy `.fgd` ASN lookup**: Queries `GeoDatabase::lookup_asn(ip)` against the `mmap`-backed `fletch.fgd` v2 database. Any valid ASN (`> 0`) maps to `asn:<ASN>` (for example, `142.250.10.1` and `142.250.200.99` both map to `asn:15169`).
2. **Prefix fallback**: When ASN data is unavailable or unmapped, IPv4 addresses group by `/24` (`v4:a.b.c.0/24`) and IPv6 addresses group by `/48` (`v6:x:y:z::/48`).

---

## 3. Passive Transfer Speed Scoring & Cost Model

Latency alone cannot distinguish a fast high-capacity proxy from a low-ping node that is heavily rate-limited or congested. Smart v2 measures real downstream transfer speed passively inside `FirstByteObserveStream` with **zero active probe traffic**.

### Anti-Noise Gate

On every proxied TCP stream, `FirstByteObserveStream` tracks total received bytes (`rx_bytes`), first read timestamp (`first_rx_at`), and most recent read timestamp (`last_rx_at`). When the stream reaches EOF or is dropped (`Drop`), its throughput callback fires **only if both thresholds pass**:

- `rx_bytes >= 256 KiB` (`262,144` bytes), **and**
- `active_duration = last_rx_at - first_rx_at >= 80 ms`.

Small API requests, keepalives, and sub-80 ms bursts are ignored completely, preventing noise from distorting node bandwidth estimates.

### Peak-Biased Asymmetric EWMA

Qualified samples compute `kbps = (rx_bytes * 8) / active_secs / 1000.0` and update both global and per-bucket `MemberStats`:

- First sample: `ewma_kbps = kbps`.
- Subsequent samples use an asymmetric gain `alpha`:
  - `alpha = 0.45` when `kbps > ewma_kbps` (fast upward adaptation when real bulk traffic reveals higher link capacity).
  - `alpha = 0.15` when `kbps <= ewma_kbps` (slow downward decay so origin-throttled downloads or paused video players do not immediately penalize a healthy proxy).
- `peak_kbps = peak_kbps.max(kbps)` tracks the observed peak bandwidth, and `throughput_samples` counts recorded transfers (capped at `1,000`).

### Mode-Aware Throughput Adjustment

When a node has recorded throughput samples (`throughput_samples > 0`), `MemberStats::cost` applies two bounded adjustments around a `32,768 kbps` (`4 MB/s`) baseline:

- **High-throughput bonus** (`ewma_kbps >= 32,768 kbps`):
  ```text
  bonus_ms = (log2(clamp(ewma_kbps / 32768.0, 1.0, 8.0)) / 3.0) * throughput_bonus_ms
  cost = max(cost - bonus_ms, 1.0)
  ```
  Reaches full mode bonus at `256 Mbps` (`8x` baseline): `45 ms` (`balanced`), `35 ms` (`stable`), or `20 ms` (`latency`).
- **Congestion / throttling penalty** (`ewma_kbps < 4,096 kbps`, i.e., `< 512 KB/s`):
  ```text
  penalty_ms = ((4096.0 - ewma_kbps) / 4096.0) * 120.0
  cost += penalty_ms
  ```
  Adds up to `+120 ms` equivalent cost to severely throttled nodes so bulk transfers shift away from low-RTT/low-bandwidth bottlenecks.

### Composite Ranking & Mode Presets

Each candidate's base cost combines dial RTT EWMA, first-byte EWMA, jitter, failure rate (`* 600`), first-byte failure rate (`* 500`), decaying penalty (`* 100`), consecutive failures (`* 180`), dead penalty (`+2000` after `3` consecutive hard failures), staleness drift (`+5 ms/min` after `180 s` without success), and throughput adjustment. Per-bucket stats blend into global stats up to `75%` (`min(bucket_attempts * 0.09375, 0.75)`), followed by a UCB exploration bonus (`exploration_ms`) to prevent starvation of untried peers.

| Parameter | `balanced` (default) | `latency` | `stable` |
| :--- | ---: | ---: | ---: |
| `rtt_weight` / `first_byte_weight` / `jitter_weight` | `0.45 / 0.35 / 0.20` | `0.55 / 0.35 / 0.10` | `0.35 / 0.30 / 0.35` |
| `throughput_bonus_ms` | `45.0 ms` | `20.0 ms` | `35.0 ms` |
| `hysteresis_ratio` / `hysteresis_abs_ms` | `25%` / `35.0 ms` | `18%` / `20.0 ms` | `35%` / `50.0 ms` |
| `soft_fail_ratio` / `soft_fail_floor_ms` | `1.50x` / `80 ms` | `1.35x` / `60 ms` | `1.80x` / `120 ms` |
| `host_sticky_ttl` | `600 s` (`10 min`) | `240 s` (`4 min`) | `1800 s` (`30 min`) |
| `penalty_half_life` / `penalty_growth` | `300 s` / `2.0x` | `180 s` / `2.0x` | `600 s` / `2.4x` |
| `exploration_ms` | `90.0 ms` | `120.0 ms` | `45.0 ms` |

---

## 4. Hysteresis Stickiness, Staggered Hedged Failover & Resilience

### Hysteresis Anti-Flap Stickiness

When a bucket already has an unexpired sticky node (within `host_sticky_ttl`) that is healthy (`alive == true`, `consecutive_fails == 0`, `penalty < 0.5` both globally and in bucket stats) and within the safety bound (`sticky_cost <= 2 * min_cost + 50 ms`), a challenger takes over rank `#0` **only** if it decisively beats the sticky node on **both** criteria:

```text
challenger_cost <= sticky_cost * (1.0 - hysteresis_ratio)
AND (sticky_cost - challenger_cost) >= hysteresis_abs_ms
```

Small RTT fluctuations no longer cause constant exit-IP flapping on sessions like banking, AI chats, or video streams, while any hard failure, soft-fail spike, or penalty `>= 0.5` immediately drops stickiness for instant failover.

### 2-Way Staggered Hedged Failover

When a Smart Selection group has `>= 2` ranked members, `SmartGroup::dial_tcp` protects against silent TCP blackholes and stalled TLS handshakes using a 2-way staggered hedge:

1. Dial rank `#0` immediately and arm a dynamic hedge timer (`SmartEngine::hedge_delay_ms`):
   - Prior failure / unhealthy (`!alive || consecutive_fails > 0`): **`120 ms`**
   - Sampled node (`samples > 0`): `clamp(ewma_ms * 1.8, 180 ms, 600 ms)`
   - Cold / unsampled node: **`260 ms`**
2. **Happy path**: If rank `#0` connects before the hedge fires, rank `#1` is never dialed (zero redundant traffic).
3. **Hedged path**: If the timer fires while rank `#0` is still pending, rank `#1` is dialed concurrently and raced against rank `#0`.
   - Whichever finishes first and passes `soft_fail_threshold_ms` wins immediately.
   - If rank `#1` wins while rank `#0` is still pending, rank `#0`'s dial future is dropped cleanly without penalizing it for cancellation, and a `"hedged_win"` decision event is recorded.
   - If either candidate errors during the race, failure feedback is recorded and the surviving future continues. If both fail or soft-fail, dialing falls through sequentially across rank `#2..` (retaining the fastest soft-failed stream as fallback if all later nodes fail).
4. Single-member groups skip hedging with zero extra overhead.

### Network Change (`EGRESS_GENERATION`) Penalty Decay

When the host changes upstream network interfaces or DNS egress generation (`dns::resolver::current_egress_generation()` increments), `SmartEngine` automatically detects the bump on the next ranking pass:

- Decays penalties by `75%` (`penalty *= 0.25`) across all global and per-bucket stats.
- Resets `alive = true` and clamps `consecutive_fails = min(consecutive_fails, 1)`.
- Records an `"egress_reset"` decision event.

Nodes that were temporarily unreachable on a previous Wi-Fi/cellular network recover immediately without waiting out long exponential penalty half-lives.

### State Preservation Across Provider Refresh & Config Hot-Reload

- **Provider Refresh**: `sync_members` remaps live `MemberStats`, sticky `hosts`, per-bucket `targets`, and `preferred` pointers in place whenever `proxy-providers` add, remove, or reorder nodes.
- **Hot-Reload (`PUT /configs` & `SIGHUP`)**: `Tunnel::reload_config_with_providers` and `fork_for_snapshot` transfer the live `Arc<SmartEngine>` to same-name `Smart` groups via `inherit_runtime_state`, re-applying any changed `mode` (`set_mode`) and syncing the updated member roster (`sync_members`). Learned RTT, throughput, and bucket affinities survive reloads without cold-start regression.

---

## 5. Underlying Proxy Chains (`type: relay` & `dialer-proxy`)

Smart v2 extends failover and feedback writeback into chained proxy topologies—both `type: relay` policy groups and node-level `dialer-proxy` (Clash/Mihomo alias: `underlying-proxy`):

```yaml
proxies:
  - name: entry-a
    type: halo
    server: entry-a.example.com
    port: 443
    password: "<HALO_KEY>"

  - name: entry-b
    type: halo
    server: entry-b.example.com
    port: 443
    password: "<HALO_KEY>"

  # Node-level dialer-proxy backed by a Smart Selection group
  - name: residential-exit
    type: socks5
    server: exit.example.net
    port: 1080
    dialer-proxy: SMART-ENTRY   # alias: underlying-proxy

proxy-groups:
  - name: SMART-ENTRY
    type: smart
    mode: balanced
    proxies:
      - entry-a
      - entry-b

  # Relay group with a Smart hop
  - name: CHAIN-RELAY
    type: relay
    proxies:
      - SMART-ENTRY
      - residential-exit
```

- **Up to 3 Automatic Retries per Connection**: Rather than freezing a Smart hop to one static leaf before dialing, both `PolicyGroup::dial_relay` and `DialerProxyOutbound` request up to `3` ranked candidates via `relay_candidates`.
- **End-to-End Handshake Verification & Feedback Writeback**: If dialing candidate `#0` fails **or** establishing the next hop over that tunnel (`dial_tcp_over`) fails, Fletch calls `record_relay_feedback` (penalizing the failing member in `SmartEngine`) and immediately retries candidate `#1` (and `#2`) within the same client connection. On success, positive latency feedback and a `"relay_retry"` / selection event are recorded.
- **Cycle Validation**: `validate_config` rejects self-referential or cyclic `dialer-proxy` definitions at config load/check time (`fletch -t`).

---

## 6. Observability REST API

Smart v2 exposes two read-only endpoints on `external-controller` (honoring `secret` Bearer auth when configured) with `Cache-Control: no-store`:

### `GET /smart/decisions`

Returns recent selection, switch, hedge, failover, and relay-retry decisions across Smart Selection groups, sorted newest-first.

- **Query parameters**:
  - `group` (optional): Filter to a single Smart Selection group name.
  - `limit` (optional, default `128`, clamped `1..=512`): Maximum decision events returned (each Smart Selection group keeps a bounded ring buffer of `128` events).

```bash
curl -s "http://127.0.0.1:9090/smart/decisions?group=PROXY&limit=20"
```

Response shape:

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

### `GET /proxies/{name}/smart`

Inspects the live internal state of a single Smart Selection group, including per-member RTT/throughput/penalty telemetry, active sticky bucket bindings, and recent decisions.

- **Query parameters**:
  - `limit` (optional, default `128`): Maximum decision entries included in `decisions`.
- **Status codes**:
  - `200 OK` for any existing `type: smart` group.
  - `404 Not Found` (`{"message":"smart proxy group '<name>' not found"}`) if `{name}` does not exist or is not a `Smart` group.

```bash
curl -s "http://127.0.0.1:9090/proxies/PROXY/smart?limit=32"
```

Response shape:

```json
{
  "group": "PROXY",
  "mode": "balanced",
  "preferred": "",
  "egressGeneration": 1,
  "members": [
    {
      "tag": "halo-hk",
      "alive": true,
      "ewmaRttMs": 28.6,
      "firstByteMs": 41.2,
      "throughputKbps": 94210.5,
      "peakKbps": 128400.0,
      "jitterMs": 3.1,
      "failureRate": 0.0,
      "consecutiveFails": 0,
      "penalty": 0.0,
      "cost": 24.8,
      "samples": 18,
      "throughputSamples": 6,
      "urlTestLatencyMs": 32,
      "udpEwmaRttMs": 30.1,
      "udpAlive": true
    }
  ],
  "buckets": [
    {
      "network": "tcp",
      "bucket": "@google",
      "selected": "halo-hk",
      "ttlRemainingMs": 592400
    }
  ],
  "decisions": [ ... ]
}
```

### Decision `reason` Reference

| `reason` | Meaning |
| :--- | :--- |
| `initial_bind` | First node selected and bound for a `(network, bucket)` |
| `better_score` | Challenger decisively beat the previous sticky node past the hysteresis threshold |
| `hedged_win` | Staggered rank `#1` hedge dial beat a stalled rank `#0` dial |
| `hard_fail` | Selected candidate encountered a hard connection failure |
| `soft_fail_latency` | Dial succeeded but exceeded `soft_fail_threshold_ms` |
| `first_byte_fail` | Stream failed before receiving its first response byte |
| `relay_retry` | Smart Selection group succeeded via candidate retry as a `relay` or `dialer-proxy` hop |
| `manual_pin` | Operator pinned a preferred member via `PUT /proxies/{name}` |
| `egress_reset` | Host `EGRESS_GENERATION` changed; member penalties decayed and dead flags cleared |

---

## 7. Hot-Path Overhead & Source Mapping

Smart v2's bucketing and ranking hot paths run entirely in userspace memory with stack-allocated domain lowercasing (`<= 256 B`), zero-copy `mmap` `.fgd` ASN lookups, lock-free `ArcSwap` member resolution, and zero active probing traffic. Verified `v0.22.0` release microbenchmarks (`Windows x86_64`):

| Hot Path | Latency (`ns/op`) | Throughput |
| :--- | ---: | ---: |
| `derive_smart_bucket` — Ecosystem (`@google`) | **`39.8 ns/op`** | `25.14M ops/s` |
| `derive_smart_bucket` — Registrable Domain (`example.co.jp`) | **`45.9 ns/op`** | `21.79M ops/s` |
| `derive_smart_bucket` — Direct-IP `.fgd` ASN (`asn:15169`) | **`81.7 ns/op`** | `12.24M ops/s` |
| `MemberSource` / `SmartGroup` candidate resolution (100 proxies + 2 regexes) | **`26.4 ns/op`** | `479.2x` vs uncached |

- **Core engine, bucketing, throughput scoring, hysteresis & decision ring**: `fletch/src/proxy/group/smart_engine.rs`
- **Passive stream first-byte & throughput observer (`FirstByteObserveStream`)**: `fletch/src/common/stream.rs`
- **`SmartGroup`, 2-way staggered hedged dial, relay candidates & reload inheritance**: `fletch/src/proxy/group/smart.rs`
- **`PolicyGroup::dial_relay` Smart hop retry**: `fletch/src/proxy/group/mod.rs`
- **`DialerProxyOutbound` (`dialer-proxy` / `underlying-proxy`) & GeoData wiring**: `fletch/src/routing.rs`, `fletch/src/config/mod.rs`, `fletch/src/tunnel.rs`
- **REST observability endpoints (`/smart/decisions`, `/proxies/{name}/smart`)**: `fletch/src/hub/mod.rs`
