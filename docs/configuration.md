# Fletch Client Configuration Reference (`v0.22.0`)

Fletch uses Clash / Mihomo-compatible YAML configurations with clean-room extensions for **Halo v1** ([`halo/overview.md`](halo/overview.md)), **Smart Selection v2** ([`smart.md`](smart.md)), multi-protocol server listeners ([`server.md`](server.md)), and the Controller REST/WS API ([`api-and-cli.md`](api-and-cli.md)).

The YAML loader automatically strips UTF-8 BOMs, expands YAML merge keys (`<<`), drops `null` entries, accepts lenient booleans (`true`/`false`/`yes`/`no`/`on`/`off`/`1`/`0`) and stringified ports, and auto-quotes numeric- or boolean-looking sensitive scalars (`short-id`, `private-key`, `password`, `secret`, `obfs-password`, `username`) so unquoted hex values like `short-id: 01234567` never lose leading zeroes.

Validate any config before starting Fletch:

```bash
fletch -c config.yaml -t
```

---

## 1. Top-Level Client & Runtime Options

```yaml
mixed-port: 7890
# port: 7891          # optional HTTP-only inbound
# socks-port: 7892    # optional SOCKS5-only inbound
allow-lan: false
bind-address: "*"
mode: rule            # rule | global | direct
log-level: info       # debug | info | warning | error | silent
ipv6: false
tcp-concurrent: true
unified-delay: true
find-process-mode: off # off | always | strict
keep-alive-idle: 15
keep-alive-interval: 15
geodata-mode: true
geodata-loader: memconservative
geo-auto-update: false

external-controller: 127.0.0.1:9090
secret: ""
# external-ui: ui
# external-ui-url: ""

profile:
  store-selected: true
  store-fake-ip: true

sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: false
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443]
  skip-domain:
    - Mijia Cloud
  skip-dst-address:
    - 192.168.0.0/16
```

### Runtime Key Reference

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `mixed-port` | `u16` | `0` (off) | Combined HTTP + SOCKS5 inbound listener port (supports UDP Associate). |
| `port` | `u16` | `0` (off) | Dedicated HTTP proxy inbound port. |
| `socks-port` | `u16` | `0` (off) | Dedicated SOCKS5 inbound port. |
| `allow-lan` | `bool` | `false` | Allow connections from non-loopback addresses when `true`. |
| `bind-address` | `string` | `"*"` | Bind IP when `allow-lan: true` (`"*"`, `0.0.0.0`, `::`, or a specific IP). |
| `mode` | `string` | `"rule"` | Routing mode: `rule` (evaluate `rules:`), `global` (route via `GLOBAL`), or `direct` (bypass all proxies). |
| `log-level` | `string` | `"info"` | Minimum log verbosity: `debug`, `info`, `warning`, `error`, or `silent`. |
| `ipv6` | `bool` | `false` | Enable IPv6 handling across TUN and inbound listeners (DNS IPv6 is configured under `dns.ipv6`). |
| `tcp-concurrent` | `bool` | `true` | Concurrent multi-IP TCP dialing (races up to 4 resolved IPs per batch). |
| `unified-delay` | `bool` | `true` | Measures proxy delay end-to-end across protocol handshake + HTTP probe response. |
| `find-process-mode` | `string` | `"off"` | Socket-to-PID resolution for `PROCESS-NAME` / `PROCESS-PATH` rules (`off`, `always`, `strict`; warm cache `~9.6 ns/op` on Windows). |
| `keep-alive-idle` | `u64` | `15` | TCP keepalive idle timeout in seconds (clamped `1..=7200`; `0` disables TCP keepalive). |
| `keep-alive-interval` | `u64` | `15` | TCP keepalive probe interval in seconds (clamped `1..=600`). |
| `geodata-mode` | `bool` | `true` | Prefer compiled `fletch.fgd` v2 / `.dat` GeoData over `.mmdb` fallback. |
| `geodata-loader` | `string` | `"memconservative"` | GeoData loader preference (`fletch.fgd` v2 uses zero-copy `mmap`). |
| `geo-auto-update` | `bool` | `false` | Toggle automatic GeoData updates where configured. |
| `external-controller` | `string` | `""` | Controller REST/WebSocket API listen address (see [`api-and-cli.md`](api-and-cli.md)). |
| `external-ui` | `string` | `""` | Local directory served at `/ui` by the Controller API. |
| `secret` | `string` | `""` | Bearer token / WebSocket `?token=` secret for Controller API authentication. |

### `profile:` Persistence

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `profile.store-selected` | `bool` | `false` | Persist manual `select` / `smart` selections in `<workdir>` across restarts. |
| `profile.store-fake-ip` | `bool` | `false` | Persist Fake-IP mappings to disk (skipped on pure servers with `!dns.enable && !tun.enable`). |

### `sniffer:` Protocol Sniffing

Extracts real hostnames from HTTP `Host` headers, TLS `ClientHello` SNI, and QUIC `Initial` packets for rule evaluation and optional destination override.

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `sniffer.enable` | `bool` | `false` | Enable TCP (`HTTP`/`TLS`) and UDP (`QUIC`) protocol sniffing. |
| `sniffer.force-dns-mapping` | `bool` | `false` | Sniff connections that were resolved via Fake-IP or DNS mapping. |
| `sniffer.parse-pure-ip` | `bool` | `true` | Sniff connections targeting raw IP literals without a hostname. |
| `sniffer.override-destination` | `bool` | `false` | Replace the connection destination host with the sniffed hostname by default. |
| `sniffer.sniff.<PROTO>.ports` | `list` | `[]` | Ports or ranges (`80`, `8080-8880`) for `HTTP`, `TLS`, or `QUIC`. |
| `sniffer.sniff.<PROTO>.override-destination` | `bool?` | inherit | Per-protocol override for `override-destination`. |
| `sniffer.skip-domain` | `list` | `[]` | Wildcard domain patterns excluded from sniffing overrides. |
| `sniffer.skip-dst-address` | `list` | `[]` | Destination IP CIDRs excluded from sniffing. |

For multi-protocol server `listeners:`, see [`server.md`](server.md).

---

## 2. Client Outbounds (`proxies:`)

Every entry in `proxies:` requires `name`, `type`, `server`, and `port` (except inline local pseudo-types `direct`, `reject`, `reject-drop`). Built-in targets `DIRECT`, `REJECT`, `REJECT-DROP`, `PASS`, `COMPATIBLE`, and `GLOBAL` are always registered automatically.

### Supported Outbound Protocols (9 Protocols)

| Protocol | `type` Values | UDP Default | Key Protocol Options |
| :--- | :--- | :---: | :--- |
| **Halo v1** | `halo` | `true` | `password`, `network` (`auto`\|`quic`\|`h3`\|`h2`\|`tcp`), `flow` (`auto`\|`halo-splice`\|`halo-cdn`), `obfs: salamander` + `obfs-password`, `congestion-controller`, `udp-relay-mode`, `h2-opts.path` |
| **VLESS** | `vless` | `true` | `uuid`, `tls`, `flow` (`xtls-rprx-vision`\|`xtls-rprx-vision-udp443`), `reality-opts` (`public-key`, `short-id`), `client-fingerprint`, `packet-encoding: xudp`, stream transports |
| **Hysteria2** | `hysteria2`, `hy2` | `true` | `password`, `up`, `down` (Brutal pacing), `obfs: salamander` + `obfs-password`, `alpn` (default `["h3"]`) |
| **TUIC v5** | `tuic` | `true` | `uuid`, `password`, `congestion-controller` (`bbr`\|`cubic`\|`newreno`), `udp-relay-mode` (`native`\|`quic`), `obfs: salamander` + `obfs-password`, `alpn` (default `["h3"]`) |
| **AnyTLS v2** | `anytls` | `true` | `password`, `disable-reuse`, `idle-session-check-interval`, `idle-session-timeout`, `min-idle-session`, UoT v2 UDP |
| **Shadowsocks** | `ss`, `shadowsocks` | `true` | `cipher` (Classic AEAD + SS-2022 BLAKE3), `password` (or EIH `server_psk:user_psk`) |
| **Trojan** | `trojan` | `true` | `password`, `tls` (default `true`), stream transports |
| **VMess** | `vmess` | `true` | `uuid`, `alterId`/`alter-id` (`0`, AEAD), `cipher` (`auto`\|`aes-128-gcm`\|`chacha20-poly1305`\|`none`\|`zero`), `tls`, stream transports |
| **SOCKS5 / HTTP** | `socks5`, `socks`, `http`, `https` | `true` (`socks5`) / `false` (`http`/`https`) | `username`, `password`, `tls` (forced `true` for `https`) |

### Common TLS & Stream Transport Options

Used by `vless`, `trojan`, `vmess` (and TLS fields by `halo`, `hysteria2`, `tuic`, `anytls`, `socks5`, `http`):

| Option | Description |
| :--- | :--- |
| `tls` | Enable TLS (`true` by default on `trojan`, `halo`, `anytls`, `https`, and VLESS with `reality-opts`). Uses `rustls` on the `ring` crypto backend. |
| `sni` / `servername` | TLS Server Name Indication. Resolution fallback order: `sni` -> `servername` -> `ws-opts.headers.Host` -> `server`. |
| `alpn` | ALPN list (string or array). Auto-populated as `["h2"]` for `h2`/`grpc`, `["http/1.1"]` for TLS `ws`/`httpupgrade`, and `["h3"]` for QUIC protocols (`halo`, `hysteria2`, `tuic`) when omitted. |
| `client-fingerprint` | uTLS ClientHello profile for VLESS REALITY: `chrome` (default), `firefox`, `safari` (`ios`), `edge`, `random` (`randomized`). |
| `skip-cert-verify` | Disable TLS certificate verification (default `false`; use only for testing or self-signed dev labs). |
| `network` | Stream transport: `tcp` (default), `ws`, `h2`, `grpc`, `http`, `httpupgrade`. |
| `ws-opts` | `{ path: "/", headers: { Host: "..." }, max-early-data: 0, early-data-header-name: "" }` (also read by `httpupgrade`). |
| `h2-opts` | `{ path: "/", host: ["..."] }`. |
| `grpc-opts` | `{ grpc-service-name: "GunService" }`. |
| `http-opts` | `{ method: "GET", path: ["/"], headers: { Host: ["..."] } }` (also read by `httpupgrade`). |
| `pre-connect` | Standby pool of pre-handshaked carriers (TCP + TLS/REALITY) for `vless`, `trojan`, and `vmess` over `network: tcp`, so a new connection skips 2+ RTTs of setup. Default `4` for TLS, `0` (off) for REALITY (opt in with an explicit count; pools of idle handshakes are a traffic-analysis signal), max `8`, `0` disables. Refills only after real (non delay-probe) dials; standbys expire after `3 s` (below Xray's default `4 s` handshake timeout) or on network changes and are closed promptly, so idle outbounds hold no extra connections. |

### Protocol Examples & Specifics

```yaml
proxies:
  # 1. Halo v1 (auto QUIC/H3 + H2 + TCP Splice, zero-RTT, Salamander obfs)
  - name: halo-hk
    type: halo
    server: edge.example.com
    port: 443
    password: "<fletch keygen halo>"
    sni: edge.example.com
    network: auto               # auto | quic (h3) | h2 | tcp
    flow: auto                  # auto | halo-splice (splice) | halo-cdn (cdn -> forces h2)
    obfs: salamander            # optional UDP obfuscation
    obfs-password: "sal-secret"
    congestion-controller: bbr  # bbr | cubic | newreno
    udp-relay-mode: auto        # auto | quic (native) | stream (h2|tcp)
    # Optional Halo tuning (also accepted in halo:// share links):
    # port-hop-interval: 0
    # traffic-class: auto       # auto | interactive (low-latency) | standard | bulk
    # auto-policy: dynamic      # dynamic | fixed
    # auto-headstart-ms: 90
    # auto-cooldown-ms: 30000

  # 2. VLESS + REALITY + XTLS-Vision + XUDP
  - name: vless-reality
    type: vless
    server: 203.0.113.10
    port: 443
    uuid: "11111111-2222-3333-4444-555555555555"
    tls: true
    network: tcp                # Vision requires network: tcp + TLS/REALITY
    flow: xtls-rprx-vision      # or xtls-rprx-vision-udp443
    servername: www.microsoft.com
    client-fingerprint: chrome
    packet-encoding: xudp       # zero-spawn XUDP UDP multiplexing
    reality-opts:
      public-key: "<base64url-pubkey>"
      short-id: "01234567"

  # 3. Hysteria2 (QUIC + optional Brutal pacing + Salamander)
  - name: hy2-sg
    type: hysteria2
    server: hy2.example.com
    port: 443
    password: "hy2-password"
    up: "100 Mbps"
    down: "500 Mbps"
    obfs: salamander
    obfs-password: "sal-password"
    sni: hy2.example.com

  # 4. TUIC v5 (QUIC + EKM auth + native/stream UDP)
  - name: tuic-jp
    type: tuic
    server: tuic.example.com
    port: 443
    uuid: "11111111-2222-3333-4444-555555555555"
    password: "tuic-password"
    congestion-controller: bbr  # bbr | cubic | newreno
    udp-relay-mode: native      # native (QUIC datagrams) | quic (uni streams)
    sni: tuic.example.com

  # 5. AnyTLS v2 (multiplexed TLS session pool + UoT v2)
  - name: anytls-us
    type: anytls
    server: any.example.com
    port: 443
    password: "anytls-password"
    sni: any.example.com
    disable-reuse: false
    idle-session-check-interval: 30
    idle-session-timeout: 30
    min-idle-session: 0
    # Optional extra pool keys:
    # max-streams-per-session: 4     # clamped 1..=64
    # idle-session-timeout-ms: 30000
    # reused-stream-timeout-ms: 5000
    # fresh-stream-timeout-ms: 10000

  # 6. Shadowsocks (Classic AEAD & SS-2022 EIH)
  # Classic ciphers: aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305 (chacha20-poly1305)
  # SS-2022 ciphers: 2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm, 2022-blake3-chacha20-poly1305
  - name: ss2022-hk
    type: ss
    server: ss.example.com
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: "<server-psk>:<user-psk>" # single base64 PSK or server:user EIH (AES-GCM only)
    udp: true

  # 7. Trojan (TLS + WS/H2/gRPC/HTTPUpgrade)
  - name: trojan-ws
    type: trojan
    server: tr.example.com
    port: 443
    password: "trojan-password"
    sni: tr.example.com
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: tr.example.com

  # 8. VMess (AEAD, SHA-NI hardware accelerated KDF)
  - name: vmess-grpc
    type: vmess
    server: vm.example.com
    port: 443
    uuid: "11111111-2222-3333-4444-555555555555"
    alterId: 0
    cipher: auto                # auto (aes-128-gcm) | aes-128-gcm | chacha20-poly1305 | none | zero
    tls: true
    sni: vm.example.com
    network: grpc
    grpc-opts:
      grpc-service-name: GunService

  # 9. SOCKS5 / HTTP outbound (with optional TLS & auth)
  - name: exit-socks
    type: socks5
    server: 198.51.100.20
    port: 1080
    username: alice
    password: secret
    dialer-proxy: ENTRY-SMART   # alias: underlying-proxy
```

> [!NOTE]
> For **Halo v1** carrier details, CDN mode (`flow: halo-cdn`), and wire protocol specifications, see [`halo/overview.md`](halo/overview.md). For QUIC protocols (`halo`, `hysteria2`, `tuic`), Fletch automatically configures `4 MiB` `SO_RCVBUF`/`SO_SNDBUF` UDP socket buffers on Windows to prevent Winsock burst packet loss.

### Node-Level Chaining with `dialer-proxy` (`underlying-proxy`)

Any TCP-chainable outbound (`vless`, `trojan`, `vmess`, `ss`, `socks5`, `http`, etc.) can specify `dialer-proxy` (or its alias `underlying-proxy`) to tunnel its outer connection through another proxy or proxy group:

```yaml
proxies:
  - name: residential-exit
    type: socks5
    server: 198.51.100.50
    port: 1080
    dialer-proxy: ENTRY-SMART   # routes residential-exit's TCP dial through ENTRY-SMART
```

- **Cycle Validation**: `validate_config` rejects self-references (`dialer-proxy` equal to `name`) and multi-node cycles (`A -> B -> A`).
- **Smart Selection v2 Auto-Retry**: When `dialer-proxy` points to a `type: smart` group, Fletch fetches up to `3` ranked candidates for the exit server endpoint. If either the entry dial or the exit node's `dial_tcp_over` handshake fails, Fletch immediately retries the next candidate and records failure/success feedback (`relay_retry`) back into the Smart Selection v2 engine.
- **TCP-Only**: `dialer-proxy` wraps TCP streams (`udp` is disabled on the chained node).

---

## 3. Policy Groups, `proxy-providers`, and `rule-providers`

### Policy Groups (`proxy-groups:`)

| Type | Behavior & Key Options |
| :--- | :--- |
| `select` | Manual node selection (`PUT /proxies/{name}`). If no `GLOBAL` group is declared, Fletch synthesizes a `GLOBAL` selector containing all groups, static proxies, provider proxies, and `DIRECT`. |
| `url-test` | Automatically picks the lowest-latency healthy member using `url` (default `http://www.gstatic.com/generate_204`), `interval`, `timeout`, `tolerance` (default `150` ms), `expected-status`, and `lazy`. |
| `fallback` | Ordered failover using `url` and `interval`; dials healthy members in declared order before falling back to remaining members if all healthy members fail. |
| `load-balance` | Distributes traffic across members via `strategy: consistent-hashing` (default, FNV-1a hash of normalized host) or `strategy: round-robin`. |
| `relay` | Chains listed hops sequentially for TCP (`disable-udp` enforced). When a hop uses **Smart Selection v2** (`type: smart`), the hop remains unflattened and automatically retries up to `3` ranked candidates with feedback writeback on hop dial or next-hop handshake failure. |
| `smart` | **Smart Selection v2** adaptive routing (`mode: balanced \| latency \| stable`) with ecosystem/ASN bucketing, passive throughput scoring, hysteresis stickiness, and staggered hedged failover. See [`smart.md`](smart.md). |

#### Common Group Membership & Filtering Options

All group types share a generation-cached `MemberSource` (`~26.4 ns/op` lookup across 100 proxies + 2 regexes):

- `proxies`: static list of proxy/group names (cyclic references are rejected at config load).
- `use`: list of `proxy-providers` names to include dynamically.
- `include-all` / `include-all-proxies` / `include-all-providers`: boolean flags to include all static proxies and/or all provider proxies.
- `filter` / `exclude-filter`: Rust regex patterns applied to member names.
- `exclude-type`: `|`-separated protocol types to exclude (e.g., `socks5|http`).
- `empty-fallback`: proxy/group target used if dynamic filters yield zero members.
- `disable-udp`, `hidden`, `icon`, `max-failed-times`, `lazy`.

```yaml
proxy-groups:
  - name: PROXY
    type: smart
    mode: balanced
    url: http://www.gstatic.com/generate_204
    interval: 300
    use: [main-sub]
    exclude-filter: "(?i)expire|traffic"
    empty-fallback: DIRECT

  - name: CHAIN
    type: relay
    proxies:
      - PROXY
      - residential-exit
```

### `proxy-providers:` & Supported Share-Link URIs

```yaml
proxy-providers:
  main-sub:
    type: http                 # http | file
    url: "https://example.com/sub"
    path: providers/main.yaml  # relative to workdir; '..' traversal rejected
    interval: 3600
    filter: "(?i)hk|jp|sg"
    exclude-filter: "(?i)test"
    exclude-type: "http|socks5"
```

Provider payloads are auto-detected in order:
1. Clash YAML (`proxies:` sequence or bare YAML proxy list).
2. Plaintext or Base64-encoded newline-delimited share-link subscriptions supporting **all 9 URI schemes**:
   - `halo://` (supports `network`/`type`/`net`, `flow`, `obfs`, `obfs-password`, `congestion-controller`, `udp-relay-mode`/`udp-mode`, `path`, `host`, `sni`/`peer`, `alpn`, `allowInsecure`/`insecure`, plus Halo tuning query params `port-hop-interval`, `traffic-class`, `auto-policy`, `auto-headstart-ms`, `auto-cooldown-ms`)
   - `vless://` (`security=tls|reality`, `pbk`, `sid`, `fp`/`client-fingerprint`, `flow`, `packetEncoding`, `type`/`net`, `host`, `path`, `serviceName`, `sni`, `alpn`)
   - `vmess://` (standard Base64 JSON payload)
   - `ss://` (SIP002 / legacy Base64; classic AEAD & SS-2022; SIP003 `plugin` query params are rejected)
   - `trojan://`
   - `anytls://`
   - `hysteria2://` / `hy2://` (`obfs`, `obfs-password`, `sni`, `alpn`, `insecure`)
   - `tuic://` (`congestion_control`, `udp_relay_mode`, `sni`, `alpn`, `insecure`)
   - `socks5://` / `socks://`

Duplicate node names in share-link lists are automatically deduplicated with ` (2)`, ` (3)` suffixes.

### `rule-providers:` (YAML / Text / `.mrs`)

```yaml
rule-providers:
  reject-domains:
    type: http                 # http | file
    behavior: domain           # domain | ipcidr (ip-cidr) | classical
    format: mrs                # yaml | text | mrs (auto-detected from extension if omitted)
    url: "https://example.com/reject.mrs"
    path: rules/reject.mrs
    interval: 86400
```

- **Formats**: `yaml` (`payload:` list), `text` (one entry per line, auto-detected for `.txt`/`.list`), and `mrs` (zstd-compressed Mihomo Rule Set v1, auto-detected for `.mrs`).
- **Behavior Constraint**: `format: mrs` supports `domain` and `ipcidr` behaviors only (`classical` with `mrs` is rejected during validation).
- **Zero-Copy `.fgd` Sidecar Cache**: `domain` and `ipcidr` rule-providers are compiled into `mmap`-backed `.fgd` sidecar files (`<cache>.fgd` + `.fgd.meta`) for instant warm reloads and minimal RSS.

---

## 4. Routing Rules (`rules:`)

Rules are evaluated top-to-bottom in `mode: rule` using indexed dispatch (zero-alloc stack `HostLower`, flat reverse-label suffix radix-trie, IPv4 radix tree, and 64-bit word bitsets — `~26.9 ns/op` across 50,005 mixed rules).

Syntax: `TYPE,PAYLOAD,TARGET[,no-resolve]` (lines starting with `#` or `//` are ignored).

| Category | Rule Type | Payload Example | Notes |
| :--- | :--- | :--- | :--- |
| **Domain** | `DOMAIN` | `DOMAIN,api.github.com,PROXY` | Exact case-insensitive host match. |
| | `DOMAIN-SUFFIX` | `DOMAIN-SUFFIX,google.com,PROXY` | Matches `google.com` and `*.google.com`. |
| | `DOMAIN-KEYWORD` | `DOMAIN-KEYWORD,openai,PROXY` | Substring match (Bloom-prefiltered). |
| | `DOMAIN-WILDCARD` | `DOMAIN-WILDCARD,*.cdn.example.*,PROXY` | Wildcard match (`*`, `?`, `+.`). |
| | `DOMAIN-REGEX` | `DOMAIN-REGEX,^rr\d+\.googlevideo\.com$,PROXY` | Rust regex; parsed with `rsplit_once` so commas inside regex quantifiers `{1,3}` work. |
| **IP & ASN** | `IP-CIDR`, `IP-CIDR6` | `IP-CIDR,10.0.0.0/8,DIRECT,no-resolve` | Destination IPv4/IPv6 CIDR (single IP accepted). |
| | `SRC-IP-CIDR` | `SRC-IP-CIDR,192.168.1.0/24,PROXY` | Client source IP CIDR. |
| | `IP-ASN` | `IP-ASN,15169,PROXY,no-resolve` | Destination ASN via `fletch.fgd` v2 / `ASN.mmdb`. |
| | `SRC-IP-ASN` | `SRC-IP-ASN,13335,DIRECT` | Source IP ASN lookup. |
| **GeoData** | `GEOIP` | `GEOIP,PRIVATE,DIRECT,no-resolve` | Country code or built-in `PRIVATE` (RFC1918/loopback/CGNAT/ULA/link-local). |
| | `GEOSITE` | `GEOSITE,google@cn,DIRECT` | GeoSite category with optional `@attr` filter. |
| **Port & Net** | `DST-PORT` | `DST-PORT,80/443/8000-8080,PROXY` | Single port, `start-end` range, or `/` / `,`-delimited list. |
| | `SRC-PORT` | `SRC-PORT,10000-20000,DIRECT` | Client source port/range. |
| | `NETWORK` | `NETWORK,udp,DIRECT` | Transport protocol: `tcp` or `udp`. |
| **Inbound** | `IN-TYPE` | `IN-TYPE,TUN,PROXY` | Inbound type (e.g., `Mixed`, `HTTP`, `SOCKS5`, `TUN`, listener type). |
| | `IN-NAME` | `IN-NAME,halo-in,DIRECT` | Named listener from `listeners:`. |
| | `IN-PORT` | `IN-PORT,7890,PROXY` | Inbound listening port/range. |
| | `IN-USER` | `IN-USER,alice,PROXY` | Authenticated inbound username. |
| **Process** | `PROCESS-NAME` | `PROCESS-NAME,curl.exe,DIRECT` | Case-insensitive executable name (requires `find-process-mode` != `off`). |
| | `PROCESS-PATH` | `PROCESS-PATH,C:\Tools\app.exe,DIRECT` | Full process path (slash-normalized on Windows). |
| **Rule-Set** | `RULE-SET` | `RULE-SET,reject-domains,REJECT` | References a `rule-providers:` entry (cycle-guarded to depth `8`). |
| **Logical** | `AND`, `OR`, `NOT` | `AND,((NETWORK,udp),(DST-PORT,443)),REJECT` | Nestable boolean predicates up to depth `16`; `NOT` takes exactly 1 child. |
| **Fallback** | `MATCH` (`FINAL`) | `MATCH,PROXY` | Catch-all final rule (implicit `no-resolve`). |

### `no-resolve` Semantics

Appending `,no-resolve` to `IP-CIDR`, `IP-CIDR6`, `IP-ASN`, `GEOIP`, `RULE-SET`, or individual children inside `AND`/`OR`/`NOT` (e.g. `NOT,((GEOIP,CN,no-resolve)),PROXY`) prevents Fletch from performing a DNS lookup on domain-based connections just to test that rule. Without `no-resolve`, the first IP-dependent rule triggers DNS resolution if `dst_ip` is not yet known.

---

## 5. DNS & Fake-IP (`dns:` & `hosts:`)

```yaml
hosts:
  "router.local": 192.168.1.1
  "*.dev.local":
    - 127.0.0.1
    - "::1"

dns:
  enable: true
  listen: 127.0.0.1:1053
  ipv6: false
  enhanced-mode: fake-ip        # redir-host (default) | fake-ip
  use-hosts: true
  use-system-hosts: true
  respect-rules: false
  prefer-h3: false
  direct-nameserver-follow-policy: false

  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: fc00::/18     # active when dns.ipv6: true
  fake-ip-filter-mode: blacklist # blacklist (default) | whitelist
  fake-ip-filter:
    - "*.lan"
    - "+.stun.*.*"
    - "geosite:private"
    - "rule-set:local-bypass"

  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  proxy-server-nameserver:
    - https://dns.alidns.com/dns-query
  nameserver:
    - https://dns.alidns.com/dns-query
    - tls://223.5.5.5:853
  direct-nameserver:
    - 223.5.5.5
  fallback:
    - https://1.1.1.1/dns-query#PROXY
    - https://dns.google/dns-query#PROXY
  fallback-filter:
    geoip: true
    geoip-code: CN              # default: CN (also supports PRIVATE)
    ipcidr:
      - 240.0.0.0/4
    domain:
      - "+.google.com"
  nameserver-policy:
    "geosite:cn": 223.5.5.5
    "rule-set:corp-domains": tcp://10.0.0.53:53
    "+.internal.example.com":
      - 10.0.0.53
```

### Upstream URI Formats & Resolution Mechanics

- **Supported Schemes**:
  - Plain UDP: `223.5.5.5`, `1.1.1.1:53`, `udp://8.8.8.8:53`
  - TCP: `tcp://8.8.8.8:53`
  - DNS-over-TLS (DoT): `tls://dns.quad9.net:853` (default port `853`)
  - DNS-over-HTTPS (DoH): `https://dns.google/dns-query` (persistent HTTP/2 connection pooling, default path `/dns-query`, default port `443`)
  - System / DHCP: `system` or `dhcp://system`
- **Detour Suffix (`#ProxyName`)**: Appending `#PROXY` routes that upstream's TCP/UDP/TLS/DoH queries through the named proxy or group.
- **Scoped Upstream Pools**:
  - `default-nameserver`: resolves hostnames of DoH/DoT servers (defaults to `223.5.5.5`, `119.29.29.29`).
  - `proxy-server-nameserver` & `proxy-server-nameserver-policy`: resolves proxy outbound server hostnames without creating routing loops (falls back to `default-nameserver`).
  - `nameserver`: primary query pool (up to 3 servers raced with a `180 ms` stagger and in-flight singleflight deduplication).
  - `direct-nameserver`: used for `DIRECT` outbounds (falls back to `nameserver`; respects `nameserver-policy` when `direct-nameserver-follow-policy: true`).
  - `nameserver-policy`: supports comma-separated exact domains, wildcards, `geosite:<category>`, and `rule-set:<name>` keys, ordered automatically by specificity.
  - `fallback` + `fallback-filter`: `fallback-filter.domain` matches short-circuit directly to `fallback` without waiting on `nameserver` (falling back to `nameserver` only if `fallback` fails). For other uncached queries, `nameserver` and `fallback` are queried concurrently so GeoIP (`geoip-code`, default `CN`) or `ipcidr` fallback triggers avoid a second sequential RTT; when `nameserver` passes all filters, the primary answer is returned immediately and the in-flight `fallback` future is cancelled. **Operator note**: domestic cache misses send one speculative query to `fallback` until `nameserver` completes, which may increase upstream query volume (rate-limit budget) and proxy detour bandwidth when `fallback` uses `#PROXY`.
- **Optimistic Cache (Prefetch + Serve-Stale)**: Positive answers with a TTL `>= 30 s` are refreshed in the background once a lookup lands in the last ~10% of the TTL (clamped to `2..=60 s`). After expiry they remain servable for `300 s`: lookups get the stale answer immediately (wire replies carry `TTL 1` so clients re-ask once the refresh lands) while one background refresh per name (retried at most every `5 s`) runs through the same singleflight as foreground queries. Applies to the standard, `direct-nameserver`, and `proxy-server-nameserver` scopes; lookups with a rule-set override and answers past the stale window always query upstream.

### Fake-IP & 16-Slot Wire Fast-Path

- **`fake-ip-filter` Patterns**: Supports exact domains, `+.example.com` (domain + subdomains), `.example.com` (subdomains only), `*.example.com` (single-label wildcard), general `*`/`?` globs, `geosite:<cat>`, and `rule-set:<name>`.
- **`fake-ip-filter-mode`**: `blacklist` (default: matching domains receive real DNS answers instead of Fake-IPs) or `whitelist` (only matching domains receive Fake-IPs).
- **16-Slot `thread_local!` Wire Fast-Path (`try_handle_dns_wire_fast`)**: When Fake-IP is active with IPv4 pool capacity `>= 1,024` and no `geosite:` / `rule-set:` filters in `fake-ip-filter`, DNS `A` wire queries bypass full async DNS parsing via an epoch-invalidated 16-slot thread-local cache (`~27.9 ns/op` / `35.9M qps` in `v0.22.0`). `hosts:` matches are served directly without populating the thread-local Fake-IP cache, and the epoch increments atomically on config reload, `/cache/fakeip/flush`, rule-set updates, or LRU pool eviction.

---

## 6. TUN Mode (`tun:`)

Fletch provides native Windows TUN support via **Wintun** (requires Administrator privileges for virtual adapter creation and route table updates).

```yaml
tun:
  enable: true
  device: "Dart TUN"
  stack: gvisor                 # gvisor (default: pure-Rust sharded smoltcp) | system (opt-in Windows TCP NAT)
  mtu: 9000                     # default: 9000 (clamped 1280..=65535; 0 -> 9000)
  auto-route: true
  strict-route: true
  auto-detect-interface: true
  inet4-address:
    - 198.18.0.1/30
  # inet6-address:              # defaults to fdfe:dcba:9876::1/126 when top-level ipv6: true
  #   - fdfe:dcba:9876::1/126
  dns-hijack:
    - any:53
    - tcp://any:53
```

### TUN Key Reference & Defaults

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `tun.enable` | `bool` | `false` | Start the Wintun virtual network interface. |
| `tun.device` | `string` | `"Dart TUN"` | Windows Wintun adapter name (deterministic adapter GUID derived from name). |
| `tun.stack` | `string` | `"gvisor"` | TCP/IP stack backend: `"gvisor"` (default, runs Fletch's pure-Rust sharded userspace `smoltcp` across `2–4` TCP shards + dedicated UDP worker) or `"system"` (opt-in Windows `SystemTcpNat`). |
| `tun.mtu` | `u32` | `9000` | Adapter MTU (`DEFAULT_TUN_MTU = 9000`, clamped `1280..=65535`; `0` resolves to `9000`). Uses MTU-aware asymmetric `smoltcp` buffers so 200+ concurrent streams stay lean without jumbo-frame drops. |
| `tun.inet4-address` | `list` | `["198.18.0.1/30"]` | IPv4 CIDR assigned to the TUN adapter. Fletch automatically derives the sibling address (e.g., `198.18.0.2`) as the adapter DNS server when `auto-route: true`. |
| `tun.inet6-address` | `list` | `[]` | Optional IPv6 CIDR (when top-level `ipv6: true` and omitted, defaults to `fdfe:dcba:9876::1/126`). |
| `tun.auto-route` | `bool` | `true` | Automatically install IPv4/IPv6 default routes (`0.0.0.0/1` + `128.0.0.0/1`) and adapter DNS settings (journaled and cleaned up automatically on exit). |
| `tun.strict-route` | `bool` | `true` | Enforce strict routing through the TUN interface. |
| `tun.auto-detect-interface` | `bool` | `true` | Track the active physical egress interface and bump `EGRESS_GENERATION` on network changes (also triggering Smart Selection v2 penalty decay). |
| `tun.dns-hijack` | `list` | `["any:53", "tcp://any:53"]` | Intercept UDP/TCP DNS traffic matching these endpoints and route it into Fletch's internal DNS/Fake-IP engine. |

### `smoltcp` Default vs Opt-In `system` TCP NAT

- **Default (`stack: gvisor` -> pure-Rust sharded `smoltcp`)**: Runs entirely in userspace without WFP / `tcpip.sys` hooks, avoiding Windows 11 24H2 kernel-driver BSOD issues while delivering multi-shard TCP throughput and low memory overhead.
- **Opt-In (`stack: system`)**: Starts `SystemTcpNat`, installs a scoped Windows Firewall rule, and runs an automatic `1,600 ms` self-probe. If firewall policy or host networking blocks the self-probe, Fletch automatically removes the firewall rule and falls back cleanly to `smoltcp`.

### External `wintun.dll` Resolution & SHA-256 Auto-Download

Fletch does **not** bundle `wintun.dll` inside the binary. When `tun.enable: true`, Fletch searches for an existing `wintun.dll` in order:
1. `<workdir>/wintun.dll`
2. `<fletch.exe directory>/wintun.dll`
3. `%SYSTEMROOT%\System32\wintun.dll`
4. Directories on `%PATH%`

If none is found, Fletch automatically downloads official Wintun `0.14.1` (`https://www.wintun.net/builds/wintun-0.14.1.zip`), verifies both the archive SHA-256 and the architecture-specific DLL SHA-256 (`amd64` / `arm64`), extracts it via `%SYSTEMROOT%\System32\tar.exe`, and atomically writes `<workdir>/wintun.dll`.

---

## See Also

- [`smart.md`](smart.md) — **Smart Selection v2** bucketing, passive throughput scoring, hysteresis, hedged failover, and decision API
- [`server.md`](server.md) — Multi-protocol server `listeners:`, TLS hot-reload, `block-private-egress`, and Linux `systemd` deployment
- [`api-and-cli.md`](api-and-cli.md) — Controller REST/WebSocket API, GeoData `.fgd` v2 compiler, `keygen`, and `fletch bench` CLI
- [`halo/overview.md`](halo/overview.md) — Complete Halo v1 protocol specification and `v0.22.0` benchmarks
