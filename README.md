# Fletch

[![CI](https://github.com/blakebill/fletch/actions/workflows/ci.yml/badge.svg)](https://github.com/blakebill/fletch/actions/workflows/ci.yml)
[![Release](https://github.com/blakebill/fletch/actions/workflows/release.yml/badge.svg)](https://github.com/blakebill/fletch/actions/workflows/release.yml)
[![GitHub Release](https://img.shields.io/github/v/release/blakebill/fletch)](https://github.com/blakebill/fletch/releases)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

Independent, lightweight, clean-room Rust proxy kernel (**client + server in a single pure-Rust `ring` binary**, zero OpenSSL dependency) featuring the native **Halo v1** multi-carrier protocol, Smart adaptive routing, zero-copy `fletch.fgd` GeoData, and Windows Wintun TUN.

---

## Highlights

- **Single Binary, Client & Server**: Ships full client + server in one LTO binary (`14.81 MiB` on Windows; fully static musl binaries on Linux), or compile slim single-role binaries with `--no-default-features --features client` / `--features server`.
- **Native Halo v1 Protocol**: Multi-carrier encrypted proxy protocol serving **QUIC / HTTP/3** (1-RTT pipelined Extended CONNECT, dual-regime BBR/Cubic/NewReno), **HTTP/2** (`0xfe` FastStream + `h2FastLane` QoS + pooled `halo-cdn`), and **TCP + HTTP/1.1 Upgrade** (standby-pooled zero-double-encryption TLS 1.3 raw record splice) on the same endpoint — with **`0.02%`** steady-state wire overhead (`1.0002x`), EKM connection-bound anti-replay auth, Salamander UDP obfuscation, live port hopping, `fast_lane` interactive QoS isolation, and RTT-adaptive dynamic `auto` carrier racing. See [docs/halo/overview.md](docs/halo/overview.md).
- **Smart Selection v2 (`type: smart`)**: Zero-config adaptive proxy routing featuring 3-tier target bucketing (14 built-in service ecosystems like `@google`/`@github`/`@openai`, `eTLD+1` normalization, and zero-copy `.fgd` direct-IP ASN grouping), passive transfer-speed scoring (`>= 256 KiB` & `>= 80 ms` anti-noise gate, zero active probe traffic), hysteresis anti-flap stickiness, 2-way staggered hedged failover, automatic retries + feedback writeback in `type: relay` groups and `dialer-proxy` (`underlying-proxy`) chains, `EGRESS_GENERATION` penalty decay, hot-reload state preservation, and real-time `/smart/decisions` & `/proxies/{name}/smart` observability APIs. See [docs/smart.md](docs/smart.md).
- **Full Modern Protocol Interoperability**: Native client outbounds and server `listeners:` across 9 protocol families (Halo v1, VLESS REALITY / XTLS-Vision / XUDP, Hysteria2, TUIC v5, AnyTLS v2 with 4-way session mux & on-demand slab growth, Shadowsocks Classic + 2022 EIH, Trojan, VMess AEAD, HTTP / SOCKS5 / Mixed).
- **Sub-100 ns Core Engines**:
  - **RuleEngine**: Zero-alloc stack `HostLower`, flat reverse-label suffix radix-trie, and 64-bit bitsets (`26.9 ns` 50k mixed rules, `43.5 ns` 5k domain match).
  - **Smart v2 Bucketing & Resolution**: `derive_smart_bucket` in `39.8 ns` (`@google` ecosystem), `45.9 ns` (`eTLD+1`), `81.7 ns` (`.fgd` ASN); `MemberSource` candidate resolution in `26.4 ns`.
  - **4-in-1 `fletch.fgd` v2 GeoData**: Zero-copy `mmap` on Windows & 64-bit Unix (`~0–4 KB` mount RAM delta, `25.9 ns` GeoIP, `49.7 ns` GeoSite) with lazy `.mmdb` fallback and built-in offline compiler.
  - **DNS & Fake-IP**: Singleflight staggered racing over DoH (HTTP/2 pooled), DoT, TCP, and UDP, plus a 16-slot epoch-guarded `thread_local!` Fake-IP wire fast-path (`27.9 ns` / `35.90M qps`).
  - **Windows Wintun TUN**: External `wintun.dll` lookup (`<workdir>` / executable directory / system `PATH`) with automatic SHA-256-verified on-demand download from `wintun.net` (`amd64` & `arm64`), pure-Rust sharded `smoltcp` userspace stack by default (`MTU 9000`, crash-safe on Windows 11 24H2) and opt-in `system` TCP NAT stack.
- **Zero-Downtime Operations & Server Hardening**: Atomic config hot-reload (`PUT /configs` & Unix `SIGHUP` via `systemctl reload fletch`) preserving Smart v2 learned state, live `listeners:` rebinding with rollback, TLS certificate `mtime` hot-reload, default-on post-DNS `block-private-egress` SSRF protection for public server listeners, Clash/Mihomo-compatible REST & WebSocket API, and dedicated `/halo/*` & `/smart/*` observability endpoints.

---

## Supported Protocols & Transports

| Protocol | Client (`proxies:`) | Server (`listeners:`) | Transports & Key Capabilities | UDP Relay |
| :--- | :---: | :---: | :--- | :--- |
| **Halo v1** (`halo`) | Yes | Yes | `auto` / `quic` (H3 Extended CONNECT + BBR/Cubic/NewReno + Salamander + port hopping + `fast_lane`) / `h2` (`8 MiB`/`32 MiB` pooled, `halo-cdn`) / `tcp` (`halo-splice` TLS 1.3 raw splice); EKM auth + active-probe decoy/fallback | Native QUIC DATAGRAM (`FragAssembler`) + Stream-UDP |
| **VLESS** (`vless`) | Yes | Yes | TCP, TLS, WS, H2, gRPC, HTTPUpgrade, **XTLS-Vision**, pure-Rust **REALITY** (client uTLS `517B` padding + server decoy fallback) | Standard UDP + **XUDP** (zero-spawn mux) |
| **Hysteria2** (`hysteria2` / `hy2`) | Yes | Yes | QUIC (BBR / Brutal), optional **Salamander** UDP obfuscation, QPACK Huffman auth, `4 MiB` UDP buffers | Native QUIC DATAGRAM (fragmented) |
| **TUIC v5** (`tuic`) | Yes | Yes | QUIC (BBR / Cubic / NewReno), EKM token auth, `4 MiB` UDP buffers | Native QUIC DATAGRAM + Stream (`quic`) |
| **AnyTLS v2** (`anytls`) | Yes | Yes | Multiplexed TLS sessions, custom padding schemes, rolling slab reclamation | **UoT v1 & v2** |
| **Shadowsocks** (`ss` / `shadowsocks`) | Yes | Yes | Classic AEAD (`aes-128/256-gcm`, `chacha20-ietf-poly1305`) + **Shadowsocks 2022** (`2022-blake3-*`) with EIH multi-user | Native AEAD UDP (classic & 2022) |
| **Trojan** (`trojan`) | Yes | Yes | TLS, WS, H2, gRPC, HTTPUpgrade, active-probe TCP fallback | Framed UDP-over-stream |
| **VMess** (`vmess`) | Yes | Yes | AEAD (`auto` / `aes-128-gcm` / `chacha20-poly1305` / `zero`), ChunkMasking + GlobalPadding, x86 SHA-NI KDF, TCP/TLS/WS/H2/gRPC/HTTPUpgrade | Framed UDP-over-stream |
| **Mixed / HTTP / SOCKS5** | Yes | Yes | Plain or TLS, HTTP Basic & SOCKS5 RFC 1929 authentication | SOCKS5 UDP Associate |

---

## Performance Benchmarks

### 1. 3-Kernel Comparison: Fletch vs Mihomo vs sing-box (`v0.23.0`)

Same-host Windows `x86_64` apples-to-apples comparison using standalone release OS processes in seeded randomized order (`SOCKS5 Driver -> Standalone Client Process -> Standalone Server Process -> Local TCP Target`, identical self-signed TLS 1.3 cert, `32 MiB` 1x median of 3 runs, `4 x 16 MiB` 4x median of 3 runs, `32` warm 64B echoes, `16 x 16` concurrent short requests):

#### Binary & Active Memory Footprint

| Kernel | Language / Build | Binary Size | Active Client RSS | Active Server RSS |
| :--- | :--- | ---: | ---: | ---: |
| **Fletch `0.23.0`** | Rust (single LTO binary, `ring`) | **15.71 MiB** (`1.0x`) | **13.1 – 15.0 MiB** | **12.5 – 15.7 MiB** |
| `Mihomo Meta v1.19.34` | Go 1.26 (`windows-amd64-v3`) | 58.30 MiB (`3.7x`) | 33.2 – 34.4 MiB | 32.4 – 34.4 MiB |
| `sing-box 1.14.6` | Go 1.26 (`windows-amd64` + `libcronet.dll`) | 88.03 MiB (`5.6x`) | 43.1 – 44.7 MiB | 43.5 – 45.1 MiB |

#### End-to-End Speed & Latency

| Protocol | Kernel | 1x Throughput | 4x Throughput | Warm TTFB P50 / P99 | 16-Conc QPS | Client RSS |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **VLESS + TLS + Vision** | **Fletch `0.23.0`** | **689.28 MB/s** | **2,051.20 MB/s** | **0.67 / 0.86 ms** | **5,598 req/s** | **14.7 MiB** |
| | `sing-box 1.14.6` | 484.54 MB/s | 1,462.50 MB/s | 1.68 / 2.28 ms | 2,465 req/s | 44.5 MiB |
| | `Mihomo v1.19.34` | 470.14 MB/s | 1,017.05 MB/s | 1.42 / 2.11 ms | 3,344 req/s | 33.2 MiB |
| **AnyTLS v2** | **Fletch `0.23.0`** | **818.37 MB/s** | 1,036.76 MB/s | **0.60 / 0.79 ms** | 7,402 req/s | **14.5 MiB** |
| | `sing-box 1.14.6` | 491.08 MB/s | **1,318.45 MB/s** | 0.68 / 0.88 ms | **7,741 req/s** | 43.1 MiB |
| | `Mihomo v1.19.34` | 455.35 MB/s | 1,273.80 MB/s | 0.78 / 1.50 ms | 4,128 req/s | 33.2 MiB |
| **Hysteria2** (QUIC BBR)\* | **Fletch `0.23.0`** | **199.11 MB/s** | **196.46 MB/s** | **0.64 / 0.82 ms** | 7,158 req/s | **13.1 MiB** |
| | `sing-box 1.14.6` | 47.40 MB/s | 44.76 MB/s | 0.94 / 1.06 ms | **7,196 req/s** | 44.7 MiB |
| | `Mihomo v1.19.34` | 23.93 MB/s | 28.43 MB/s | 0.74 / 0.91 ms | 5,256 req/s | 34.3 MiB |
| **TUIC v5** (QUIC BBR)\* | **Fletch `0.23.0`** | **209.76 MB/s** | **202.60 MB/s** | **0.70** / 1.01 ms | 5,275 req/s | **13.2 MiB** |
| | `sing-box 1.14.6` | 48.81 MB/s | 44.28 MB/s | 0.87 / 0.99 ms | 4,762 req/s | 44.1 MiB |
| | `Mihomo v1.19.34` | 35.43 MB/s | 38.17 MB/s | 0.73 / **0.91 ms** | **6,702 req/s** | 34.4 MiB |
| **Halo v1** (Fletch native) | `halo-tcp-splice` | 646.74 MB/s | 2,128.11 MB/s | **0.66 / 0.83 ms** | 4,054 req/s | 15.0 MiB |
| | `halo-h2` | **859.64 MB/s** | **2,276.57 MB/s** | 0.72 / 1.12 ms | 8,094 req/s | 15.0 MiB |
| | `halo-quic-bbr` | 209.41 MB/s | 653.12 MB/s | 0.72 / 1.25 ms | **8,164 req/s** | **14.7 MiB** |

> \* **Note on Windows QUIC throughput**: Both `Mihomo` and `sing-box` use Go's `quic-go` (`sing-quic`), whose Windows pacing loop and Winsock's `64 KiB` default UDP buffers throttle loopback bulk transfers (`24–49 MB/s`). Fletch runs Rust `quinn` with explicit `4 MiB` `SO_RCVBUF`/`SO_SNDBUF` UDP socket buffers, `1 ms` Windows timer resolution, and 4-connection QUIC striping in `halo-quic-bbr`, delivering `4.2x–8.3x` higher Windows QUIC throughput on the same host. On Linux, `quic-go` throughput is significantly higher than on Windows.

Reproduce the 3-kernel comparison locally (set `MIHOMO_BIN` and `SINGBOX_BIN` if located elsewhere):
```bash
cargo test --release --features bench --test benchmarks -- --ignored --exact halo::bench_v0171_three_kernel_comparison --nocapture --test-threads=1
```

### 2. Halo v1 & Intra-Fletch Multi-Carrier Protocol Matrix (`v0.23.0`)

In-process Windows `x86_64` loopback comparison (`Fletch 0.23.0` release LTO binary, randomized execution order against an identical local dual-mode TCP/UDP server — full methodology, L4 impairment matrix, and raw JSON in [docs/halo/benchmarks.md](docs/halo/benchmarks.md)):

| Protocol | Cold TTFB P50 / P99 | Warm TTFB P50 / P99 | 1x Throughput | 4x Throughput | UDP RTT P50 / Jitter |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `direct` (baseline) | 0.28 / 0.30 ms | 0.27 / 0.34 ms | 2,957.38 MB/s | 1,450.05 MB/s | 0.03 / 0.01 ms |
| `vless-reality-vision` | 0.89 / 0.95 ms | 0.89 / 0.97 ms | **1,598.43 MB/s** | **3,239.13 MB/s** | **0.05 / 0.02 ms** |
| `halo-tcp-splice` | 0.96 / 1.14 ms | 0.36 / 0.55 ms | 1,455.07 MB/s | **2,924.35 MB/s** | 0.06 / 0.02 ms |
| `halo-h2` | 0.90 / 0.96 ms | 0.39 / 0.51 ms | **1,189.34 MB/s** | 1,671.49 MB/s | 0.09 / 0.04 ms |
| `halo-auto-dynamic` | 0.99 / 1.31 ms | 0.39 / 0.46 ms | 262.41 MB/s | 614.28 MB/s | 0.08 / 0.04 ms |
| `halo-quic-bbr` | 1.07 / 1.16 ms | 0.38 / 0.64 ms | 255.12 MB/s | 604.06 MB/s | 0.07 / 0.02 ms |
| `halo-quic-cubic` | 0.98 / 1.11 ms | 0.37 / 0.47 ms | 261.21 MB/s | 566.00 MB/s | 0.09 / 0.04 ms |
| `tuic-v5` | 0.98 / 1.11 ms | 0.36 / **0.41 ms** | 257.17 MB/s | 255.90 MB/s | 0.08 / 0.03 ms |
| `hysteria2-bbr` | 1.20 / 1.40 ms | **0.36** / 0.43 ms | 262.05 MB/s | 256.99 MB/s | 0.06 / 0.02 ms |

- **Halo steady-state wire overhead & auth scaling**: `1.0003x` (`0.03%` across `402.39 MB` payload, `582` `FastStream`s + `40` passthrough switches, `0` auth/replay/frame failures); Halo v2 `key_hint` O(1) auth holds flat at `302.7 ns` across `1,024` users (`252.8x` faster than legacy linear scan).
- **Halo interactive QoS isolation**: `1.48 / 2.23 ms` interactive P50/P99 under `582.41 MB/s` of 4x concurrent bulk traffic (`0.37 / 0.43 ms` idle); all 11 protocols stay under `1.0 ms` Warm TTFB P99.
- **Core engine, TUN & `0.23.0` microbenchmarks**: RuleEngine 50k mixed rules `14.4 ns` (`12,910x`); SmartEngine `RwLock` 256-member dial plan `1.29M ops/s` (`2.8 µs` P50); `fletch.fgd` zero-copy `mmap` GeoIP `25.5 ns` / GeoSite `48.7 ns` + `.dat` startup prewarm `0.09 ms` (`0` hot-path scans); DNS multiplexed UDP detour pool `51.2x` (`993 -> 19.4 ms`), Fake-IP wire fast-path `42.1 ns` (`23.78M qps`), real-IP cache wire hit `110.7 ns` (`9.03M qps`); Salamander GSO & Shadowsocks UDP `0.00 allocs/op` (`14.50 GB/s` / `0.19–2.01 µs`); 4-shard `smoltcp` TUN MTU 9000 `3,361 MB/s` & `SystemTcpNat` `32.0 Mpps`.

Reproduce locally:
```bash
cargo test --release --features bench --test benchmarks -- --ignored --exact halo::bench_v0171_halo_four_protocol_and_impairment_matrix --nocapture --test-threads=1
```

---

## Installation

### 1. Debian / Ubuntu Online One-Click Install (Server & Client)

Automatically detects `amd64` / `arm64`, downloads the matching `.deb` (or static `.tar.gz`), verifies `SHA256SUMS.txt`, configures `99-fletch.conf` (`16 MiB` UDP/TCP socket buffers + Linux BBR/FQ congestion control), and registers `fletch.service` (`systemd`, with `ExecReload=/bin/kill -HUP $MAINPID` for zero-downtime reloads):

```bash
curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash
```

Additional installer options (see [scripts/install.sh](scripts/install.sh)):

```bash
# Pin a specific release tag
curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash -s -- --version v0.22.0

# Private repository (with GitHub PAT)
curl -fsSL -H "Authorization: Bearer <TOKEN>" https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo GITHUB_TOKEN=<TOKEN> bash

# Build & install directly from main branch source (before a tag is published)
curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash -s -- --from-source

# Uninstall (keeps /etc/fletch/config.yaml) or full purge
curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash -s -- --uninstall
curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash -s -- --purge
```

### 2. Prebuilt Release Binaries

Download directly from [GitHub Releases](https://github.com/blakebill/fletch/releases) and verify against `SHA256SUMS.txt`:

| Platform | Architecture | Release Asset |
| :--- | :--- | :--- |
| Windows | `amd64` / `arm64` | `fletch-windows-amd64-v<ver>.zip`, `fletch-windows-arm64-v<ver>.zip` |
| Debian / Ubuntu | `amd64` / `arm64` | `fletch_<ver>_amd64.deb`, `fletch_<ver>_arm64.deb` |
| Generic Linux (static musl) | `amd64` / `arm64` | `fletch-linux-amd64-v<ver>.tar.gz`, `fletch-linux-arm64-v<ver>.tar.gz` |

### 3. Build from Source (Windows / Linux)

Requires Rust stable (`edition = "2021"`) and a C compiler for `ring` / `blake3`:

```bash
# Full binary (client + server)
cargo build --release --locked

# Client-only or server-only binary
cargo build --release --locked --no-default-features --features client
cargo build --release --locked --no-default-features --features server
```

---

## Quick Start

### Server Quick Start (Halo v1 on Debian / Linux)

1. **Generate credentials**:
   ```bash
   fletch keygen halo        # 32-byte URL-safe Base64 master key for Halo v1
   fletch keygen reality     # X25519 PrivateKey, PublicKey, and ShortId for VLESS REALITY
   fletch keygen uuid        # Random UUID v4
   fletch keygen ss2022-128  # 16-byte Base64 PSK for 2022-blake3-aes-128-gcm
   fletch keygen ss2022-256  # 32-byte Base64 PSK for 2022-blake3-aes-256-gcm / chacha20
   ```

2. **Configure `/etc/fletch/config.yaml`**:
   ```yaml
   log-level: info
   ipv6: true

   listeners:
     - name: halo-in
       type: halo
       listen: "*"                # Dual-stack IPv4 + IPv6 when top-level ipv6: true
       port: 443
       password: "<OUTPUT_FROM_FLETCH_KEYGEN_HALO>"
       network: auto              # auto (QUIC/H3 + H2 + TCP Splice) | quic | h2 | tcp
       flow: auto                 # auto | halo-splice | halo-cdn
       udp: true
       # Option A: Real certificate (auto hot-reloads on file mtime change)
       certificate: /etc/fletch/fullchain.pem
       private-key: /etc/fletch/privkey.pem
       # Option B: Quick self-signed test (comment out certificate/private-key above)
       # self-signed: true
       # servername: www.example.com
       # Optional hardening:
       # fallback: 127.0.0.1:8080 # Reverse-proxy active probes to a local web server
       # obfs: salamander         # Obfuscate UDP QUIC packets against DPI
       # obfs-password: "<OBFS_SECRET>"

   rules:
     # Block loopback/private egress from server listeners (SSRF protection)
     - IP-CIDR,127.0.0.0/8,REJECT,no-resolve
     - IP-CIDR,10.0.0.0/8,REJECT,no-resolve
     - IP-CIDR,172.16.0.0/12,REJECT,no-resolve
     - IP-CIDR,192.168.0.0/16,REJECT,no-resolve
     - MATCH,DIRECT
   ```

   > **Security & Reload note**: Public server listeners (`listen: "*"`) enable post-DNS `block-private-egress: true` by default to prevent SSRF and DNS rebinding (set `block-private-egress: false` on a listener only when LAN/VPC egress is intentionally required). `network: auto` serves **UDP (QUIC/H3)** and **TCP (H2 / Splice)** on the same port—open both `443/tcp` and `443/udp` in your host firewall.

3. **Validate, start, and reload `systemd` service**:
   ```bash
   sudo fletch -t -c /etc/fletch/config.yaml -d /var/lib/fletch
   sudo systemctl enable --now fletch
   sudo systemctl reload fletch   # Zero-downtime SIGHUP graceful config reload
   sudo journalctl -u fletch -f
   ```

### Client Quick Start

Create `config.yaml`:

```yaml
mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: true
tcp-concurrent: true
unified-delay: true
external-controller: 127.0.0.1:9090

dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  nameserver:
    - https://dns.alidns.com/dns-query
    - https://doh.pub/dns-query

tun:
  enable: false                  # Set true (Admin on Windows) for system-wide TUN capture
  stack: gvisor                  # Pure-Rust userspace smoltcp default (opt-in: system)
  auto-route: true
  strict-route: true
  auto-detect-interface: true
  dns-hijack:
    - any:53
    - tcp://any:53

proxies:
  - name: halo-node
    type: halo
    server: your.domain.com
    port: 443
    password: "<MATCHING_HALO_MASTER_KEY>"
    sni: your.domain.com
    network: auto                # auto | quic | h2 | tcp
    flow: auto                   # auto | halo-splice | halo-cdn
    udp: true
    # skip-cert-verify: true     # Only when server uses self-signed: true

proxy-groups:
  - name: PROXY
    type: smart                  # select | url-test | fallback | load-balance | relay | smart
    proxies:
      - halo-node
      - DIRECT

rules:
  - GEOIP,LAN,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - MATCH,PROXY
```

Validate and start:
```bash
fletch -t -c config.yaml
fletch -c config.yaml
```

---

## Core Subsystems & Controller API

- **Routing Rules**: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-WILDCARD`, `DOMAIN-REGEX`, `IP-CIDR`, `SRC-IP-CIDR`, `IP-ASN`, `SRC-IP-ASN`, `GEOIP`, `GEOSITE`, `DST-PORT`, `SRC-PORT`, `NETWORK`, `IN-TYPE`, `IN-NAME`, `IN-PORT`, `IN-USER`, `PROCESS-NAME`, `PROCESS-PATH`, `RULE-SET`, composite `AND` / `OR` / `NOT`, and `MATCH`.
- **Policy Groups & Providers**: `select`, `url-test`, `fallback`, `load-balance`, `relay`, and **Smart Selection v2** (`smart`: 14-ecosystem/`eTLD+1`/`.fgd`-ASN bucketing, passive throughput scoring, hysteresis stickiness, 2-way staggered hedged failover, automatic retries for `relay` & node-level `dialer-proxy` / `underlying-proxy`, and reload state preservation — see [docs/smart.md](docs/smart.md)); HTTP/file `proxy-providers` and `rule-providers` (YAML / text / zstd MRS v1).
- **DNS & GeoData**: Upstream DoH (`https://`, HTTP/2 pooled), DoT (`tls://`), TCP (`tcp://`), and UDP (`udp://`); Fake-IP pool; `hosts`; scoped `proxy-server-nameserver`; zero-copy `mmap` 4-in-1 `fletch.fgd` v2 with lazy `.mmdb` fallback.
- **Controller REST & WebSocket API** (`external-controller`, optional `secret` Bearer auth, static `external-ui` at `/ui`):

| Category | Endpoints |
| :--- | :--- |
| **Core & Config** | `GET /`, `GET /version`, `GET /configs`, `PATCH /configs`, `PUT /configs` (atomic hot-reload) |
| **Proxies & Rules** | `GET /proxies`, `GET/PUT /proxies/{name}`, `GET /proxies/{name}/delay`, `GET /group/{name}/delay`, `GET /rules` |
| **Smart v2 Observability** | `GET /smart/decisions` (`?group=&limit=`), `GET /proxies/{name}/smart` (`?limit=`, `Cache-Control: no-store`) |
| **Providers** | `GET /providers/proxies`, `PUT /providers/proxies/{name}`, `GET /providers/rules`, `PUT /providers/rules/{name}` |
| **Connections & Streams** | `GET/DELETE /connections`, `DELETE /connections/{id}`, `GET /traffic` (WS/NDJSON), `GET /logs` (WS/NDJSON) |
| **Fletch Extensions** | `GET /fletch/info`, `GET/DELETE /fletch/dns/records`, `POST /cache/dns/flush`, `POST /cache/fakeip/flush`, `POST /fletch/geodata/{compile,reload}`, `GET /fletch/dial-feedback` |
| **Halo Observability** | `GET /halo/stats`, `GET /halo/carriers`, `GET /halo/pools`, `GET /halo/sessions`, `GET /halo/performance`, `GET /halo/health` |

---

## CLI Reference

```text
Usage: fletch [OPTIONS] [CONFIG_FILE]
       fletch geodata <compile|build-raw|inspect|unpack|verify-asn> [OPTIONS]
       fletch keygen <halo|reality|uuid|ss2022-128|ss2022-256>
       fletch bench <live|local|diff> [OPTIONS]

Options:
  -h, --help                 Show help message
  -v, -V, --version          Show version banner
  -t, --test, --check        Validate configuration and exit
  -c, -f, --config <FILE>    Path to YAML configuration file
  -d, --workdir <DIR>        Working directory (geodata, cache, wintun.dll)
  --controller <ADDR>        Override external-controller listen address
  --ui <DIR>                 Override external-ui directory
  --secret <TOKEN>           Override external-controller secret
  --log-format <text|json>   Log output format
  --graceful-stdin           Watch stdin for QUIT/STOP/EXIT shutdown commands
```

---

## Documentation

| Guide | Scope |
| :--- | :--- |
| [`docs/configuration.md`](docs/configuration.md) | Client configuration, outbounds, share links, `dialer-proxy`, rules, DNS/Fake-IP, TUN, and providers |
| [`docs/server.md`](docs/server.md) | Multi-protocol server `listeners:`, TLS hot-reload, SSRF hardening (`block-private-egress`), and Linux `systemd`/BBR operations |
| [`docs/smart.md`](docs/smart.md) | **Smart Selection v2** adaptive routing, bucketing, passive throughput scoring, hedged failover, and decision observability |
| [`docs/api-and-cli.md`](docs/api-and-cli.md) | Controller REST/WebSocket API, GeoData `.fgd` v2 compiler, `keygen`, and `fletch bench` CLI reference |
| [`docs/halo/overview.md`](docs/halo/overview.md) | Complete 13-file Halo v1 protocol specification, security analysis, test vectors, and `v0.23.0` benchmarks |

### Halo v1 Protocol Reference

Complete protocol specification, security analysis, test vectors, and benchmarks live under [`docs/halo/`](docs/halo/overview.md):

| Document | Description |
| :--- | :--- |
| [overview.md](docs/halo/overview.md) | Protocol design goals, carrier overview, and source mapping |
| [specification-v1.md](docs/halo/specification-v1.md) | Normative Halo v1 protocol requirements and capability negotiation |
| [authentication.md](docs/halo/authentication.md) | Master key KDF, polymorphic profile, EKM/CDN tokens, 16-shard replay cache |
| [wire-format.md](docs/halo/wire-format.md) | Frame layout, flags, padding, and `0xfe` FastStream framing |
| [state-machine.md](docs/halo/state-machine.md) | Stream lifecycle (`Framed` -> `Passthrough` / `RawSplice` / `FastStream`) |
| [transport-tcp.md](docs/halo/transport-tcp.md) | HTTP/1.1 Upgrade carrier and TLS 1.3 raw record splice |
| [transport-h2.md](docs/halo/transport-h2.md) | HTTP/2 carrier pooling (`8 MiB`/`32 MiB` windows, `fast_lane`, CDN mode) |
| [transport-quic.md](docs/halo/transport-quic.md) | QUIC / HTTP/3 carrier, CC selection, `fast_lane` QoS, and dynamic `auto` racing |
| [udp.md](docs/halo/udp.md) | Native QUIC DATAGRAM fragmentation and Stream-UDP fallback |
| [security.md](docs/halo/security.md) | Threat model, DoS bounds, decoy responses, and EKM vs CDN tradeoffs |
| [compatibility.md](docs/halo/compatibility.md) | Halo `0.19.0+` wire baseline & forward extension rules |
| [test-vectors.md](docs/halo/test-vectors.md) | Deterministic byte-exact cryptographic and wire test vectors |
| [benchmarks.md](docs/halo/benchmarks.md) | Reproducible multi-protocol, auth scaling, QoS, and L4 impairment benchmarks |

---

## Development & Testing

Install the [pre-commit](https://pre-commit.com/) hooks (commit-stage lint/format checks and push-stage feature-gate/test checks) and see [`AGENTS.md`](AGENTS.md) for the complete local CI parity guide:

```bash
# Install both pre-commit and pre-push git hooks
pre-commit install --hook-type pre-commit --hook-type pre-push

# Run all commit-stage checks manually
pre-commit run --all-files
```

```bash
# Format with pure LF line endings
cargo fmt -- --config newline_style=Unix

# Static analysis
cargo clippy --locked --all-targets -- -D warnings

# Feature gate checks
cargo check --locked --no-default-features --features client
cargo check --locked --no-default-features --features server

# Full sequential release test suite
cargo test --release --locked -- --test-threads=1
```

---

## License

Fletch is licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`).

Wintun (`wintun.dll`, GPL-2.0 by WireGuard LLC) is **not** embedded or redistributed with Fletch; on Windows TUN startup, Fletch loads an external `wintun.dll` or downloads the official Wintun `0.14.1` archive on demand with SHA-256 verification.
