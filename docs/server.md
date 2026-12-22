# Fletch Server Deployment & Listener Reference

Fletch `0.22.0` ships a complete multi-protocol proxy **client and server** in a single pure-Rust binary built on `rustls` + `ring` (zero OpenSSL dependency), with fully static `musl` Linux builds (`amd64` and `arm64`), 9 server listener protocol families, automatic TLS certificate hot-reload, default-on post-DNS SSRF protection, and zero-downtime `SIGHUP` configuration reloads.

For client outbounds, routing rules, DNS/Fake-IP, and TUN, see [configuration.md](configuration.md). For Halo v1 protocol internals, see [halo/overview.md](halo/overview.md). For adaptive routing when chaining server egress through proxy groups, see [smart.md](smart.md). For the REST/WebSocket controller API and CLI subcommands, see [api-and-cli.md](api-and-cli.md).

---

## 1. Overview & Quick Installation

### 1.1 One-Click Linux Installer (`scripts/install.sh`)

On Debian, Ubuntu, or generic Linux (`x86_64`/`amd64` and `aarch64`/`arm64`), the online installer in [scripts/install.sh](../scripts/install.sh) automatically detects CPU architecture, selects the Debian `.deb` package (when `dpkg` is present) or the static `musl` `.tar.gz` archive, verifies `SHA256SUMS.txt`, creates the unprivileged `fletch:fletch` service user, applies `99-fletch.conf` kernel buffer + BBR tuning, and registers `fletch.service`:

```bash
curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash
```

Supported installer flags and environment variables:

```bash
# Install a specific release tag
curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh \
  | sudo bash -s -- --version v0.22.0

# Build and install directly from GitHub source (for unreleased commits)
curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh \
  | sudo bash -s -- --from-source

# Override repository or supply GITHUB_TOKEN (private repos / API rate limits)
curl -fsSL -H "Authorization: Bearer <TOKEN>" \
  https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh \
  | sudo GITHUB_TOKEN=<TOKEN> bash -s -- --repo blakebill/fletch

# Uninstall binary & service (preserves /etc/fletch/config.yaml)
curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh \
  | sudo bash -s -- --uninstall

# Full purge (also removes /etc/fletch and /var/lib/fletch)
curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh \
  | sudo bash -s -- --purge
```

### 1.2 Manual `.deb` and Static `musl` `.tar.gz` Installation

Release artifacts on [GitHub Releases](https://github.com/blakebill/fletch/releases) are built from `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` (zero runtime `glibc` dependency) via [scripts/package-deb.sh](../scripts/package-deb.sh):

| Format | Release Asset | Contents |
| :--- | :--- | :--- |
| Debian / Ubuntu `.deb` | `fletch_<ver>_amd64.deb`, `fletch_<ver>_arm64.deb` | `/usr/bin/fletch`, `/lib/systemd/system/fletch.service`, `/usr/lib/sysctl.d/99-fletch.conf`, `/etc/fletch/config.yaml` (`conffiles`), `/usr/share/doc/fletch/{LICENSE,copyright}` |
| Generic Linux `.tar.gz` | `fletch-linux-amd64-v<ver>.tar.gz`, `fletch-linux-arm64-v<ver>.tar.gz` | `fletch`, `fletch.service`, `99-fletch.conf`, `config.example.yaml`, `LICENSE`, `README.md` |

Verify checksums against `SHA256SUMS.txt` and install:

```bash
# Debian / Ubuntu (.deb preserves an existing /etc/fletch/config.yaml on upgrades)
sha256sum -c --ignore-missing SHA256SUMS.txt
sudo DEBIAN_FRONTEND=noninteractive dpkg --force-confdef --force-confold -i fletch_0.22.0_amd64.deb

# Generic Linux (static musl tarball)
tar -xzf fletch-linux-amd64-v0.22.0.tar.gz -C /tmp/fletch-pkg
sudo install -m 0755 /tmp/fletch-pkg/fletch /usr/bin/fletch
sudo install -m 0644 /tmp/fletch-pkg/fletch.service /etc/systemd/system/fletch.service
sudo install -m 0644 /tmp/fletch-pkg/99-fletch.conf /etc/sysctl.d/99-fletch.conf
```

### 1.3 Slim Server-Only Build from Source

`Cargo.toml` defines `default = ["client", "server"]`. To build a slim server-only binary (or a full client + server binary), use Rust stable (`edition = "2021"`) and a C compiler for `ring` / `blake3`:

```bash
# Slim server-only release binary
cargo build --release --locked --no-default-features --features server

# Full binary (client + server)
cargo build --release --locked

# Static musl server-only binary on Linux (requires musl-tools)
CC_x86_64_unknown_linux_musl=musl-gcc \
  cargo build --release --locked --target x86_64-unknown-linux-musl \
  --no-default-features --features server
```

---

## 2. Complete `listeners:` YAML Reference

Server endpoints are declared under the top-level `listeners:` list. Top-level `ipv6: true` enables dual-stack binding when `listen: "*"` (or `""`) is used.

### 2.1 Common Listener Fields

All fields below use `kebab-case` (aliases noted in parentheses):

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `name` | string | *(required)* | Unique listener name; exposed to `IN-NAME` rules and server logs. |
| `type` | string | *(required)* | Protocol family (`halo`, `vless`, `hysteria2`/`hy2`, `tuic`, `anytls`, `ss`/`shadowsocks`, `trojan`, `vmess`, `mixed`, `http`, `socks5`/`socks`). |
| `listen` | string | `"*"` (when empty) | Bind IP (`"*"`, `0.0.0.0`, `::`, `127.0.0.1`, or specific interface IP). If `port` is omitted/`0`, `listen` may include `:port` (e.g., `0.0.0.0:443` or `[::]:443`). With `listen: "*"` and top-level `ipv6: true`, Fletch binds IPv4 `0.0.0.0` (required) and IPv6 `::` with `IPV6_V6ONLY` (optional; logs a warning and continues if IPv6 is unavailable). |
| `port` | `u16` | *(required)* | Listening port (`1..=65535`). TCP-only and UDP-only protocols (for example `vless` TCP + `hysteria2` UDP) may share the same port. |
| `proxy` | string | *(none)* | Optional outbound or proxy-group name (including a **Smart Selection v2** `type: smart` group). When set, all traffic from this listener routes directly to that outbound/group, bypassing `rules:`. |
| `udp` | bool | `true` (`false` for `http`) | Enables/disables UDP relay for the listener. |
| `udp-idle-timeout` | `u64` (seconds) | `60` | Idle eviction timeout for server UDP sessions (`0` uses default `60 s`). |
| `block-private-egress` | bool | Auto (`true` public, `false` loopback) | Post-DNS SSRF & DNS-rebinding guard for TCP and UDP direct egress. See [Section 5.1](#51-post-dns-ssrf--dns-rebinding-guard-block-private-egress). |
| `tls` | bool | Protocol-dependent | Explicitly enable/disable TLS where optional (`vless`, `vmess`, `trojan`, `mixed`/`http`/`socks5`). Providing `certificate`+`private-key` or `self-signed: true` also activates TLS on transport listeners. |
| `certificate` (`cert`) | string | *(none)* | Path to PEM certificate chain (absolute or relative to `-d <workdir>`) or inline PEM block. Must be paired with `private-key`. |
| `private-key` (`key`) | string | *(none)* | Path to PEM private key or inline PEM block. Must be paired with `certificate`. |
| `self-signed` | bool | `false` | Generates an in-memory self-signed certificate via `rcgen` when no PEM pair is supplied. |
| `sni` / `servername` | string | *(none)* | Additional SAN hostname embedded in generated `self-signed: true` certificates (alongside `localhost` and `127.0.0.1`). |
| `alpn` | string or list | Protocol-dependent | Overrides TLS ALPN list (for example `["h2", "http/1.1"]` or `["h3"]`). |
| `username`, `password`, `uuid`, `users` | scalar / map / list | *(none)* | Single-user and multi-user credentials. See [Section 3](#3-credential-generation--multi-user-syntax). |

**Shared stream transports** (supported by `vless`, `trojan`, and `vmess`):

| `network` | Default TLS ALPN (when TLS active) | Transport Options |
| :--- | :--- | :--- |
| `tcp` *(default)* | `["h2", "http/1.1"]` | Raw stream over TCP or TLS |
| `ws` | `["http/1.1"]` | `ws-opts: { path, headers, max-early-data, early-data-header-name }` or shorthand `ws-path` (default path: `"/"`) |
| `h2` | `["h2"]` | `h2-opts: { path, host }` (default path: `"/"`) |
| `grpc` | `["h2"]` | `grpc-opts: { grpc-service-name }` or shorthand `grpc-service-name` (default: `"GunService"`) |
| `httpupgrade` | `["http/1.1"]` | Path resolved from `ws-opts.path`, then `http-opts.path[0]`, then `ws-path`, else `"/"` |
| `http` | `["h2", "http/1.1"]` | Plain HTTP/1.1 stream obfuscation (`http-opts`) |

> **Per-listener & per-user routing**: Rules in `rules:` can match inbound traffic using `IN-NAME,<listener>`, `IN-TYPE,<proto>`, `IN-PORT,<port>`, and `IN-USER,<username>` (see [configuration.md](configuration.md)).

---

### 2.2 Halo v1 (`type: halo`)

Fletch's native multi-carrier protocol serves **QUIC / HTTP/3** (UDP, 0-RTT + 1-RTT), **HTTP/2** (TCP ALPN `h2`), and **TCP + HTTP/1.1 Upgrade** (TCP ALPN `http/1.1` with TLS 1.3 zero-double-encryption RawSplice) simultaneously on the same port. See [halo/overview.md](halo/overview.md) for the complete protocol specification.

- **Required**: `password` or `users`, plus TLS (`certificate`+`private-key` or `self-signed: true`).
- **`network`**:
  - `auto` *(default)*: Binds both TCP (H2 + HTTP/1.1 Splice, ALPN `["h2", "http/1.1"]`) and UDP (QUIC/H3, ALPN `["h3"]`, TLS 1.3 0-RTT early data enabled). When `flow: halo-cdn` is set, `auto` automatically disables QUIC and binds TCP only.
  - `quic` (alias `h3`): UDP QUIC/H3 carrier only.
  - `h2` or `tcp`: TCP carrier only.
- **`flow`**:
  - `auto` *(default)* or `halo-splice` (alias `splice`): Enforces RFC 5705/8446 EKM connection-bound authentication (`EXPORTER-halo-v1`) and enables TLS 1.3 RawSplice on HTTP/1.1 TCP connections.
  - `halo-cdn` (alias `cdn`): Accepts CDN-compatible time-windowed tokens without outer TLS EKM binding (for deployments fronted by a reverse-proxy CDN), disables TCP RawSplice and `auto` QUIC, and raises the per-H2-connection unauthenticated decoy budget (`8` -> `64`, idle timeout `15 s` -> `60 s`).
- **`obfs` / `obfs-password`**: Set `obfs: salamander` and `obfs-password: "<secret>"` to wrap QUIC UDP packets with BLAKE2b-256 XOR obfuscation (automatically caps QUIC PMTUD upper bound to `1440` bytes for the 8-byte salt).
- **`congestion-controller`**: `bbr` *(default — Fletch's dual-regime `QuicBbrController`)*, `cubic`, or `new_reno` (`newreno`).
- **`fallback`**: Optional upstream HTTP decoy target (`"8080"` -> `127.0.0.1:8080`, or `"127.0.0.1:8080"`). Unauthenticated HTTP/1.1 probes are raw-relayed over TCP; unauthenticated H2/H3 `GET`/`HEAD` probes fetch up to `256 KiB` (`3 s` timeout, bounded to `16` concurrent fetches) or fall back to built-in `nginx` decoys (advertising `Alt-Svc: h3=":<port>"; ma=86400` when QUIC is active).
- **UDP**: Native QUIC DATAGRAM (`FragAssembler`, up to `512` associations per connection) and Stream-UDP fallback (`FRAME_OPEN_UDP`) over H2/TCP/QUIC.

```yaml
listeners:
  - name: in-halo
    type: halo
    listen: "*"
    port: 443
    network: auto                  # auto | quic (h3) | h2 | tcp
    flow: auto                     # auto | halo-splice | halo-cdn
    congestion-controller: bbr     # bbr | cubic | new_reno
    udp: true
    certificate: /etc/fletch/certs/fullchain.pem
    private-key: /etc/fletch/certs/privkey.pem
    fallback: 127.0.0.1:8080
    # Optional QUIC UDP obfuscation:
    # obfs: salamander
    # obfs-password: "replace-with-obfs-secret"
    users:
      alice: "<OUTPUT_FROM_FLETCH_KEYGEN_HALO>"
      bob: "<OUTPUT_FROM_FLETCH_KEYGEN_HALO>"
```

---

### 2.3 VLESS (`type: vless`)

Supports pure-Rust **REALITY** (no domain or TLS certificate needed), **XTLS-Vision** (`xtls-rprx-vision` / `xtls-rprx-vision-udp443`), standard TLS/plain stream transports (`tcp`, `ws`, `h2`, `grpc`, `http`, `httpupgrade`), standard VLESS UDP, and zero-spawn multiplexed **XUDP** (up to `256` sub-sessions per stream).

- **Required**: `uuid` or `users` (valid UUID v4 strings).
- **`flow`**: `""` *(none)*, `xtls-rprx-vision` (blocks XUDP targeting UDP port `443`), or `xtls-rprx-vision-udp443` (allows UDP `443`). May be set at listener level or overridden per user. Validation enforces `network: tcp` whenever Vision is enabled, and requires either `reality-config` or TLS (`certificate`+`private-key` / `self-signed: true`).
- **`reality-config`** (alias `reality-opts`):
  - `dest` *(required)*: Active-probe fallback target (e.g. `www.microsoft.com:443`; `:443` is appended if omitted). Any non-REALITY connection, invalid SNI/ShortId, replayed handshake, or timestamp outside `max-time-diff` is transparently relayed to `dest`.
  - `private-key` *(required)*: 32-byte URL-safe Base64 X25519 private key from `fletch keygen reality`.
  - `short-id` (alias `short-ids`): Hex string or list of hex strings (0–16 hex characters / 0–8 bytes).
  - `server-names` (aliases `servername`, `sni`): String or list of allowed SNI hostnames (empty accepts any SNI).
  - `max-time-diff`: Maximum client clock skew in seconds (default: `120`).
- **Standard TLS / WS / H2 / gRPC / HTTPUpgrade**: When `reality-config` and Vision are omitted, TLS defaults to `false` unless `tls: true` or a certificate/`self-signed: true` is provided.

```yaml
listeners:
  # Mode A: VLESS + REALITY + XTLS-Vision (TCP 443, no cert required)
  - name: in-vless-reality
    type: vless
    listen: "*"
    port: 443
    udp: true
    users:
      - username: alice
        uuid: "<OUTPUT_FROM_FLETCH_KEYGEN_UUID>"
        flow: xtls-rprx-vision
      - username: bob
        uuid: "<OUTPUT_FROM_FLETCH_KEYGEN_UUID>"
        flow: xtls-rprx-vision-udp443
    reality-config:
      dest: www.microsoft.com:443
      private-key: "<PrivateKey_FROM_FLETCH_KEYGEN_REALITY>"
      short-id:
        - "<ShortId_FROM_FLETCH_KEYGEN_REALITY>"
      server-names:
        - www.microsoft.com
      max-time-diff: 120

  # Mode B: VLESS + TLS + WebSocket / gRPC / H2 / HTTPUpgrade
  - name: in-vless-ws
    type: vless
    listen: "*"
    port: 2053
    network: ws                    # tcp | ws | h2 | grpc | http | httpupgrade
    tls: true
    certificate: /etc/fletch/certs/fullchain.pem
    private-key: /etc/fletch/certs/privkey.pem
    ws-opts:
      path: /vless-ws
      max-early-data: 2048
      early-data-header-name: Sec-WebSocket-Protocol
    users:
      alice: "<OUTPUT_FROM_FLETCH_KEYGEN_UUID>"
```

---

### 2.4 Hysteria2 (`type: hysteria2` / `type: hy2`)

QUIC/HTTP3 UDP server with QPACK `/auth` (returns HTTP/3 `233` with random padding to authenticated clients and `404` `text/plain` to active probes), optional **Salamander** obfuscation, **Brutal** or **BBR** congestion control, `4 MiB` QUIC UDP socket buffers (`SO_RCVBUF`/`SO_SNDBUF`), and fragmented native QUIC DATAGRAM UDP relay (up to `256` sessions per connection). Because Hysteria2 uses UDP only, it can share port `443` with a TCP listener such as VLESS REALITY.

- **Required**: `password` or `users`, plus TLS (`certificate`+`private-key` or `self-signed: true`; default ALPN `["h3"]`).
- **Bandwidth (`up` / `down`)**: Accepts units `bps`/`b`, `kbps`/`k`, `mbps`/`m` *(default if unit omitted)*, `gbps`/`g` (e.g., `"100 Mbps"`, `"1 Gbps"`). Setting `up` > 0 enables the Brutal congestion controller paced to `up` (omitting `up` uses BBR); setting `down` sizes QUIC stream/connection receive windows (`2..64 MiB`).
- **`obfs` / `obfs-password`**: Set `obfs: salamander` and `obfs-password` for BLAKE2b-256 UDP packet obfuscation.
- **Multi-user auth format**: For named entries in `users:`, Fletch accepts either `<password>` or `<username>:<password>` in the `Hysteria-Auth` header.

```yaml
listeners:
  - name: in-hy2
    type: hysteria2                # alias: hy2
    listen: "*"
    port: 443                      # UDP 443 (coexists with TCP 443 listeners)
    certificate: /etc/fletch/certs/fullchain.pem
    private-key: /etc/fletch/certs/privkey.pem
    up: "200 Mbps"
    down: "500 Mbps"
    udp: true
    # Optional UDP obfuscation:
    # obfs: salamander
    # obfs-password: "replace-with-obfs-secret"
    users:
      alice: "replace-with-strong-password-1"
      bob: "replace-with-strong-password-2"
```

---

### 2.5 TUIC v5 (`type: tuic`)

QUIC UDP server implementing TUIC v5 (`0x05`) with constant-time TLS Exported Keying Material (**EKM**) authentication (`export_keying_material(uuid, password)` within an `8 s` auth deadline), `4 MiB` QUIC UDP socket buffers, and simultaneous support for **native QUIC DATAGRAM** and **QUIC unidirectional stream (`CMD_PACKET`)** UDP relay modes per association (up to `256` associations per connection, with `CMD_DISSOCIATE` and `CMD_HEARTBEAT`).

- **Required**: `uuid` (with optional `password`) or `users`, plus TLS (`certificate`+`private-key` or `self-signed: true`; default ALPN `["h3"]`).
- **`congestion-controller`**: `bbr` *(default)*, `cubic`, or `new_reno` (`newreno`).
- **`obfs` / `obfs-password`**: Optionally supports `obfs: salamander` via Fletch's shared QUIC server engine.

```yaml
listeners:
  - name: in-tuic
    type: tuic
    listen: "*"
    port: 8443
    certificate: /etc/fletch/certs/fullchain.pem
    private-key: /etc/fletch/certs/privkey.pem
    congestion-controller: bbr     # bbr | cubic | new_reno
    udp: true
    users:
      - username: alice
        uuid: "<OUTPUT_FROM_FLETCH_KEYGEN_UUID>"
        password: "replace-with-tuic-password"
```

---

### 2.6 AnyTLS v2 (`type: anytls`)

Multiplexed TLS TCP proxy supporting protocol v2 negotiation (`v=2`, `CMD_SERVER_SETTINGS`, `CMD_SYNACK`, `CMD_HEART_REQ`/`CMD_HEART_RESP`, up to `512` concurrent logical streams per TLS session), dynamic server-pushed `padding-scheme` updates (`CMD_UPDATE_PAD` when client `padding-md5` differs), rolling read-slab reclamation, and **UoT v1 & v2** (`sp.udp-over-tcp.arpa` / `sp.v1.udp-over-tcp.arpa` / `sp.v2.udp-over-tcp.arpa`).

- **Required**: `password` or `users` (hashed with SHA-256), plus TLS (`certificate`+`private-key` or `self-signed: true`; default ALPN is empty `[]`).
- **`padding-scheme`**: String (newline-separated) or YAML list of strings. When omitted, defaults to the standard 8-packet AnyTLS scheme (`stop=8`, `0=30-30`, `1=100-400`, `2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000`, `3=9-9,500-1000`, `4..7=500-1000`).

```yaml
listeners:
  - name: in-anytls
    type: anytls
    listen: "*"
    port: 8444
    certificate: /etc/fletch/certs/fullchain.pem
    private-key: /etc/fletch/certs/privkey.pem
    udp: true                      # Enables UoT v1 and UoT v2
    padding-scheme:
      - "stop=8"
      - "0=30-30"
      - "1=100-400"
      - "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000"
      - "3=9-9,500-1000"
      - "4=500-1000"
      - "5=500-1000"
      - "6=500-1000"
      - "7=500-1000"
    users:
      alice: "replace-with-strong-password"
```

---

### 2.7 Shadowsocks (`type: ss` / `type: shadowsocks`)

Listens on **TCP** and (when `udp: true`, default) **UDP** on the same port. Supports both Classic AEAD ciphers and **Shadowsocks 2022** (`2022-blake3-*`) with `±30 s` timestamp validation, salt replay LRU (`8,192` entries, `60 s` window), sliding-window UDP anti-replay, and **EIH** (Extensible Identity Header) multi-user authentication.

Supported `cipher` values (default: `aes-128-gcm`):

| Family | `cipher` Value | Key Requirement | Multi-User Mode |
| :--- | :--- | :--- | :--- |
| Classic AEAD | `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305` (`chacha20-poly1305`) | Arbitrary string passphrase | Multiple candidate keys in `users:` |
| SS-2022 (AES) | `2022-blake3-aes-128-gcm` | 16-byte Base64 PSK (`fletch keygen ss2022-128`) | **EIH multi-user**: set server PSK in `password:` and per-user PSKs in `users:` |
| SS-2022 (AES) | `2022-blake3-aes-256-gcm` | 32-byte Base64 PSK (`fletch keygen ss2022-256`) | **EIH multi-user**: set server PSK in `password:` and per-user PSKs in `users:` |
| SS-2022 (ChaCha) | `2022-blake3-chacha20-poly1305` | 32-byte Base64 PSK (`fletch keygen ss2022-256`) | Single PSK only (no EIH per SS-2022 spec) |

- **SS-2022 EIH client format**: When `password` (server PSK) and `users` (user PSKs) are configured on an AES SS-2022 listener, clients connect with `password: "<server_psk>:<user_psk>"`.

```yaml
listeners:
  # Shadowsocks 2022 with EIH multi-user (TCP + UDP 8388)
  - name: in-ss2022
    type: ss                       # alias: shadowsocks
    listen: "*"
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    udp: true
    password: "<SERVER_PSK_FROM_FLETCH_KEYGEN_SS2022_128>"
    users:
      alice: "<ALICE_PSK_FROM_FLETCH_KEYGEN_SS2022_128>"
      bob: "<BOB_PSK_FROM_FLETCH_KEYGEN_SS2022_128>"
```

---

### 2.8 Trojan (`type: trojan`)

SHA-224 hex-password proxy with **TLS enabled by default** (`tls: true`), full stream transport support (`tcp`, `ws`, `h2`, `grpc`, `http`, `httpupgrade`), framed UDP-over-stream (`cmd = 3`), and incremental active-probe TCP `fallback`.

- **Required**: `password` or `users`, plus TLS (`certificate`+`private-key` or `self-signed: true`) unless `tls: false` is explicitly set behind an external TLS terminator.
- **`fallback`**: Optional TCP destination (`"8080"` or `"127.0.0.1:8080"`). Because the server inspects bytes incrementally, short HTTP probes (such as `GET / HTTP/1.1\r\n\r\n`, `< 58` bytes) immediately fail the 56-hex-char check and are transparently relayed to `fallback` with all buffered bytes replayed.

```yaml
listeners:
  - name: in-trojan
    type: trojan
    listen: "*"
    port: 2083
    network: tcp                   # tcp | ws | h2 | grpc | http | httpupgrade
    certificate: /etc/fletch/certs/fullchain.pem
    private-key: /etc/fletch/certs/privkey.pem
    fallback: 127.0.0.1:8080
    udp: true
    users:
      alice: "replace-with-trojan-password"
```

---

### 2.9 VMess (`type: vmess`)

**AEAD-only** (`alterId: 0`) VMess server with multi-user AuthID decryption (`±120 s` clock window, `8,192`-entry AuthID replay LRU), negotiated payload cipher (`aes-128-gcm`, `chacha20-poly1305`, `none`, `zero`), ChunkMasking, GlobalPadding, framed UDP-over-stream (`cmd = 2`), and stream transports (`tcp`, `ws`, `h2`, `grpc`, `http`, `httpupgrade`).

- **Required**: `uuid` or `users` (valid UUID v4). Config validation rejects any `alterId` / `alter-id` value other than `0`.
- **TLS**: Defaults to `false` unless `tls: true` or `certificate`+`private-key` / `self-signed: true` is configured.

```yaml
listeners:
  - name: in-vmess-ws
    type: vmess
    listen: "*"
    port: 2087
    network: ws                    # tcp | ws | h2 | grpc | http | httpupgrade
    tls: true
    certificate: /etc/fletch/certs/fullchain.pem
    private-key: /etc/fletch/certs/privkey.pem
    ws-opts:
      path: /vmess-ws
    udp: true
    users:
      - username: alice
        uuid: "<OUTPUT_FROM_FLETCH_KEYGEN_UUID>"
        alterId: 0
```

---

### 2.10 Mixed / HTTP / SOCKS5 (`type: mixed` / `http` / `socks5`)

Standard proxy listeners supporting optional TLS (HTTPS proxy / SOCKS5-over-TLS), optional HTTP Basic (`Proxy-Authorization: Basic`) and SOCKS5 RFC 1929 (`0x02`) username/password authentication, and SOCKS5 **UDP Associate**.

- `mixed`: Serves HTTP/HTTPS (`CONNECT` + plain HTTP), SOCKS5, and SOCKS4/4a (`udp: true` default). SOCKS4/4a is automatically disabled whenever `users` or `username` authentication is configured.
- `http`: Serves HTTP/HTTPS only (`udp` defaults to `false`).
- `socks5` (alias `socks`): Serves SOCKS5 (+ unauthenticated SOCKS4/4a) with UDP Associate (`udp: true` default; UDP datagrams are locked to the TCP control client's IP).
- **TLS**: Disabled by default; enabled when `tls: true` or `certificate`+`private-key` / `self-signed: true` is configured (default ALPN `["http/1.1"]`).

```yaml
listeners:
  - name: in-mixed-tls
    type: mixed                    # mixed | http | socks5 (socks)
    listen: "*"
    port: 8080
    tls: true
    certificate: /etc/fletch/certs/fullchain.pem
    private-key: /etc/fletch/certs/privkey.pem
    udp: true
    users:
      alice: "replace-with-proxy-password"
```

---

## 3. Credential Generation & Multi-User Syntax

### 3.1 `fletch keygen`

Generate cryptographically secure credentials directly with the Fletch binary (all randomness comes from `rand::thread_rng()`):

```bash
fletch keygen halo        # 32-byte URL-safe Base64 master key for Halo v1
fletch keygen reality     # X25519 PrivateKey, PublicKey, and 8-byte hex ShortId (alias: x25519)
fletch keygen uuid        # Random UUID v4 (VLESS, VMess, TUIC)
fletch keygen ss2022-128  # 16-byte standard Base64 PSK for 2022-blake3-aes-128-gcm (alias: ss2022-16)
fletch keygen ss2022-256  # 32-byte standard Base64 PSK for 2022-blake3-aes-256-gcm / chacha20 (aliases: ss2022-32, ss2022)
```

Example `fletch keygen reality` output:

```text
PrivateKey: <32-byte-url-safe-base64-put-on-server>
PublicKey: <32-byte-url-safe-base64-put-on-client>
ShortId: <16-hex-chars-put-on-both>
```

### 3.2 Multi-User `users:` Syntax (Map & List Forms)

Fletch's custom `de_listener_users` deserializer accepts **both** compact YAML mappings and structured YAML sequences, and may be combined with top-level `password` / `uuid`:

1. **Mapping form (`key: value`)** — compact for password-based protocols (`halo`, `hysteria2`, `anytls`, `trojan`, `ss`, `mixed`/`http`/`socks5`), UUID-only protocols (`vless`, `vmess`), and TUIC (`"<uuid>": "<password>"`):

```yaml
# Password protocols (Halo, Hysteria2, AnyTLS, Trojan, SS, Mixed/HTTP/SOCKS5)
users:
  alice: "secret-a"
  bob: "secret-b"

# VLESS / VMess (name -> uuid, or uuid -> "")
users:
  alice: "11111111-2222-4333-8444-555555555555"

# TUIC v5 (key auto-detected as UUID, value used as password)
users:
  "11111111-2222-4333-8444-555555555555": "tuic-secret-a"
```

2. **List form (`ListenerUserConfig`)** — required when setting per-user VLESS `flow`, or when assigning a human-readable `username` (alias `name`) alongside a TUIC `uuid` + `password`:

```yaml
users:
  - username: alice                # alias: name (matched by IN-USER rules)
    uuid: "11111111-2222-4333-8444-555555555555"
    password: "optional-for-tuic"
    flow: xtls-rprx-vision         # VLESS only
    alterId: 0                     # VMess only (alias: alter-id; must be 0)
```

> **YAML quoting note**: Fletch pre-quotes unquoted numeric or boolean-like scalars for sensitive keys (`short-id`, `private-key`, `password`, `secret`, `obfs-password`, `username`) before YAML parsing so values like `01234567` or `1234e5` are not corrupted into integers/floats. Quoting secrets and hex `short-id` strings is still recommended best practice.

---

## 4. TLS Certificate Management & Active-Probe Fallback

### 4.1 Automatic `mtime` Certificate Hot-Reload

When a listener specifies file paths for `certificate` and `private-key` (absolute or relative to `-d <workdir>`), Fletch installs `HotReloadCertResolver` into `rustls::ServerConfig` for both TCP TLS and QUIC TLS listeners:

- On incoming handshakes, Fletch checks the `mtime` of both PEM files at most once every **5 seconds** (`reload_interval_secs: 5`) inside `tokio::task::spawn_blocking`, keeping async accept/handshake workers completely non-blocking.
- Whenever ACME renewal tools (`certbot`, `acme.sh`, `caddy`, etc.) update the certificate and key on disk, Fletch atomically swaps the `Arc<CertifiedKey>` in memory and logs `[TLS] Hot-reloaded certificate ...`.
- **Zero connection drops**: Active TCP and QUIC connections continue uninterrupted; subsequent handshakes immediately present the new certificate. If a partial write fails PEM parsing, the previously loaded certificate remains active.
- **Permissions with `fletch.service`**: Because the systemd unit runs as `fletch:fletch` with `ProtectSystem=strict`, use an ACME deploy hook to copy renewed PEM files into `/etc/fletch/certs/` owned by `root:fletch` with mode `0640` (directories `0750`):

```bash
# Example certbot/acme.sh deploy hook (no systemctl restart required)
install -d -m 0750 -o root -g fletch /etc/fletch/certs
install -m 0640 -o root -g fletch /etc/letsencrypt/live/example.com/fullchain.pem /etc/fletch/certs/fullchain.pem
install -m 0640 -o root -g fletch /etc/letsencrypt/live/example.com/privkey.pem   /etc/fletch/certs/privkey.pem
```

> Inline PEM strings (`-----BEGIN ...`) are also accepted in `certificate`/`private-key`, but inline PEM requires a config reload (`SIGHUP` or `PUT /configs`) to rotate.

### 4.2 Self-Signed Certificates (`self-signed: true`)

For testing or private deployments where clients set `skip-cert-verify: true`, set `self-signed: true` and optionally `sni` or `servername`:

```yaml
self-signed: true
servername: example.com            # Embedded in SAN alongside localhost and 127.0.0.1
```

Fletch generates an in-memory self-signed certificate at startup via `rcgen` (`ring`). For public production servers, prefer CA-issued certificates (with `mtime` hot-reload) or VLESS REALITY.

### 4.3 Active-Probe `fallback` Guidance

| Protocol | Active-Probe Behavior | Recommended Setup |
| :--- | :--- | :--- |
| **VLESS REALITY** | Transparently relays any unauthenticated/mismatched/replayed connection to `reality-config.dest` | Pick a low-latency, TLS 1.3 + X25519 + H2 site matching `server-names` |
| **Halo v1** | Raw TCP fallback on HTTP/1.1; bounded `GET`/`HEAD` reverse-proxy fetch (`256 KiB` cap, `3 s` timeout, `16` max concurrent) on H2/H3, falling back to realistic `nginx` decoy + `Alt-Svc` | Point `fallback: 127.0.0.1:8080` at a lightweight local web server (e.g., Nginx/Caddy) |
| **Trojan** | Incremental header inspection relays short HTTP probes (`< 58 B`) and auth failures transparently to `fallback` | Point `fallback: 127.0.0.1:8080` at a local HTTP server |
| **Hysteria2** | Built-in HTTP/3 `404 Not Found` (`text/plain`) decoy for unauthenticated requests | Pair with a valid CA certificate and optional `obfs: salamander` |

---

## 5. Production Security & Server-Specific Behaviors (`0.22.0`)

### 5.1 Post-DNS SSRF & DNS-Rebinding Guard (`block-private-egress`)

Public proxy servers are common targets for SSRF against localhost services, internal RFC 1918 networks, and cloud instance metadata endpoints (`169.254.169.254`). Static pre-DNS `IP-CIDR,...,no-resolve` rules cannot stop DNS rebinding where a domain resolves to `127.0.0.1` or `169.254.169.254`.

In Fletch `0.22.0`, every listener computes `effective_block_private_egress()`:

- **Default `true`** whenever `listen` is public or wildcard (`""`, `"*"`, `0.0.0.0`, `::`, or any non-loopback IP).
- **Default `false`** only when `listen` is a loopback address (`127.0.0.1` or `::1`).
- **Post-DNS enforcement on both TCP and UDP**: Inside `DirectOutbound` (`dial_tcp`, `DirectUdpRelay::send_to`, and `try_send_to`), Fletch normalizes IPv4-mapped IPv6 addresses and rejects every resolved IP matching:
  - **IPv4**: loopback (`127.0.0.0/8`), RFC 1918 private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), unspecified (`0.0.0.0`), broadcast (`255.255.255.255`), and multicast (`224.0.0.0/4`).
  - **IPv6**: loopback (`::1`), unspecified (`::`), multicast (`ff00::/8`), ULA (`fc00::/7`), and link-local (`fe80::/10`).
- **Self-loop protection**: Independently of `block-private-egress`, Fletch always blocks direct self-dials to its own local listening ports.

**Opting out for private VPC / LAN access**: If a trusted listener must intentionally reach internal VPC/LAN addresses, explicitly opt out on that listener (and adjust or remove any `IP-CIDR` `REJECT` rules in `rules:`):

```yaml
listeners:
  - name: in-vpc-gateway
    type: halo
    listen: "*"
    port: 443
    block-private-egress: false    # Explicitly allow private/LAN direct egress
    certificate: /etc/fletch/certs/fullchain.pem
    private-key: /etc/fletch/certs/privkey.pem
    password: "<HALO_MASTER_KEY>"
```

### 5.2 Implicit Server Direct Egress, Clean Logs & Pure-Server Startup

- **No `- MATCH,DIRECT` required**: Unmatched traffic in `RuleEngine` defaults to `DIRECT`. A pure server configuration can omit `rules:` completely or list only targeted `REJECT` / outbound-chaining rules without needing a trailing `- MATCH,DIRECT`.
- **Clean `INFO` logs**: For connections arriving on `listeners:`, Fletch suppresses noisy per-connection `INFO` `... match ... using DIRECT` and `REJECT` lines at `log-level: info`, logging only relay failures via non-`DIRECT` outbounds at `WARN`. Set `log-level: debug` when you need concise per-connection diagnostics (`[TCP] [in-halo] <src> --> <dst>` or `... via <outbound>` or `... blocked (REJECT)`).
- **Zero client-only Fake-IP disk churn**: On pure server configs (`!dns.enable && !tun.enable`), Fletch automatically disables Fake-IP disk persistence (`fakeip.cache`) on startup, config reload, and shutdown, even if `profile.store-fake-ip` is enabled.

### 5.3 Cross-Protocol Concurrency & Resource Bounds

Every listener enforces bounded concurrency to prevent file-descriptor exhaustion and memory blowups under floods:

| Scope | Limit | Behavior on Saturation |
| :--- | ---: | :--- |
| Per TCP listener (`spawn_tcp_accept_loop`, `mixed`/`http`/`socks5`) | `4,096` active TCP connections | Excess accepts dropped immediately (no unbounded task spawning) |
| Per QUIC listener (`spawn_quic_server`: Halo, Hysteria2, TUIC) | `2,048` active QUIC connections | Excess incoming QUIC connections dropped immediately |
| Protocol / TLS / QUIC handshakes (`HS_TIMEOUT`) | `15 s` (`8 s` TUIC `CMD_AUTH`) | Aborts stalled half-open handshakes |
| Halo in-flight handshakes (`MAX_CONCURRENT_HS`) | `512` concurrent | Fast-rejects excess handshakes and increments `hs_overload_rejects` |
| Halo upstream decoy fetches (`MAX_CONCURRENT_DECOY_FETCH`) | `16` concurrent (`256 KiB` / `3 s`) | Falls back immediately to zero-IO built-in `nginx` decoy |
| Halo unauthenticated decoy requests per connection | `8` direct (`64` in `halo-cdn`) | Closes abusive unauthenticated probing connections |
| Per-session multiplexed streams / UDP associations | AnyTLS `512` streams; Halo `512` UDP assocs; VLESS XUDP / Hy2 / TUIC `256` UDP sessions; SS `2,048` UDP sessions | Evicts idle/oldest or drops excess sessions cleanly |
| `UdpRelayPool` per dispatcher | `64` active relays, `64` slow-dial targets, `256` queued packets/target, `256 KiB` queued payload bytes | Enforces backpressure against UDP amplification / cold-DNS floods |

---

## 6. Linux `systemd` Hardening & Operations

### 6.1 Unprivileged Service User & `fletch.service`

Both the `.deb` package and `scripts/install.sh` run Fletch under a dedicated unprivileged account (`fletch:fletch`, shell `/usr/sbin/nologin`, home `/var/lib/fletch`):

- `/etc/fletch/config.yaml`: `0640 root:fletch`
- `/var/lib/fletch`: `0750 fletch:fletch`

Hardened `/lib/systemd/system/fletch.service` (or `/etc/systemd/system/fletch.service` for tarball installs):

```ini
[Unit]
Description=Fletch Proxy Kernel
Documentation=https://github.com/blakebill/fletch
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
User=fletch
Group=fletch
ExecStartPre=/usr/bin/fletch -t -c /etc/fletch/config.yaml -d /var/lib/fletch
ExecStart=/usr/bin/fletch -c /etc/fletch/config.yaml -d /var/lib/fletch
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576
# Add CAP_NET_ADMIN only if enabling Linux TUN mode on this host.
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/fletch

[Install]
WantedBy=multi-user.target
```

- `CAP_NET_BIND_SERVICE` is the **only** capability granted by default, allowing unprivileged `fletch` to bind privileged ports such as `443/tcp` and `443/udp`. Do **not** add `CAP_NET_ADMIN` on pure servers; add it via `sudo systemctl edit fletch` only if enabling Linux TUN mode on that host.
- `ExecStartPre` validates the configuration (`fletch -t`) before startup so syntax or credential errors fail fast with clear diagnostics in `journalctl -u fletch`.

### 6.2 Kernel Network Tuning (`/usr/lib/sysctl.d/99-fletch.conf`)

Fletch QUIC listeners (`halo`, `hysteria2`, `tuic`) request `4 MiB` `SO_RCVBUF` and `SO_SNDBUF` buffers via `tune_quic_udp_socket`. Without raising Linux's default `~212 KiB` socket buffer limit, the kernel silently clamps those requests and drops UDP bursts on high-BDP links.

The shipped `/usr/lib/sysctl.d/99-fletch.conf` (installed to `/etc/sysctl.d/99-fletch.conf` on tarball installs) configures `16 MiB` socket ceilings, TCP auto-tuning, and `fq` + `bbr`:

```ini
# Allow Fletch QUIC (HALO / Hysteria2 / TUIC) listeners to allocate 4 MiB UDP socket buffers
# and allow Linux TCP auto-tuning up to 16 MiB on high-BDP / lossy cross-border links.
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
# Enable Linux kernel TCP BBR for higher throughput on TCP/H2 server egress.
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
```

Apply and verify:

```bash
sudo sysctl --system
sysctl net.core.rmem_max net.core.wmem_max net.core.default_qdisc net.ipv4.tcp_congestion_control
```

### 6.3 Zero-Downtime `SIGHUP` Reload & `SIGTERM` Graceful Shutdown

Always validate edits as the service user before applying:

```bash
sudo -u fletch fletch -t -c /etc/fletch/config.yaml -d /var/lib/fletch
sudo systemctl reload fletch       # Zero-downtime SIGHUP reload (ExecReload=/bin/kill -HUP $MAINPID)
sudo journalctl -u fletch -n 50 --no-pager
```

What happens on `SIGHUP`:

1. Fletch reloads and validates `/etc/fletch/config.yaml`. If parsing or validation fails, it logs `SIGHUP config validation failed` and continues running the existing generation undisturbed.
2. `LiveInboundRebinder` compares the new `(ipv6, listeners)` configuration with the running set. If unchanged, no sockets are rebound; when `listeners:` changes, Fletch rebinds the listener set (releasing overlapping ports across a brief `35 ms` handoff) with automatic rollback to the previous listener set if binding fails.
3. **Same-port QUIC rebinding**: Because `quinn::Endpoint::rebind_abstract` retains the previous UDP socket in `prev_socket` until another packet or rebind arrives, Fletch closes the old QUIC endpoint and calls `rebind_abstract` **twice** onto a throwaway localhost ephemeral socket (`127.0.0.1:0`), immediately releasing the listening UDP port so same-port `halo` / `hysteria2` / `tuic` reloads bind cleanly without `EADDRINUSE`.
4. Routing snapshots swap atomically (incrementing `config_generation` and preserving **Smart Selection v2** learned state if proxy groups are used).
5. You can also trigger atomic hot-reloads over a local-only controller API (`external-controller: 127.0.0.1:9090` + strong `secret`) via `PUT /configs` (see [api-and-cli.md](api-and-cli.md)).

**Graceful shutdown (`SIGTERM` / `SIGINT`)**: `sudo systemctl stop fletch` sends `SIGTERM`, cancels the root `CancellationToken`, shuts down all listeners cleanly via `LiveInboundRebinder::shutdown_all()`, skips client-only Fake-IP persistence when `!dns.enable && !tun.enable`, and exits with `Fletch stopped cleanly`.

### 6.4 Firewall Rules (Dual `TCP + UDP`)

Remember to open **both host firewalls and cloud provider Security Groups / VPC firewalls** for every protocol transport in use:

| Listener Type | Required Firewall Protocol(s) |
| :--- | :--- |
| `halo` (`network: auto`) | **TCP + UDP** on the same port (e.g., `443/tcp` + `443/udp`) |
| `hysteria2`, `tuic`, `halo` (`network: quic`) | **UDP** |
| `ss` / `shadowsocks` (`udp: true`) | **TCP + UDP** on the same port |
| `vless`, `trojan`, `vmess`, `anytls`, `halo` (`h2`/`tcp`), `http` | **TCP** |
| `mixed` / `socks5` | **TCP** (plus ephemeral UDP ports if remote SOCKS5 UDP Associate is used) |

Example `ufw` rules (Halo `auto` on `443` + Shadowsocks 2022 on `8388`):

```bash
sudo ufw allow 443/tcp comment 'Fletch Halo H2/TCP'
sudo ufw allow 443/udp comment 'Fletch Halo QUIC/H3'
sudo ufw allow 8388/tcp comment 'Fletch SS-2022 TCP'
sudo ufw allow 8388/udp comment 'Fletch SS-2022 UDP'
sudo ufw status verbose
```

Example `nftables` snippet (`/etc/nftables.conf` inside `chain input`):

```nft
tcp dport { 443, 8388 } accept
udp dport { 443, 8388 } accept
```
