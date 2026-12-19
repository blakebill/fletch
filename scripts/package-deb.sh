#!/usr/bin/env bash
set -euo pipefail
umask 022

if [ "$#" -lt 4 ]; then
  echo "Usage: $0 <version> <deb_arch:amd64|arm64> <binary_path> <out_dir>" >&2
  exit 1
fi

VERSION="${1#v}"
DEB_ARCH="$2"
BIN_PATH="$3"
OUT_DIR="$4"

case "$DEB_ARCH" in
  amd64|arm64) ;;
  *)
    echo "Unsupported deb_arch: $DEB_ARCH (expected amd64 or arm64)" >&2
    exit 1
    ;;
esac

if [ ! -f "$BIN_PATH" ]; then
  echo "Binary not found: $BIN_PATH" >&2
  exit 1
fi
if [ ! -f LICENSE ]; then
  echo "Missing LICENSE file in repository root" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

PKG_ROOT="${WORK_DIR}/deb"
TAR_ROOT="${WORK_DIR}/tar"
mkdir -p \
  "${PKG_ROOT}/DEBIAN" \
  "${PKG_ROOT}/usr/bin" \
  "${PKG_ROOT}/usr/share/doc/fletch" \
  "${PKG_ROOT}/lib/systemd/system" \
  "${PKG_ROOT}/usr/lib/sysctl.d" \
  "${PKG_ROOT}/etc/fletch" \
  "${TAR_ROOT}"

install -m 0755 "$BIN_PATH" "${PKG_ROOT}/usr/bin/fletch"
install -m 0755 "$BIN_PATH" "${TAR_ROOT}/fletch"
install -m 0644 LICENSE "${PKG_ROOT}/usr/share/doc/fletch/LICENSE"
cat > "${PKG_ROOT}/usr/share/doc/fletch/copyright" <<'EOF'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: fletch
Source: https://github.com/blakebill/fletch

Files: *
Copyright: 2026 Fletch Developers
License: GPL-3.0-only
 This program is free software: you can redistribute it and/or modify it under
 the terms of the GNU General Public License version 3 as published by the Free
 Software Foundation.
 .
 The complete license text is provided in /usr/share/doc/fletch/LICENSE and on
 Debian systems at /usr/share/common-licenses/GPL-3.
EOF
chmod 0644 "${PKG_ROOT}/usr/share/doc/fletch/copyright"

cat > "${PKG_ROOT}/lib/systemd/system/fletch.service" <<'EOF'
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
EOF
chmod 0644 "${PKG_ROOT}/lib/systemd/system/fletch.service"

cat > "${PKG_ROOT}/usr/lib/sysctl.d/99-fletch.conf" <<'EOF'
# Allow Fletch QUIC (HALO / Hysteria2 / TUIC) listeners to allocate 4 MiB UDP socket buffers
# and allow Linux TCP auto-tuning up to 16 MiB on high-BDP / lossy cross-border links.
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
# Enable Linux kernel TCP BBR for higher throughput on TCP/H2 server egress.
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
chmod 0644 "${PKG_ROOT}/usr/lib/sysctl.d/99-fletch.conf"

cat > "${PKG_ROOT}/etc/fletch/config.yaml" <<'EOF'
# Fletch Server / Kernel Configuration
# Generate credentials with:
#   fletch keygen reality
#   fletch keygen halo
#   fletch keygen uuid
#   fletch keygen ss2022-128
# Validate after editing:
#   sudo fletch -t -c /etc/fletch/config.yaml -d /var/lib/fletch
# Apply changes (zero-downtime SIGHUP reload, or restart):
#   sudo systemctl reload fletch
#   sudo systemctl restart fletch
# Note: Public server listeners (listen: "*") enable post-DNS `block-private-egress: true`
# by default to block SSRF / DNS rebinding. Set `block-private-egress: false` per listener
# if internal VPC/LAN access is explicitly required.

log-level: info
ipv6: true

# Optional local-only REST API for zero-downtime hot reload (PUT /configs)
# external-controller: 127.0.0.1:9090
# secret: "replace-with-strong-token"

listeners: []
# Example production listeners (uncomment and fill keys from `fletch keygen`):
# listeners:
#   # TCP 443: VLESS + XTLS-Vision + REALITY (no domain/certificate required)
#   - name: in-vless-reality
#     type: vless
#     listen: "*"
#     port: 443
#     users:
#       - username: alice
#         uuid: "00000000-0000-4000-8000-000000000000"
#         flow: xtls-rprx-vision
#     reality-config:
#       dest: www.microsoft.com:443
#       private-key: "REPLACE_WITH_FLETCH_KEYGEN_REALITY_PRIVATE_KEY"
#       short-id:
#         - "0123456789abcdef"
#       server-names:
#         - www.microsoft.com
#
#   # UDP 443: Hysteria2 (coexists with TCP 443 above)
#   - name: in-hy2
#     type: hysteria2
#     listen: "*"
#     port: 443
#     # Use certificate + private-key (auto hot-reloads on mtime change) or self-signed: true
#     self-signed: true
#     up: "100 Mbps"
#     down: "500 Mbps"
#     users:
#       alice: "replace-with-strong-password"
#
#   # Shadowsocks 2022
#   - name: in-ss2022
#     type: ss
#     listen: "*"
#     port: 8388
#     cipher: 2022-blake3-aes-128-gcm
#     password: "REPLACE_WITH_FLETCH_KEYGEN_SS2022_128"
#
#   # AnyTLS v2
#   - name: in-anytls
#     type: anytls
#     listen: "*"
#     port: 8443
#     self-signed: true
#     users:
#       alice: "replace-with-strong-password"

rules:
  # Block private/loopback/link-local egress from server listeners (SSRF protection).
  # Unmatched server traffic egresses directly by default (no MATCH,DIRECT needed; rules is optional).
  - IP-CIDR,127.0.0.0/8,REJECT,no-resolve
  - IP-CIDR,10.0.0.0/8,REJECT,no-resolve
  - IP-CIDR,172.16.0.0/12,REJECT,no-resolve
  - IP-CIDR,192.168.0.0/16,REJECT,no-resolve
  - IP-CIDR,169.254.0.0/16,REJECT,no-resolve
EOF
chmod 0640 "${PKG_ROOT}/etc/fletch/config.yaml"

cat > "${PKG_ROOT}/DEBIAN/conffiles" <<'EOF'
/etc/fletch/config.yaml
EOF
chmod 0644 "${PKG_ROOT}/DEBIAN/conffiles"

INSTALLED_KB="$(du -sk "${PKG_ROOT}/usr" "${PKG_ROOT}/lib" "${PKG_ROOT}/etc" | awk '{s+=$1} END {print s}')"

cat > "${PKG_ROOT}/DEBIAN/control" <<EOF
Package: fletch
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_KB}
Maintainer: Fletch Developers <https://github.com/blakebill/fletch>
Homepage: https://github.com/blakebill/fletch
Description: Independent pure-Rust multi-protocol proxy client and server kernel
 Fletch is a lightweight, zero-OpenSSL Rust proxy kernel supporting HALO, VLESS
 (REALITY + XTLS-Vision + XUDP), Hysteria2, TUIC v5, AnyTLS v2, Shadowsocks
 (Classic + 2022 EIH), Trojan, VMess AEAD, HTTP/SOCKS5/Mixed, and hot-reload.
EOF
chmod 0644 "${PKG_ROOT}/DEBIAN/control"

cat > "${PKG_ROOT}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

mkdir -p /var/lib/fletch /etc/fletch
if ! id -u fletch >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /var/lib/fletch --shell /usr/sbin/nologin fletch || true
  elif command -v adduser >/dev/null 2>&1; then
    adduser --system --group --no-create-home --home /var/lib/fletch fletch || true
  fi
fi
if id -u fletch >/dev/null 2>&1; then
  chown -R fletch:fletch /var/lib/fletch
  if [ -f /etc/fletch/config.yaml ]; then
    chown root:fletch /etc/fletch/config.yaml
    chmod 0640 /etc/fletch/config.yaml
  fi
fi
chmod 0750 /var/lib/fletch

if command -v sysctl >/dev/null 2>&1; then
  sysctl -p /usr/lib/sysctl.d/99-fletch.conf >/dev/null 2>&1 || true
fi

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable fletch.service >/dev/null 2>&1 || true
  if systemctl is-active --quiet fletch.service; then
    systemctl restart fletch.service >/dev/null 2>&1 || true
  fi
fi

exit 0
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/postinst"

cat > "${PKG_ROOT}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "remove" ] && [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl stop fletch.service >/dev/null 2>&1 || true
  systemctl disable fletch.service >/dev/null 2>&1 || true
fi

exit 0
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/prerm"

cat > "${PKG_ROOT}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi

if [ "$1" = "purge" ]; then
  rm -rf /var/lib/fletch /etc/fletch
fi

exit 0
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/postrm"

# 1. Build universal static tarball
cp "${PKG_ROOT}/lib/systemd/system/fletch.service" "${TAR_ROOT}/fletch.service"
cp "${PKG_ROOT}/usr/lib/sysctl.d/99-fletch.conf" "${TAR_ROOT}/99-fletch.conf"
cp "${PKG_ROOT}/etc/fletch/config.yaml" "${TAR_ROOT}/config.example.yaml"
cp LICENSE "${TAR_ROOT}/LICENSE"
if [ -f README.md ]; then
  cp README.md "${TAR_ROOT}/README.md"
fi

TAR_OUT="${OUT_DIR}/fletch-linux-${DEB_ARCH}-v${VERSION}.tar.gz"
tar -czf "$TAR_OUT" -C "$TAR_ROOT" .

# 2. Build Debian .deb package
DEB_OUT="${OUT_DIR}/fletch_${VERSION}_${DEB_ARCH}.deb"
dpkg-deb --build --root-owner-group "$PKG_ROOT" "$DEB_OUT" >/dev/null

echo "Packaged:"
echo "  ${TAR_OUT}"
echo "  ${DEB_OUT}"
