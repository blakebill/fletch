#!/usr/bin/env bash
set -euo pipefail

REPO="${FLETCH_REPO:-blakebill/fletch}"
REQ_VERSION="${FLETCH_VERSION:-}"
FROM_SOURCE=0
ACTION="install"
TMP_DIR=""
CURL_AUTH_CFG=""

cleanup() {
  if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Fletch Debian/Linux Online Installer

Usage:
  curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash
  curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash -s -- [OPTIONS]

Options:
  --version <vX.Y.Z>   Install a specific release tag (default: latest)
  --repo <owner/repo>  Override GitHub repository (default: blakebill/fletch)
  --from-source        Build and install directly from GitHub source (for unreleased commits)
  --uninstall          Remove Fletch binary and systemd service (keeps /etc/fletch/config.yaml)
  --purge              Remove Fletch including /etc/fletch and /var/lib/fletch
  -h, --help           Show this help message

Environment:
  GITHUB_TOKEN         Optional GitHub PAT for private repositories or higher API limits
  FLETCH_VERSION       Same as --version
  FLETCH_REPO          Same as --repo
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || { echo "Missing value for --version" >&2; exit 1; }
      REQ_VERSION="$2"
      shift 2
      ;;
    --repo)
      [ "$#" -ge 2 ] || { echo "Missing value for --repo" >&2; exit 1; }
      REPO="$2"
      shift 2
      ;;
    --from-source)
      FROM_SOURCE=1
      shift
      ;;
    --uninstall)
      ACTION="uninstall"
      shift
      ;;
    --purge)
      ACTION="purge"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

log() {
  printf '[fletch-install] %s\n' "$*"
}

die() {
  printf '[fletch-install] ERROR: %s\n' "$*" >&2
  exit 1
}

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    die "Please run as root (e.g. pipe into 'sudo bash')."
  fi
}

detect_arch() {
  local os arch
  os="$(uname -s)"
  [ "$os" = "Linux" ] || die "Unsupported OS: ${os} (Linux required)."
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) die "Unsupported CPU architecture: ${arch} (expected x86_64 or aarch64)." ;;
  esac
}

do_uninstall() {
  local purge="$1"
  if command -v dpkg >/dev/null 2>&1 && dpkg -s fletch >/dev/null 2>&1; then
    if [ "$purge" -eq 1 ]; then
      log "Purging Debian package fletch..."
      DEBIAN_FRONTEND=noninteractive dpkg -P fletch </dev/null
    else
      log "Removing Debian package fletch (preserving /etc/fletch/config.yaml)..."
      DEBIAN_FRONTEND=noninteractive dpkg -r fletch </dev/null
    fi
  else
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
      systemctl stop fletch.service >/dev/null 2>&1 || true
      systemctl disable fletch.service >/dev/null 2>&1 || true
    fi
    rm -f /usr/bin/fletch /usr/local/bin/fletch \
      /etc/systemd/system/fletch.service /lib/systemd/system/fletch.service \
      /etc/sysctl.d/99-fletch.conf /usr/lib/sysctl.d/99-fletch.conf
    rm -rf /usr/share/doc/fletch
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    if [ "$purge" -eq 1 ]; then
      rm -rf /etc/fletch /var/lib/fletch
    fi
  fi
  log "Fletch uninstalled."
}

write_curl_auth_config() {
  local cfg_file="$1"
  local escaped_token="${GITHUB_TOKEN//$'\r'/}"
  escaped_token="${escaped_token//$'\n'/}"
  escaped_token="${escaped_token//\\/\\\\}"
  escaped_token="${escaped_token//\"/\\\"}"
  (
    umask 077
    printf 'header = "Authorization: Bearer %s"\n' "$escaped_token" > "$cfg_file"
  )
}

resolve_latest_tag() {
  local tag=""
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    tag="$(curl -fsSL \
      -K "$CURL_AUTH_CFG" \
      -H "Accept: application/vnd.github+json" \
      "https://api.github.com/repos/${REPO}/releases/latest" \
      | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  else
    local eff
    eff="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" || true)"
    tag="${eff##*/}"
  fi
  if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    return 1
  fi
  printf '%s' "$tag"
}

find_private_asset_url() {
  local json_file="$1"
  local asset_name="$2"
  awk -v want="$asset_name" '
    /"url":[[:space:]]*"https:\/\/api\.github\.com\/repos\/.*\/releases\/assets\// {
      line = $0
      sub(/.*"url":[[:space:]]*"/, "", line)
      sub(/".*/, "", line)
      cur_url = line
    }
    /"name":[[:space:]]*"/ {
      name = $0
      sub(/.*"name":[[:space:]]*"/, "", name)
      sub(/".*/, "", name)
      if (name == want && cur_url != "") {
        print cur_url
        exit 0
      }
    }
  ' "$json_file"
}

download_release_file() {
  local tag="$1"
  local filename="$2"
  local dest="$3"
  local release_json="$4"

  if [ -n "${GITHUB_TOKEN:-}" ]; then
    local asset_url
    asset_url="$(find_private_asset_url "$release_json" "$filename")"
    [ -n "$asset_url" ] || return 1
    curl -fsSL \
      -K "$CURL_AUTH_CFG" \
      -H "Accept: application/octet-stream" \
      "$asset_url" -o "$dest"
  else
    curl -fsSL "https://github.com/${REPO}/releases/download/${tag}/${filename}" -o "$dest"
  fi
}

verify_sha256() {
  local sums_file="$1"
  local asset_name="$2"
  local target_file="${3}/${asset_name}"

  if [ ! -f "$sums_file" ]; then
    die "SHA256SUMS.txt not found; refusing to install unverified artifact."
  fi
  local expected actual
  expected="$(awk -v want="$asset_name" '
    { sub(/\r$/, "") }
    NF == 2 {
      name = $2
      sub(/^\*/, "", name)
      if (name == want && $1 ~ /^[0-9A-Fa-f]{64}$/) {
        print tolower($1)
        exit 0
      }
    }
  ' "$sums_file")"
  if [ -z "$expected" ]; then
    die "Valid SHA-256 entry for ${asset_name} missing from SHA256SUMS.txt."
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$target_file" | awk '{print tolower($1)}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$target_file" | awk '{print tolower($1)}')"
  else
    die "Neither sha256sum nor shasum is available; cannot verify SHA-256 checksum."
  fi
  if [ "$actual" != "$expected" ]; then
    die "SHA-256 mismatch for ${asset_name} (expected ${expected}, got ${actual})."
  fi
}

install_deb() {
  local deb_path="$1"
  DEBIAN_FRONTEND=noninteractive dpkg \
    --force-confdef \
    --force-confold \
    -i "$deb_path" </dev/null
}

install_from_tarball() {
  local tar_path="$1"
  local ext_dir="$2"
  mkdir -p "$ext_dir" /etc/fletch /var/lib/fletch
  tar -xzf "$tar_path" -C "$ext_dir"
  install -m 0755 "${ext_dir}/fletch" /usr/bin/fletch
  if [ -f "${ext_dir}/LICENSE" ]; then
    mkdir -p /usr/share/doc/fletch
    install -m 0644 "${ext_dir}/LICENSE" /usr/share/doc/fletch/LICENSE
  fi
  if [ -f "${ext_dir}/fletch.service" ]; then
    install -m 0644 "${ext_dir}/fletch.service" /etc/systemd/system/fletch.service
  fi
  if [ -f "${ext_dir}/99-fletch.conf" ]; then
    install -m 0644 "${ext_dir}/99-fletch.conf" /etc/sysctl.d/99-fletch.conf
    sysctl -p /etc/sysctl.d/99-fletch.conf >/dev/null 2>&1 || true
  fi
  if [ ! -f /etc/fletch/config.yaml ] && [ -f "${ext_dir}/config.example.yaml" ]; then
    install -m 0640 "${ext_dir}/config.example.yaml" /etc/fletch/config.yaml
  fi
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
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable fletch.service >/dev/null 2>&1 || true
    if systemctl is-active --quiet fletch.service; then
      systemctl restart fletch.service >/dev/null 2>&1 || true
    fi
  fi
}

install_from_source() {
  local arch="$1"
  local tmp_dir="$2"

  if command -v apt-get >/dev/null 2>&1; then
    log "Ensuring Debian build dependencies (curl, git, build-essential)..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends curl git ca-certificates build-essential
  fi

  if ! command -v cargo >/dev/null 2>&1; then
    if [ -x /root/.cargo/bin/cargo ]; then
      export PATH="/root/.cargo/bin:${PATH}"
    else
      log "Installing minimal Rust toolchain via rustup..."
      curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal
      export PATH="/root/.cargo/bin:${PATH}"
    fi
  fi

  local clone_url="https://github.com/${REPO}.git"
  local src_dir="${tmp_dir}/src"
  local -a git_clone_args=(clone --depth 1)
  if [ -n "$REQ_VERSION" ]; then
    git_clone_args+=(--branch "$REQ_VERSION")
  fi
  git_clone_args+=("$clone_url" "$src_dir")

  log "Cloning ${REPO}..."
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    local auth_b64
    auth_b64="$(printf 'x-access-token:%s' "$GITHUB_TOKEN" | base64 | tr -d '\r\n')"
    GIT_CONFIG_COUNT=1 \
    GIT_CONFIG_KEY_0="http.https://github.com/.extraheader" \
    GIT_CONFIG_VALUE_0="Authorization: Basic ${auth_b64}" \
      git "${git_clone_args[@]}"
  else
    git "${git_clone_args[@]}"
  fi

  log "Building fletch (release)..."
  (cd "$src_dir" && cargo build --release --locked)

  local ver
  ver="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)"/\1/p' "${src_dir}/Cargo.toml" | head -n 1)"
  ver="${ver:-0.0.0}"

  if command -v dpkg >/dev/null 2>&1 && command -v dpkg-deb >/dev/null 2>&1; then
    log "Packaging and installing Debian package (v${ver}, ${arch})..."
    (cd "$src_dir" && bash scripts/package-deb.sh "$ver" "$arch" "target/release/fletch" "${tmp_dir}/dist")
    install_deb "${tmp_dir}/dist/fletch_${ver}_${arch}.deb"
  else
    log "Installing compiled binary and systemd service..."
    (cd "$src_dir" && bash scripts/package-deb.sh "$ver" "$arch" "target/release/fletch" "${tmp_dir}/dist" 2>/dev/null) || true
    if [ -f "${tmp_dir}/dist/fletch-linux-${arch}-v${ver}.tar.gz" ]; then
      install_from_tarball "${tmp_dir}/dist/fletch-linux-${arch}-v${ver}.tar.gz" "${tmp_dir}/ext"
    else
      install -m 0755 "${src_dir}/target/release/fletch" /usr/bin/fletch
      mkdir -p /etc/fletch /var/lib/fletch
    fi
  fi
}

print_next_steps() {
  local installed_ver
  installed_ver="$(fletch --version 2>/dev/null || echo 'fletch')"
  cat <<EOF

============================================================
 Installed: ${installed_ver}
============================================================
 Config file : /etc/fletch/config.yaml
 Work dir    : /var/lib/fletch
 Systemd unit: fletch.service

 Next steps:
   1) Generate server credentials:
        fletch keygen reality
        fletch keygen halo
        fletch keygen uuid
        fletch keygen ss2022-128

   2) Edit configuration:
        sudo nano /etc/fletch/config.yaml

   3) Validate and start service:
        sudo fletch -t -c /etc/fletch/config.yaml -d /var/lib/fletch
        sudo systemctl enable --now fletch
        sudo journalctl -u fletch -f
============================================================
EOF
}

main() {
  require_root

  case "$ACTION" in
    uninstall)
      do_uninstall 0
      exit 0
      ;;
    purge)
      do_uninstall 1
      exit 0
      ;;
  esac

  command -v curl >/dev/null 2>&1 || die "'curl' is required. Install it with: apt-get update && apt-get install -y curl"

  local arch
  arch="$(detect_arch)"
  TMP_DIR="$(mktemp -d)"
  CURL_AUTH_CFG=""
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    CURL_AUTH_CFG="${TMP_DIR}/curl-auth.cfg"
    write_curl_auth_config "$CURL_AUTH_CFG"
  fi

  if [ "$FROM_SOURCE" -eq 1 ]; then
    install_from_source "$arch" "$TMP_DIR"
    print_next_steps
    exit 0
  fi

  local tag ver
  if [ -n "$REQ_VERSION" ]; then
    tag="v${REQ_VERSION#v}"
  else
    log "Resolving latest release from ${REPO}..."
    tag="$(resolve_latest_tag)" || die "Failed to resolve latest release tag from ${REPO}. Run with --from-source to build directly from GitHub."
  fi
  ver="${tag#v}"

  local release_json="${TMP_DIR}/release.json"
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    curl -fsSL \
      -K "$CURL_AUTH_CFG" \
      -H "Accept: application/vnd.github+json" \
      "https://api.github.com/repos/${REPO}/releases/tags/${tag}" -o "$release_json"
  fi

  local use_deb=0 asset_name
  if command -v dpkg >/dev/null 2>&1; then
    use_deb=1
    asset_name="fletch_${ver}_${arch}.deb"
  else
    asset_name="fletch-linux-${arch}-v${ver}.tar.gz"
  fi

  log "Downloading ${asset_name} (${tag})..."
  if ! download_release_file "$tag" "$asset_name" "${TMP_DIR}/${asset_name}" "$release_json"; then
    die "Release ${tag} does not contain ${asset_name} yet. Publish a Linux release via GitHub Actions, or re-run with '--from-source'."
  fi

  local sums_file="${TMP_DIR}/SHA256SUMS.txt"
  if ! download_release_file "$tag" "SHA256SUMS.txt" "$sums_file" "$release_json"; then
    die "Failed to download SHA256SUMS.txt for release ${tag}; refusing to install unverified artifact."
  fi
  verify_sha256 "$sums_file" "$asset_name" "$TMP_DIR"

  if [ "$use_deb" -eq 1 ]; then
    log "Installing ${asset_name} via dpkg..."
    install_deb "${TMP_DIR}/${asset_name}"
  else
    log "Installing ${asset_name}..."
    install_from_tarball "${TMP_DIR}/${asset_name}" "${TMP_DIR}/ext"
  fi

  print_next_steps
}

main
