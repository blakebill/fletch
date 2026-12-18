# Fletch

Independent, lightweight clean-room Rust proxy kernel (client + server in one pure-Rust `ring` binary, zero OpenSSL dependency) with Smart adaptive routing and Windows Wintun TUN.

## Debian / Ubuntu Online Installation (Server & Client)

### 1. One-Click Online Install / Upgrade (Prebuilt `.deb` with SHA-256 Verification)

```bash
curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash
```

- **Pin a version**: `curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash -s -- --version v0.17.0`
- **Private repository**: `curl -fsSL -H "Authorization: Bearer <TOKEN>" https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo GITHUB_TOKEN=<TOKEN> bash`
- **Build directly from `main` source (before a Linux release is published)**:
  ```bash
  curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash -s -- --from-source
  ```
- **Uninstall / Purge**:
  ```bash
  curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash -s -- --uninstall
  # Or remove config and state too:
  curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash -s -- --purge
  ```

### 2. Server Quick Start

```bash
# Generate server credentials
fletch keygen reality
fletch keygen halo
fletch keygen uuid
fletch keygen ss2022-128

# Edit /etc/fletch/config.yaml, validate, and start systemd service
sudo nano /etc/fletch/config.yaml
sudo fletch -t -c /etc/fletch/config.yaml -d /var/lib/fletch
sudo systemctl enable --now fletch
sudo journalctl -u fletch -f
```
