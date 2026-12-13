#!/usr/bin/env bash
set -euo pipefail

# Onboarding installer for ironwall-agent on a target Linux server.
# Usage: sudo ./deploy/scripts/install-agent.sh /path/to/ironwall-agent [/path/to/config.toml]

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Please run install-agent.sh as root (via sudo)." >&2
  exit 1
fi

BINARY_SRC="${1:-}"
CONFIG_SRC="${2:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UNIT_SRC="${SCRIPT_DIR}/../systemd/ironwall-agent.service"

if [[ -z "${BINARY_SRC}" || ! -f "${BINARY_SRC}" ]]; then
  echo "Usage: $0 <path-to-ironwall-agent-binary> [path-to-config.toml]" >&2
  exit 2
fi

echo "[install-agent] Creating system user 'ironwall' with systemd-journal access..."
if ! id -u ironwall >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin ironwall
fi
if getent group systemd-journal >/dev/null 2>&1; then
  usermod -aG systemd-journal ironwall
fi

echo "[install-agent] Installing binary and directories..."
install -m 0755 "${BINARY_SRC}" /usr/local/bin/ironwall-agent
install -d -o root -g ironwall -m 0750 /etc/ironwall-agent
install -d -o ironwall -g ironwall -m 0750 /var/lib/ironwall-agent

if [[ -n "${CONFIG_SRC}" && -f "${CONFIG_SRC}" ]]; then
  install -o root -g ironwall -m 0640 "${CONFIG_SRC}" /etc/ironwall-agent/config.toml
fi

# Keep /etc read-only for the agent under ProtectSystem=strict by persisting
# active rulesets under /var/lib/ironwall-agent/nftables.conf and including it from /etc/nftables.conf.
if [[ ! -f /var/lib/ironwall-agent/nftables.conf ]]; then
  install -o ironwall -g ironwall -m 0640 /dev/null /var/lib/ironwall-agent/nftables.conf
fi
cat <<'EOF' > /etc/nftables.conf
#!/usr/sbin/nft -f
include "/var/lib/ironwall-agent/nftables.conf"
EOF
chmod 0644 /etc/nftables.conf

echo "[install-agent] Installing hardened systemd unit ironwall-agent.service..."
install -m 0644 "${UNIT_SRC}" /etc/systemd/system/ironwall-agent.service
systemctl daemon-reload
systemctl enable ironwall-agent.service

echo "[install-agent] Done. Place config at /etc/ironwall-agent/config.toml then run:"
echo "  systemctl start ironwall-agent.service && systemctl status ironwall-agent.service"
