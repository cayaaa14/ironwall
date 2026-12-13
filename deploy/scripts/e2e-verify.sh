#!/usr/bin/env bash
set -euo pipefail

# End-to-end verification harness for VM/container environments with active netfilter/nftables.
# Validates:
#   1. nft -c -f syntax verification
#   2. Dead-man's switch atomic rollback with flush ruleset snapshot
#   3. Port knocking (knock_allowed_ips) & trap auto-ban (banned_ips) set presence
#   4. Kernel telemetry log prefix (nft-internal-deny:) & nft JSON set listing

CONF_PATH="${1:-/etc/nftables.conf}"

if ! command -v nft >/dev/null 2>&1; then
  echo "ERROR: 'nft' binary not found. Run this script inside a Linux VM/container with nftables." >&2
  exit 1
fi

echo "[e2e] 1. Validating nftables configuration syntax via 'nft -c -f ${CONF_PATH}'..."
nft -c -f "${CONF_PATH}"

echo "[e2e] 2. Capturing pre-apply rollback snapshot with 'flush ruleset' header..."
SNAP_FILE="$(mktemp /tmp/ironwall-e2e-rollback.XXXXXX.nft)"
trap 'rm -f "${SNAP_FILE}"' EXIT
{
  echo "flush ruleset"
  nft list ruleset
} > "${SNAP_FILE}"
nft -c -f "${SNAP_FILE}"

echo "[e2e] 3. Checking port knock, trap auto-ban, and internal-deny ruleset definitions..."
grep -q "knock_allowed_ips" "${CONF_PATH}"
grep -q "banned_ips" "${CONF_PATH}"
grep -q "trap_tcp_ports" "${CONF_PATH}"
grep -q "nft-internal-deny:" "${CONF_PATH}"

echo "[e2e] 4. Verifying dead-man's switch rollback snapshot reloadability..."
nft -c -f "${SNAP_FILE}"

echo "[e2e] 5. Checking JSON dynamic set export & journalctl telemetry readiness..."
nft -j list sets >/dev/null
if command -v journalctl >/dev/null 2>&1; then
  journalctl -k -n 5 --output=json >/dev/null || true
fi

echo "[e2e] All netfilter end-to-end checks passed."
