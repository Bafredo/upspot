#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run with sudo: sudo $0"
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_BIN="${1:-${ROOT_DIR}/upspot}"
if [[ ! -x "${SRC_BIN}" ]]; then
  for cand in "${ROOT_DIR}/upspot" "/home/${SUDO_USER:-fred}/.local/bin/upspot"; do
    if [[ -x "${cand}" ]]; then
      SRC_BIN="${cand}"
      break
    fi
  done
fi

echo "[1/5] Installing upspot CLI to /usr/local/bin/upspot..."
install -m 0755 "${SRC_BIN}" /usr/local/bin/upspot

echo "[2/5] Installing Polkit policy to /usr/share/polkit-1/actions/com.upspot.policy..."
install -m 0644 "${ROOT_DIR}/packaging/com.upspot.policy" /usr/share/polkit-1/actions/com.upspot.policy

echo "[3/5] Installing passwordless Polkit rule to /usr/share/polkit-1/rules.d/50-upspot.rules..."
mkdir -p /usr/share/polkit-1/rules.d
install -m 0644 "${ROOT_DIR}/packaging/50-upspot.rules" /usr/share/polkit-1/rules.d/50-upspot.rules

echo "[4/5] Installing default config to /etc/upspot/upspot.json (if absent)..."
mkdir -p /etc/upspot
if [[ ! -f /etc/upspot/upspot.json ]]; then
  cp "${ROOT_DIR}/upspot.example.json" /etc/upspot/upspot.json
  chmod 0600 /etc/upspot/upspot.json
fi

echo "[5/5] Installing systemd unit to /etc/systemd/system/upspot.service..."
install -m 0644 "${ROOT_DIR}/packaging/upspot.service" /etc/systemd/system/upspot.service
systemctl daemon-reload
systemctl restart polkit 2>/dev/null || true

echo
echo "Passwordless Polkit access & systemd integration installed!"
