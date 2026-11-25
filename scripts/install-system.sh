#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run with sudo: sudo $0"
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "[1/4] Installing upspot CLI to /usr/local/bin/upspot..."
install -m 0755 "${ROOT_DIR}/upspot" /usr/local/bin/upspot

echo "[2/4] Installing Polkit policy to /usr/share/polkit-1/actions/com.upspot.policy..."
install -m 0644 "${ROOT_DIR}/packaging/com.upspot.policy" /usr/share/polkit-1/actions/com.upspot.policy

echo "[3/4] Installing default config to /etc/upspot/upspot.json (if absent)..."
mkdir -p /etc/upspot
if [[ ! -f /etc/upspot/upspot.json ]]; then
  cp "${ROOT_DIR}/upspot.example.json" /etc/upspot/upspot.json
  chmod 0600 /etc/upspot/upspot.json
fi

echo "[4/4] Installing systemd unit to /etc/systemd/system/upspot.service..."
install -m 0644 "${ROOT_DIR}/packaging/upspot.service" /etc/systemd/system/upspot.service
systemctl daemon-reload

echo
echo "System integration installed!"
echo "  - Enable at boot: sudo systemctl enable --now upspot"
echo "  - Or keep using upspot-gui / GNOME Quick Settings with cached Polkit auth (auth_admin_keep)."
