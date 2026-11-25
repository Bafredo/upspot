#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
EXT_DIR="${HOME}/.local/share/gnome-shell/extensions/upspot@fred.local"

echo "[1/4] Building upspot CLI and upspot-gui (Wails + production + webkit2_41)..."
cd "${ROOT_DIR}"
go build -o "${ROOT_DIR}/upspot" ./cmd/upspot
go build -tags "desktop,production,webkit2_41" -o "${ROOT_DIR}/upspot-gui" ./cmd/upspot-gui

echo "[2/4] Installing binaries to ${BIN_DIR}..."
mkdir -p "${BIN_DIR}" "${APP_DIR}"
install -m 0755 "${ROOT_DIR}/upspot" "${BIN_DIR}/upspot"
install -m 0755 "${ROOT_DIR}/upspot-gui" "${BIN_DIR}/upspot-gui"

echo "[3/4] Installing desktop launcher to ${APP_DIR}..."
sed "s|Exec=upspot-gui|Exec=${BIN_DIR}/upspot-gui|" "${ROOT_DIR}/packaging/upspot.desktop" > "${APP_DIR}/upspot.desktop"
chmod 0644 "${APP_DIR}/upspot.desktop"

echo "[4/4] Installing GNOME Quick Settings extension to ${EXT_DIR}..."
mkdir -p "${EXT_DIR}"
cp -f "${ROOT_DIR}/gnome-extension/upspot@fred.local/metadata.json" "${EXT_DIR}/"
cp -f "${ROOT_DIR}/gnome-extension/upspot@fred.local/extension.js" "${EXT_DIR}/"
cp -f "${ROOT_DIR}/gnome-extension/upspot@fred.local/stylesheet.css" "${EXT_DIR}/"

if command -v gnome-extensions >/dev/null 2>&1; then
  gnome-extensions enable upspot@fred.local >/dev/null 2>&1 || true
fi

echo
echo "Done! Installed:"
echo "  - ${BIN_DIR}/upspot"
echo "  - ${BIN_DIR}/upspot-gui"
echo "  - ${APP_DIR}/upspot.desktop"
echo "  - ${EXT_DIR}/"
echo
echo "Note: On Wayland, log out and log back in once so GNOME Shell discovers the new Quick Settings extension."
