# Upspot

**Upspot** is a Linux Wi-Fi hotspot manager, concurrent Wi-Fi + Hotspot router, and per-client IPv4 TTL / IPv6 Hop-Limit engine written in Go, complete with:
- **CLI & Live IPC Control** (`upspot`)
- **Wails v2 Desktop GUI** (`upspot-gui`) — true-black OLED dark mode + System/Light themes
- **GNOME Shell Quick Settings Extension** (`upspot@fred.local` for GNOME 45–50)

## Key Capabilities

1. **Concurrent Wi-Fi + Hotspot (`auto_share_wifi: true`)**:
   - Keeps your active Wi-Fi connection online as upstream while broadcasting a virtual AP (`ap0`) via `hostapd` or `wpa_supplicant` + scoped `dnsmasq` + `iptables` UFW/Docker-safe forwarding/NAT, with an automatic upstream channel watchdog.
2. **Bidirectional TTL / Hop-Limit Engine**:
   - `increment` (`+N`), `os-match` (`64` Linux/Android/iOS/macOS, `128` Windows, `255` Solaris/Cisco/OpenBSD, snapping non-standard TTLs to `well_accepted_ttls`), `fixed`, and `passthrough`, plus `TTL=1` pre-routing preservation across `nat PREROUTING`.
3. **Full Hotspot Access & Traffic Management**:
   - **Max Connected Devices** (`max_clients`)
   - **MAC Allowlist / Blocklist** (`mac_filter_mode`, `upspot kick/block/unblock`)
   - **Client Isolation** (`client_isolation`, AP + L3 peer drop)
   - **Per-Client Pause & Speed Caps** (`tc` HTB + ingress policing, `upspot pause/unpause`)
   - **Static DHCP Reservations & Custom DNS** (`dhcp_reservations`, `dns_servers`)
   - **Zero-Drop Hot Reload** via authenticated Unix socket (`/run/upspot/control.sock` with `SO_PEERCRED`)
   - **Desktop Notifications** on new device joins & blocked attempts

## Build & Install

User installation (CLI, Wails GUI, desktop entry, GNOME Quick Settings):
```bash
chmod +x scripts/install.sh
./scripts/install.sh
```

Optional system integration (Polkit `auth_admin_keep` policy + `upspot.service` systemd unit + `/usr/local/bin/upspot`):
```bash
chmod +x scripts/install-system.sh
sudo ./scripts/install-system.sh
```

## Quick CLI Commands

```bash
./upspot doctor
sudo ./upspot start -ssid "MyHotspot" -password "mypassword123"
./upspot status -watch
./upspot reload -config ~/.config/upspot/upspot.json   # zero-drop hot reload
./upspot pause <mac> / ./upspot unpause <mac>
./upspot kick <mac>  / ./upspot block <mac> / ./upspot unblock <mac>
sudo ./upspot stop
```
