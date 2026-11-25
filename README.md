# Upspot

**Upspot** is a Linux Wi-Fi hotspot manager, concurrent Wi-Fi + Hotspot router, and per-client IPv4 TTL / IPv6 Hop-Limit engine written in Go, complete with:
- **CLI & Daemon** (`upspot`)
- **Wails v2 Desktop GUI** (`upspot-gui`)
- **GNOME Shell Quick Settings Extension** (`upspot@fred.local` for GNOME 45–50)

## Key Capabilities

1. **Concurrent Wi-Fi + Hotspot (`auto_share_wifi: true`)**:
   - When your laptop is already connected to an upstream Wi-Fi network (e.g. `wlp0s20f3`), Upspot automatically creates a virtual AP interface (`ap0` with a distinct locally-administered MAC, marked unmanaged in NetworkManager), matches your active Wi-Fi radio channel, runs `hostapd` or built-in `wpa_supplicant` AP mode + scoped `dnsmasq` + `nft` NAT masquerading, and keeps Wi-Fi online as the hotspot's upstream!
   - Also supports dedicated `nmcli` hotspots and `attach` mode on an existing hotspot interface.
2. **Increment mode (`increment`)**:
   - Increments packet TTL / Hop Limit by `+N` (default `+1`)—for example, restoring the hop decrement on traffic returning to connected clients or outgoing traffic from clients.
3. **OS-matched / well-accepted TTL mode (`os-match`)**:
   - Detects each connected device's OS via DHCP Option 60/55/12, passive TCP SYN & initial IP TTL/HL sniffing (`AF_PACKET`), hostname/OUI hints, or manual overrides, and sets TTL/HL to that OS's standard value (`64` Linux/Android/iOS/macOS, `128` Windows, `255` Solaris/Cisco/OpenBSD) or snaps non-standard TTLs (e.g. `118 -> 128`) to the closest well-accepted value.
4. **Both directions independently configurable**:
   - `ttl.downstream` (returning traffic to clients) and `ttl.upstream` (outgoing traffic from clients) support `increment`, `os-match`, `fixed`, or `passthrough`, plus `ttl_offset` and `preserve_ttl1`.

## Build & Install (CLI + Wails GUI + GNOME Quick Settings)

```bash
chmod +x scripts/install.sh
./scripts/install.sh
```

This builds `upspot` and `upspot-gui` (`-tags "desktop,production,webkit2_41"`), installs them into `~/.local/bin/`, installs the desktop launcher (`~/.local/share/applications/upspot.desktop`), and installs + enables the GNOME Quick Settings extension (`~/.local/share/gnome-shell/extensions/upspot@fred.local`).

> On Wayland, log out and log back in once so GNOME Shell discovers the new Quick Settings tile.

Or build manually:
```bash
go build -o upspot ./cmd/upspot
go build -tags "desktop,production,webkit2_41" -o upspot-gui ./cmd/upspot-gui
```

## Quick CLI Usage

```bash
# Check hardware, concurrent STA+AP support, xt_HL, and binaries
./upspot doctor

# Start hotspot (auto-shares active Wi-Fi via ap0 when upstream is Wi-Fi)
sudo ./upspot start -ssid "MyHotspot" -password "mypassword123"

# Enforce OS-matched / well-accepted TTLs in BOTH directions
sudo ./upspot start -ssid "MyHotspot" -password "mypassword123" -mode os-match

# Increment (+1) in BOTH directions
sudo ./upspot start -ssid "MyHotspot" -password "mypassword123" -mode increment -down-inc 1 -up-inc 1

# Monitor connected clients & packet counters
./upspot status -watch

# Stop and clean up AP + firewall rules
sudo ./upspot stop
```

## Offline Classification Simulator

```bash
./upspot classify -ttl 118 -down-mode os-match -up-mode increment
./upspot classify -dhcp-vendor "MSFT 5.0" -down-mode os-match
```
