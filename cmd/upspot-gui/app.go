package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"upspot/internal/config"
	"upspot/internal/control"
	"upspot/internal/daemon"
	"upspot/internal/execx"
	"upspot/internal/fingerprint"
	"upspot/internal/hotspot"
)

// InterfaceInfo describes an available network interface for dropdown selectors.
type InterfaceInfo struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"` // wifi, ethernet, virtual, other
	OperState string `json:"oper_state"`
	MAC       string `json:"mac,omitempty"`
	IsDefault bool   `json:"is_default"`
}

// DashboardPayload bundles live daemon status, persisted config, system diagnostics, and logs.
type DashboardPayload struct {
	Running            bool                 `json:"running"`
	ControlSocketReady bool                 `json:"control_socket_ready"`
	PasswordlessReady  bool                 `json:"passwordless_ready"`
	UptimeSec          int64                `json:"uptime_sec"`
	State              daemon.State         `json:"state"`
	ExternalAPs        []hotspot.ExternalAP `json:"external_aps"`
	Config             config.Config        `json:"config"`
	ConfigPath         string               `json:"config_path"`
	Doctor             hotspot.DoctorReport `json:"doctor"`
	Interfaces         []InterfaceInfo      `json:"interfaces"`
	LogTail            string               `json:"log_tail"`
	APLogTail          string               `json:"ap_log_tail"`
	DnsmasqLogTail     string               `json:"dnsmasq_log_tail"`
	UpspotBin          string               `json:"upspot_bin"`
}

// ApplyLiveResult reports the outcome of a live hot-reload attempt.
type ApplyLiveResult struct {
	Dashboard       DashboardPayload `json:"dashboard"`
	RestartRequired bool             `json:"restart_required"`
	Message         string           `json:"message"`
}

// ClassifyResult is returned by the GUI's offline TTL/OS simulator.
type ClassifyResult struct {
	Classification fingerprint.Classification `json:"classification"`
	Downstream     fingerprint.TTLAction      `json:"downstream"`
	Upstream       fingerprint.TTLAction      `json:"upstream"`
}

// App exposes Upspot controls to the Wails frontend.
type App struct {
	ctx        context.Context
	runner     execx.Runner
	configPath string
}

// NewApp constructs the Wails App controller.
func NewApp() *App {
	return &App{
		runner:     execx.OSRunner{},
		configPath: config.DefaultUserConfigPath(),
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	if _, err := os.Stat(a.configPath); errors.Is(err, os.ErrNotExist) {
		_ = config.Save(a.configPath, config.Default())
	}
}

func (a *App) loadOrDefaultConfig() config.Config {
	cfg, err := config.Load(a.configPath)
	if err != nil {
		cfg = config.Default()
		cfg.Normalize()
	}
	return cfg
}

// GetDashboard fetches live hotspot state, active clients, saved configuration, interfaces, and logs.
func (a *App) GetDashboard() (DashboardPayload, error) {
	cfg := a.loadOrDefaultConfig()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	doc := hotspot.Doctor(ctx, a.runner)
	ifaces := a.listInterfaces(ctx, doc.WiFiInterfaces, doc.DefaultUpstream)
	bin, _ := findUpspotBinary()

	var st daemon.State
	running := false
	var uptimeSec int64
	if s, err := daemon.ReadState(cfg.State.Dir); err == nil {
		alive := s.PID > 0 && isPIDAlive(s.PID)
		if !alive && !s.UpdatedAt.IsZero() && time.Since(s.UpdatedAt) < 10*time.Second {
			alive = true
		}
		if alive {
			running = true
			st = s
			if !s.StartedAt.IsZero() {
				uptimeSec = int64(time.Since(s.StartedAt).Seconds())
				if uptimeSec < 0 {
					uptimeSec = 0
				}
			}
		}
	}

	var extAPs []hotspot.ExternalAP
	if !running {
		extAPs = hotspot.DetectExternalAPs(ctx, a.runner)
	}

	ctlReady := control.NewClient(cfg.State.Dir).Available()

	return DashboardPayload{
		Running:            running,
		ControlSocketReady: ctlReady,
		PasswordlessReady:  isPasswordlessConfigured(),
		UptimeSec:          uptimeSec,
		State:              st,
		ExternalAPs:        extAPs,
		Config:             cfg,
		ConfigPath:         a.configPath,
		Doctor:             doc,
		Interfaces:         ifaces,
		LogTail:            readTail(filepath.Join(cfg.State.Dir, "upspot.log"), 6000),
		APLogTail:          readTail(filepath.Join(cfg.State.Dir, "ap.log"), 6000),
		DnsmasqLogTail:     readTail(filepath.Join(cfg.State.Dir, "dnsmasq.log"), 6000),
		UpspotBin:          bin,
	}, nil
}

func (a *App) listInterfaces(ctx context.Context, wifiList []string, defaultUpstream string) []InterfaceInfo {
	res, err := a.runner.Run(ctx, "ip", "-j", "link", "show")
	if err != nil {
		return nil
	}
	var links []struct {
		IfName    string `json:"ifname"`
		OperState string `json:"operstate"`
		Address   string `json:"address"`
	}
	if err := json.Unmarshal([]byte(res.Stdout), &links); err != nil {
		return nil
	}

	var out []InterfaceInfo
	for _, l := range links {
		if l.IfName == "lo" || strings.HasPrefix(l.IfName, "veth") || strings.HasPrefix(l.IfName, "br-") || l.IfName == "docker0" {
			continue
		}
		kind := "other"
		switch {
		case slices.Contains(wifiList, l.IfName):
			if l.IfName == "ap0" {
				kind = "virtual"
			} else {
				kind = "wifi"
			}
		case strings.HasPrefix(l.IfName, "wl"):
			kind = "wifi"
		case strings.HasPrefix(l.IfName, "en") || strings.HasPrefix(l.IfName, "eth") || strings.HasPrefix(l.IfName, "usb"):
			kind = "ethernet"
		}
		out = append(out, InterfaceInfo{
			Name:      l.IfName,
			Kind:      kind,
			OperState: strings.ToLower(l.OperState),
			MAC:       strings.ToLower(l.Address),
			IsDefault: l.IfName == defaultUpstream,
		})
	}
	return out
}

// SaveConfig validates and persists configuration to ~/.config/upspot/upspot.json.
func (a *App) SaveConfig(cfg config.Config) (config.Config, error) {
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	if err := config.Save(a.configPath, cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// ApplyLive saves cfg and hot-reloads TTL/MAC/QoS/isolation via control.sock if running.
func (a *App) ApplyLive(cfg config.Config) (ApplyLiveResult, error) {
	saved, err := a.SaveConfig(cfg)
	if err != nil {
		return ApplyLiveResult{}, err
	}
	ctl := control.NewClient(saved.State.Dir)
	if ctl.Available() {
		resp, err := ctl.Reload(&saved)
		if err == nil {
			dash, _ := a.GetDashboard()
			return ApplyLiveResult{
				Dashboard:       dash,
				RestartRequired: resp.RestartRequired,
				Message:         resp.Message,
			}, nil
		}
	}
	dash, err := a.GetDashboard()
	return ApplyLiveResult{
		Dashboard:       dash,
		RestartRequired: dash.Running,
		Message:         "Saved config. Click Apply & Restart to apply on running AP.",
	}, err
}

// StartHotspot saves cfg and starts the privileged hotspot daemon via pkexec (or directly if root).
func (a *App) StartHotspot(cfg config.Config) (DashboardPayload, error) {
	if _, err := a.SaveConfig(cfg); err != nil {
		return DashboardPayload{}, err
	}
	bin, err := findUpspotBinary()
	if err != nil {
		return DashboardPayload{}, err
	}
	if err := runPrivileged(bin, "start", "-replace", "-detach", "-config", a.configPath); err != nil {
		return DashboardPayload{}, err
	}
	return a.GetDashboard()
}

// AttachExternalAP attaches Upspot's TTL/QoS/access engine to an already-running external AP interface.
func (a *App) AttachExternalAP(iface string) (DashboardPayload, error) {
	cfg := a.loadOrDefaultConfig()
	cfg.Hotspot.Backend = config.BackendAttach
	cfg.Hotspot.Interface = strings.TrimSpace(iface)
	return a.StartHotspot(cfg)
}

// StopHotspot stops the running Upspot daemon and cleans up firewall/AP rules.
func (a *App) StopHotspot() (DashboardPayload, error) {
	cfg := a.loadOrDefaultConfig()
	bin, err := findUpspotBinary()
	if err != nil {
		return DashboardPayload{}, err
	}
	if err := runPrivileged(bin, "stop", "-force", "-state-dir", cfg.State.Dir); err != nil {
		return DashboardPayload{}, err
	}
	return a.GetDashboard()
}

// RestartHotspot saves cfg, replaces any active daemon, and starts it again with updated rules.
func (a *App) RestartHotspot(cfg config.Config) (DashboardPayload, error) {
	if _, err := a.SaveConfig(cfg); err != nil {
		return DashboardPayload{}, err
	}
	bin, err := findUpspotBinary()
	if err != nil {
		return DashboardPayload{}, err
	}
	if err := runPrivileged(bin, "start", "-replace", "-detach", "-config", a.configPath); err != nil {
		return DashboardPayload{}, err
	}
	return a.GetDashboard()
}

// ApplyQuickPreset applies one of "default", "os-match", or "increment" (zero-drop hot reload when possible).
func (a *App) ApplyQuickPreset(preset string) (DashboardPayload, error) {
	cfg := a.loadOrDefaultConfig()
	switch preset {
	case "default":
		cfg.TTL.Downstream.Enabled = true
		cfg.TTL.Downstream.Mode = config.ModeIncrement
		cfg.TTL.Downstream.IncrementValue = 1
		cfg.TTL.Upstream.Enabled = true
		cfg.TTL.Upstream.Mode = config.ModeOSMatch
	case "os-match":
		cfg.TTL.Downstream.Enabled = true
		cfg.TTL.Downstream.Mode = config.ModeOSMatch
		cfg.TTL.Upstream.Enabled = true
		cfg.TTL.Upstream.Mode = config.ModeOSMatch
	case "increment":
		cfg.TTL.Downstream.Enabled = true
		cfg.TTL.Downstream.Mode = config.ModeIncrement
		cfg.TTL.Downstream.IncrementValue = 1
		cfg.TTL.Upstream.Enabled = true
		cfg.TTL.Upstream.Mode = config.ModeIncrement
		cfg.TTL.Upstream.IncrementValue = 1
	default:
		return DashboardPayload{}, fmt.Errorf("unknown preset %q", preset)
	}

	res, err := a.ApplyLive(cfg)
	if err != nil {
		return DashboardPayload{}, err
	}
	if res.Dashboard.Running && !control.NewClient(cfg.State.Dir).Available() {
		return a.RestartHotspot(cfg)
	}
	return res.Dashboard, nil
}

// KickClient forcibly disconnects a station MAC via control socket (or pkexec iw fallback).
func (a *App) KickClient(mac string) (DashboardPayload, error) {
	cfg := a.loadOrDefaultConfig()
	ctl := control.NewClient(cfg.State.Dir)
	if ctl.Available() {
		if err := ctl.Kick(mac); err != nil {
			return DashboardPayload{}, err
		}
		return a.GetDashboard()
	}
	bin, err := findUpspotBinary()
	if err != nil {
		return DashboardPayload{}, err
	}
	if err := runPrivileged(bin, "kick", "-state-dir", cfg.State.Dir, mac); err != nil {
		return DashboardPayload{}, err
	}
	return a.GetDashboard()
}

// BlockClient adds mac to mac_blocklist and disconnects it immediately.
func (a *App) BlockClient(mac string) (DashboardPayload, error) {
	cfg := a.loadOrDefaultConfig()
	ctl := control.NewClient(cfg.State.Dir)
	if ctl.Available() {
		if err := ctl.Block(mac); err != nil {
			return DashboardPayload{}, err
		}
		return a.GetDashboard()
	}
	mac = strings.ToLower(strings.TrimSpace(mac))
	if _, err := net.ParseMAC(mac); err != nil {
		return DashboardPayload{}, err
	}
	if cfg.Hotspot.MACFilterMode == config.MACFilterDisabled {
		cfg.Hotspot.MACFilterMode = config.MACFilterBlocklist
	}
	cfg.Hotspot.MACBlocklist = append(cfg.Hotspot.MACBlocklist, mac)
	if _, err := a.SaveConfig(cfg); err != nil {
		return DashboardPayload{}, err
	}
	return a.GetDashboard()
}

// UnblockClient removes mac from mac_blocklist.
func (a *App) UnblockClient(mac string) (DashboardPayload, error) {
	cfg := a.loadOrDefaultConfig()
	ctl := control.NewClient(cfg.State.Dir)
	if ctl.Available() {
		if err := ctl.Unblock(mac); err != nil {
			return DashboardPayload{}, err
		}
		return a.GetDashboard()
	}
	mac = strings.ToLower(strings.TrimSpace(mac))
	cfg.Hotspot.MACBlocklist = slices.DeleteFunc(cfg.Hotspot.MACBlocklist, func(m string) bool { return m == mac })
	if _, err := a.SaveConfig(cfg); err != nil {
		return DashboardPayload{}, err
	}
	return a.GetDashboard()
}

// TogglePauseClient pauses or resumes internet forwarding for a MAC without dropping Wi-Fi.
func (a *App) TogglePauseClient(mac string, paused bool) (DashboardPayload, error) {
	cfg := a.loadOrDefaultConfig()
	ctl := control.NewClient(cfg.State.Dir)
	if ctl.Available() {
		if err := ctl.SetPaused(mac, paused); err != nil {
			return DashboardPayload{}, err
		}
		return a.GetDashboard()
	}
	mac = strings.ToLower(strings.TrimSpace(mac))
	if paused {
		cfg.TTL.PausedMACs = append(cfg.TTL.PausedMACs, mac)
	} else {
		cfg.TTL.PausedMACs = slices.DeleteFunc(cfg.TTL.PausedMACs, func(m string) bool { return m == mac })
	}
	if _, err := a.SaveConfig(cfg); err != nil {
		return DashboardPayload{}, err
	}
	return a.GetDashboard()
}

// PinStaticIP adds or updates a static DHCP reservation for a client.
func (a *App) PinStaticIP(mac, ip, hostname string) (config.Config, error) {
	cfg := a.loadOrDefaultConfig()
	mac = strings.ToLower(strings.TrimSpace(mac))
	ip = strings.TrimSpace(ip)
	hostname = strings.TrimSpace(hostname)
	res := config.DHCPReservation{MAC: mac, IP: ip, Hostname: hostname}
	replaced := false
	for i, cur := range cfg.Hotspot.DHCPReservations {
		if cur.MAC == mac {
			cfg.Hotspot.DHCPReservations[i] = res
			replaced = true
			break
		}
	}
	if !replaced {
		cfg.Hotspot.DHCPReservations = append(cfg.Hotspot.DHCPReservations, res)
	}
	return a.SaveConfig(cfg)
}

// SetClientRateLimit configures per-client bandwidth limits (Kbps) and hot-reloads if running.
func (a *App) SetClientRateLimit(mac, ip string, downKbps, upKbps int) (ApplyLiveResult, error) {
	cfg := a.loadOrDefaultConfig()
	mac = strings.ToLower(strings.TrimSpace(mac))
	ip = strings.TrimSpace(ip)
	cfg.TTL.ClientRates = slices.DeleteFunc(cfg.TTL.ClientRates, func(r config.ClientRateLimit) bool {
		return (mac != "" && r.MatchMAC == mac) || (mac == "" && ip != "" && r.MatchIP == ip)
	})
	if downKbps > 0 || upKbps > 0 {
		cfg.TTL.ClientRates = append(cfg.TTL.ClientRates, config.ClientRateLimit{
			MatchMAC: mac,
			MatchIP:  ip,
			DownKbps: downKbps,
			UpKbps:   upKbps,
		})
	}
	return a.ApplyLive(cfg)
}

// AddClientOverride inserts or updates a per-client OS/TTL override in config and hot-reloads if running.
func (a *App) AddClientOverride(mac, ip, hostname, osName string, downTTL, upTTL int) (config.Config, error) {
	cfg := a.loadOrDefaultConfig()
	mac = strings.ToLower(strings.TrimSpace(mac))
	ip = strings.TrimSpace(ip)
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	osName = strings.ToLower(strings.TrimSpace(osName))

	ov := config.ClientOverride{
		MatchMAC:      mac,
		MatchIP:       ip,
		MatchHostname: hostname,
		OS:            osName,
		DownstreamTTL: downTTL,
		UpstreamTTL:   upTTL,
	}

	replaced := false
	for i, cur := range cfg.TTL.ClientOverrides {
		if (mac != "" && cur.MatchMAC == mac) || (mac == "" && ip != "" && cur.MatchIP == ip) || (mac == "" && ip == "" && hostname != "" && cur.MatchHostname == hostname) {
			cfg.TTL.ClientOverrides[i] = ov
			replaced = true
			break
		}
	}
	if !replaced {
		cfg.TTL.ClientOverrides = append(cfg.TTL.ClientOverrides, ov)
	}
	res, err := a.ApplyLive(cfg)
	if err != nil {
		return cfg, err
	}
	return res.Dashboard.Config, nil
}

// DeleteClientOverride removes a per-client override by slice index and hot-reloads if running.
func (a *App) DeleteClientOverride(index int) (config.Config, error) {
	cfg := a.loadOrDefaultConfig()
	if index < 0 || index >= len(cfg.TTL.ClientOverrides) {
		return cfg, fmt.Errorf("override index %d out of range", index)
	}
	cfg.TTL.ClientOverrides = slices.Delete(cfg.TTL.ClientOverrides, index, index+1)
	res, err := a.ApplyLive(cfg)
	if err != nil {
		return cfg, err
	}
	return res.Dashboard.Config, nil
}

// UpdateOSTTLMap updates the custom OS-to-TTL mapping and hot-reloads if running.
func (a *App) UpdateOSTTLMap(osMap map[string]int) (config.Config, error) {
	cfg := a.loadOrDefaultConfig()
	cfg.TTL.OSTTLMap = osMap
	res, err := a.ApplyLive(cfg)
	if err != nil {
		return cfg, err
	}
	return res.Dashboard.Config, nil
}

// ClassifyPreview tests OS classification and TTL action resolution using current config.
func (a *App) ClassifyPreview(ttl int, vendor, hostname, downMode, upMode string) (ClassifyResult, error) {
	cfg := a.loadOrDefaultConfig()
	if downMode != "" {
		cfg.TTL.Downstream.Mode = config.TTLMode(downMode)
	}
	if upMode != "" {
		cfg.TTL.Upstream.Mode = config.TTLMode(upMode)
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return ClassifyResult{}, err
	}
	sig := fingerprint.Signals{
		ObservedTTL: ttl,
		DHCPVendor:  vendor,
		Hostname:    hostname,
	}
	down, cls := fingerprint.ResolveAction(sig, "downstream", cfg.TTL.Downstream, cfg.TTL)
	up, _ := fingerprint.ResolveAction(sig, "upstream", cfg.TTL.Upstream, cfg.TTL)
	return ClassifyResult{
		Classification: cls,
		Downstream:     down,
		Upstream:       up,
	}, nil
}

// EnablePasswordlessAccess installs /usr/local/bin/upspot + Polkit policy & rule via one pkexec prompt.
func (a *App) EnablePasswordlessAccess() (DashboardPayload, error) {
	bin, err := findUpspotBinary()
	if err != nil {
		return DashboardPayload{}, err
	}
	script := `set -e
install -m 0755 "` + bin + `" /usr/local/bin/upspot
cat <<'EOF' > /usr/share/polkit-1/actions/com.upspot.policy
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN" "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <vendor>Upspot</vendor>
  <action id="com.upspot.control">
    <description>Manage Upspot Wi-Fi Hotspot and TTL Engine</description>
    <message>Authentication is required to manage the Upspot hotspot.</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/usr/local/bin/upspot</annotate>
    <annotate key="org.freedesktop.policykit.exec.allow_gui">true</annotate>
  </action>
</policyconfig>
EOF
mkdir -p /usr/share/polkit-1/rules.d
cat <<'EOF' > /usr/share/polkit-1/rules.d/50-upspot.rules
polkit.addRule(function(action, subject) {
    if ((action.id == "com.upspot.control" ||
         (action.id == "org.freedesktop.systemd1.manage-units" &&
          action.lookup("unit") == "upspot.service")) &&
        subject.local && subject.active &&
        (subject.isInGroup("sudo") || subject.isInGroup("adm") || subject.isInGroup("netdev") || subject.isInGroup("admin"))) {
        return polkit.Result.YES;
    }
});
EOF
systemctl restart polkit 2>/dev/null || true
`
	if err := runPrivileged("/bin/sh", "-c", script); err != nil {
		return DashboardPayload{}, err
	}
	return a.GetDashboard()
}

var (
	polkitCachedOK   bool
	polkitCachedTime time.Time
)

func isPasswordlessConfigured() bool {
	if _, err := os.Stat("/usr/local/bin/upspot"); err != nil {
		return false
	}
	if _, err := os.Stat("/usr/share/polkit-1/actions/com.upspot.policy"); err != nil {
		return false
	}
	if _, err := os.Stat("/usr/share/polkit-1/rules.d/50-upspot.rules"); err == nil {
		return true
	}
	if polkitCachedOK {
		return true
	}
	if time.Since(polkitCachedTime) < 10*time.Second {
		return false
	}
	polkitCachedTime = time.Now()
	cmd := exec.Command("pkexec", "--disable-internal-agent", "/usr/local/bin/upspot", "doctor")
	if cmd.Run() == nil {
		polkitCachedOK = true
		return true
	}
	return false
}

func findUpspotBinary() (string, error) {
	// Prefer /usr/local/bin/upspot when Polkit policy is installed so pkexec matches com.upspot.control.
	if _, err := os.Stat("/usr/share/polkit-1/actions/com.upspot.policy"); err == nil {
		if st, err := os.Stat("/usr/local/bin/upspot"); err == nil && !st.IsDir() {
			return "/usr/local/bin/upspot", nil
		}
	}
	if exe, err := os.Executable(); err == nil {
		sib := filepath.Join(filepath.Dir(exe), "upspot")
		if st, err := os.Stat(sib); err == nil && !st.IsDir() {
			return sib, nil
		}
	}
	for _, candidate := range []string{
		"/usr/local/bin/upspot",
		filepath.Join(os.Getenv("HOME"), ".local/bin/upspot"),
	} {
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate, nil
		}
	}
	if p, err := exec.LookPath("upspot"); err == nil {
		return p, nil
	}
	return "", errors.New("could not find 'upspot' CLI binary next to upspot-gui or in PATH")
}

func runPrivileged(bin string, args ...string) error {
	var cmd *exec.Cmd
	if os.Geteuid() == 0 {
		cmd = exec.Command(bin, args...)
	} else {
		pkArgs := append([]string{bin}, args...)
		cmd = exec.Command("pkexec", pkArgs...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%v: %s", err, msg)
		}
		return err
	}
	return nil
}

// isPIDAlive checks whether pid is running, treating EPERM on root-owned daemons as alive.
func isPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	err = proc.Signal(syscall.Signal(0))
	if err != nil && !errors.Is(err, syscall.EPERM) {
		return false
	}
	if data, rErr := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); rErr == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 3 && fields[2] == "Z" {
			return false
		}
	}
	return true
}

func readTail(path string, maxBytes int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if len(data) > maxBytes {
		data = data[len(data)-maxBytes:]
	}
	return string(data)
}
