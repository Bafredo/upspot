package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"upspot/internal/config"
	"upspot/internal/daemon"
	"upspot/internal/execx"
	"upspot/internal/fingerprint"
	"upspot/internal/hotspot"
)

// DashboardPayload bundles live daemon status, persisted config, system diagnostics, and logs.
type DashboardPayload struct {
	Running    bool                 `json:"running"`
	State      daemon.State         `json:"state"`
	Config     config.Config        `json:"config"`
	ConfigPath string               `json:"config_path"`
	Doctor     hotspot.DoctorReport `json:"doctor"`
	LogTail    string               `json:"log_tail"`
	UpspotBin  string               `json:"upspot_bin"`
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
	runner     execx.OSRunner
	configPath string
}

// NewApp constructs the Wails App controller.
func NewApp() *App {
	return &App{
		configPath: config.DefaultUserConfigPath(),
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	// Ensure user config exists on first launch so CLI, GUI, and Quick Settings share it.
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

// GetDashboard fetches live hotspot state, active clients, saved configuration, and diagnostics.
func (a *App) GetDashboard() (DashboardPayload, error) {
	cfg := a.loadOrDefaultConfig()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	doc := hotspot.Doctor(ctx, a.runner)
	bin, _ := findUpspotBinary()

	var st daemon.State
	running := false
	if s, err := daemon.ReadState(cfg.State.Dir); err == nil && s.PID > 0 && isPIDAlive(s.PID) {
		running = true
		st = s
	}

	logTail := readTail(filepath.Join(cfg.State.Dir, "upspot.log"), 4000)

	return DashboardPayload{
		Running:    running,
		State:      st,
		Config:     cfg,
		ConfigPath: a.configPath,
		Doctor:     doc,
		LogTail:    logTail,
		UpspotBin:  bin,
	}, nil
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

// StartHotspot saves cfg and starts the privileged hotspot daemon via pkexec (or directly if root).
func (a *App) StartHotspot(cfg config.Config) (DashboardPayload, error) {
	saved, err := a.SaveConfig(cfg)
	if err != nil {
		return DashboardPayload{}, err
	}
	bin, err := findUpspotBinary()
	if err != nil {
		return DashboardPayload{}, err
	}

	if err := runPrivileged(bin, "start", "-replace", "-detach", "-config", a.configPath); err != nil {
		return DashboardPayload{}, err
	}
	_ = saved
	return a.GetDashboard()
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

// ApplyQuickPreset applies one of "default", "os-match", or "increment" and restarts if active.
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

	dash, err := a.GetDashboard()
	if err == nil && dash.Running {
		return a.RestartHotspot(cfg)
	}
	if _, err := a.SaveConfig(cfg); err != nil {
		return DashboardPayload{}, err
	}
	return a.GetDashboard()
}

// AddClientOverride inserts or updates a per-client OS/TTL override in config.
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
		if (mac != "" && cur.MatchMAC == mac) || (mac == "" && ip != "" && cur.MatchIP == ip) {
			cfg.TTL.ClientOverrides[i] = ov
			replaced = true
			break
		}
	}
	if !replaced {
		cfg.TTL.ClientOverrides = append(cfg.TTL.ClientOverrides, ov)
	}
	return a.SaveConfig(cfg)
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

func findUpspotBinary() (string, error) {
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

func isPIDAlive(pid int) bool {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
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
