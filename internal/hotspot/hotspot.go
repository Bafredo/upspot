package hotspot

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
	"strconv"
	"strings"
	"syscall"
	"time"

	"upspot/internal/config"
	"upspot/internal/execx"
)

const (
	nmConName = "upspot-hotspot"
	natTable  = "upspot_nat"
)

// RuntimeInfo describes the active hotspot interface and network topology.
type RuntimeInfo struct {
	Backend      config.HotspotBackend `json:"backend"`
	HotspotIface string                `json:"hotspot_iface"`
	BaseIface    string                `json:"base_iface,omitempty"`
	Upstream     string                `json:"upstream_iface"`
	ConcurrentAP bool                  `json:"concurrent_ap"`
	SSID         string                `json:"ssid"`
	Channel      int                   `json:"channel,omitempty"`
	FreqMHz      int                   `json:"freq_mhz,omitempty"`
	SubnetCIDR   string                `json:"subnet_cidr"`
	GatewayIP    string                `json:"gateway_ip"`
	LeaseFile    string                `json:"lease_file,omitempty"`
}

// DoctorReport summarizes system readiness for running Upspot.
type DoctorReport struct {
	IsRoot          bool            `json:"is_root"`
	WiFiInterfaces  []string        `json:"wifi_interfaces"`
	DefaultUpstream string          `json:"default_upstream"`
	SupportsAP      bool            `json:"supports_ap"`
	SupportsComboAP bool            `json:"supports_concurrent_ap"`
	Binaries        map[string]bool `json:"binaries"`
	HasXTModule     bool            `json:"has_xt_hl"`
	IPv4Forward     string          `json:"ipv4_forward"`
	IPv6Forward     string          `json:"ipv6_forward"`
	Recommendations []string        `json:"recommendations"`
}

// Manager manages the hotspot AP lifecycle (nmcli, hostapd, wpa_supplicant AP, or attach).
type Manager struct {
	runner     execx.Runner
	cfg        config.Config
	info       RuntimeInfo
	createdVAP bool
	nmActive   bool
	apCmd      *exec.Cmd
	dnsmasqCmd *exec.Cmd
	prevFwd4   string
	prevFwd6   string
}

// NewManager creates a hotspot Manager.
func NewManager(runner execx.Runner, cfg config.Config) *Manager {
	return &Manager{
		runner: runner,
		cfg:    cfg,
	}
}

// Info returns runtime topology details after Start succeeds.
func (m *Manager) Info() RuntimeInfo {
	return m.info
}

// Start brings up (or attaches to) the hotspot AP and networking.
func (m *Manager) Start(ctx context.Context) (RuntimeInfo, error) {
	upstream := m.cfg.Hotspot.Upstream
	if upstream == "" {
		upstream, _ = DetectDefaultUpstream(ctx, m.runner)
	}

	devs, _ := DetectWiFiDevices(ctx, m.runner)
	vapName := m.cfg.Hotspot.VirtualAPName
	if vapName == "" {
		vapName = "ap0"
	}

	iface := m.cfg.Hotspot.Interface
	if iface == "" {
		// Prefer the Wi-Fi device currently acting as upstream (for concurrent STA+AP),
		// otherwise pick the first managed Wi-Fi interface excluding any leftover virtual AP.
		for _, d := range devs {
			if d.Name == upstream && d.Name != vapName {
				iface = d.Name
				break
			}
		}
		if iface == "" {
			for _, d := range devs {
				if d.Name != vapName && d.Type != "AP" {
					iface = d.Name
					break
				}
			}
		}
		if iface == "" && len(devs) > 0 {
			iface = devs[0].Name
		}
		if iface == "" {
			return RuntimeInfo{}, fmt.Errorf("no wireless interface detected; specify hotspot.interface explicitly")
		}
	}

	backend, useVirtualAP, baseIface, err := m.resolveBackendAndConcurrency(ctx, iface, upstream, devs)
	if err != nil {
		return RuntimeInfo{}, err
	}

	if m.cfg.Hotspot.EnableIPForward {
		m.enableForwarding(ctx)
	}

	switch backend {
	case config.BackendAttach:
		subnet := m.cfg.Hotspot.SubnetCIDR
		gw := m.cfg.Hotspot.GatewayIP
		if detectedSubnet, detectedGW, err := DetectInterfaceSubnet(ctx, m.runner, iface); err == nil {
			if subnet == "" || subnet == "10.42.0.0/24" {
				subnet = detectedSubnet
			}
			if gw == "" || gw == "10.42.0.1" {
				gw = detectedGW
			}
		}
		m.info = RuntimeInfo{
			Backend:      config.BackendAttach,
			HotspotIface: iface,
			Upstream:     upstream,
			SSID:         m.cfg.Hotspot.SSID,
			SubnetCIDR:   subnet,
			GatewayIP:    gw,
			LeaseFile:    m.cfg.Hotspot.LeaseFile,
		}
		return m.info, nil

	case config.BackendNMCLI:
		return m.startNMCLI(ctx, iface, upstream)

	case config.BackendHostapd, config.BackendWPASupplicant:
		return m.startManagedAP(ctx, backend, baseIface, upstream, useVirtualAP)

	default:
		return RuntimeInfo{}, fmt.Errorf("unsupported backend %q", backend)
	}
}

// Stop tears down AP processes, virtual interfaces, NAT rules, and restores sysctl settings.
func (m *Manager) Stop(ctx context.Context) error {
	var errs []error

	stopProc := func(cmd **exec.Cmd) {
		if *cmd == nil || (*cmd).Process == nil {
			return
		}
		_ = (*cmd).Process.Signal(os.Interrupt)
		done := make(chan error, 1)
		go func() { done <- (*cmd).Wait() }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = (*cmd).Process.Kill()
		}
		*cmd = nil
	}

	stopProc(&m.dnsmasqCmd)
	stopProc(&m.apCmd)

	if m.nmActive {
		if _, err := m.runner.Run(ctx, "nmcli", "connection", "down", nmConName); err != nil {
			errs = append(errs, err)
		}
		_, _ = m.runner.Run(ctx, "nmcli", "connection", "delete", nmConName)
		m.nmActive = false
	}

	_, _ = m.runner.Run(ctx, "nft", "delete", "table", "inet", natTable)
	CleanupHotspotFirewall(ctx, m.runner)

	if m.createdVAP && m.info.HotspotIface != "" {
		if _, err := m.runner.Run(ctx, "iw", "dev", m.info.HotspotIface, "del"); err != nil {
			errs = append(errs, err)
		}
		m.createdVAP = false
	}
	_ = removeNMUnmanagedRule(ctx, m.runner)

	if m.prevFwd4 != "" {
		_, _ = m.runner.Run(ctx, "sysctl", "-w", "net.ipv4.ip_forward="+m.prevFwd4)
	}
	if m.prevFwd6 != "" {
		_, _ = m.runner.Run(ctx, "sysctl", "-w", "net.ipv6.conf.all.forwarding="+m.prevFwd6)
	}
	return errors.Join(errs...)
}

func (m *Manager) resolveBackendAndConcurrency(ctx context.Context, iface, upstream string, devs []WiFiDevice) (config.HotspotBackend, bool, string, error) {
	_, hasHostapd := m.runner.LookPath("hostapd")
	_, hasWPA := m.runner.LookPath("wpa_supplicant")
	_, hasDnsmasq := m.runner.LookPath("dnsmasq")
	_, hasNMCLI := m.runner.LookPath("nmcli")

	vapName := m.cfg.Hotspot.VirtualAPName
	if vapName == "" {
		vapName = "ap0"
	}

	baseIface := iface
	useVAP := m.cfg.Hotspot.VirtualAP

	// If iface is already set to virtual AP name (e.g. ap0), locate parent managed Wi-Fi device.
	if iface == vapName {
		useVAP = true
		for _, d := range devs {
			if d.Name != vapName && d.Type == "managed" {
				baseIface = d.Name
				break
			}
		}
		if baseIface == vapName && upstream != "" {
			baseIface = upstream
		}
	}

	if !useVAP && m.cfg.Hotspot.AutoShareWiFi && upstream != "" && upstream == baseIface {
		// Upstream internet IS this Wi-Fi interface; keep STA connected via virtual AP if supported.
		if res, err := m.runner.Run(ctx, "iw", "list"); err == nil {
			if strings.Contains(res.Stdout, "managed") && strings.Contains(res.Stdout, "AP,") {
				useVAP = true
			}
		}
	}

	switch m.cfg.Hotspot.Backend {
	case config.BackendAttach:
		return config.BackendAttach, false, iface, nil
	case config.BackendNMCLI:
		if useVAP && m.cfg.Hotspot.VirtualAP {
			return "", false, "", errors.New("nmcli backend cannot share a single Wi-Fi radio concurrently; use backend=auto, hostapd, or wpa_supplicant")
		}
		return config.BackendNMCLI, false, iface, nil
	case config.BackendHostapd:
		return config.BackendHostapd, useVAP, baseIface, nil
	case config.BackendWPASupplicant:
		return config.BackendWPASupplicant, useVAP, baseIface, nil
	case config.BackendAuto:
		if useVAP {
			if hasDnsmasq == nil {
				if hasHostapd == nil {
					return config.BackendHostapd, true, baseIface, nil
				}
				if hasWPA == nil {
					return config.BackendWPASupplicant, true, baseIface, nil
				}
			}
		}
		if hasNMCLI == nil && iface != vapName {
			return config.BackendNMCLI, false, iface, nil
		}
		if hasDnsmasq == nil {
			if hasHostapd == nil {
				return config.BackendHostapd, useVAP, baseIface, nil
			}
			if hasWPA == nil {
				return config.BackendWPASupplicant, useVAP, baseIface, nil
			}
		}
		return "", false, "", errors.New("no usable hotspot backend found (need nmcli, or dnsmasq + hostapd/wpa_supplicant)")
	default:
		return "", false, "", fmt.Errorf("unknown backend %q", m.cfg.Hotspot.Backend)
	}
}

func (m *Manager) startNMCLI(ctx context.Context, iface, upstream string) (RuntimeInfo, error) {
	if _, err := m.runner.LookPath("nmcli"); err != nil {
		return RuntimeInfo{}, fmt.Errorf("nmcli not found: %w", err)
	}
	_, _ = m.runner.Run(ctx, "nmcli", "connection", "down", nmConName)
	_, _ = m.runner.Run(ctx, "nmcli", "connection", "delete", nmConName)

	args := []string{
		"device", "wifi", "hotspot",
		"ifname", iface,
		"con-name", nmConName,
		"ssid", m.cfg.Hotspot.SSID,
		"band", m.cfg.Hotspot.Band,
	}
	if m.cfg.Hotspot.Channel > 0 {
		args = append(args, "channel", strconv.Itoa(m.cfg.Hotspot.Channel))
	}
	if m.cfg.Hotspot.Password != "" {
		args = append(args, "password", m.cfg.Hotspot.Password)
	}

	if _, err := m.runner.Run(ctx, "nmcli", args...); err != nil {
		return RuntimeInfo{}, fmt.Errorf("start nmcli hotspot on %s: %w", iface, err)
	}
	m.nmActive = true

	if m.cfg.Hotspot.Hidden {
		_, _ = m.runner.Run(ctx, "nmcli", "connection", "modify", nmConName, "802-11-wireless.hidden", "yes")
		_, _ = m.runner.Run(ctx, "nmcli", "connection", "up", nmConName)
	}

	subnet, gw, err := DetectInterfaceSubnet(ctx, m.runner, iface)
	if err != nil {
		subnet = m.cfg.Hotspot.SubnetCIDR
		gw = m.cfg.Hotspot.GatewayIP
	}

	m.info = RuntimeInfo{
		Backend:      config.BackendNMCLI,
		HotspotIface: iface,
		Upstream:     upstream,
		SSID:         m.cfg.Hotspot.SSID,
		Channel:      m.cfg.Hotspot.Channel,
		SubnetCIDR:   subnet,
		GatewayIP:    gw,
		LeaseFile:    filepath.Join("/var/lib/NetworkManager", "dnsmasq-"+iface+".leases"),
	}
	return m.info, nil
}

func (m *Manager) startManagedAP(ctx context.Context, backend config.HotspotBackend, baseIface, upstream string, useVirtualAP bool) (RuntimeInfo, error) {
	dnsmasqBin, err := m.runner.LookPath("dnsmasq")
	if err != nil {
		return RuntimeInfo{}, fmt.Errorf("dnsmasq not found: %w", err)
	}
	apBinName := "hostapd"
	if backend == config.BackendWPASupplicant {
		apBinName = "wpa_supplicant"
	}
	apBin, err := m.runner.LookPath(apBinName)
	if err != nil {
		return RuntimeInfo{}, fmt.Errorf("%s not found: %w", apBinName, err)
	}

	// Match active STA radio channel/frequency when sharing the same Wi-Fi card.
	band := m.cfg.Hotspot.Band
	channel := m.cfg.Hotspot.Channel
	freqMHz := ChannelToFreqMHz(band, channel)
	if useVirtualAP {
		if staBand, staCh, staFreq, err := DetectWiFiChannel(ctx, m.runner, baseIface); err == nil && staFreq > 0 {
			band = staBand
			channel = staCh
			freqMHz = staFreq
		}
	}

	apIface := baseIface
	if useVirtualAP {
		apIface = m.cfg.Hotspot.VirtualAPName
		m.info.HotspotIface = apIface

		// Tell NetworkManager to ignore ap0 BEFORE creating it so system wpa_supplicant
		// never races and flips ap0 back into managed (STA) mode.
		ensureNMUnmanagedRule(ctx, m.runner, apIface)

		if _, err := m.runner.Run(ctx, "iw", "dev", apIface, "del"); err == nil {
			// Give nl80211/iwlwifi firmware a moment to release the old VIF before recreating it.
			time.Sleep(350 * time.Millisecond)
		}
		if _, err := m.runner.Run(ctx, "iw", "dev", baseIface, "interface", "add", apIface, "type", "__ap"); err != nil {
			return RuntimeInfo{}, fmt.Errorf("create virtual AP interface %s from %s: %w", apIface, baseIface, err)
		}
		m.createdVAP = true

		// Also explicitly mark unmanaged via nmcli and settle briefly before resetting type to __ap.
		_, _ = m.runner.Run(ctx, "nmcli", "device", "set", apIface, "managed", "no")
		time.Sleep(150 * time.Millisecond)

		// Give virtual AP a distinct locally-administered MAC so STA and AP don't collide.
		if baseMAC, err := DetectInterfaceMAC(ctx, m.runner, baseIface); err == nil {
			if laMAC := DeriveLocallyAdministeredMAC(baseMAC); laMAC != "" {
				_, _ = m.runner.Run(ctx, "ip", "link", "set", "dev", apIface, "address", laMAC)
			}
		}
		// Ensure interface type is __ap in case NetworkManager's wpa_supplicant briefly touched it.
		_, _ = m.runner.Run(ctx, "iw", "dev", apIface, "set", "type", "__ap")
	}

	_, ipNet, err := net.ParseCIDR(m.cfg.Hotspot.SubnetCIDR)
	if err != nil {
		_ = m.Stop(ctx)
		return RuntimeInfo{}, err
	}
	ones, _ := ipNet.Mask.Size()
	cidrAddr := fmt.Sprintf("%s/%d", m.cfg.Hotspot.GatewayIP, ones)

	_, _ = m.runner.Run(ctx, "ip", "addr", "flush", "dev", apIface)
	if _, err := m.runner.Run(ctx, "ip", "addr", "add", cidrAddr, "dev", apIface); err != nil {
		_ = m.Stop(ctx)
		return RuntimeInfo{}, fmt.Errorf("assign IP %s to %s: %w", cidrAddr, apIface, err)
	}
	if err := bringLinkUpWithRetry(ctx, m.runner, apIface, useVirtualAP, 6, 500*time.Millisecond); err != nil {
		_ = m.Stop(ctx)
		return RuntimeInfo{}, fmt.Errorf("bring up %s: %w", apIface, err)
	}

	if err := os.MkdirAll(m.cfg.State.Dir, 0o755); err != nil {
		_ = m.Stop(ctx)
		return RuntimeInfo{}, err
	}

	hsCfg := m.cfg.Hotspot
	hsCfg.Band = band
	hsCfg.Channel = channel

	apLogPath := filepath.Join(m.cfg.State.Dir, "ap.log")
	apLogFile, _ := os.OpenFile(apLogPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)

	if backend == config.BackendHostapd {
		hostapdConf := filepath.Join(m.cfg.State.Dir, "hostapd.conf")
		if err := os.WriteFile(hostapdConf, []byte(RenderHostapdConfig(hsCfg, apIface)), 0o600); err != nil {
			_ = m.Stop(ctx)
			return RuntimeInfo{}, err
		}
		m.apCmd = exec.Command(apBin, hostapdConf)
	} else {
		wpaConf := filepath.Join(m.cfg.State.Dir, "wpa_supplicant-ap.conf")
		if err := os.WriteFile(wpaConf, []byte(RenderWPASupplicantAPConfig(hsCfg, freqMHz)), 0o600); err != nil {
			_ = m.Stop(ctx)
			return RuntimeInfo{}, err
		}
		m.apCmd = exec.Command(apBin, "-i", apIface, "-D", "nl80211", "-c", wpaConf)
	}
	if apLogFile != nil {
		m.apCmd.Stdout = apLogFile
		m.apCmd.Stderr = apLogFile
	}

	leaseFile := hsCfg.LeaseFile
	if leaseFile == "" {
		leaseFile = filepath.Join(m.cfg.State.Dir, "dnsmasq.leases")
	}
	dnsmasqConf := filepath.Join(m.cfg.State.Dir, "dnsmasq.conf")
	if err := os.WriteFile(dnsmasqConf, []byte(RenderDnsmasqConfig(hsCfg, apIface, leaseFile)), 0o600); err != nil {
		_ = m.Stop(ctx)
		return RuntimeInfo{}, err
	}

	if hsCfg.NATMasquerade && upstream != "" {
		if err := m.setupNAT(ctx, apIface, upstream); err != nil {
			_ = m.Stop(ctx)
			return RuntimeInfo{}, err
		}
	}

	if err := m.apCmd.Start(); err != nil {
		if apLogFile != nil {
			_ = apLogFile.Close()
		}
		_ = m.Stop(ctx)
		return RuntimeInfo{}, fmt.Errorf("start %s: %w", apBinName, err)
	}
	if apLogFile != nil {
		_ = apLogFile.Close()
	}

	// Verify AP daemon stays up before launching dnsmasq.
	time.Sleep(600 * time.Millisecond)
	if err := checkAlive(m.apCmd.Process.Pid); err != nil {
		out, _ := os.ReadFile(apLogPath)
		_ = m.Stop(ctx)
		return RuntimeInfo{}, fmt.Errorf("%s exited early: %s", apBinName, strings.TrimSpace(string(out)))
	}

	dnsLogPath := filepath.Join(m.cfg.State.Dir, "dnsmasq.log")
	dnsLogFile, _ := os.OpenFile(dnsLogPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	m.dnsmasqCmd = exec.Command(dnsmasqBin, "--no-daemon", "--conf-file="+dnsmasqConf)
	if dnsLogFile != nil {
		m.dnsmasqCmd.Stdout = dnsLogFile
		m.dnsmasqCmd.Stderr = dnsLogFile
	}
	if err := m.dnsmasqCmd.Start(); err != nil {
		if dnsLogFile != nil {
			_ = dnsLogFile.Close()
		}
		_ = m.Stop(ctx)
		return RuntimeInfo{}, fmt.Errorf("start dnsmasq: %w", err)
	}
	if dnsLogFile != nil {
		_ = dnsLogFile.Close()
	}

	time.Sleep(300 * time.Millisecond)
	if err := checkAlive(m.dnsmasqCmd.Process.Pid); err != nil {
		out, _ := os.ReadFile(dnsLogPath)
		_ = m.Stop(ctx)
		return RuntimeInfo{}, fmt.Errorf("dnsmasq exited early: %s", strings.TrimSpace(string(out)))
	}

	m.info = RuntimeInfo{
		Backend:      backend,
		HotspotIface: apIface,
		BaseIface:    baseIface,
		Upstream:     upstream,
		ConcurrentAP: useVirtualAP,
		SSID:         hsCfg.SSID,
		Channel:      channel,
		FreqMHz:      freqMHz,
		SubnetCIDR:   hsCfg.SubnetCIDR,
		GatewayIP:    hsCfg.GatewayIP,
		LeaseFile:    leaseFile,
	}
	return m.info, nil
}

func checkAlive(pid int) error {
	var ws syscall.WaitStatus
	wpid, err := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
	if err != nil {
		return err
	}
	if wpid == pid {
		return fmt.Errorf("process exited (status %d)", ws.ExitStatus())
	}
	return nil
}

func (m *Manager) setupNAT(ctx context.Context, apIface, upstream string) error {
	CleanupHotspotFirewall(ctx, m.runner)

	// Allow DHCP & DNS into the hotspot gateway (overrides UFW DEFAULT_INPUT_POLICY=DROP).
	_, _ = m.runner.Run(ctx, "iptables", "-t", "filter", "-N", "UPSPOT_IN")
	_, _ = m.runner.Run(ctx, "iptables", "-t", "filter", "-F", "UPSPOT_IN")
	_, _ = m.runner.Run(ctx, "iptables", "-t", "filter", "-I", "INPUT", "1", "-j", "UPSPOT_IN")
	for _, rule := range [][]string{
		{"-t", "filter", "-A", "UPSPOT_IN", "-i", apIface, "-p", "udp", "--dport", "67:68", "-j", "ACCEPT"},
		{"-t", "filter", "-A", "UPSPOT_IN", "-i", apIface, "-p", "udp", "--dport", "53", "-j", "ACCEPT"},
		{"-t", "filter", "-A", "UPSPOT_IN", "-i", apIface, "-p", "tcp", "--dport", "53", "-j", "ACCEPT"},
	} {
		if _, err := m.runner.Run(ctx, "iptables", rule...); err != nil {
			return fmt.Errorf("setup hotspot INPUT allow rule: %w", err)
		}
	}

	// Allow routed forwarding between apIface and upstream BEFORE UFW and Docker DROP policies.
	_, _ = m.runner.Run(ctx, "iptables", "-t", "filter", "-N", "UPSPOT_FWD_ALLOW")
	_, _ = m.runner.Run(ctx, "iptables", "-t", "filter", "-F", "UPSPOT_FWD_ALLOW")
	_, _ = m.runner.Run(ctx, "iptables", "-t", "filter", "-I", "FORWARD", "1", "-j", "UPSPOT_FWD_ALLOW")
	if err := SyncAccessRules(ctx, m.runner, apIface, upstream, m.cfg.Hotspot, m.cfg.TTL.PausedMACs, nil); err != nil {
		return fmt.Errorf("setup hotspot FORWARD allow rule: %w", err)
	}

	// NAT Masquerade for hotspot subnet out via upstream interface.
	_, _ = m.runner.Run(ctx, "iptables", "-t", "nat", "-N", "UPSPOT_NAT")
	_, _ = m.runner.Run(ctx, "iptables", "-t", "nat", "-F", "UPSPOT_NAT")
	_, _ = m.runner.Run(ctx, "iptables", "-t", "nat", "-I", "POSTROUTING", "1", "-j", "UPSPOT_NAT")
	natRule := []string{"-t", "nat", "-A", "UPSPOT_NAT", "-o", upstream, "-j", "MASQUERADE"}
	if m.cfg.Hotspot.SubnetCIDR != "" {
		natRule = []string{"-t", "nat", "-A", "UPSPOT_NAT", "-s", m.cfg.Hotspot.SubnetCIDR, "-o", upstream, "-j", "MASQUERADE"}
	}
	if _, err := m.runner.Run(ctx, "iptables", natRule...); err != nil {
		return fmt.Errorf("setup NAT masquerade: %w", err)
	}

	if m.cfg.TTL.IPv6 {
		_, _ = m.runner.Run(ctx, "ip6tables", "-t", "filter", "-N", "UPSPOT6_FWD_ALLOW")
		_, _ = m.runner.Run(ctx, "ip6tables", "-t", "filter", "-F", "UPSPOT6_FWD_ALLOW")
		_, _ = m.runner.Run(ctx, "ip6tables", "-t", "filter", "-I", "FORWARD", "1", "-j", "UPSPOT6_FWD_ALLOW")
		_, _ = m.runner.Run(ctx, "ip6tables", "-t", "filter", "-A", "UPSPOT6_FWD_ALLOW", "-i", apIface, "-o", upstream, "-j", "ACCEPT")
		_, _ = m.runner.Run(ctx, "ip6tables", "-t", "filter", "-A", "UPSPOT6_FWD_ALLOW", "-i", upstream, "-o", apIface, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")
	}
	return nil
}

// SyncAccessRules reconciles UPSPOT_FWD_ALLOW with client isolation, MAC filtering, and paused MACs.
func SyncAccessRules(ctx context.Context, runner execx.Runner, apIface, upstream string, hsCfg config.HotspotConfig, pausedMACs []string, pausedIPs []string) error {
	_, _ = runner.Run(ctx, "iptables", "-t", "filter", "-N", "UPSPOT_FWD_ALLOW")
	if _, err := runner.Run(ctx, "iptables", "-t", "filter", "-F", "UPSPOT_FWD_ALLOW"); err != nil {
		return err
	}
	if _, err := runner.Run(ctx, "iptables", "-t", "filter", "-C", "FORWARD", "-j", "UPSPOT_FWD_ALLOW"); err != nil {
		_, _ = runner.Run(ctx, "iptables", "-t", "filter", "-I", "FORWARD", "1", "-j", "UPSPOT_FWD_ALLOW")
	}

	var rules [][]string
	if hsCfg.ClientIsolation {
		rules = append(rules, []string{"-t", "filter", "-A", "UPSPOT_FWD_ALLOW", "-i", apIface, "-o", apIface, "-j", "DROP"})
	}
	for _, mac := range pausedMACs {
		rules = append(rules, []string{"-t", "filter", "-A", "UPSPOT_FWD_ALLOW", "-i", apIface, "-m", "mac", "--mac-source", mac, "-j", "DROP"})
	}
	for _, ip := range pausedIPs {
		rules = append(rules, []string{"-t", "filter", "-A", "UPSPOT_FWD_ALLOW", "-o", apIface, "-d", ip, "-j", "DROP"})
	}

	switch hsCfg.MACFilterMode {
	case config.MACFilterBlocklist:
		for _, mac := range hsCfg.MACBlocklist {
			rules = append(rules, []string{"-t", "filter", "-A", "UPSPOT_FWD_ALLOW", "-i", apIface, "-m", "mac", "--mac-source", mac, "-j", "DROP"})
		}
	case config.MACFilterAllowlist:
		// Allowlisted MACs pass to forwarding rules below; everyone else on apIface is dropped.
		_, _ = runner.Run(ctx, "iptables", "-t", "filter", "-N", "UPSPOT_MAC_ALLOW")
		_, _ = runner.Run(ctx, "iptables", "-t", "filter", "-F", "UPSPOT_MAC_ALLOW")
		for _, mac := range hsCfg.MACAllowlist {
			_, _ = runner.Run(ctx, "iptables", "-t", "filter", "-A", "UPSPOT_MAC_ALLOW", "-m", "mac", "--mac-source", mac, "-j", "RETURN")
		}
		_, _ = runner.Run(ctx, "iptables", "-t", "filter", "-A", "UPSPOT_MAC_ALLOW", "-j", "DROP")
		rules = append(rules, []string{"-t", "filter", "-A", "UPSPOT_FWD_ALLOW", "-i", apIface, "-j", "UPSPOT_MAC_ALLOW"})
	}

	if upstream != "" {
		rules = append(rules,
			[]string{"-t", "filter", "-A", "UPSPOT_FWD_ALLOW", "-i", apIface, "-o", upstream, "-j", "ACCEPT"},
			[]string{"-t", "filter", "-A", "UPSPOT_FWD_ALLOW", "-i", upstream, "-o", apIface, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
		)
	}

	for _, rule := range rules {
		if _, err := runner.Run(ctx, "iptables", rule...); err != nil {
			return err
		}
	}
	return nil
}

// KickStation forcibly deauthenticates a connected Wi-Fi station from apIface.
func KickStation(ctx context.Context, runner execx.Runner, apIface, mac string) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if mac == "" {
		return errors.New("mac cannot be empty")
	}
	_, err := runner.Run(ctx, "iw", "dev", apIface, "station", "del", mac)
	return err
}

// CleanupHotspotFirewall removes Upspot INPUT/FORWARD/NAT rules cleanly.
func CleanupHotspotFirewall(ctx context.Context, runner execx.Runner) {
	for _, spec := range []struct {
		bin   string
		table string
		hook  string
		chain string
	}{
		{"iptables", "filter", "INPUT", "UPSPOT_IN"},
		{"iptables", "filter", "FORWARD", "UPSPOT_FWD_ALLOW"},
		{"iptables", "filter", "", "UPSPOT_MAC_ALLOW"},
		{"iptables", "nat", "POSTROUTING", "UPSPOT_NAT"},
		{"ip6tables", "filter", "FORWARD", "UPSPOT6_FWD_ALLOW"},
	} {
		if spec.hook != "" {
			for range 3 {
				if _, err := runner.Run(ctx, spec.bin, "-t", spec.table, "-D", spec.hook, "-j", spec.chain); err != nil {
					break
				}
			}
		}
		_, _ = runner.Run(ctx, spec.bin, "-t", spec.table, "-F", spec.chain)
		_, _ = runner.Run(ctx, spec.bin, "-t", spec.table, "-X", spec.chain)
	}
	_, _ = runner.Run(ctx, "nft", "delete", "table", "inet", natTable)
}

const nmUnmanagedConf = "/etc/NetworkManager/conf.d/99-upspot-unmanaged.conf"

func ensureNMUnmanagedRule(ctx context.Context, runner execx.Runner, iface string) {
	if st, err := os.Stat("/etc/NetworkManager/conf.d"); err != nil || !st.IsDir() {
		return
	}
	content := fmt.Sprintf("[keyfile]\nunmanaged-devices=interface-name:%s\n", iface)
	if err := os.WriteFile(nmUnmanagedConf, []byte(content), 0o644); err == nil {
		_, _ = runner.Run(ctx, "nmcli", "general", "reload", "conf")
	}
}

func removeNMUnmanagedRule(ctx context.Context, runner execx.Runner) error {
	if _, err := os.Stat(nmUnmanagedConf); err == nil {
		if rmErr := os.Remove(nmUnmanagedConf); rmErr != nil {
			return rmErr
		}
		_, _ = runner.Run(ctx, "nmcli", "general", "reload", "conf")
	}
	return nil
}

func bringLinkUpWithRetry(ctx context.Context, runner execx.Runner, iface string, ensureAPType bool, attempts int, delay time.Duration) error {
	var lastErr error
	for i := range attempts {
		if ensureAPType {
			_, _ = runner.Run(ctx, "nmcli", "device", "set", iface, "managed", "no")
			_, _ = runner.Run(ctx, "iw", "dev", iface, "set", "type", "__ap")
		}
		if _, err := runner.Run(ctx, "ip", "link", "set", iface, "up"); err == nil {
			return nil
		} else {
			lastErr = err
			if i+1 < attempts {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(delay):
				}
			}
		}
	}
	return lastErr
}

func (m *Manager) enableForwarding(ctx context.Context) {
	if res, err := m.runner.Run(ctx, "sysctl", "-n", "net.ipv4.ip_forward"); err == nil {
		m.prevFwd4 = strings.TrimSpace(res.Stdout)
		if m.prevFwd4 != "1" {
			_, _ = m.runner.Run(ctx, "sysctl", "-w", "net.ipv4.ip_forward=1")
		}
	}
	if m.cfg.TTL.IPv6 {
		if res, err := m.runner.Run(ctx, "sysctl", "-n", "net.ipv6.conf.all.forwarding"); err == nil {
			m.prevFwd6 = strings.TrimSpace(res.Stdout)
			if m.prevFwd6 != "1" {
				_, _ = m.runner.Run(ctx, "sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
			}
		}
	}
}

// RenderHostapdConfig renders a clean WPA2/open hostapd.conf for apIface.
func RenderHostapdConfig(cfg config.HotspotConfig, apIface string) string {
	hwMode := "g"
	if cfg.Band == "a" {
		hwMode = "a"
	}
	ch := cfg.Channel
	if ch <= 0 {
		if hwMode == "a" {
			ch = 36
		} else {
			ch = 6
		}
	}
	hidden := 0
	if cfg.Hidden {
		hidden = 1
	}

	var b strings.Builder
	fmt.Fprintf(&b, "interface=%s\n", apIface)
	b.WriteString("driver=nl80211\n")
	fmt.Fprintf(&b, "ssid=%s\n", cfg.SSID)
	fmt.Fprintf(&b, "hw_mode=%s\n", hwMode)
	fmt.Fprintf(&b, "channel=%d\n", ch)
	b.WriteString("ieee80211n=1\n")
	b.WriteString("wmm_enabled=1\n")
	if cfg.MaxClients > 0 {
		fmt.Fprintf(&b, "max_num_sta=%d\n", cfg.MaxClients)
	}
	if cfg.ClientIsolation {
		b.WriteString("ap_isolate=1\n")
	}
	fmt.Fprintf(&b, "ignore_broadcast_ssid=%d\n", hidden)
	if cfg.Password != "" {
		b.WriteString("auth_algs=1\n")
		b.WriteString("wpa=2\n")
		fmt.Fprintf(&b, "wpa_passphrase=%s\n", cfg.Password)
		b.WriteString("wpa_key_mgmt=WPA-PSK\n")
		b.WriteString("rsn_pairwise=CCMP\n")
	}
	return b.String()
}

// RenderWPASupplicantAPConfig renders a wpa_supplicant AP-mode (mode=2) configuration.
func RenderWPASupplicantAPConfig(cfg config.HotspotConfig, freqMHz int) string {
	if freqMHz <= 0 {
		freqMHz = ChannelToFreqMHz(cfg.Band, cfg.Channel)
	}
	var b strings.Builder
	b.WriteString("ap_scan=1\n")
	b.WriteString("p2p_disabled=1\n")
	b.WriteString("network={\n")
	fmt.Fprintf(&b, "    ssid=%q\n", cfg.SSID)
	b.WriteString("    mode=2\n")
	fmt.Fprintf(&b, "    frequency=%d\n", freqMHz)
	if cfg.Hidden {
		b.WriteString("    ignore_broadcast_ssid=1\n")
	}
	if cfg.ClientIsolation {
		b.WriteString("    ap_isolate=1\n")
	}
	if cfg.Password == "" {
		b.WriteString("    key_mgmt=NONE\n")
	} else {
		b.WriteString("    key_mgmt=WPA-PSK\n")
		b.WriteString("    proto=RSN\n")
		b.WriteString("    pairwise=CCMP\n")
		b.WriteString("    group=CCMP\n")
		fmt.Fprintf(&b, "    psk=%q\n", cfg.Password)
	}
	b.WriteString("}\n")
	return b.String()
}

// RenderDnsmasqConfig renders a scoped dnsmasq.conf bound exclusively to apIface & gateway IP
// so it coexists cleanly with systemd-resolved.
func RenderDnsmasqConfig(cfg config.HotspotConfig, apIface, leaseFile string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "interface=%s\n", apIface)
	if cfg.GatewayIP != "" {
		fmt.Fprintf(&b, "listen-address=%s\n", cfg.GatewayIP)
	}
	b.WriteString("bind-interfaces\n")
	b.WriteString("except-interface=lo\n")
	if len(cfg.DNSServers) > 0 {
		b.WriteString("no-resolv\n")
		for _, s := range cfg.DNSServers {
			fmt.Fprintf(&b, "server=%s\n", s)
		}
	} else if _, err := os.Stat("/run/systemd/resolve/resolv.conf"); err == nil {
		b.WriteString("resolv-file=/run/systemd/resolve/resolv.conf\n")
	}
	fmt.Fprintf(&b, "dhcp-range=%s,%s,12h\n", cfg.DHCPRangeStart, cfg.DHCPRangeEnd)
	if cfg.MaxClients > 0 {
		fmt.Fprintf(&b, "dhcp-lease-max=%d\n", cfg.MaxClients)
	}
	fmt.Fprintf(&b, "dhcp-option=3,%s\n", cfg.GatewayIP)
	fmt.Fprintf(&b, "dhcp-option=6,%s\n", cfg.GatewayIP)
	for _, res := range cfg.DHCPReservations {
		if res.Hostname != "" {
			fmt.Fprintf(&b, "dhcp-host=%s,%s,%s\n", res.MAC, res.IP, res.Hostname)
		} else {
			fmt.Fprintf(&b, "dhcp-host=%s,%s\n", res.MAC, res.IP)
		}
	}
	if cfg.MACFilterMode == config.MACFilterBlocklist {
		for _, mac := range cfg.MACBlocklist {
			fmt.Fprintf(&b, "dhcp-host=%s,ignore\n", mac)
		}
	}
	fmt.Fprintf(&b, "dhcp-leasefile=%s\n", leaseFile)
	b.WriteString("dhcp-authoritative\n")
	return b.String()
}

// ChannelToFreqMHz converts 2.4GHz/5GHz Wi-Fi channel numbers to center frequency in MHz.
func ChannelToFreqMHz(band string, ch int) int {
	if ch <= 0 {
		if band == "a" {
			return 5180
		}
		return 2437
	}
	if band == "a" || ch >= 32 {
		return 5000 + ch*5
	}
	if ch == 14 {
		return 2484
	}
	return 2407 + ch*5
}

// DetectWiFiChannel parses `iw dev <iface> info` to extract the active band, channel, and MHz.
func DetectWiFiChannel(ctx context.Context, runner execx.Runner, iface string) (band string, channel int, freqMHz int, err error) {
	res, err := runner.Run(ctx, "iw", "dev", iface, "info")
	if err != nil {
		return "", 0, 0, err
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "channel ") {
			// Example: channel 1 (2412 MHz), width: 20 MHz, center1: 2412 MHz
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				ch, _ := strconv.Atoi(fields[1])
				freqStr := strings.TrimPrefix(fields[2], "(")
				freq, _ := strconv.Atoi(freqStr)
				b := "bg"
				if freq >= 5000 || ch >= 32 {
					b = "a"
				}
				if freq == 0 && ch > 0 {
					freq = ChannelToFreqMHz(b, ch)
				}
				return b, ch, freq, nil
			}
		}
	}
	return "", 0, 0, fmt.Errorf("no active channel on %s", iface)
}

// DetectInterfaceMAC reads the hardware MAC address of iface from `ip -j link show dev <iface>`.
func DetectInterfaceMAC(ctx context.Context, runner execx.Runner, iface string) (string, error) {
	res, err := runner.Run(ctx, "ip", "-j", "link", "show", "dev", iface)
	if err != nil {
		return "", err
	}
	var links []struct {
		Address string `json:"address"`
	}
	if err := json.Unmarshal([]byte(res.Stdout), &links); err != nil || len(links) == 0 {
		return "", fmt.Errorf("no link MAC on %s", iface)
	}
	return strings.ToLower(links[0].Address), nil
}

// DeriveLocallyAdministeredMAC flips the U/L bit on the first octet so a virtual AP MAC
// never collides with its parent STA interface MAC.
func DeriveLocallyAdministeredMAC(mac string) string {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return ""
	}
	out := make(net.HardwareAddr, 6)
	copy(out, hw)
	out[0] = (out[0] | 0x02) & 0xfe // set local bit, clear multicast bit
	if strings.EqualFold(out.String(), mac) {
		out[5] ^= 0x01
	}
	return out.String()
}

// DetectDefaultUpstream inspects `ip -j route show default` for the default egress device.
func DetectDefaultUpstream(ctx context.Context, runner execx.Runner) (string, error) {
	res, err := runner.Run(ctx, "ip", "-j", "route", "show", "default")
	if err != nil {
		return "", err
	}
	var routes []struct {
		Dev string `json:"dev"`
	}
	if err := json.Unmarshal([]byte(res.Stdout), &routes); err != nil {
		return "", err
	}
	if len(routes) == 0 || routes[0].Dev == "" {
		return "", errors.New("no default route device found")
	}
	return routes[0].Dev, nil
}

// ExternalAP describes a non-Upspot AP interface currently active on the host.
type ExternalAP struct {
	Interface string `json:"interface"`
	SSID      string `json:"ssid,omitempty"`
	Channel   int    `json:"channel,omitempty"`
}

// DetectExternalAPs inspects `iw dev` for any active `type AP` wireless interface.
func DetectExternalAPs(ctx context.Context, runner execx.Runner) []ExternalAP {
	devs, err := DetectWiFiDevices(ctx, runner)
	if err != nil {
		return nil
	}
	var out []ExternalAP
	for _, d := range devs {
		if d.Type == "AP" {
			_, ch, _, _ := DetectWiFiChannel(ctx, runner, d.Name)
			out = append(out, ExternalAP{
				Interface: d.Name,
				SSID:      d.SSID,
				Channel:   ch,
			})
		}
	}
	return out
}

// RestartConcurrentAP restarts the AP process (and virtual interface) when upstream STA changes channel.
func (m *Manager) RestartConcurrentAP(ctx context.Context) (RuntimeInfo, error) {
	if !m.info.ConcurrentAP || m.info.BaseIface == "" {
		return m.info, nil
	}
	if m.apCmd != nil && m.apCmd.Process != nil {
		_ = m.apCmd.Process.Signal(os.Interrupt)
		_, _ = m.apCmd.Process.Wait()
		m.apCmd = nil
	}
	if m.dnsmasqCmd != nil && m.dnsmasqCmd.Process != nil {
		_ = m.dnsmasqCmd.Process.Signal(os.Interrupt)
		_, _ = m.dnsmasqCmd.Process.Wait()
		m.dnsmasqCmd = nil
	}
	if m.createdVAP && m.info.HotspotIface != "" {
		_, _ = m.runner.Run(ctx, "iw", "dev", m.info.HotspotIface, "del")
		m.createdVAP = false
	}
	return m.startManagedAP(ctx, m.info.Backend, m.info.BaseIface, m.info.Upstream, true)
}

// WiFiDevice describes a wireless interface reported by `iw dev`.
type WiFiDevice struct {
	Name string
	Type string
	SSID string
}

// DetectWiFiDevices parses `iw dev` into structured WiFiDevice records.
func DetectWiFiDevices(ctx context.Context, runner execx.Runner) ([]WiFiDevice, error) {
	res, err := runner.Run(ctx, "iw", "dev")
	if err != nil {
		return nil, err
	}
	var devs []WiFiDevice
	var cur *WiFiDevice
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Interface ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				devs = append(devs, WiFiDevice{Name: fields[1]})
				cur = &devs[len(devs)-1]
			}
		} else if cur != nil && strings.HasPrefix(line, "type ") {
			cur.Type = strings.TrimSpace(strings.TrimPrefix(line, "type "))
		} else if cur != nil && strings.HasPrefix(line, "ssid ") {
			cur.SSID = strings.TrimSpace(strings.TrimPrefix(line, "ssid "))
		}
	}
	return devs, nil
}

// DetectWiFiInterfaces parses `iw dev` to list wireless network interfaces, prioritizing managed physical interfaces.
func DetectWiFiInterfaces(ctx context.Context, runner execx.Runner) ([]string, error) {
	devs, err := DetectWiFiDevices(ctx, runner)
	if err != nil {
		return nil, err
	}
	var primary, secondary []string
	for _, d := range devs {
		if d.Name == "ap0" || d.Type == "AP" {
			secondary = append(secondary, d.Name)
		} else {
			primary = append(primary, d.Name)
		}
	}
	return slices.Concat(primary, secondary), nil
}

// DetectInterfaceSubnet reads the first IPv4 address/CIDR on iface using `ip -j -4 addr show`.
func DetectInterfaceSubnet(ctx context.Context, runner execx.Runner, iface string) (subnetCIDR, gatewayIP string, err error) {
	res, err := runner.Run(ctx, "ip", "-j", "-4", "addr", "show", "dev", iface)
	if err != nil {
		return "", "", err
	}
	var ifaces []struct {
		AddrInfo []struct {
			Local     string `json:"local"`
			PrefixLen int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal([]byte(res.Stdout), &ifaces); err != nil || len(ifaces) == 0 {
		return "", "", fmt.Errorf("no IPv4 address on %s", iface)
	}
	for _, a := range ifaces[0].AddrInfo {
		ip := net.ParseIP(a.Local)
		if ip == nil {
			continue
		}
		_, ipNet, err := net.ParseCIDR(fmt.Sprintf("%s/%d", a.Local, a.PrefixLen))
		if err != nil {
			continue
		}
		return ipNet.String(), a.Local, nil
	}
	return "", "", fmt.Errorf("no IPv4 address found on %s", iface)
}

// Doctor inspects system dependencies, Wi-Fi capabilities, and kernel TTL modules.
func Doctor(ctx context.Context, runner execx.Runner) DoctorReport {
	rep := DoctorReport{
		IsRoot:   os.Geteuid() == 0,
		Binaries: make(map[string]bool),
	}

	for _, bin := range []string{"nmcli", "hostapd", "wpa_supplicant", "dnsmasq", "iptables", "ip6tables", "nft", "iw", "ip"} {
		_, err := runner.LookPath(bin)
		rep.Binaries[bin] = err == nil
	}

	rep.WiFiInterfaces, _ = DetectWiFiInterfaces(ctx, runner)
	rep.DefaultUpstream, _ = DetectDefaultUpstream(ctx, runner)

	if res, err := runner.Run(ctx, "iw", "list"); err == nil {
		rep.SupportsAP = strings.Contains(res.Stdout, "* AP")
		rep.SupportsComboAP = strings.Contains(res.Stdout, "managed") && strings.Contains(res.Stdout, "AP,")
	}

	if res, err := runner.Run(ctx, "modprobe", "-n", "-v", "xt_HL"); err == nil && res.Stdout != "" {
		rep.HasXTModule = true
	} else if res, err := runner.Run(ctx, "lsmod"); err == nil && strings.Contains(res.Stdout, "xt_HL") {
		rep.HasXTModule = true
	}

	if res, err := runner.Run(ctx, "sysctl", "-n", "net.ipv4.ip_forward"); err == nil {
		rep.IPv4Forward = strings.TrimSpace(res.Stdout)
	}
	if res, err := runner.Run(ctx, "sysctl", "-n", "net.ipv6.conf.all.forwarding"); err == nil {
		rep.IPv6Forward = strings.TrimSpace(res.Stdout)
	}

	if !rep.IsRoot {
		rep.Recommendations = append(rep.Recommendations, "Run `upspot start` with sudo/root (or launch via Upspot GUI / Quick Settings pkexec prompt).")
	}
	if !rep.Binaries["iptables"] {
		rep.Recommendations = append(rep.Recommendations, "Install `iptables` for TTL increment (--ttl-inc) support.")
	}
	if rep.SupportsComboAP && rep.Binaries["dnsmasq"] && (rep.Binaries["hostapd"] || rep.Binaries["wpa_supplicant"]) {
		rep.Recommendations = append(rep.Recommendations, "Concurrent Wi-Fi + Hotspot (STA+AP on same radio) is ready via virtual AP (`ap0`).")
	}
	if !rep.Binaries["hostapd"] && rep.Binaries["wpa_supplicant"] {
		rep.Recommendations = append(rep.Recommendations, "hostapd not installed; Upspot will use wpa_supplicant AP mode automatically (install `hostapd` optionally for advanced 802.11n/ac AP tuning).")
	}
	return rep
}
