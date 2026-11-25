package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// TTLMode controls how TTL / IPv6 Hop Limit values are modified.
type TTLMode string

const (
	ModeIncrement   TTLMode = "increment"
	ModeOSMatch     TTLMode = "os-match"
	ModeFixed       TTLMode = "fixed"
	ModePassthrough TTLMode = "passthrough"
)

// SnapStrategy controls how unrecognized observed TTLs map to WellAcceptedTTLs.
type SnapStrategy string

const (
	SnapNearest SnapStrategy = "nearest"
	SnapCeil    SnapStrategy = "ceil"
	SnapFloor   SnapStrategy = "floor"
)

// HotspotBackend chooses how the Wi-Fi access point is managed.
type HotspotBackend string

const (
	BackendAuto          HotspotBackend = "auto"
	BackendNMCLI         HotspotBackend = "nmcli"
	BackendHostapd       HotspotBackend = "hostapd"
	BackendWPASupplicant HotspotBackend = "wpa_supplicant"
	BackendAttach        HotspotBackend = "attach"
)

// NetfilterDriver selects the kernel firewall backend.
type NetfilterDriver string

const (
	DriverAuto     NetfilterDriver = "auto"
	DriverIPTables NetfilterDriver = "iptables"
	DriverNFTables NetfilterDriver = "nft"
)

// MACFilterMode controls MAC allowlist/blocklist behavior.
type MACFilterMode string

const (
	MACFilterDisabled  MACFilterMode = "disabled"
	MACFilterAllowlist MACFilterMode = "allowlist"
	MACFilterBlocklist MACFilterMode = "blocklist"
)

// DHCPReservation binds a client MAC address to a fixed IPv4 address.
type DHCPReservation struct {
	MAC      string `json:"mac"`
	IP       string `json:"ip"`
	Hostname string `json:"hostname,omitempty"`
}

// ClientRateLimit sets optional per-client downstream/upstream Kbps caps.
type ClientRateLimit struct {
	MatchMAC string `json:"match_mac,omitempty"`
	MatchIP  string `json:"match_ip,omitempty"`
	DownKbps int    `json:"down_kbps,omitempty"`
	UpKbps   int    `json:"up_kbps,omitempty"`
}

// Config is the top-level Upspot configuration.
type Config struct {
	Hotspot HotspotConfig `json:"hotspot"`
	TTL     TTLConfig     `json:"ttl"`
	State   StateConfig   `json:"state"`
}

// HotspotConfig configures Wi-Fi hotspot creation, access control, DHCP, and QoS.
type HotspotConfig struct {
	Backend           HotspotBackend    `json:"backend"`
	Interface         string            `json:"interface"`
	Upstream          string            `json:"upstream"`
	VirtualAP         bool              `json:"virtual_ap"`
	AutoShareWiFi     bool              `json:"auto_share_wifi"`
	VirtualAPName     string            `json:"virtual_ap_name"`
	SSID              string            `json:"ssid"`
	Password          string            `json:"password"`
	Band              string            `json:"band"`
	Channel           int               `json:"channel"`
	Hidden            bool              `json:"hidden"`
	SubnetCIDR        string            `json:"subnet_cidr"`
	GatewayIP         string            `json:"gateway_ip"`
	DHCPRangeStart    string            `json:"dhcp_range_start"`
	DHCPRangeEnd      string            `json:"dhcp_range_end"`
	LeaseFile         string            `json:"lease_file"`
	EnableIPForward   bool              `json:"enable_ip_forward"`
	NATMasquerade     bool              `json:"nat_masquerade"`
	MaxClients        int               `json:"max_clients"`
	MACFilterMode     MACFilterMode     `json:"mac_filter_mode"`
	MACAllowlist      []string          `json:"mac_allowlist"`
	MACBlocklist      []string          `json:"mac_blocklist"`
	ClientIsolation   bool              `json:"client_isolation"`
	DNSServers        []string          `json:"dns_servers"`
	DHCPReservations  []DHCPReservation `json:"dhcp_reservations"`
	RateLimitDownKbps int               `json:"rate_limit_down_kbps"`
	RateLimitUpKbps   int               `json:"rate_limit_up_kbps"`
}

// TTLConfig configures TTL/Hop-Limit modification, OS fingerprinting, and per-client controls.
type TTLConfig struct {
	Driver           NetfilterDriver   `json:"driver"`
	IPv4             bool              `json:"ipv4"`
	IPv6             bool              `json:"ipv6"`
	PreserveTTL1     bool              `json:"preserve_ttl1"`
	Downstream       DirectionConfig   `json:"downstream"`
	Upstream         DirectionConfig   `json:"upstream"`
	WellAcceptedTTLs []int             `json:"well_accepted_ttls"`
	SnapStrategy     SnapStrategy      `json:"snap_strategy"`
	FallbackTTL      int               `json:"fallback_ttl"`
	OSTTLMap         map[string]int    `json:"os_ttl_map"`
	ClientOverrides  []ClientOverride  `json:"client_overrides"`
	PausedMACs       []string          `json:"paused_macs"`
	ClientRates      []ClientRateLimit `json:"client_rates"`
	SnifferEnabled   bool              `json:"sniffer_enabled"`
	PollIntervalSec  int               `json:"poll_interval_sec"`
	ClientStaleSec   int               `json:"client_stale_sec"`
}

// DirectionConfig configures TTL behavior for one traffic direction.
type DirectionConfig struct {
	Enabled        bool    `json:"enabled"`
	Mode           TTLMode `json:"mode"`
	IncrementValue int     `json:"increment_value"`
	FixedTTL       int     `json:"fixed_ttl"`
	TTLOffset      int     `json:"ttl_offset"`
}

// ClientOverride forces an OS label or explicit TTL values for a specific client.
type ClientOverride struct {
	MatchMAC      string `json:"match_mac,omitempty"`
	MatchIP       string `json:"match_ip,omitempty"`
	MatchHostname string `json:"match_hostname,omitempty"`
	OS            string `json:"os,omitempty"`
	DownstreamTTL int    `json:"downstream_ttl,omitempty"`
	UpstreamTTL   int    `json:"upstream_ttl,omitempty"`
}

// StateConfig controls runtime state persistence and notifications.
type StateConfig struct {
	Dir           string `json:"dir"`
	Notifications bool   `json:"notifications"`
}

// Default returns a safe, full-featured default configuration.
func Default() Config {
	return Config{
		Hotspot: HotspotConfig{
			Backend:          BackendAuto,
			Interface:        "",
			Upstream:         "",
			VirtualAP:        false,
			AutoShareWiFi:    true,
			VirtualAPName:    "ap0",
			SSID:             "Upspot-AP",
			Password:         "upspot1234",
			Band:             "bg",
			Channel:          6,
			Hidden:           false,
			SubnetCIDR:       "10.42.0.0/24",
			GatewayIP:        "10.42.0.1",
			DHCPRangeStart:   "10.42.0.10",
			DHCPRangeEnd:     "10.42.0.250",
			LeaseFile:        "",
			EnableIPForward:  true,
			NATMasquerade:    true,
			MaxClients:       0,
			MACFilterMode:    MACFilterDisabled,
			MACAllowlist:     []string{},
			MACBlocklist:     []string{},
			ClientIsolation:  false,
			DNSServers:       []string{},
			DHCPReservations: []DHCPReservation{},
		},
		TTL: TTLConfig{
			Driver:       DriverAuto,
			IPv4:         true,
			IPv6:         true,
			PreserveTTL1: true,
			Downstream: DirectionConfig{
				Enabled:        true,
				Mode:           ModeIncrement,
				IncrementValue: 1,
				FixedTTL:       64,
				TTLOffset:      0,
			},
			Upstream: DirectionConfig{
				Enabled:        true,
				Mode:           ModeOSMatch,
				IncrementValue: 1,
				FixedTTL:       64,
				TTLOffset:      0,
			},
			WellAcceptedTTLs: []int{64, 128, 255},
			SnapStrategy:     SnapNearest,
			FallbackTTL:      64,
			OSTTLMap: map[string]int{
				"linux":   64,
				"android": 64,
				"ios":     64,
				"macos":   64,
				"freebsd": 64,
				"windows": 128,
				"openbsd": 255,
				"solaris": 255,
				"cisco":   255,
			},
			ClientOverrides: []ClientOverride{},
			PausedMACs:      []string{},
			ClientRates:     []ClientRateLimit{},
			SnifferEnabled:  true,
			PollIntervalSec: 2,
			ClientStaleSec:  600,
		},
		State: StateConfig{
			Dir:           "/run/upspot",
			Notifications: true,
		},
	}
}

// DefaultUserConfigPath returns ~/.config/upspot/upspot.json (falling back to ./upspot.json).
func DefaultUserConfigPath() string {
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "upspot", "upspot.json")
	}
	return "upspot.json"
}

// Load reads a JSON config file merged on top of Default().
func Load(path string) (Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// Save writes the configuration as pretty-printed JSON.
func Save(path string, cfg Config) error {
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o600)
}

// Normalize cleans up casing, sorting, and derived defaults.
func (c *Config) Normalize() {
	c.Hotspot.Backend = HotspotBackend(strings.ToLower(strings.TrimSpace(string(c.Hotspot.Backend))))
	if c.Hotspot.Backend == "" {
		c.Hotspot.Backend = BackendAuto
	}
	c.Hotspot.Band = strings.ToLower(strings.TrimSpace(c.Hotspot.Band))
	if c.Hotspot.Band == "" {
		c.Hotspot.Band = "bg"
	}
	if c.Hotspot.VirtualAPName == "" {
		c.Hotspot.VirtualAPName = "ap0"
	}
	c.Hotspot.MACFilterMode = MACFilterMode(strings.ToLower(strings.TrimSpace(string(c.Hotspot.MACFilterMode))))
	if c.Hotspot.MACFilterMode == "" {
		c.Hotspot.MACFilterMode = MACFilterDisabled
	}
	c.Hotspot.MACAllowlist = normalizeMACList(c.Hotspot.MACAllowlist)
	c.Hotspot.MACBlocklist = normalizeMACList(c.Hotspot.MACBlocklist)
	c.Hotspot.DNSServers = normalizeTrimmedList(c.Hotspot.DNSServers)
	for i := range c.Hotspot.DHCPReservations {
		c.Hotspot.DHCPReservations[i].MAC = strings.ToLower(strings.TrimSpace(c.Hotspot.DHCPReservations[i].MAC))
		c.Hotspot.DHCPReservations[i].IP = strings.TrimSpace(c.Hotspot.DHCPReservations[i].IP)
		c.Hotspot.DHCPReservations[i].Hostname = strings.TrimSpace(c.Hotspot.DHCPReservations[i].Hostname)
	}

	c.TTL.Driver = NetfilterDriver(strings.ToLower(strings.TrimSpace(string(c.TTL.Driver))))
	if c.TTL.Driver == "" {
		c.TTL.Driver = DriverAuto
	}
	c.TTL.SnapStrategy = SnapStrategy(strings.ToLower(strings.TrimSpace(string(c.TTL.SnapStrategy))))
	if c.TTL.SnapStrategy == "" {
		c.TTL.SnapStrategy = SnapNearest
	}
	normalizeDirection(&c.TTL.Downstream)
	normalizeDirection(&c.TTL.Upstream)

	if len(c.TTL.WellAcceptedTTLs) == 0 {
		c.TTL.WellAcceptedTTLs = []int{64, 128, 255}
	} else {
		slices.Sort(c.TTL.WellAcceptedTTLs)
		c.TTL.WellAcceptedTTLs = slices.Compact(c.TTL.WellAcceptedTTLs)
	}
	if c.TTL.OSTTLMap == nil {
		c.TTL.OSTTLMap = map[string]int{}
	}
	normOS := make(map[string]int, len(c.TTL.OSTTLMap))
	for k, v := range c.TTL.OSTTLMap {
		normOS[strings.ToLower(strings.TrimSpace(k))] = v
	}
	c.TTL.OSTTLMap = normOS
	for i := range c.TTL.ClientOverrides {
		c.TTL.ClientOverrides[i].MatchMAC = strings.ToLower(strings.TrimSpace(c.TTL.ClientOverrides[i].MatchMAC))
		c.TTL.ClientOverrides[i].MatchIP = strings.TrimSpace(c.TTL.ClientOverrides[i].MatchIP)
		c.TTL.ClientOverrides[i].MatchHostname = strings.ToLower(strings.TrimSpace(c.TTL.ClientOverrides[i].MatchHostname))
		c.TTL.ClientOverrides[i].OS = strings.ToLower(strings.TrimSpace(c.TTL.ClientOverrides[i].OS))
	}
	c.TTL.PausedMACs = normalizeMACList(c.TTL.PausedMACs)
	for i := range c.TTL.ClientRates {
		c.TTL.ClientRates[i].MatchMAC = strings.ToLower(strings.TrimSpace(c.TTL.ClientRates[i].MatchMAC))
		c.TTL.ClientRates[i].MatchIP = strings.TrimSpace(c.TTL.ClientRates[i].MatchIP)
	}
	if c.TTL.PollIntervalSec <= 0 {
		c.TTL.PollIntervalSec = 2
	}
	if c.TTL.ClientStaleSec <= 0 {
		c.TTL.ClientStaleSec = 600
	}
	if c.State.Dir == "" {
		c.State.Dir = "/run/upspot"
	}
}

func normalizeMACList(in []string) []string {
	var out []string
	for _, m := range in {
		m = strings.ToLower(strings.TrimSpace(m))
		if m != "" && !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	slices.Sort(out)
	return out
}

func normalizeTrimmedList(in []string) []string {
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func normalizeDirection(d *DirectionConfig) {
	d.Mode = TTLMode(strings.ToLower(strings.TrimSpace(string(d.Mode))))
	if d.Mode == "" {
		d.Mode = ModeOSMatch
	}
	if d.IncrementValue == 0 {
		d.IncrementValue = 1
	}
	if d.FixedTTL == 0 {
		d.FixedTTL = 64
	}
}

// Validate checks configuration values and returns descriptive errors.
func (c Config) Validate() error {
	switch c.Hotspot.Backend {
	case BackendAuto, BackendNMCLI, BackendHostapd, BackendWPASupplicant, BackendAttach:
	default:
		return fmt.Errorf("invalid hotspot.backend %q (want auto|nmcli|hostapd|wpa_supplicant|attach)", c.Hotspot.Backend)
	}

	if c.Hotspot.Backend != BackendAttach {
		if strings.TrimSpace(c.Hotspot.SSID) == "" {
			return errors.New("hotspot.ssid cannot be empty")
		}
		if c.Hotspot.Password != "" && (len(c.Hotspot.Password) < 8 || len(c.Hotspot.Password) > 63) {
			return errors.New("hotspot.password must be empty (open AP) or 8-63 characters")
		}
		if c.Hotspot.Band != "bg" && c.Hotspot.Band != "a" {
			return fmt.Errorf("invalid hotspot.band %q (want bg or a)", c.Hotspot.Band)
		}
	}
	if c.Hotspot.Backend == BackendAttach && strings.TrimSpace(c.Hotspot.Interface) == "" {
		return errors.New("hotspot.interface is required when backend is attach")
	}
	if c.Hotspot.SubnetCIDR != "" {
		if _, _, err := net.ParseCIDR(c.Hotspot.SubnetCIDR); err != nil {
			return fmt.Errorf("invalid hotspot.subnet_cidr %q: %w", c.Hotspot.SubnetCIDR, err)
		}
	}
	if c.Hotspot.GatewayIP != "" && net.ParseIP(c.Hotspot.GatewayIP) == nil {
		return fmt.Errorf("invalid hotspot.gateway_ip %q", c.Hotspot.GatewayIP)
	}
	if c.Hotspot.MaxClients < 0 || c.Hotspot.MaxClients > 250 {
		return fmt.Errorf("hotspot.max_clients %d out of range [0,250]", c.Hotspot.MaxClients)
	}
	switch c.Hotspot.MACFilterMode {
	case MACFilterDisabled, MACFilterAllowlist, MACFilterBlocklist:
	default:
		return fmt.Errorf("invalid hotspot.mac_filter_mode %q (want disabled|allowlist|blocklist)", c.Hotspot.MACFilterMode)
	}
	for _, mac := range c.Hotspot.MACAllowlist {
		if _, err := net.ParseMAC(mac); err != nil {
			return fmt.Errorf("invalid mac_allowlist entry %q: %w", mac, err)
		}
	}
	for _, mac := range c.Hotspot.MACBlocklist {
		if _, err := net.ParseMAC(mac); err != nil {
			return fmt.Errorf("invalid mac_blocklist entry %q: %w", mac, err)
		}
	}
	for _, dns := range c.Hotspot.DNSServers {
		if net.ParseIP(dns) == nil {
			return fmt.Errorf("invalid dns_servers IP %q", dns)
		}
	}
	for i, res := range c.Hotspot.DHCPReservations {
		if _, err := net.ParseMAC(res.MAC); err != nil {
			return fmt.Errorf("dhcp_reservations[%d].mac %q invalid: %w", i, res.MAC, err)
		}
		if net.ParseIP(res.IP) == nil {
			return fmt.Errorf("dhcp_reservations[%d].ip %q invalid", i, res.IP)
		}
	}
	if c.Hotspot.RateLimitDownKbps < 0 || c.Hotspot.RateLimitUpKbps < 0 {
		return errors.New("rate_limit_down_kbps and rate_limit_up_kbps cannot be negative")
	}

	switch c.TTL.Driver {
	case DriverAuto, DriverIPTables, DriverNFTables:
	default:
		return fmt.Errorf("invalid ttl.driver %q (want auto|iptables|nft)", c.TTL.Driver)
	}
	if !c.TTL.IPv4 && !c.TTL.IPv6 {
		return errors.New("at least one of ttl.ipv4 or ttl.ipv6 must be true")
	}
	if err := validateDirection("ttl.downstream", c.TTL.Downstream); err != nil {
		return err
	}
	if err := validateDirection("ttl.upstream", c.TTL.Upstream); err != nil {
		return err
	}
	if c.TTL.Driver == DriverNFTables {
		if (c.TTL.Downstream.Enabled && c.TTL.Downstream.Mode == ModeIncrement) ||
			(c.TTL.Upstream.Enabled && c.TTL.Upstream.Mode == ModeIncrement) {
			return errors.New("ttl.driver 'nft' does not natively support relative increment mode; use 'auto' or 'iptables'")
		}
	}
	for _, v := range c.TTL.WellAcceptedTTLs {
		if v < 1 || v > 255 {
			return fmt.Errorf("well_accepted_ttls entry %d out of range [1,255]", v)
		}
	}
	switch c.TTL.SnapStrategy {
	case SnapNearest, SnapCeil, SnapFloor:
	default:
		return fmt.Errorf("invalid ttl.snap_strategy %q (want nearest|ceil|floor)", c.TTL.SnapStrategy)
	}
	if c.TTL.FallbackTTL < 1 || c.TTL.FallbackTTL > 255 {
		return fmt.Errorf("ttl.fallback_ttl %d out of range [1,255]", c.TTL.FallbackTTL)
	}
	for osName, ttlVal := range c.TTL.OSTTLMap {
		if ttlVal < 1 || ttlVal > 255 {
			return fmt.Errorf("os_ttl_map[%q]=%d out of range [1,255]", osName, ttlVal)
		}
	}
	for i, ov := range c.TTL.ClientOverrides {
		if ov.MatchMAC == "" && ov.MatchIP == "" && ov.MatchHostname == "" {
			return fmt.Errorf("client_overrides[%d] must specify match_mac, match_ip, or match_hostname", i)
		}
		if ov.DownstreamTTL != 0 && (ov.DownstreamTTL < 1 || ov.DownstreamTTL > 255) {
			return fmt.Errorf("client_overrides[%d].downstream_ttl %d out of range [1,255]", i, ov.DownstreamTTL)
		}
		if ov.UpstreamTTL != 0 && (ov.UpstreamTTL < 1 || ov.UpstreamTTL > 255) {
			return fmt.Errorf("client_overrides[%d].upstream_ttl %d out of range [1,255]", i, ov.UpstreamTTL)
		}
	}
	return nil
}

func validateDirection(name string, d DirectionConfig) error {
	switch d.Mode {
	case ModeIncrement, ModeOSMatch, ModeFixed, ModePassthrough:
	default:
		return fmt.Errorf("invalid %s.mode %q (want increment|os-match|fixed|passthrough)", name, d.Mode)
	}
	if d.IncrementValue < 1 || d.IncrementValue > 255 {
		return fmt.Errorf("%s.increment_value %d out of range [1,255]", name, d.IncrementValue)
	}
	if d.FixedTTL < 1 || d.FixedTTL > 255 {
		return fmt.Errorf("%s.fixed_ttl %d out of range [1,255]", name, d.FixedTTL)
	}
	if d.TTLOffset < -254 || d.TTLOffset > 254 {
		return fmt.Errorf("%s.ttl_offset %d out of range [-254,254]", name, d.TTLOffset)
	}
	return nil
}
