package clients

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"upspot/internal/config"
	"upspot/internal/execx"
	"upspot/internal/fingerprint"
	"upspot/internal/packet"
)

// Client represents a device connected to (or seen on) the hotspot.
type Client struct {
	MAC            string                     `json:"mac"`
	IPv4           string                     `json:"ipv4,omitempty"`
	IPv6           string                     `json:"ipv6,omitempty"`
	Hostname       string                     `json:"hostname,omitempty"`
	Signals        fingerprint.Signals        `json:"signals"`
	Classification fingerprint.Classification `json:"classification"`
	Downstream     fingerprint.TTLAction      `json:"downstream"`
	Upstream       fingerprint.TTLAction      `json:"upstream"`
	FirstSeen      time.Time                  `json:"first_seen"`
	LastSeen       time.Time                  `json:"last_seen"`
	PacketsDown    uint64                     `json:"packets_down,omitempty"`
	BytesDown      uint64                     `json:"bytes_down,omitempty"`
	PacketsUp      uint64                     `json:"packets_up,omitempty"`
	BytesUp        uint64                     `json:"bytes_up,omitempty"`
	Paused         bool                       `json:"paused,omitempty"`
	DownKbps       int                        `json:"down_kbps,omitempty"`
	UpKbps         int                        `json:"up_kbps,omitempty"`
}

// Tracker maintains live per-client OS classifications and resolved TTL actions.
type Tracker struct {
	mu      sync.RWMutex
	cfg     config.TTLConfig
	clients map[string]*Client // keyed by lowercase MAC, or "ip:<addr>" if MAC unknown
	gateway string
}

// NewTracker constructs a Tracker with the given TTL config and optional gateway IP to ignore.
func NewTracker(ttlCfg config.TTLConfig, gatewayIP string) *Tracker {
	return &Tracker{
		cfg:     ttlCfg,
		clients: make(map[string]*Client),
		gateway: strings.TrimSpace(gatewayIP),
	}
}

// UpdateConfig replaces the TTL config and recalculates actions for all active clients.
func (t *Tracker) UpdateConfig(ttlCfg config.TTLConfig) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.cfg = ttlCfg
	for _, c := range t.clients {
		t.recomputeLocked(c)
	}
}

// IngestObservation merges a passive packet observation into the client registry.
func (t *Tracker) IngestObservation(obs packet.Observation) {
	mac := strings.ToLower(strings.TrimSpace(obs.SrcMAC))
	if mac == "" || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
		return
	}
	if obs.SrcIP == t.gateway {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	c := t.getOrCreateLocked(mac)
	now := obs.Timestamp
	if now.IsZero() {
		now = time.Now()
	}
	c.LastSeen = now

	if obs.SrcIP != "" && obs.SrcIP != "0.0.0.0" && obs.SrcIP != "::" {
		ip := net.ParseIP(obs.SrcIP)
		if ip != nil && !ip.IsMulticast() && !ip.IsUnspecified() {
			if obs.IsIPv6 {
				if !ip.IsLinkLocalUnicast() || c.IPv6 == "" {
					c.IPv6 = obs.SrcIP
				}
			} else {
				c.IPv4 = obs.SrcIP
			}
			c.Signals.IP = obs.SrcIP
		}
	}

	if obs.IsIPv6 {
		if obs.TTL > 0 && c.Signals.ObservedHL == 0 {
			c.Signals.ObservedHL = obs.TTL
		}
	} else if obs.TTL > 0 {
		// Record initial TTL directly from 1-hop wireless client.
		c.Signals.ObservedTTL = obs.TTL
	}

	if obs.IsTCPSYN {
		c.Signals.TCPTTL = obs.TTL
		c.Signals.TCPWindow = obs.TCPWindow
		c.Signals.TCPMSS = obs.TCPMSS
		c.Signals.TCPWScale = obs.TCPWScale
		c.Signals.TCPOptionTags = obs.TCPOptionTags
	}

	if obs.IsDHCP {
		if obs.DHCPHostname != "" {
			c.Hostname = obs.DHCPHostname
			c.Signals.Hostname = obs.DHCPHostname
		}
		if obs.DHCPVendor != "" {
			c.Signals.DHCPVendor = obs.DHCPVendor
		}
		if len(obs.DHCPPRL) > 0 {
			c.Signals.DHCPPRL = slices.Clone(obs.DHCPPRL)
		}
	}

	t.recomputeLocked(c)
}

// IngestLease adds or updates client info from DHCP leases or ARP/NDP neighbor tables.
func (t *Tracker) IngestLease(mac, ipAddr, hostname string, seen time.Time) {
	mac = strings.ToLower(strings.TrimSpace(mac))
	ipAddr = strings.TrimSpace(ipAddr)
	hostname = strings.TrimSpace(hostname)
	if mac == "" || ipAddr == t.gateway {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	c := t.getOrCreateLocked(mac)
	if seen.IsZero() {
		seen = time.Now()
	}
	if seen.After(c.LastSeen) {
		c.LastSeen = seen
	}
	if parsed := net.ParseIP(ipAddr); parsed != nil && !parsed.IsMulticast() && !parsed.IsUnspecified() {
		if parsed.To4() != nil {
			c.IPv4 = parsed.To4().String()
			c.Signals.IP = c.IPv4
		} else if !parsed.IsLinkLocalUnicast() || c.IPv6 == "" {
			c.IPv6 = parsed.String()
			if c.Signals.IP == "" {
				c.Signals.IP = c.IPv6
			}
		}
	}
	if hostname != "" && hostname != "*" {
		c.Hostname = hostname
		c.Signals.Hostname = hostname
	}
	t.recomputeLocked(c)
}

// UpdateCounters stores live firewall byte/packet statistics per IPv4/IPv6 client.
func (t *Tracker) UpdateCounters(down map[string][2]uint64, up map[string][2]uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range t.clients {
		var pd, bd, pu, bu uint64
		if c.IPv4 != "" {
			if cnt, ok := down[c.IPv4]; ok {
				pd += cnt[0]
				bd += cnt[1]
			}
			if cnt, ok := up[c.IPv4]; ok {
				pu += cnt[0]
				bu += cnt[1]
			}
		}
		if c.IPv6 != "" {
			if cnt, ok := down[c.IPv6]; ok {
				pd += cnt[0]
				bd += cnt[1]
			}
			if cnt, ok := up[c.IPv6]; ok {
				pu += cnt[0]
				bu += cnt[1]
			}
		}
		c.PacketsDown, c.BytesDown = pd, bd
		c.PacketsUp, c.BytesUp = pu, bu
	}
}

// UpdatePolicyFlags annotates each client with paused & bandwidth cap state for UI/status display.
func (t *Tracker) UpdatePolicyFlags(hsCfg config.HotspotConfig, ttlCfg config.TTLConfig) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range t.clients {
		c.Paused = slices.Contains(ttlCfg.PausedMACs, c.MAC)
		c.DownKbps = hsCfg.RateLimitDownKbps
		c.UpKbps = hsCfg.RateLimitUpKbps
		for _, cr := range ttlCfg.ClientRates {
			if (cr.MatchMAC != "" && cr.MatchMAC == c.MAC) || (cr.MatchIP != "" && cr.MatchIP == c.IPv4) {
				if cr.DownKbps > 0 {
					c.DownKbps = cr.DownKbps
				}
				if cr.UpKbps > 0 {
					c.UpKbps = cr.UpKbps
				}
				break
			}
		}
	}
}

// PruneStale removes clients inactive longer than maxAge.
func (t *Tracker) PruneStale(maxAge time.Duration) int {
	if maxAge <= 0 {
		return 0
	}
	cutoff := time.Now().Add(-maxAge)
	t.mu.Lock()
	defer t.mu.Unlock()
	removed := 0
	for k, c := range t.clients {
		if c.LastSeen.Before(cutoff) {
			delete(t.clients, k)
			removed++
		}
	}
	return removed
}

// Snapshot returns a sorted copy of all known clients.
func (t *Tracker) Snapshot() []Client {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]Client, 0, len(t.clients))
	for _, c := range t.clients {
		cp := *c
		cp.Signals.DHCPPRL = slices.Clone(c.Signals.DHCPPRL)
		out = append(out, cp)
	}
	slices.SortFunc(out, func(a, b Client) int {
		if a.IPv4 != b.IPv4 {
			return strings.Compare(a.IPv4, b.IPv4)
		}
		return strings.Compare(a.MAC, b.MAC)
	})
	return out
}

func (t *Tracker) getOrCreateLocked(mac string) *Client {
	c, ok := t.clients[mac]
	if !ok {
		now := time.Now()
		c = &Client{
			MAC:       mac,
			Signals:   fingerprint.Signals{MAC: mac},
			FirstSeen: now,
			LastSeen:  now,
		}
		t.clients[mac] = c
	}
	return c
}

func (t *Tracker) recomputeLocked(c *Client) {
	c.Downstream, c.Classification = fingerprint.ResolveAction(c.Signals, "downstream", t.cfg.Downstream, t.cfg)
	c.Upstream, _ = fingerprint.ResolveAction(c.Signals, "upstream", t.cfg.Upstream, t.cfg)
}

// PollSystemSources inspects dnsmasq lease files, ip neigh, and iw station dump
// to discover clients even before passive packet capture observes DHCP/TCP.
func (t *Tracker) PollSystemSources(ctx context.Context, runner execx.Runner, iface, customLeaseFile string) {
	now := time.Now()

	// 1. Parse dnsmasq leases.
	leasePaths := candidateLeaseFiles(iface, customLeaseFile)
	for _, path := range leasePaths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, lease := range ParseDnsmasqLeases(string(data)) {
			t.IngestLease(lease.MAC, lease.IP, lease.Hostname, now)
		}
	}

	// 2. Parse ip -j neigh show dev <iface>.
	if res, err := runner.Run(ctx, "ip", "-j", "neigh", "show", "dev", iface); err == nil {
		for _, entry := range ParseIPNeighJSON(res.Stdout) {
			t.IngestLease(entry.MAC, entry.IP, "", now)
		}
	}

	// 3. Parse iw dev <iface> station dump (gets associated Wi-Fi stations immediately).
	if res, err := runner.Run(ctx, "iw", "dev", iface, "station", "dump"); err == nil {
		for _, mac := range ParseIWStationDump(res.Stdout) {
			t.IngestLease(mac, "", "", now)
		}
	}
}

// LeaseRecord represents a parsed dnsmasq DHCP lease line.
type LeaseRecord struct {
	Expiry   int64
	MAC      string
	IP       string
	Hostname string
}

// ParseDnsmasqLeases parses dnsmasq lease file contents.
func ParseDnsmasqLeases(content string) []LeaseRecord {
	var out []LeaseRecord
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 4 {
			continue
		}
		exp, _ := strconv.ParseInt(fields[0], 10, 64)
		out = append(out, LeaseRecord{
			Expiry:   exp,
			MAC:      strings.ToLower(fields[1]),
			IP:       fields[2],
			Hostname: fields[3],
		})
	}
	return out
}

// NeighRecord represents an ip neigh entry.
type NeighRecord struct {
	IP  string
	MAC string
}

// ParseIPNeighJSON parses JSON output from `ip -j neigh show`.
func ParseIPNeighJSON(raw string) []NeighRecord {
	var entries []struct {
		Dst    string `json:"dst"`
		LLAddr string `json:"lladdr"`
		State  []string `json:"state"`
	}
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return nil
	}
	var out []NeighRecord
	for _, e := range entries {
		if e.Dst == "" || e.LLAddr == "" {
			continue
		}
		if slices.Contains(e.State, "FAILED") {
			continue
		}
		out = append(out, NeighRecord{IP: e.Dst, MAC: strings.ToLower(e.LLAddr)})
	}
	return out
}

// ParseIWStationDump extracts associated client MAC addresses from `iw dev <iface> station dump`.
func ParseIWStationDump(raw string) []string {
	var macs []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Station ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				macs = append(macs, strings.ToLower(fields[1]))
			}
		}
	}
	return macs
}

func candidateLeaseFiles(iface, custom string) []string {
	var paths []string
	if custom != "" {
		paths = append(paths, custom)
	}
	paths = append(paths,
		filepath.Join("/var/lib/NetworkManager", "dnsmasq-"+iface+".leases"),
		"/var/lib/misc/dnsmasq.leases",
	)
	if matches, err := filepath.Glob("/var/lib/NetworkManager/dnsmasq-*.leases"); err == nil {
		for _, m := range matches {
			if !slices.Contains(paths, m) {
				paths = append(paths, m)
			}
		}
	}
	return paths
}
