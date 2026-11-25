package fingerprint

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"upspot/internal/config"
)

// Signals holds observed network properties used to classify a connected client's OS.
type Signals struct {
	MAC           string `json:"mac,omitempty"`
	IP            string `json:"ip,omitempty"`
	Hostname      string `json:"hostname,omitempty"`
	ObservedTTL   int    `json:"observed_ttl,omitempty"`
	ObservedHL    int    `json:"observed_hl,omitempty"`
	DHCPVendor    string `json:"dhcp_vendor,omitempty"`
	DHCPPRL       []int  `json:"dhcp_prl,omitempty"`
	TCPWindow     int    `json:"tcp_window,omitempty"`
	TCPTTL        int    `json:"tcp_ttl,omitempty"`
	TCPMSS        int    `json:"tcp_mss,omitempty"`
	TCPWScale     int    `json:"tcp_wscale,omitempty"`
	TCPOptionTags string `json:"tcp_option_tags,omitempty"`
}

// Classification describes the detected OS and recommended base TTL.
type Classification struct {
	OS         string `json:"os"`
	BaseTTL    int    `json:"base_ttl"`
	Confidence string `json:"confidence"` // high, medium, low, manual
	Source     string `json:"source"`
}

// ActionOp represents the netfilter operation to apply for a direction.
type ActionOp string

const (
	OpNone ActionOp = "none"
	OpInc  ActionOp = "inc"
	OpSet  ActionOp = "set"
)

// TTLAction is the concrete firewall action resolved for a client and direction.
type TTLAction struct {
	Op     ActionOp `json:"op"`
	Value  int      `json:"value"`
	Reason string   `json:"reason"`
}

// ClampTTL constrains a TTL / Hop Limit to valid IP header bounds [1, 255].
func ClampTTL(v int) int {
	if v < 1 {
		return 1
	}
	if v > 255 {
		return 255
	}
	return v
}

// SnapToWellAccepted maps an observed TTL to the closest (or ceil/floor) value
// from wellAccepted (e.g. [64, 128, 255]), returning the snapped value and an OS hint.
func SnapToWellAccepted(observed int, wellAccepted []int, strategy config.SnapStrategy) (int, string) {
	if len(wellAccepted) == 0 {
		wellAccepted = []int{64, 128, 255}
	}
	sorted := slices.Clone(wellAccepted)
	slices.Sort(sorted)

	if observed <= 0 {
		return sorted[0], osHintForTTL(sorted[0])
	}
	if slices.Contains(sorted, observed) {
		return observed, osHintForTTL(observed)
	}

	switch strategy {
	case config.SnapCeil:
		for _, candidate := range sorted {
			if candidate >= observed {
				return candidate, osHintForTTL(candidate)
			}
		}
		last := sorted[len(sorted)-1]
		return last, osHintForTTL(last)
	case config.SnapFloor:
		best := sorted[0]
		for _, candidate := range sorted {
			if candidate <= observed {
				best = candidate
			}
		}
		return best, osHintForTTL(best)
	default: // SnapNearest (break ties upward toward safer higher TTL)
		best := sorted[0]
		bestDist := int(math.Abs(float64(observed - best)))
		for _, candidate := range sorted[1:] {
			dist := int(math.Abs(float64(observed - candidate)))
			if dist < bestDist || (dist == bestDist && candidate > best) {
				best = candidate
				bestDist = dist
			}
		}
		return best, osHintForTTL(best)
	}
}

func osHintForTTL(ttl int) string {
	switch {
	case ttl <= 64:
		return "linux/mobile"
	case ttl <= 128:
		return "windows"
	default:
		return "network/solaris"
	}
}

// Classify determines a client's OS and target base TTL from overrides, DHCP,
// TCP SYN signatures, observed initial packet TTL/HL, and MAC OUI hints.
func Classify(sig Signals, cfg config.TTLConfig) Classification {
	mac := strings.ToLower(strings.TrimSpace(sig.MAC))
	ip := strings.TrimSpace(sig.IP)
	host := strings.ToLower(strings.TrimSpace(sig.Hostname))

	// 1. Explicit per-client override has highest priority.
	for _, ov := range cfg.ClientOverrides {
		if matchesOverride(ov, mac, ip, host) {
			if ov.OS != "" {
				ttl := lookupOSTTL(ov.OS, cfg)
				return Classification{
					OS:         ov.OS,
					BaseTTL:    ttl,
					Confidence: "manual",
					Source:     "client_override",
				}
			}
			if ov.DownstreamTTL > 0 {
				return Classification{
					OS:         "custom",
					BaseTTL:    ClampTTL(ov.DownstreamTTL),
					Confidence: "manual",
					Source:     "client_override_ttl",
				}
			}
			if ov.UpstreamTTL > 0 {
				return Classification{
					OS:         "custom",
					BaseTTL:    ClampTTL(ov.UpstreamTTL),
					Confidence: "manual",
					Source:     "client_override_ttl",
				}
			}
		}
	}

	// 2. DHCP Vendor Class (Option 60) + Parameter Request List (Option 55) + Hostname.
	if osName, src, conf := classifyFromDHCP(sig.DHCPVendor, sig.DHCPPRL, host); osName != "" {
		return Classification{
			OS:         osName,
			BaseTTL:    lookupOSTTL(osName, cfg),
			Confidence: conf,
			Source:     src,
		}
	}

	// 3. Observed initial TTL / Hop Limit + TCP SYN window/options.
	obsTTL := sig.ObservedTTL
	if obsTTL <= 0 {
		obsTTL = sig.TCPTTL
	}
	if obsTTL <= 0 {
		obsTTL = sig.ObservedHL
	}
	if obsTTL > 0 {
		if osName, src := refineByTCPAndTTL(obsTTL, sig.TCPWindow, sig.TCPOptionTags); osName != "" {
			return Classification{
				OS:         osName,
				BaseTTL:    lookupOSTTL(osName, cfg),
				Confidence: "high",
				Source:     src,
			}
		}
		snapped, hint := SnapToWellAccepted(obsTTL, cfg.WellAcceptedTTLs, cfg.SnapStrategy)
		conf := "medium"
		if snapped == obsTTL {
			conf = "high"
		}
		return Classification{
			OS:         hint,
			BaseTTL:    snapped,
			Confidence: conf,
			Source:     fmt.Sprintf("observed_ttl(%d->%d)", obsTTL, snapped),
		}
	}

	// 4. Hostname / MAC OUI weak hint before falling back to FallbackTTL.
	if osName, src := classifyFromHostname(host); osName != "" {
		return Classification{
			OS:         osName,
			BaseTTL:    lookupOSTTL(osName, cfg),
			Confidence: "low",
			Source:     src,
		}
	}
	if osName := classifyFromOUI(mac); osName != "" {
		return Classification{
			OS:         osName,
			BaseTTL:    lookupOSTTL(osName, cfg),
			Confidence: "low",
			Source:     "mac_oui",
		}
	}

	fb := ClampTTL(cfg.FallbackTTL)
	snapped, hint := SnapToWellAccepted(fb, cfg.WellAcceptedTTLs, cfg.SnapStrategy)
	return Classification{
		OS:         hint,
		BaseTTL:    snapped,
		Confidence: "low",
		Source:     "fallback",
	}
}

// ResolveAction computes the exact firewall operation for one client & direction.
func ResolveAction(sig Signals, dirName string, dirCfg config.DirectionConfig, ttlCfg config.TTLConfig) (TTLAction, Classification) {
	cls := Classify(sig, ttlCfg)
	if !dirCfg.Enabled || dirCfg.Mode == config.ModePassthrough {
		return TTLAction{Op: OpNone, Reason: "passthrough/disabled"}, cls
	}

	// Explicit numeric per-client override for this direction wins over global mode.
	mac := strings.ToLower(strings.TrimSpace(sig.MAC))
	ip := strings.TrimSpace(sig.IP)
	host := strings.ToLower(strings.TrimSpace(sig.Hostname))
	for _, ov := range ttlCfg.ClientOverrides {
		if !matchesOverride(ov, mac, ip, host) {
			continue
		}
		if dirName == "downstream" && ov.DownstreamTTL > 0 {
			val := ClampTTL(ov.DownstreamTTL + dirCfg.TTLOffset)
			return TTLAction{Op: OpSet, Value: val, Reason: "client_override.downstream_ttl"}, cls
		}
		if dirName == "upstream" && ov.UpstreamTTL > 0 {
			val := ClampTTL(ov.UpstreamTTL + dirCfg.TTLOffset)
			return TTLAction{Op: OpSet, Value: val, Reason: "client_override.upstream_ttl"}, cls
		}
	}

	switch dirCfg.Mode {
	case config.ModeIncrement:
		return TTLAction{
			Op:     OpInc,
			Value:  ClampTTL(dirCfg.IncrementValue),
			Reason: fmt.Sprintf("increment(+%d)", dirCfg.IncrementValue),
		}, cls
	case config.ModeFixed:
		val := ClampTTL(dirCfg.FixedTTL + dirCfg.TTLOffset)
		return TTLAction{
			Op:     OpSet,
			Value:  val,
			Reason: fmt.Sprintf("fixed(%d)", val),
		}, cls
	case config.ModeOSMatch:
		val := ClampTTL(cls.BaseTTL + dirCfg.TTLOffset)
		return TTLAction{
			Op:     OpSet,
			Value:  val,
			Reason: fmt.Sprintf("os-match(%s:%d)", cls.OS, val),
		}, cls
	default:
		return TTLAction{Op: OpNone, Reason: "unknown_mode"}, cls
	}
}

func matchesOverride(ov config.ClientOverride, mac, ip, host string) bool {
	if ov.MatchMAC != "" && ov.MatchMAC != mac {
		return false
	}
	if ov.MatchIP != "" && ov.MatchIP != ip {
		return false
	}
	if ov.MatchHostname != "" && !strings.Contains(host, ov.MatchHostname) {
		return false
	}
	return ov.MatchMAC != "" || ov.MatchIP != "" || ov.MatchHostname != ""
}

func lookupOSTTL(osName string, cfg config.TTLConfig) int {
	key := strings.ToLower(strings.TrimSpace(osName))
	if v, ok := cfg.OSTTLMap[key]; ok && v >= 1 && v <= 255 {
		return v
	}
	switch key {
	case "windows":
		return 128
	case "cisco", "solaris", "openbsd", "network/solaris":
		return 255
	case "linux", "android", "ios", "macos", "freebsd", "linux/mobile":
		return 64
	default:
		return ClampTTL(cfg.FallbackTTL)
	}
}

func classifyFromDHCP(vendor string, prl []int, host string) (osName, src, conf string) {
	v := strings.ToLower(strings.TrimSpace(vendor))
	switch {
	case strings.HasPrefix(v, "msft"):
		return "windows", "dhcp_vendor(MSFT)", "high"
	case strings.Contains(v, "android-dhcp"):
		return "android", "dhcp_vendor(android-dhcp)", "high"
	case strings.Contains(v, "udhcp") || strings.Contains(v, "dhcpcd") || strings.Contains(v, "networkmanager") || strings.Contains(v, "systemd"):
		return "linux", "dhcp_vendor(" + v + ")", "high"
	}

	if len(prl) > 0 {
		// Common Windows 10/11 DHCP Option 55 signature contains 249 (MS classless static route) & 44/46/47 (NetBIOS).
		if slices.Contains(prl, 249) || (slices.Contains(prl, 44) && slices.Contains(prl, 46)) {
			return "windows", "dhcp_prl(win)", "high"
		}
		// Apple iOS/macOS commonly requests 108 (IPv6-only preferred) / 114 (Captive Portal) + 119 + 252 without 44/249.
		if slices.Contains(prl, 119) && slices.Contains(prl, 252) && !slices.Contains(prl, 249) {
			if strings.Contains(host, "iphone") || strings.Contains(host, "ipad") {
				return "ios", "dhcp_prl+host(ios)", "high"
			}
			return "macos", "dhcp_prl(apple)", "medium"
		}
		// Android commonly requests 26 (MTU), 28 (Broadcast), 51, 58, 59 without 119.
		if slices.Contains(prl, 26) && slices.Contains(prl, 51) && slices.Contains(prl, 58) && !slices.Contains(prl, 119) {
			return "android", "dhcp_prl(android)", "medium"
		}
	}

	if osName, src := classifyFromHostname(host); osName != "" {
		return osName, src, "medium"
	}
	return "", "", ""
}

func classifyFromHostname(host string) (string, string) {
	if host == "" {
		return "", ""
	}
	switch {
	case strings.Contains(host, "iphone") || strings.Contains(host, "ipad"):
		return "ios", "hostname"
	case strings.Contains(host, "macbook") || strings.Contains(host, "imac") || strings.HasSuffix(host, ".local"):
		return "macos", "hostname"
	case strings.Contains(host, "android") || strings.HasPrefix(host, "pixel") || strings.HasPrefix(host, "galaxy"):
		return "android", "hostname"
	case strings.HasPrefix(host, "desktop-") || strings.HasPrefix(host, "laptop-") || strings.HasPrefix(host, "win"):
		return "windows", "hostname"
	case strings.Contains(host, "ubuntu") || strings.Contains(host, "debian") || strings.Contains(host, "fedora") || strings.Contains(host, "arch"):
		return "linux", "hostname"
	}
	return "", ""
}

func refineByTCPAndTTL(obsTTL, tcpWin int, optTags string) (string, string) {
	switch {
	case obsTTL >= 120 && obsTTL <= 128:
		return "windows", fmt.Sprintf("ttl(%d)+tcp", obsTTL)
	case obsTTL >= 245 && obsTTL <= 255:
		return "cisco", fmt.Sprintf("ttl(%d)", obsTTL)
	case obsTTL >= 56 && obsTTL <= 64:
		// Distinguish macOS/iOS vs Linux when TCP SYN window/options are observed.
		if tcpWin == 65535 && strings.Contains(optTags, "N,W,N,N,T,S,E,E") {
			return "macos", "ttl(64)+tcp_syn(apple)"
		}
		if tcpWin == 65535 && strings.HasPrefix(optTags, "M,N,W,N,N,T,S") {
			return "ios", "ttl(64)+tcp_syn(ios)"
		}
		if tcpWin == 64240 || tcpWin == 29200 || tcpWin == 65535 && strings.Contains(optTags, "M,S,T,N,W") {
			return "linux", "ttl(64)+tcp_syn(linux)"
		}
		if obsTTL == 64 {
			return "linux/mobile", "observed_ttl(64)"
		}
	}
	return "", ""
}

func classifyFromOUI(mac string) string {
	if len(mac) < 8 {
		return ""
	}
	switch mac[:8] {
	case "00:17:f2", "28:cf:e9", "3c:15:c2", "a4:83:e7", "f0:18:98":
		return "macos"
	case "00:50:f2", "00:15:5d", "28:18:78":
		return "windows"
	case "b8:27:eb", "dc:a6:32", "e4:5f:01":
		return "linux"
	}
	return ""
}
