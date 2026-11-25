package netfilter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"upspot/internal/clients"
	"upspot/internal/config"
	"upspot/internal/execx"
	"upspot/internal/fingerprint"
)

const (
	chainPre4  = "UPSPOT_PRE"
	chainFwd4  = "UPSPOT_FWD"
	chainPost4 = "UPSPOT_POST"

	chainPre6  = "UPSPOT6_PRE"
	chainFwd6  = "UPSPOT6_FWD"
	chainPost6 = "UPSPOT6_POST"

	nftTable = "upspot_ttl"
)

// RuleSpec describes a single TTL/Hop-Limit rule in a chain.
type RuleSpec struct {
	ClientIP string
	Action   fingerprint.TTLAction
}

// RulePlan is the deterministic firewall state computed from config + clients.
type RulePlan struct {
	Driver       config.NetfilterDriver
	Iface        string
	SubnetCIDR   string
	IPv4         bool
	IPv6         bool
	PreserveTTL1 bool
	DownDefault  fingerprint.TTLAction
	UpDefault    fingerprint.TTLAction
	DownClients4 []RuleSpec
	UpClients4   []RuleSpec
	DownClients6 []RuleSpec
	UpClients6   []RuleSpec
	Hash         string
}

// Engine reconciles kernel netfilter rules (iptables/ip6tables or nftables) with Upspot's RulePlan.
type Engine struct {
	mu       sync.Mutex
	runner   execx.Runner
	driver   config.NetfilterDriver
	lastHash string
	iface    string
	ipv4     bool
	ipv6     bool
}

// NewEngine creates a netfilter Engine using runner and the configured driver.
func NewEngine(runner execx.Runner, cfg config.TTLConfig, hotspotIface string) (*Engine, error) {
	drv, err := resolveDriver(runner, cfg)
	if err != nil {
		return nil, err
	}
	return &Engine{
		runner: runner,
		driver: drv,
		iface:  hotspotIface,
		ipv4:   cfg.IPv4,
		ipv6:   cfg.IPv6,
	}, nil
}

// Driver returns the active netfilter driver ("iptables" or "nft").
func (e *Engine) Driver() config.NetfilterDriver {
	return e.driver
}

func resolveDriver(runner execx.Runner, cfg config.TTLConfig) (config.NetfilterDriver, error) {
	needsInc := (cfg.Downstream.Enabled && cfg.Downstream.Mode == config.ModeIncrement) ||
		(cfg.Upstream.Enabled && cfg.Upstream.Mode == config.ModeIncrement) ||
		cfg.PreserveTTL1

	switch cfg.Driver {
	case config.DriverNFTables:
		if needsInc && ((cfg.Downstream.Enabled && cfg.Downstream.Mode == config.ModeIncrement) ||
			(cfg.Upstream.Enabled && cfg.Upstream.Mode == config.ModeIncrement)) {
			return "", fmt.Errorf("nft driver does not support relative TTL increment; use iptables/auto")
		}
		if _, err := runner.LookPath("nft"); err != nil {
			return "", fmt.Errorf("nft not found: %w", err)
		}
		return config.DriverNFTables, nil
	case config.DriverIPTables:
		if err := ensureIPTablesBinaries(runner, cfg.IPv4, cfg.IPv6); err != nil {
			return "", err
		}
		return config.DriverIPTables, nil
	default: // auto
		if err := ensureIPTablesBinaries(runner, cfg.IPv4, cfg.IPv6); err == nil {
			return config.DriverIPTables, nil
		}
		if !needsInc {
			if _, err := runner.LookPath("nft"); err == nil {
				return config.DriverNFTables, nil
			}
		}
		return "", fmt.Errorf("iptables/ip6tables (with xt_HL) required for TTL modification")
	}
}

func ensureIPTablesBinaries(runner execx.Runner, ipv4, ipv6 bool) error {
	if ipv4 {
		if _, err := runner.LookPath("iptables"); err != nil {
			return fmt.Errorf("iptables not found: %w", err)
		}
	}
	if ipv6 {
		if _, err := runner.LookPath("ip6tables"); err != nil {
			return fmt.Errorf("ip6tables not found: %w", err)
		}
	}
	return nil
}

// BuildPlan computes a deterministic RulePlan from current config and client state.
func BuildPlan(drv config.NetfilterDriver, hotspotIface, subnetCIDR string, ttlCfg config.TTLConfig, list []clients.Client) RulePlan {
	downDef, _ := fingerprint.ResolveAction(fingerprint.Signals{}, "downstream", ttlCfg.Downstream, ttlCfg)
	upDef, _ := fingerprint.ResolveAction(fingerprint.Signals{}, "upstream", ttlCfg.Upstream, ttlCfg)

	plan := RulePlan{
		Driver:       drv,
		Iface:        hotspotIface,
		SubnetCIDR:   subnetCIDR,
		IPv4:         ttlCfg.IPv4,
		IPv6:         ttlCfg.IPv6,
		PreserveTTL1: ttlCfg.PreserveTTL1,
		DownDefault:  downDef,
		UpDefault:    upDef,
	}

	for _, c := range list {
		if c.IPv4 != "" {
			if c.Downstream.Op != fingerprint.OpNone {
				plan.DownClients4 = append(plan.DownClients4, RuleSpec{ClientIP: c.IPv4, Action: c.Downstream})
			}
			if c.Upstream.Op != fingerprint.OpNone {
				plan.UpClients4 = append(plan.UpClients4, RuleSpec{ClientIP: c.IPv4, Action: c.Upstream})
			}
		}
		if c.IPv6 != "" && !strings.HasPrefix(c.IPv6, "fe80:") {
			if c.Downstream.Op != fingerprint.OpNone {
				plan.DownClients6 = append(plan.DownClients6, RuleSpec{ClientIP: c.IPv6, Action: c.Downstream})
			}
			if c.Upstream.Op != fingerprint.OpNone {
				plan.UpClients6 = append(plan.UpClients6, RuleSpec{ClientIP: c.IPv6, Action: c.Upstream})
			}
		}
	}

	plan.Hash = hashPlan(plan)
	return plan
}

func hashPlan(p RulePlan) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%v|%v|%v|%s:%d|%s:%d|",
		p.Driver, p.Iface, p.SubnetCIDR, p.IPv4, p.IPv6, p.PreserveTTL1,
		p.DownDefault.Op, p.DownDefault.Value, p.UpDefault.Op, p.UpDefault.Value)
	for _, r := range p.DownClients4 {
		fmt.Fprintf(h, "d4:%s=%s:%d;", r.ClientIP, r.Action.Op, r.Action.Value)
	}
	for _, r := range p.UpClients4 {
		fmt.Fprintf(h, "u4:%s=%s:%d;", r.ClientIP, r.Action.Op, r.Action.Value)
	}
	for _, r := range p.DownClients6 {
		fmt.Fprintf(h, "d6:%s=%s:%d;", r.ClientIP, r.Action.Op, r.Action.Value)
	}
	for _, r := range p.UpClients6 {
		fmt.Fprintf(h, "u6:%s=%s:%d;", r.ClientIP, r.Action.Op, r.Action.Value)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Init prepares kernel module (`xt_HL`) and creates dedicated chains/hooks.
func (e *Engine) Init(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.driver == config.DriverIPTables {
		// Best-effort load xt_HL module for TTL/HL targets; ignore error on built-in kernels.
		_, _ = e.runner.Run(ctx, "modprobe", "xt_HL")
		if e.ipv4 {
			if err := e.initIPTablesFamily(ctx, "iptables", chainPre4, chainFwd4, chainPost4); err != nil {
				return err
			}
		}
		if e.ipv6 {
			if err := e.initIPTablesFamily(ctx, "ip6tables", chainPre6, chainFwd6, chainPost6); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *Engine) initIPTablesFamily(ctx context.Context, bin, pre, fwd, post string) error {
	pairs := [][2]string{
		{"PREROUTING", pre},
		{"FORWARD", fwd},
		{"POSTROUTING", post},
	}
	for _, pair := range pairs {
		hook, chain := pair[0], pair[1]
		// Create chain if absent (ignore already exists).
		_, _ = e.runner.Run(ctx, bin, "-t", "mangle", "-N", chain)
		// Flush stale rules if leftover from an ungraceful exit.
		if _, err := e.runner.Run(ctx, bin, "-t", "mangle", "-F", chain); err != nil {
			return err
		}
		// Ensure jump rule exists once at top of hook chain.
		if _, err := e.runner.Run(ctx, bin, "-t", "mangle", "-C", hook, "-j", chain); err != nil {
			if _, err := e.runner.Run(ctx, bin, "-t", "mangle", "-I", hook, "1", "-j", chain); err != nil {
				return err
			}
		}
	}
	return nil
}

// Sync applies the RulePlan if its hash differs from the last applied plan.
func (e *Engine) Sync(ctx context.Context, plan RulePlan) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if plan.Hash == e.lastHash {
		return false, nil
	}

	if e.driver == config.DriverNFTables {
		if err := e.syncNFT(ctx, plan); err != nil {
			return false, err
		}
		e.lastHash = plan.Hash
		return true, nil
	}

	if plan.IPv4 {
		if err := e.syncIPTablesV4(ctx, plan); err != nil {
			return false, err
		}
	}
	if plan.IPv6 {
		if err := e.syncIPTablesV6(ctx, plan); err != nil {
			return false, err
		}
	}
	e.lastHash = plan.Hash
	return true, nil
}

func (e *Engine) syncIPTablesV4(ctx context.Context, plan RulePlan) error {
	for _, ch := range []string{chainPre4, chainFwd4, chainPost4} {
		if _, err := e.runner.Run(ctx, "iptables", "-t", "mangle", "-F", ch); err != nil {
			return err
		}
	}

	// PREROUTING: guard TTL=1 packets from dying in ip_forward() before FORWARD/POSTROUTING.
	// Note: mangle PREROUTING runs BEFORE nat PREROUTING (un-masquerading), so returning
	// packets still carry the router's WAN IP as dst—therefore we match "! -i <hotspot_iface>"
	// instead of "-d <hotspot_subnet>".
	if plan.PreserveTTL1 {
		if plan.UpDefault.Op != fingerprint.OpNone || len(plan.UpClients4) > 0 {
			if _, err := e.runner.Run(ctx, "iptables", "-t", "mangle", "-A", chainPre4,
				"-i", plan.Iface, "-m", "ttl", "--ttl-eq", "1", "-j", "TTL", "--ttl-inc", "1"); err != nil {
				return err
			}
		}
		if plan.DownDefault.Op != fingerprint.OpNone || len(plan.DownClients4) > 0 {
			if _, err := e.runner.Run(ctx, "iptables", "-t", "mangle", "-A", chainPre4,
				"!", "-i", plan.Iface, "-m", "ttl", "--ttl-eq", "1", "-j", "TTL", "--ttl-inc", "1"); err != nil {
				return err
			}
		}
	}

	// FORWARD (Upstream: client -> internet): per-client rules + RETURN, then fallback.
	for _, spec := range plan.UpClients4 {
		if err := e.appendIPTablesV4TTL(ctx, chainFwd4, "-i", plan.Iface, "-s", spec.ClientIP, spec.Action); err != nil {
			return err
		}
		if _, err := e.runner.Run(ctx, "iptables", "-t", "mangle", "-A", chainFwd4,
			"-i", plan.Iface, "-s", spec.ClientIP, "-j", "RETURN"); err != nil {
			return err
		}
	}
	if plan.UpDefault.Op != fingerprint.OpNone {
		if err := e.appendIPTablesV4TTL(ctx, chainFwd4, "-i", plan.Iface, "", "", plan.UpDefault); err != nil {
			return err
		}
	}

	// POSTROUTING (Downstream: internet/host -> client): per-client rules + RETURN, then fallback.
	for _, spec := range plan.DownClients4 {
		if err := e.appendIPTablesV4TTL(ctx, chainPost4, "-o", plan.Iface, "-d", spec.ClientIP, spec.Action); err != nil {
			return err
		}
		if _, err := e.runner.Run(ctx, "iptables", "-t", "mangle", "-A", chainPost4,
			"-o", plan.Iface, "-d", spec.ClientIP, "-j", "RETURN"); err != nil {
			return err
		}
	}
	if plan.DownDefault.Op != fingerprint.OpNone {
		if err := e.appendIPTablesV4TTL(ctx, chainPost4, "-o", plan.Iface, "", "", plan.DownDefault); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) appendIPTablesV4TTL(ctx context.Context, chain, dirFlag, iface, addrFlag, addr string, act fingerprint.TTLAction) error {
	args := []string{"-t", "mangle", "-A", chain, dirFlag, iface}
	if addrFlag != "" && addr != "" {
		args = append(args, addrFlag, addr)
	}
	args = append(args, "-j", "TTL")
	switch act.Op {
	case fingerprint.OpInc:
		args = append(args, "--ttl-inc", strconv.Itoa(act.Value))
	case fingerprint.OpSet:
		args = append(args, "--ttl-set", strconv.Itoa(act.Value))
	default:
		return nil
	}
	_, err := e.runner.Run(ctx, "iptables", args...)
	return err
}

func (e *Engine) syncIPTablesV6(ctx context.Context, plan RulePlan) error {
	for _, ch := range []string{chainPre6, chainFwd6, chainPost6} {
		if _, err := e.runner.Run(ctx, "ip6tables", "-t", "mangle", "-F", ch); err != nil {
			return err
		}
	}

	if plan.PreserveTTL1 {
		if plan.UpDefault.Op != fingerprint.OpNone || len(plan.UpClients6) > 0 {
			if _, err := e.runner.Run(ctx, "ip6tables", "-t", "mangle", "-A", chainPre6,
				"-i", plan.Iface, "-m", "hl", "--hl-eq", "1", "-j", "HL", "--hl-inc", "1"); err != nil {
				return err
			}
		}
		if plan.DownDefault.Op != fingerprint.OpNone || len(plan.DownClients6) > 0 {
			if _, err := e.runner.Run(ctx, "ip6tables", "-t", "mangle", "-A", chainPre6,
				"!", "-i", plan.Iface, "-m", "hl", "--hl-eq", "1", "-j", "HL", "--hl-inc", "1"); err != nil {
				return err
			}
		}
	}

	for _, spec := range plan.UpClients6 {
		if err := e.appendIPTablesV6HL(ctx, chainFwd6, "-i", plan.Iface, "-s", spec.ClientIP, spec.Action); err != nil {
			return err
		}
		if _, err := e.runner.Run(ctx, "ip6tables", "-t", "mangle", "-A", chainFwd6,
			"-i", plan.Iface, "-s", spec.ClientIP, "-j", "RETURN"); err != nil {
			return err
		}
	}
	if plan.UpDefault.Op != fingerprint.OpNone {
		if err := e.appendIPTablesV6HL(ctx, chainFwd6, "-i", plan.Iface, "", "", plan.UpDefault); err != nil {
			return err
		}
	}

	for _, spec := range plan.DownClients6 {
		if err := e.appendIPTablesV6HL(ctx, chainPost6, "-o", plan.Iface, "-d", spec.ClientIP, spec.Action); err != nil {
			return err
		}
		if _, err := e.runner.Run(ctx, "ip6tables", "-t", "mangle", "-A", chainPost6,
			"-o", plan.Iface, "-d", spec.ClientIP, "-j", "RETURN"); err != nil {
			return err
		}
	}
	if plan.DownDefault.Op != fingerprint.OpNone {
		if err := e.appendIPTablesV6HL(ctx, chainPost6, "-o", plan.Iface, "", "", plan.DownDefault); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) appendIPTablesV6HL(ctx context.Context, chain, dirFlag, iface, addrFlag, addr string, act fingerprint.TTLAction) error {
	args := []string{"-t", "mangle", "-A", chain, dirFlag, iface}
	if addrFlag != "" && addr != "" {
		args = append(args, addrFlag, addr)
	}
	args = append(args, "-j", "HL")
	switch act.Op {
	case fingerprint.OpInc:
		args = append(args, "--hl-inc", strconv.Itoa(act.Value))
	case fingerprint.OpSet:
		args = append(args, "--hl-set", strconv.Itoa(act.Value))
	default:
		return nil
	}
	_, err := e.runner.Run(ctx, "ip6tables", args...)
	return err
}

func (e *Engine) syncNFT(ctx context.Context, plan RulePlan) error {
	_, _ = e.runner.Run(ctx, "nft", "delete", "table", "inet", nftTable)

	cmds := [][]string{
		{"add", "table", "inet", nftTable},
		{"add", "chain", "inet", nftTable, "forward", "{", "type", "filter", "hook", "forward", "priority", "mangle;", "policy", "accept;", "}"},
		{"add", "chain", "inet", nftTable, "postrouting", "{", "type", "filter", "hook", "postrouting", "priority", "mangle;", "policy", "accept;", "}"},
	}

	if plan.IPv4 {
		for _, spec := range plan.UpClients4 {
			if spec.Action.Op == fingerprint.OpSet {
				cmds = append(cmds, []string{"add", "rule", "inet", nftTable, "forward", "iifname", plan.Iface, "ip", "saddr", spec.ClientIP, "ip", "ttl", "set", strconv.Itoa(spec.Action.Value), "return"})
			}
		}
		if plan.UpDefault.Op == fingerprint.OpSet {
			cmds = append(cmds, []string{"add", "rule", "inet", nftTable, "forward", "iifname", plan.Iface, "ip", "ttl", "set", strconv.Itoa(plan.UpDefault.Value)})
		}
		for _, spec := range plan.DownClients4 {
			if spec.Action.Op == fingerprint.OpSet {
				cmds = append(cmds, []string{"add", "rule", "inet", nftTable, "postrouting", "oifname", plan.Iface, "ip", "daddr", spec.ClientIP, "ip", "ttl", "set", strconv.Itoa(spec.Action.Value), "return"})
			}
		}
		if plan.DownDefault.Op == fingerprint.OpSet {
			cmds = append(cmds, []string{"add", "rule", "inet", nftTable, "postrouting", "oifname", plan.Iface, "ip", "ttl", "set", strconv.Itoa(plan.DownDefault.Value)})
		}
	}
	if plan.IPv6 {
		for _, spec := range plan.UpClients6 {
			if spec.Action.Op == fingerprint.OpSet {
				cmds = append(cmds, []string{"add", "rule", "inet", nftTable, "forward", "iifname", plan.Iface, "ip6", "saddr", spec.ClientIP, "ip6", "hoplimit", "set", strconv.Itoa(spec.Action.Value), "return"})
			}
		}
		if plan.UpDefault.Op == fingerprint.OpSet {
			cmds = append(cmds, []string{"add", "rule", "inet", nftTable, "forward", "iifname", plan.Iface, "ip6", "hoplimit", "set", strconv.Itoa(plan.UpDefault.Value)})
		}
		for _, spec := range plan.DownClients6 {
			if spec.Action.Op == fingerprint.OpSet {
				cmds = append(cmds, []string{"add", "rule", "inet", nftTable, "postrouting", "oifname", plan.Iface, "ip6", "daddr", spec.ClientIP, "ip6", "hoplimit", "set", strconv.Itoa(spec.Action.Value), "return"})
			}
		}
		if plan.DownDefault.Op == fingerprint.OpSet {
			cmds = append(cmds, []string{"add", "rule", "inet", nftTable, "postrouting", "oifname", plan.Iface, "ip6", "hoplimit", "set", strconv.Itoa(plan.DownDefault.Value)})
		}
	}

	for _, args := range cmds {
		if _, err := e.runner.Run(ctx, "nft", args...); err != nil {
			return err
		}
	}
	return nil
}

// RenderNFTScript builds a human-readable nftables script for inspection or dry-runs.
func RenderNFTScript(plan RulePlan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", nftTable)
	b.WriteString("  chain forward {\n    type filter hook forward priority mangle; policy accept;\n")
	if plan.IPv4 {
		for _, s := range plan.UpClients4 {
			if s.Action.Op == fingerprint.OpSet {
				fmt.Fprintf(&b, "    iifname %q ip saddr %s ip ttl set %d return\n", plan.Iface, s.ClientIP, s.Action.Value)
			}
		}
		if plan.UpDefault.Op == fingerprint.OpSet {
			fmt.Fprintf(&b, "    iifname %q ip ttl set %d\n", plan.Iface, plan.UpDefault.Value)
		}
	}
	b.WriteString("  }\n  chain postrouting {\n    type filter hook postrouting priority mangle; policy accept;\n")
	if plan.IPv4 {
		for _, s := range plan.DownClients4 {
			if s.Action.Op == fingerprint.OpSet {
				fmt.Fprintf(&b, "    oifname %q ip daddr %s ip ttl set %d return\n", plan.Iface, s.ClientIP, s.Action.Value)
			}
		}
		if plan.DownDefault.Op == fingerprint.OpSet {
			fmt.Fprintf(&b, "    oifname %q ip ttl set %d\n", plan.Iface, plan.DownDefault.Value)
		}
	}
	b.WriteString("  }\n}\n")
	return b.String()
}

// ReadCounters reads packet/byte counters per client IP from iptables/ip6tables chains.
func (e *Engine) ReadCounters(ctx context.Context) (down map[string][2]uint64, up map[string][2]uint64) {
	down = make(map[string][2]uint64)
	up = make(map[string][2]uint64)
	if e.driver != config.DriverIPTables {
		return down, up
	}

	if e.ipv4 {
		if res, err := e.runner.Run(ctx, "iptables", "-t", "mangle", "-L", chainPost4, "-v", "-n", "-x"); err == nil {
			mergeCounters(down, ParseIPTablesCounters(res.Stdout, "dst"))
		}
		if res, err := e.runner.Run(ctx, "iptables", "-t", "mangle", "-L", chainFwd4, "-v", "-n", "-x"); err == nil {
			mergeCounters(up, ParseIPTablesCounters(res.Stdout, "src"))
		}
	}
	if e.ipv6 {
		if res, err := e.runner.Run(ctx, "ip6tables", "-t", "mangle", "-L", chainPost6, "-v", "-n", "-x"); err == nil {
			mergeCounters(down, ParseIPTablesCounters(res.Stdout, "dst"))
		}
		if res, err := e.runner.Run(ctx, "ip6tables", "-t", "mangle", "-L", chainFwd6, "-v", "-n", "-x"); err == nil {
			mergeCounters(up, ParseIPTablesCounters(res.Stdout, "src"))
		}
	}
	return down, up
}

func mergeCounters(dst, src map[string][2]uint64) {
	for k, v := range src {
		cur := dst[k]
		cur[0] += v[0]
		cur[1] += v[1]
		dst[k] = cur
	}
}

// ParseIPTablesCounters parses `iptables -t mangle -L <chain> -v -n -x` output for TTL/HL rules.
func ParseIPTablesCounters(output, field string) map[string][2]uint64 {
	out := make(map[string][2]uint64)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		// Format: pkts bytes target prot opt in out source destination ...
		if len(fields) < 9 {
			continue
		}
		target := fields[2]
		if target != "TTL" && target != "HL" {
			continue
		}
		pkts, err1 := strconv.ParseUint(fields[0], 10, 64)
		bytes, err2 := strconv.ParseUint(fields[1], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		var ip string
		if field == "src" {
			ip = fields[7]
		} else {
			ip = fields[8]
		}
		ip = strings.Split(ip, "/")[0]
		if ip == "0.0.0.0" || ip == "::" || ip == "anywhere" {
			continue
		}
		cur := out[ip]
		cur[0] += pkts
		cur[1] += bytes
		out[ip] = cur
	}
	return out
}

// Cleanup removes all Upspot mangle hooks/chains/tables cleanly.
func (e *Engine) Cleanup(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return CleanupAll(ctx, e.runner)
}

// CleanupAll force-removes all Upspot netfilter rules across iptables, ip6tables, and nft.
func CleanupAll(ctx context.Context, runner execx.Runner) error {
	for _, spec := range []struct {
		bin  string
		hook string
		ch   string
	}{
		{"iptables", "PREROUTING", chainPre4},
		{"iptables", "FORWARD", chainFwd4},
		{"iptables", "POSTROUTING", chainPost4},
		{"ip6tables", "PREROUTING", chainPre6},
		{"ip6tables", "FORWARD", chainFwd6},
		{"ip6tables", "POSTROUTING", chainPost6},
	} {
		// Remove jump rule repeatedly in case of duplicates.
		for range 3 {
			if _, err := runner.Run(ctx, spec.bin, "-t", "mangle", "-D", spec.hook, "-j", spec.ch); err != nil {
				break
			}
		}
		_, _ = runner.Run(ctx, spec.bin, "-t", "mangle", "-F", spec.ch)
		_, _ = runner.Run(ctx, spec.bin, "-t", "mangle", "-X", spec.ch)
	}
	_, _ = runner.Run(ctx, "nft", "delete", "table", "inet", nftTable)
	return nil
}
