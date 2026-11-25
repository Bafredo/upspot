package qos

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"

	"upspot/internal/clients"
	"upspot/internal/config"
	"upspot/internal/execx"
)

// Shaper manages per-client and global bandwidth limits on the hotspot interface using Linux tc.
type Shaper struct {
	mu       sync.Mutex
	runner   execx.Runner
	iface    string
	lastHash string
	active   bool
}

// NewShaper creates a tc traffic shaper for iface.
func NewShaper(runner execx.Runner, iface string) *Shaper {
	return &Shaper{
		runner: runner,
		iface:  iface,
	}
}

type clientCap struct {
	ip       string
	downKbps int
	upKbps   int
}

// Sync reconciles tc HTB egress (downstream) and ingress policing (upstream) rules.
func (s *Shaper) Sync(ctx context.Context, hsCfg config.HotspotConfig, ttlCfg config.TTLConfig, list []clients.Client) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	caps := resolveCaps(hsCfg, ttlCfg, list)
	hasAny := hsCfg.RateLimitDownKbps > 0 || hsCfg.RateLimitUpKbps > 0
	for _, c := range caps {
		if c.downKbps > 0 || c.upKbps > 0 {
			hasAny = true
			break
		}
	}

	h := hashCaps(s.iface, hsCfg.RateLimitDownKbps, hsCfg.RateLimitUpKbps, caps)
	if h == s.lastHash {
		return nil
	}

	if !hasAny {
		if s.active {
			s.cleanupLocked(ctx)
			s.active = false
		}
		s.lastHash = h
		return nil
	}

	if _, err := s.runner.LookPath("tc"); err != nil {
		return fmt.Errorf("tc not found for bandwidth shaping: %w", err)
	}

	s.cleanupLocked(ctx)

	// Downstream (egress out ap0 -> client) via HTB
	if hsCfg.RateLimitDownKbps > 0 || anyDown(caps) {
		if _, err := s.runner.Run(ctx, "tc", "qdisc", "replace", "dev", s.iface, "root", "handle", "1:", "htb", "default", "999"); err != nil {
			return err
		}
		defRate := "1000000kbit"
		if hsCfg.RateLimitDownKbps > 0 {
			defRate = fmt.Sprintf("%dkbit", hsCfg.RateLimitDownKbps)
		}
		if _, err := s.runner.Run(ctx, "tc", "class", "replace", "dev", s.iface, "parent", "1:", "classid", "1:999", "htb", "rate", defRate, "ceil", defRate); err != nil {
			return err
		}
		for i, c := range caps {
			if c.downKbps <= 0 {
				continue
			}
			cid := fmt.Sprintf("1:%d", 10+i)
			rate := fmt.Sprintf("%dkbit", c.downKbps)
			if _, err := s.runner.Run(ctx, "tc", "class", "replace", "dev", s.iface, "parent", "1:", "classid", cid, "htb", "rate", rate, "ceil", rate); err != nil {
				return err
			}
			_, _ = s.runner.Run(ctx, "tc", "filter", "add", "dev", s.iface, "protocol", "ip", "parent", "1:", "prio", "1", "u32", "match", "ip", "dst", c.ip+"/32", "flowid", cid)
		}
	}

	// Upstream (ingress into ap0 from client) via tc ingress police
	if hsCfg.RateLimitUpKbps > 0 || anyUp(caps) {
		if _, err := s.runner.Run(ctx, "tc", "qdisc", "replace", "dev", s.iface, "handle", "ffff:", "ingress"); err != nil {
			return err
		}
		for _, c := range caps {
			if c.upKbps <= 0 {
				continue
			}
			rate := fmt.Sprintf("%dkbit", c.upKbps)
			_, _ = s.runner.Run(ctx, "tc", "filter", "add", "dev", s.iface, "parent", "ffff:", "protocol", "ip", "prio", "1", "u32",
				"match", "ip", "src", c.ip+"/32", "police", "rate", rate, "burst", "64k", "drop", "flowid", ":1")
		}
		if hsCfg.RateLimitUpKbps > 0 {
			rate := fmt.Sprintf("%dkbit", hsCfg.RateLimitUpKbps)
			_, _ = s.runner.Run(ctx, "tc", "filter", "add", "dev", s.iface, "parent", "ffff:", "protocol", "ip", "prio", "10", "u32",
				"match", "ip", "src", "0.0.0.0/0", "police", "rate", rate, "burst", "64k", "drop", "flowid", ":1")
		}
	}

	s.active = true
	s.lastHash = h
	return nil
}

// Cleanup removes any tc qdiscs installed on iface.
func (s *Shaper) Cleanup(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupLocked(ctx)
	s.active = false
	s.lastHash = ""
}

func (s *Shaper) cleanupLocked(ctx context.Context) {
	_, _ = s.runner.Run(ctx, "tc", "qdisc", "del", "dev", s.iface, "root")
	_, _ = s.runner.Run(ctx, "tc", "qdisc", "del", "dev", s.iface, "ingress")
}

func resolveCaps(hsCfg config.HotspotConfig, ttlCfg config.TTLConfig, list []clients.Client) []clientCap {
	var out []clientCap
	for _, c := range list {
		if c.IPv4 == "" {
			continue
		}
		down := hsCfg.RateLimitDownKbps
		up := hsCfg.RateLimitUpKbps
		for _, cr := range ttlCfg.ClientRates {
			if (cr.MatchMAC != "" && strings.EqualFold(cr.MatchMAC, c.MAC)) ||
				(cr.MatchIP != "" && cr.MatchIP == c.IPv4) {
				if cr.DownKbps > 0 {
					down = cr.DownKbps
				}
				if cr.UpKbps > 0 {
					up = cr.UpKbps
				}
				break
			}
		}
		if down > 0 || up > 0 {
			out = append(out, clientCap{ip: c.IPv4, downKbps: down, upKbps: up})
		}
	}
	return out
}

func anyDown(caps []clientCap) bool {
	for _, c := range caps {
		if c.downKbps > 0 {
			return true
		}
	}
	return false
}

func anyUp(caps []clientCap) bool {
	for _, c := range caps {
		if c.upKbps > 0 {
			return true
		}
	}
	return false
}

func hashCaps(iface string, defDown, defUp int, caps []clientCap) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%d|%d|", iface, defDown, defUp)
	for _, c := range caps {
		fmt.Fprintf(h, "%s:%d:%d;", c.ip, c.downKbps, c.upKbps)
	}
	return hex.EncodeToString(h.Sum(nil))
}
