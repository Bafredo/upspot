package daemon

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"upspot/internal/clients"
	"upspot/internal/config"
	"upspot/internal/execx"
	"upspot/internal/hotspot"
	"upspot/internal/netfilter"
	"upspot/internal/packet"
)

// Run starts the hotspot, initializes netfilter TTL rules, runs passive OS detection
// & client polling, and cleans up gracefully when ctx is cancelled.
func Run(ctx context.Context, runner execx.Runner, cfg config.Config, logOut io.Writer) error {
	if logOut == nil {
		logOut = os.Stdout
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return err
	}

	mgr := hotspot.NewManager(runner, cfg)
	info, err := mgr.Start(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(logOut, "[upspot] hotspot active: backend=%s iface=%s ssid=%q subnet=%s upstream=%s\n",
		info.Backend, info.HotspotIface, info.SSID, info.SubnetCIDR, info.Upstream)

	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_ = mgr.Stop(cleanCtx)
	}()

	eng, err := netfilter.NewEngine(runner, cfg.TTL, info.HotspotIface)
	if err != nil {
		return err
	}
	if err := eng.Init(ctx); err != nil {
		return fmt.Errorf("init netfilter engine: %w", err)
	}
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = eng.Cleanup(cleanCtx)
		RemoveState(cfg.State.Dir)
	}()

	fmt.Fprintf(logOut, "[upspot] ttl engine ready: driver=%s downstream=%s(%d) upstream=%s(%d) preserve_ttl1=%v\n",
		eng.Driver(),
		cfg.TTL.Downstream.Mode, modeVal(cfg.TTL.Downstream),
		cfg.TTL.Upstream.Mode, modeVal(cfg.TTL.Upstream),
		cfg.TTL.PreserveTTL1)

	tracker := clients.NewTracker(cfg.TTL, info.GatewayIP)
	startedAt := time.Now()

	// Initial sync with fallback rules immediately so traffic is protected from packet #1.
	if _, err := eng.Sync(ctx, netfilter.BuildPlan(eng.Driver(), info.HotspotIface, info.SubnetCIDR, cfg.TTL, nil)); err != nil {
		return fmt.Errorf("initial netfilter sync: %w", err)
	}

	if cfg.TTL.SnifferEnabled {
		sniffer := packet.NewSniffer(info.HotspotIface, func(obs packet.Observation) {
			tracker.IngestObservation(obs)
		})
		go func() {
			if err := sniffer.Start(ctx); err != nil && ctx.Err() == nil {
				fmt.Fprintf(logOut, "[upspot] warning: passive sniffer disabled (%v); falling back to lease/neighbor polling\n", err)
			}
		}()
	}

	persist := func() {
		snap := tracker.Snapshot()
		_ = WriteState(cfg.State.Dir, State{
			PID:          os.Getpid(),
			StartedAt:    startedAt,
			UpdatedAt:    time.Now(),
			Driver:       eng.Driver(),
			Hotspot:      info,
			Downstream:   cfg.TTL.Downstream,
			Upstream:     cfg.TTL.Upstream,
			PreserveTTL1: cfg.TTL.PreserveTTL1,
			Clients:      snap,
		})
	}

	pollAndSync := func() {
		tracker.PollSystemSources(ctx, runner, info.HotspotIface, info.LeaseFile)
		tracker.PruneStale(time.Duration(cfg.TTL.ClientStaleSec) * time.Second)
		snap := tracker.Snapshot()
		plan := netfilter.BuildPlan(eng.Driver(), info.HotspotIface, info.SubnetCIDR, cfg.TTL, snap)
		if changed, err := eng.Sync(ctx, plan); err != nil {
			fmt.Fprintf(logOut, "[upspot] netfilter sync error: %v\n", err)
		} else if changed {
			fmt.Fprintf(logOut, "[upspot] synced TTL rules for %d client(s)\n", len(snap))
		}
		down, up := eng.ReadCounters(ctx)
		tracker.UpdateCounters(down, up)
		persist()
	}

	pollAndSync()
	ticker := time.NewTicker(time.Duration(cfg.TTL.PollIntervalSec) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			fmt.Fprintln(logOut, "\n[upspot] shutting down and cleaning up hotspot & firewall rules...")
			return nil
		case <-ticker.C:
			pollAndSync()
		}
	}
}

func modeVal(d config.DirectionConfig) int {
	switch d.Mode {
	case config.ModeIncrement:
		return d.IncrementValue
	case config.ModeFixed:
		return d.FixedTTL
	default:
		return d.TTLOffset
	}
}
